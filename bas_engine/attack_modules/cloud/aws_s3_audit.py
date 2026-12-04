import logging
import re
from typing import List

import aiohttp

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.core.scoping import ScopingValidator
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.aws_s3_audit")

_SENSITIVE_KEY_PROBES = (".env", "terraform.tfstate", "backup.sql")


class AWSS3AuditModule(BaseAttackModule):
    MODULE_NAME = "aws_s3_audit"
    DESCRIPTION = "Simulates AWS S3 Bucket Public Exposure, ACL/Policy Leak & Object Discovery (T1530)"
    MITRE_TACTIC = "Collection"
    MITRE_IDS = ["T1530"]

    def __init__(self, target: str = "target-bucket", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    @staticmethod
    def _extract_bucket_name(raw_target: str) -> str:
        clean = (raw_target or "target-bucket").strip()
        for prefix in ("s3://", "http://", "https://"):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]
        host_part = clean.split("/", 1)[0]
        if ".s3." in host_part or host_part.endswith(".s3.amazonaws.com"):
            host_part = host_part.split(".s3", 1)[0]
        return re.sub(r"[^a-zA-Z0-9._-]", "", host_part) or "target-bucket"

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []

        opts = self.options or {}
        bucket_candidate = self._extract_bucket_name(self.target)
        custom_endpoint = (opts.get("endpoint_url") or "").strip()
        if custom_endpoint:
            valid_url, reason = ScopingValidator().validate_url(custom_endpoint)
            if not valid_url:
                raise ValueError(f"S3 endpoint_url blocked by scoping policy: {reason}")
            s3_url = custom_endpoint.rstrip("/")
        else:
            s3_url = f"https://{bucket_candidate}.s3.amazonaws.com"

        public_listing = False
        public_acl = False
        public_policy = False
        exposed_keys: List[str] = []
        http_status = None
        probe_error = None
        timeout_sec = float(opts.get("timeout", 1.5))
        timeout = aiohttp.ClientTimeout(total=timeout_sec)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(s3_url) as resp:
                    http_status = resp.status
                    if resp.status == 200:
                        text = await resp.text()
                        if "<ListBucketResult" in text:
                            public_listing = True

                # Probe anonymous ACL and Bucket Policy exposure
                try:
                    async with session.get(f"{s3_url}/?acl") as acl_resp:
                        if acl_resp.status == 200:
                            acl_text = await acl_resp.text()
                            if "AccessControlPolicy" in acl_text or "AllUsers" in acl_text:
                                public_acl = True
                except Exception:
                    pass

                try:
                    async with session.get(f"{s3_url}/?policy") as pol_resp:
                        if pol_resp.status == 200:
                            pol_text = await pol_resp.text()
                            if "Statement" in pol_text:
                                public_policy = True
                except Exception:
                    pass

                if opts.get("check_sensitive_keys"):
                    for key in _SENSITIVE_KEY_PROBES:
                        try:
                            async with session.head(f"{s3_url}/{key}") as key_resp:
                                if key_resp.status == 200:
                                    exposed_keys.append(key)
                        except Exception:
                            pass
        except Exception as e:
            probe_error = str(e)
            logger.debug(f"S3 connection check error: {e}")

        if public_listing:
            findings.append(
                self.finding(
                    title=f"Public S3 Bucket Listing Discovered: '{bucket_candidate}'",
                    description=(
                        f"The Amazon S3 bucket '{bucket_candidate}' is publicly accessible without authentication. "
                        "Anonymous users can list all object keys and download proprietary artifacts."
                    ),
                    severity=Severity.HIGH,
                    mitre_id="T1530",
                    evidence=f"GET {s3_url} returned HTTP 200 with XML ListBucketResult payload.",
                    remediation=(
                        "Enable AWS S3 Block Public Access at the bucket and account level immediately: "
                        "'aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration "
                        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'."
                    ),
                    raw_data={
                        "bucket": bucket_candidate,
                        "public_listing": True,
                        "public_acl": public_acl,
                        "public_policy": public_policy,
                        "exposed_keys": exposed_keys,
                        "http_status": http_status,
                    },
                )
            )

        if public_acl or public_policy:
            findings.append(
                self.finding(
                    title=f"S3 Bucket Public ACL/Policy Readable: '{bucket_candidate}'",
                    description=(
                        f"Anonymous requests could read S3 bucket permissions "
                        f"(ACL={public_acl}, Policy={public_policy}) on '{bucket_candidate}'."
                    ),
                    severity=Severity.HIGH if public_policy else Severity.MEDIUM,
                    mitre_id="T1530",
                    evidence=f"Anonymous GET ?acl={public_acl}, ?policy={public_policy} on {s3_url}",
                    remediation="Restrict s3:GetBucketAcl and s3:GetBucketPolicy and enable Block Public Access.",
                    raw_data={"bucket": bucket_candidate, "public_acl": public_acl, "public_policy": public_policy},
                )
            )

        if exposed_keys:
            findings.append(
                self.finding(
                    title=f"Unauthenticated Sensitive S3 Objects Exposed: '{bucket_candidate}'",
                    description=f"Anonymous HEAD requests confirmed publicly readable sensitive objects: {', '.join(exposed_keys)}.",
                    severity=Severity.CRITICAL,
                    mitre_id="T1530",
                    evidence=f"Public HEAD 200 for keys {exposed_keys} under {s3_url}",
                    remediation="Revoke anonymous s3:GetObject access immediately and rotate any secrets stored in exposed artifacts.",
                    raw_data={"bucket": bucket_candidate, "exposed_keys": exposed_keys},
                )
            )

        if not findings:
            evidence = (
                f"Anonymous GET to {s3_url} returned HTTP {http_status}."
                if http_status is not None
                else f"Anonymous GET to {s3_url} could not retrieve public listing ({probe_error or 'unreachable'})."
            )
            findings.append(
                self.finding(
                    title=f"S3 Bucket Exposure Audit: '{bucket_candidate}' Protected",
                    description="Anonymous public listing, ACL/policy exposure, and object probes were blocked or bucket is private/unreachable.",
                    severity=Severity.LOW,
                    mitre_id="T1530",
                    evidence=evidence,
                    remediation="Ensure S3 Bucket Access Logging and AWS CloudTrail Data Events are enabled for this bucket.",
                    raw_data={
                        "bucket": bucket_candidate,
                        "public_listing": False,
                        "public_acl": False,
                        "public_policy": False,
                        "http_status": http_status,
                    },
                )
            )

        return findings
