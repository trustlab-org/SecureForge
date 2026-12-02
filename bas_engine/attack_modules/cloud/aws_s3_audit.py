import logging
import re
from typing import List

import aiohttp

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.aws_s3_audit")


class AWSS3AuditModule(BaseAttackModule):
    MODULE_NAME = "aws_s3_audit"
    DESCRIPTION = "Simulates AWS S3 Bucket Public Exposure and Anonymous Listing Discovery (T1530)"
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
        s3_url = opts.get("endpoint_url") or f"https://{bucket_candidate}.s3.amazonaws.com"

        public_listing = False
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
                    raw_data={"bucket": bucket_candidate, "public_listing": True, "http_status": http_status},
                )
            )
        else:
            evidence = (
                f"Anonymous GET to {s3_url} returned HTTP {http_status}."
                if http_status is not None
                else f"Anonymous GET to {s3_url} could not retrieve public listing ({probe_error or 'unreachable'})."
            )
            findings.append(
                self.finding(
                    title=f"S3 Bucket Exposure Audit: '{bucket_candidate}' Protected",
                    description="Anonymous public listing was not permitted or bucket is private/unreachable.",
                    severity=Severity.LOW,
                    mitre_id="T1530",
                    evidence=evidence,
                    remediation="Ensure S3 Bucket Access Logging and AWS CloudTrail Data Events are enabled for this bucket.",
                    raw_data={
                        "bucket": bucket_candidate,
                        "public_listing": False,
                        "http_status": http_status,
                    },
                )
            )

        return findings
