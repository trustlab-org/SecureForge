import logging
from typing import List

import aiohttp

from bas_engine.attack_modules.base import BaseAttackModule
from bas_engine.models.simulation import Finding, Severity

logger = logging.getLogger("secureforge.modules.aws_imds")


class AWSIMDSModule(BaseAttackModule):
    MODULE_NAME = "aws_imds_audit"
    DESCRIPTION = "Simulates AWS Instance Metadata Service (IMDSv1 vs IMDSv2) token extraction (T1552.005)"
    MITRE_TACTIC = "Credential Access"
    MITRE_IDS = ["T1552.005"]

    def __init__(self, target: str = "169.254.169.254", options: dict = None, sim_id: str = None, event_bus=None):
        super().__init__(target=target, options=options, sim_id=sim_id, event_bus=event_bus)

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []
        raw_target = (self.target or "169.254.169.254").strip()
        if raw_target.startswith(("http://", "https://")):
            imds_url = raw_target.rstrip("/")
        else:
            imds_host = raw_target if raw_target.startswith("169.254") else "169.254.169.254"
            imds_url = f"http://{imds_host}"

        v1_accessible = False
        v2_token_issued = False
        v2_role_accessible = False
        iam_role_name = None
        v1_status = None
        timeout_sec = float((self.options or {}).get("timeout", 1.0))
        timeout = aiohttp.ClientTimeout(total=timeout_sec)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                try:
                    async with session.get(f"{imds_url}/latest/meta-data/iam/security-credentials/") as resp:
                        v1_status = resp.status
                        if resp.status == 200:
                            v1_accessible = True
                            text = await resp.text()
                            roles = [r.strip() for r in text.splitlines() if r.strip()]
                            if roles:
                                iam_role_name = roles[0]
                except Exception as exc:
                    logger.debug(f"IMDSv1 probe error: {exc}")

                v2_token = None
                try:
                    headers = {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}
                    async with session.put(f"{imds_url}/latest/api/token", headers=headers) as resp:
                        if resp.status == 200:
                            token_text = (await resp.text()).strip()
                            if token_text:
                                v2_token_issued = True
                                v2_token = token_text
                except Exception as exc:
                    logger.debug(f"IMDSv2 token probe error: {exc}")

                if v2_token:
                    try:
                        async with session.get(
                            f"{imds_url}/latest/meta-data/iam/security-credentials/",
                            headers={"X-aws-ec2-metadata-token": v2_token},
                        ) as resp:
                            if resp.status == 200:
                                v2_role_accessible = True
                                if not iam_role_name:
                                    text = await resp.text()
                                    roles = [r.strip() for r in text.splitlines() if r.strip()]
                                    if roles:
                                        iam_role_name = roles[0]
                    except Exception as exc:
                        logger.debug(f"IMDSv2 authenticated role probe error: {exc}")
        except Exception as e:
            logger.debug(f"IMDS connection simulation error: {e}")

        if v1_accessible:
            findings.append(
                self.finding(
                    title="AWS IMDSv1 Enabled - Vulnerable to SSRF Credential Theft",
                    description=(
                        f"Target host allows unauthenticated metadata access via IMDSv1. "
                        f"IAM Role '{iam_role_name or 'EC2-Default-Role'}' is directly accessible without session token."
                    ),
                    severity=Severity.CRITICAL if iam_role_name else Severity.HIGH,
                    mitre_id="T1552.005",
                    evidence=f"GET {imds_url}/latest/meta-data/iam/security-credentials/ returned HTTP 200",
                    remediation=(
                        "Enforce IMDSv2 immediately using AWS CLI: "
                        "'aws ec2 modify-instance-metadata-options --http-tokens required --http-endpoint enabled --http-put-response-hop-limit 1'."
                    ),
                    raw_data={
                        "v1_accessible": True,
                        "v2_token_issued": v2_token_issued,
                        "v2_role_accessible": v2_role_accessible,
                        "iam_role": iam_role_name,
                    },
                )
            )
        else:
            evidence_msg = (
                f"IMDSv1 probe returned HTTP {v1_status}; IMDSv2 token issuance: "
                f"{'available' if v2_token_issued else 'blocked/unreachable'}"
                f"{f' (role={iam_role_name})' if v2_role_accessible and iam_role_name else ''}."
                if v1_status is not None
                else "IMDSv1 unauthenticated GET requests timed out or were blocked before reaching 169.254.169.254."
            )
            findings.append(
                self.finding(
                    title="AWS IMDS Configuration Check: Token Protection Enforced",
                    description=(
                        "Target metadata service requires session tokens (IMDSv2) or blocks direct "
                        "unauthenticated egress to 169.254.169.254."
                    ),
                    severity=Severity.LOW,
                    mitre_id="T1552.005",
                    evidence=evidence_msg,
                    remediation="Maintain HttpTokens=required and HttpPutResponseHopLimit=1 in EC2 launch templates and guardrail with SCPs.",
                    raw_data={
                        "v1_accessible": False,
                        "v2_token_issued": v2_token_issued,
                        "v2_role_accessible": v2_role_accessible,
                        "iam_role": iam_role_name,
                        "imds_v2_status": "enforced",
                        "http_status": v1_status,
                    },
                )
            )

        return findings
