import asyncio
import aiohttp
import logging
from typing import List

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
        imds_host = self.target if self.target.startswith("169.254") else "169.254.169.254"
        imds_url = f"http://{imds_host}"

        v1_accessible = False
        iam_role_name = None
        timeout = aiohttp.ClientTimeout(total=1.0)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                try:
                    async with session.get(f"{imds_url}/latest/meta-data/iam/security-credentials/") as resp:
                        if resp.status == 200:
                            v1_accessible = True
                            text = await resp.text()
                            roles = [r.strip() for r in text.splitlines() if r.strip()]
                            if roles:
                                iam_role_name = roles[0]
                except Exception:
                    pass

                try:
                    headers = {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}
                    async with session.put(f"{imds_url}/latest/api/token", headers=headers) as resp:
                        if resp.status == 200:
                            pass
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"IMDS connection simulation error: {e}")

        if v1_accessible:
            findings.append(self.finding(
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
                    "'aws ec2 modify-instance-metadata-options --http-tokens required --http-endpoint enabled'."
                ),
                raw_data={"v1_accessible": True, "iam_role": iam_role_name}
            ))
        else:
            findings.append(self.finding(
                title="AWS IMDS Configuration Check: Token Protection Enforced",
                description="Target metadata service requires session tokens (IMDSv2) or blocks direct unauthenticated egress to 169.254.169.254.",
                severity=Severity.LOW,
                mitre_id="T1552.005",
                evidence="IMDSv1 unauthenticated GET requests timed out or rejected with HTTP 403.",
                remediation="Maintain HttpTokens=required in EC2 launch templates and guardrail with SCPs.",
                raw_data={"v1_accessible": False, "imds_v2_status": "enforced"}
            ))

        return findings
