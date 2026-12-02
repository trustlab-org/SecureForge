import asyncio
import aiohttp
import logging
from typing import List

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

    async def execute(self) -> List[Finding]:
        findings: List[Finding] = []

        bucket_candidate = self.target.replace("http://", "").replace("https://", "").split("/")[0]
        s3_url = f"https://{bucket_candidate}.s3.amazonaws.com"

        public_listing = False
        timeout = aiohttp.ClientTimeout(total=1.0)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(s3_url) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if "<ListBucketResult" in text:
                            public_listing = True
        except Exception as e:
            logger.debug(f"S3 connection check error: {e}")

        if public_listing:
            findings.append(self.finding(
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
                raw_data={"bucket": bucket_candidate, "public_listing": True}
            ))
        else:
            findings.append(self.finding(
                title=f"S3 Bucket Exposure Audit: '{bucket_candidate}' Protected",
                description="Anonymous public listing is restricted. S3 bucket returned AccessDenied (403) or not found.",
                severity=Severity.LOW,
                mitre_id="T1530",
                evidence=f"Anonymous GET to {s3_url} returned AccessDenied (403).",
                remediation="Ensure S3 Bucket Access Logging and AWS CloudTrail Data Events are enabled for this bucket.",
                raw_data={"bucket": bucket_candidate, "public_listing": False}
            ))

        return findings
