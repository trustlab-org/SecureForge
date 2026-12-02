"""
Cloud Attack Simulation API endpoints.
Provides AWS IMDS, IAM Privilege Escalation, and S3 Exposure validation.
"""
import logging
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from bas_engine.attack_modules.cloud.aws_imds import AWSIMDSModule
from bas_engine.attack_modules.cloud.aws_iam_escalation import AWSIAMEscalationModule, KNOWN_IAM_VECTORS
from bas_engine.attack_modules.cloud.aws_s3_audit import AWSS3AuditModule

router = APIRouter()
logger = logging.getLogger("secureforge.api.cloud")


class CloudSimulateRequest(BaseModel):
    module: str = Field(..., description="aws_imds_audit | aws_iam_escalation | aws_s3_audit")
    target: str = Field(..., description="AWS account ID, EC2 host, or S3 bucket name")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict)


@router.get("/profiles")
async def list_cloud_profiles():
    """List available cloud attack profiles, vectors, and active configurations."""
    return {
        "status": "success",
        "provider": "AWS",
        "modules": [
            {
                "id": "aws_imds_audit",
                "name": "AWS IMDSv1 vs IMDSv2 Token Access",
                "tactic": "Credential Access",
                "mitre_id": "T1552.005",
                "description": "Simulates SSRF metadata exploitation to extract instance profile temporary credentials."
            },
            {
                "id": "aws_iam_escalation",
                "name": "AWS IAM Privilege Escalation Chains",
                "tactic": "Privilege Escalation",
                "mitre_id": "T1078.004",
                "description": "Evaluates 12+ IAM privilege escalation vectors (CreatePolicyVersion, AttachPolicy, PassRole)."
            },
            {
                "id": "aws_s3_audit",
                "name": "AWS S3 Bucket Exposure & ACL Leak",
                "tactic": "Collection",
                "mitre_id": "T1530",
                "description": "Discovers publicly exposed S3 buckets, anonymous listing permissions, and bucket policy leaks."
            }
        ],
        "iam_vectors_catalog": [
            {"id": v["id"], "name": v["name"], "mitre_id": v["mitre_id"]}
            for v in KNOWN_IAM_VECTORS
        ]
    }


@router.post("/simulate")
async def run_cloud_simulation(payload: CloudSimulateRequest, request: Request):
    """Execute an on-demand cloud security attack simulation."""
    mod_name = payload.module.strip()
    target = payload.target.strip()

    module_map = {
        "aws_imds_audit": AWSIMDSModule,
        "aws_iam_escalation": AWSIAMEscalationModule,
        "aws_s3_audit": AWSS3AuditModule
    }

    if mod_name not in module_map:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid cloud module '{mod_name}'. Supported: {list(module_map.keys())}"
        )

    module_cls = module_map[mod_name]
    module_instance = module_cls(target=target)

    try:
        result = await module_instance.run()
        
        # Publish event if event bus available
        event_bus = getattr(request.app.state, "event_bus", None)
        if event_bus:
            await event_bus.publish("cloud_simulation_completed", {
                "module": mod_name,
                "target": target,
                "findings_count": len(result.findings),
                "duration_s": result.duration_s
            })

        return {
            "status": "success",
            "module": result.module,
            "target": target,
            "duration_s": result.duration_s,
            "stats": result.stats,
            "findings": [
                {
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    "mitre_id": f.mitre_id,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "raw_data": f.raw_data
                }
                for f in result.findings
            ]
        }
    except Exception as e:
        logger.error(f"Cloud simulation error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
