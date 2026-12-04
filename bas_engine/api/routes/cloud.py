"""
Cloud Attack Simulation API endpoints.
Provides AWS IMDS, IAM Privilege Escalation, S3 Exposure, and AWS Misconfiguration validation
with persistent simulation history and SOC detection scoring.
"""
from datetime import datetime, timezone
import logging
import re
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.attack_modules.cloud.aws_iam_escalation import AWSIAMEscalationModule, KNOWN_IAM_VECTORS
from bas_engine.attack_modules.cloud.aws_imds import AWSIMDSModule
from bas_engine.attack_modules.cloud.aws_misconfig_audit import AWSMisconfigAuditModule
from bas_engine.attack_modules.cloud.aws_s3_audit import AWSS3AuditModule
from bas_engine.core.scoping import ScopingValidator
from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import FindingDB, ModuleResultDB, SimulationDB
from bas_engine.detection.validation_engine import DetectionValidationEngine

router = APIRouter()
logger = logging.getLogger("secureforge.api.cloud")

_SAFE_CLOUD_TARGET_RE = re.compile(r"^[a-zA-Z0-9._:/@-]{1,256}$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


class CloudSimulateRequest(BaseModel):
    module: str = Field(
        ...,
        description="aws_imds_audit | aws_iam_escalation | aws_s3_audit | aws_misconfig_audit",
    )
    target: str = Field(
        ...,
        min_length=1,
        max_length=256,
        description="AWS account ID, EC2 host, or S3 bucket name",
    )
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
                "description": "Simulates SSRF metadata exploitation and IMDSv2 hop-limit / token enforcement checks.",
            },
            {
                "id": "aws_iam_escalation",
                "name": "AWS IAM Privilege Escalation Chains",
                "tactic": "Privilege Escalation",
                "mitre_id": "T1078.004",
                "description": f"Evaluates {len(KNOWN_IAM_VECTORS)} IAM escalation vectors and policy Deny guardrails.",
            },
            {
                "id": "aws_s3_audit",
                "name": "AWS S3 Bucket Exposure, ACL & Policy Audit",
                "tactic": "Collection",
                "mitre_id": "T1530",
                "description": "Discovers publicly exposed S3 buckets, ACL/bucket policy leaks, and sensitive object exposure.",
            },
            {
                "id": "aws_misconfig_audit",
                "name": "AWS Infrastructure Misconfiguration Baseline",
                "tactic": "Defense Evasion",
                "mitre_id": "T1562.008",
                "description": "Audits Security Groups, CloudTrail validation, RDS/EBS encryption, KMS rotation, and Root MFA.",
            },
        ],
        "iam_vectors_catalog": [
            {"id": v["id"], "name": v["name"], "mitre_id": v["mitre_id"], "permissions": v["permissions"]}
            for v in KNOWN_IAM_VECTORS
        ],
    }


@router.get("/history")
async def list_cloud_history(limit: int = 20, db: AsyncSession = Depends(get_db)):
    """Return recent persisted cloud simulation executions and aggregate posture metrics."""
    bounded = min(max(limit, 1), 100)
    stmt = (
        select(SimulationDB)
        .where(SimulationDB.created_by.like("Cloud:%") | SimulationDB.name.like("[Cloud]%"))
        .order_by(SimulationDB.created_at.desc())
        .limit(bounded)
    )
    res = await db.execute(stmt)
    sims: List[SimulationDB] = list(res.scalars().all())

    runs = []
    total_findings = 0
    imds_v1_exposed = 0
    imds_runs = 0
    for s in sims:
        meta = s.metadata_json or {}
        findings = meta.get("findings", [])
        total_findings += len(findings)
        if "aws_imds_audit" in (s.modules or []):
            imds_runs += 1
            if any((f.get("raw_data") or {}).get("v1_accessible") for f in findings):
                imds_v1_exposed += 1
        runs.append(
            {
                "id": s.id,
                "name": s.name,
                "module": (s.modules or ["unknown"])[0],
                "target": s.target,
                "status": s.status,
                "soc_score": s.soc_score,
                "findings_count": len(findings),
                "findings": findings,
                "duration_s": meta.get("duration_s", 0.0),
                "created_at": s.created_at.replace(tzinfo=timezone.utc).isoformat() if s.created_at else None,
            }
        )

    imds_posture = (
        "Not Tested"
        if imds_runs == 0
        else ("IMDSv1 Exposed" if imds_v1_exposed > 0 else "IMDSv2 Enforced")
    )

    return {
        "status": "success",
        "summary": {
            "total_runs": len(runs),
            "total_findings": total_findings,
            "imds_posture": imds_posture,
            "iam_vectors_count": len(KNOWN_IAM_VECTORS),
        },
        "runs": runs,
    }


@router.post("/simulate")
async def run_cloud_simulation(
    payload: CloudSimulateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Execute and persist an on-demand cloud security attack simulation."""
    mod_name = payload.module.strip()
    target = payload.target.strip()

    if not _SAFE_CLOUD_TARGET_RE.match(target):
        raise HTTPException(status_code=400, detail="Invalid target format for cloud simulation.")

    module_map = {
        "aws_imds_audit": AWSIMDSModule,
        "aws_iam_escalation": AWSIAMEscalationModule,
        "aws_s3_audit": AWSS3AuditModule,
        "aws_misconfig_audit": AWSMisconfigAuditModule,
    }

    if mod_name not in module_map:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid cloud module '{mod_name}'. Supported: {list(module_map.keys())}",
        )

    # Enforce target scope when an explicit network URL/host is supplied for IMDS probing
    if mod_name == "aws_imds_audit" and target not in ("169.254.169.254", "aws-imds"):
        if target.startswith(("http://", "https://")) or "." in target:
            in_scope, reason = ScopingValidator().is_target_in_scope(target)
            if not in_scope and not target.startswith("169.254.169.254"):
                raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    sim_id = str(uuid.uuid4())
    event_bus = getattr(request.app.state, "event_bus", None)
    module_cls = module_map[mod_name]
    module_instance = module_cls(
        target=target,
        options=payload.options or {},
        sim_id=sim_id,
        event_bus=event_bus,
    )

    try:
        result = await module_instance.run()
        if result.status == "error" and result.error and "scoping policy" in result.error:
            raise HTTPException(status_code=400, detail=result.error)

        serialized_findings = [
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                "mitre_id": f.mitre_id,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "raw_data": f.raw_data,
            }
            for f in result.findings
        ]

        # Run SOC detection validation for the cloud findings
        validation = DetectionValidationEngine().validate(
            findings=serialized_findings,
            executed_modules=[mod_name],
        )
        det_score = (validation.get("detection_simulation") or {}).get("detection_score")

        now = _utcnow()
        role = getattr(request.state, "role", "Operator")
        sim_row = SimulationDB(
            id=sim_id,
            name=f"[Cloud] {mod_name} -> {target}",
            target=target,
            status="completed",
            created_by=f"Cloud:{role}",
            modules=[mod_name],
            metadata_json={
                "category": "cloud",
                "duration_s": result.duration_s,
                "stats": result.stats,
                "findings": serialized_findings,
                "detection_validation": validation,
            },
            detection_summary=validation,
            soc_score=det_score,
            created_at=now,
            updated_at=now,
            started_at=result.started_at or now,
            finished_at=result.finished_at or now,
        )
        mod_row = ModuleResultDB(
            id=str(uuid.uuid4()),
            simulation_id=sim_id,
            module=mod_name,
            status=result.status,
            error=result.error,
            stats=result.stats,
            started_at=result.started_at or now,
            finished_at=result.finished_at or now,
            duration_s=result.duration_s,
        )
        db.add(sim_row)
        db.add(mod_row)
        await db.flush()

        for f in result.findings:
            db.add(
                FindingDB(
                    id=str(uuid.uuid4()),
                    module_result_id=mod_row.id,
                    title=f.title,
                    description=f.description,
                    severity=f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    mitre_id=f.mitre_id,
                    evidence=f.evidence,
                    remediation=f.remediation,
                    raw_data=f.raw_data,
                    timestamp=f.timestamp or now,
                )
            )
        await db.commit()

        if event_bus:
            await event_bus.publish(
                "cloud_simulation_completed",
                {
                    "simulation_id": sim_id,
                    "module": mod_name,
                    "target": target,
                    "findings_count": len(serialized_findings),
                    "duration_s": result.duration_s,
                    "soc_score": det_score,
                },
            )

        return {
            "status": "success",
            "simulation_id": sim_id,
            "module": result.module,
            "target": target,
            "duration_s": result.duration_s,
            "soc_score": det_score,
            "stats": result.stats,
            "findings": serialized_findings,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Cloud simulation error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
