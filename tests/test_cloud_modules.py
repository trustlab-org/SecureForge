"""
Unit tests for Phase 3: Cloud Attack Simulation Modules.
Tests AWS IMDSv1/v2, IAM Privilege Escalation chains, and S3 Exposure Audit.
"""
import pytest
from bas_engine.attack_modules.cloud.aws_imds import AWSIMDSModule
from bas_engine.attack_modules.cloud.aws_iam_escalation import AWSIAMEscalationModule, KNOWN_IAM_VECTORS
from bas_engine.attack_modules.cloud.aws_s3_audit import AWSS3AuditModule
from bas_engine.attack_modules.registry import MODULE_REGISTRY


@pytest.mark.asyncio
async def test_cloud_registry_integration():
    assert "aws_imds_audit" in MODULE_REGISTRY
    assert "aws_iam_escalation" in MODULE_REGISTRY
    assert "aws_s3_audit" in MODULE_REGISTRY


@pytest.mark.asyncio
async def test_aws_imds_module_execution():
    mod = AWSIMDSModule(target="127.0.0.1")
    assert mod.MODULE_NAME == "aws_imds_audit"
    assert "T1552.005" in mod.MITRE_IDS

    result = await mod.run()
    assert result.status == "success"
    assert len(result.findings) > 0
    assert result.findings[0].mitre_id == "T1552.005"


@pytest.mark.asyncio
async def test_aws_iam_escalation_module():
    mod = AWSIAMEscalationModule(target="arn:aws:iam::123456789012:user/developer")
    assert mod.MODULE_NAME == "aws_iam_escalation"
    assert "T1078.004" in mod.MITRE_IDS

    result = await mod.run()
    assert result.status == "success"
    assert len(result.findings) == len(KNOWN_IAM_VECTORS)
    assert any("CreatePolicyVersion" in f.title for f in result.findings)
    assert any("PassRole" in f.title for f in result.findings)


@pytest.mark.asyncio
async def test_aws_s3_audit_module():
    mod = AWSS3AuditModule(target="my-company-internal-backup")
    assert mod.MODULE_NAME == "aws_s3_audit"
    assert "T1530" in mod.MITRE_IDS

    result = await mod.run()
    assert result.status == "success"
    assert len(result.findings) > 0
