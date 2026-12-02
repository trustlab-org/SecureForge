"""
Unit tests for Phase 4: Cloud Attack Simulation Modules.
Tests AWS IMDSv1/v2, IAM Privilege Escalation chains, and S3 Exposure Audit offline against mock HTTP servers.
"""
from aiohttp import web
import pytest

from bas_engine.attack_modules.cloud.aws_iam_escalation import (
    AWSIAMEscalationModule,
    KNOWN_IAM_VECTORS,
)
from bas_engine.attack_modules.cloud.aws_imds import AWSIMDSModule
from bas_engine.attack_modules.cloud.aws_s3_audit import AWSS3AuditModule
from bas_engine.attack_modules.registry import MODULE_REGISTRY


@pytest.mark.asyncio
async def test_cloud_registry_integration():
    assert "aws_imds_audit" in MODULE_REGISTRY
    assert "aws_iam_escalation" in MODULE_REGISTRY
    assert "aws_s3_audit" in MODULE_REGISTRY


@pytest.mark.asyncio
async def test_aws_imds_module_execution_v1_and_v2():
    # Mock IMDSv1 exposed endpoint
    async def creds_v1(request):
        return web.Response(text="ec2-admin-role\n")

    async def token_v2(request):
        return web.Response(text="AQAA-token")

    app_v1 = web.Application()
    app_v1.router.add_get("/latest/meta-data/iam/security-credentials/", creds_v1)
    app_v1.router.add_put("/latest/api/token", token_v2)

    runner = web.AppRunner(app_v1)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        mod = AWSIMDSModule(target=f"http://127.0.0.1:{port}", options={"timeout": 2})
        assert mod.MODULE_NAME == "aws_imds_audit"
        assert "T1552.005" in mod.MITRE_IDS
        result = await mod.run()
        assert result.status == "success"
        assert len(result.findings) == 1
        assert result.findings[0].mitre_id == "T1552.005"
        assert result.findings[0].raw_data["v1_accessible"] is True
        assert result.findings[0].raw_data["iam_role"] == "ec2-admin-role"
    finally:
        await runner.cleanup()

    # Mock IMDSv2 enforced (401 without token)
    async def creds_v2_only(request):
        return web.Response(status=401, text="Unauthorized")

    app_v2 = web.Application()
    app_v2.router.add_get("/latest/meta-data/iam/security-credentials/", creds_v2_only)
    app_v2.router.add_put("/latest/api/token", token_v2)

    runner2 = web.AppRunner(app_v2)
    await runner2.setup()
    site2 = web.TCPSite(runner2, "127.0.0.1", 0)
    await site2.start()
    port2 = site2._server.sockets[0].getsockname()[1]

    try:
        mod2 = AWSIMDSModule(target=f"http://127.0.0.1:{port2}", options={"timeout": 2})
        result2 = await mod2.run()
        assert result2.status == "success"
        assert result2.findings[0].raw_data["v1_accessible"] is False
        assert result2.findings[0].raw_data["v2_token_issued"] is True
    finally:
        await runner2.cleanup()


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

    # Policy-aware evaluation
    mod_filtered = AWSIAMEscalationModule(
        target="dev-role",
        options={"permissions": ["iam:AttachUserPolicy"]},
    )
    filtered_res = await mod_filtered.run()
    assert len(filtered_res.findings) == 1
    assert "AttachUserPolicy" in filtered_res.findings[0].title

    mod_safe = AWSIAMEscalationModule(
        target="readonly-role",
        options={"permissions": ["s3:GetObject"]},
    )
    safe_res = await mod_safe.run()
    assert len(safe_res.findings) == 1
    assert "No Known Escalation Paths Matched" in safe_res.findings[0].title


@pytest.mark.asyncio
async def test_aws_s3_audit_module():
    async def public_bucket(request):
        return web.Response(
            text='<?xml version="1.0"?><ListBucketResult><Name>my-bucket</Name></ListBucketResult>',
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_get("/", public_bucket)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        mod = AWSS3AuditModule(
            target="my-company-internal-backup",
            options={"endpoint_url": f"http://127.0.0.1:{port}", "timeout": 2},
        )
        assert mod.MODULE_NAME == "aws_s3_audit"
        assert "T1530" in mod.MITRE_IDS

        result = await mod.run()
        assert result.status == "success"
        assert len(result.findings) == 1
        assert result.findings[0].raw_data["public_listing"] is True
    finally:
        await runner.cleanup()
