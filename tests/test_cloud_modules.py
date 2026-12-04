"""
Unit and ASGI integration tests for Phase 4 / Issue #9: Cloud Attack Simulation Modules.
Tests AWS IMDSv1/v2, 12 IAM Privilege Escalation chains + Deny precedence, S3 exposure + SSRF guard,
AWS Infrastructure Misconfiguration Audit, and persisted cloud simulation history.
"""
import json

from aiohttp import web
import pytest

from bas_engine.api.middleware import api_key_auth
from bas_engine.attack_modules.cloud.aws_iam_escalation import (
    AWSIAMEscalationModule,
    KNOWN_IAM_VECTORS,
)
from bas_engine.attack_modules.cloud.aws_imds import AWSIMDSModule
from bas_engine.attack_modules.cloud.aws_misconfig_audit import AWSMisconfigAuditModule
from bas_engine.attack_modules.cloud.aws_s3_audit import AWSS3AuditModule
from bas_engine.attack_modules.registry import MODULE_REGISTRY
from bas_engine.database.connection import Base, engine
from bas_engine.main import app


async def _asgi_request(method: str, path: str, body: dict | None = None, headers: dict | None = None):
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in hdrs.items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    sent = False
    status_code = 500
    chunks: list[bytes] = []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": payload, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(msg):
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status_code, b"".join(chunks)


@pytest.mark.asyncio
async def test_cloud_registry_integration():
    assert "aws_imds_audit" in MODULE_REGISTRY
    assert "aws_iam_escalation" in MODULE_REGISTRY
    assert "aws_s3_audit" in MODULE_REGISTRY
    assert "aws_misconfig_audit" in MODULE_REGISTRY
    assert len(KNOWN_IAM_VECTORS) >= 12


@pytest.mark.asyncio
async def test_aws_imds_module_execution_v1_and_v2():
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

    # Mock IMDSv2 enforced (401 without token, 200 with token header)
    async def creds_v2_only(request):
        if request.headers.get("X-aws-ec2-metadata-token") == "AQAA-token":
            return web.Response(text="ec2-scoped-role\n")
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
        assert result2.findings[0].raw_data["v2_role_accessible"] is True
        assert result2.findings[0].raw_data["iam_role"] == "ec2-scoped-role"
    finally:
        await runner2.cleanup()


@pytest.mark.asyncio
async def test_aws_iam_escalation_module_and_deny_precedence():
    mod = AWSIAMEscalationModule(target="arn:aws:iam::123456789012:user/developer")
    assert mod.MODULE_NAME == "aws_iam_escalation"
    assert "T1078.004" in mod.MITRE_IDS

    result = await mod.run()
    assert result.status == "success"
    assert len(result.findings) == len(KNOWN_IAM_VECTORS)
    assert any("CreatePolicyVersion" in f.title for f in result.findings)
    assert any("AttachRolePolicy" in f.title for f in result.findings)

    # Explicit Deny blocks Allow escalation path
    mod_denied = AWSIAMEscalationModule(
        target="guarded-role",
        options={
            "iam_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["iam:AttachUserPolicy", "s3:GetObject"], "Resource": "*"},
                    {"Effect": "Deny", "Action": ["iam:AttachUserPolicy"], "Resource": "*"},
                ],
            }
        },
    )
    denied_res = await mod_denied.run()
    assert len(denied_res.findings) == 1
    assert "No Known Escalation Paths Matched" in denied_res.findings[0].title

    # Over-permissive wildcard flagged
    mod_wildcard = AWSIAMEscalationModule(
        target="admin-role",
        options={"permissions": ["*"]},
    )
    wild_res = await mod_wildcard.run()
    assert any("Wildcard Action Policy" in f.title for f in wild_res.findings)


@pytest.mark.asyncio
async def test_aws_s3_audit_module_and_ssrf_guard():
    async def root_handler(request):
        if "acl" in request.query:
            return web.Response(text="<AccessControlPolicy><Grant>AllUsers</Grant></AccessControlPolicy>")
        return web.Response(
            text='<?xml version="1.0"?><ListBucketResult><Name>my-bucket</Name></ListBucketResult>',
            content_type="application/xml",
        )

    async def env_head(request):
        return web.Response(status=200)

    app_s3 = web.Application()
    app_s3.router.add_get("/", root_handler)
    app_s3.router.add_head("/.env", env_head)
    runner = web.AppRunner(app_s3)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        mod = AWSS3AuditModule(
            target="my-company-internal-backup",
            options={"endpoint_url": f"http://127.0.0.1:{port}", "timeout": 2, "check_sensitive_keys": True},
        )
        result = await mod.run()
        assert result.status == "success"
        titles = [f.title for f in result.findings]
        assert any("Public S3 Bucket Listing" in t for t in titles)
        assert any("Public ACL/Policy" in t for t in titles)
        assert any("Sensitive S3 Objects Exposed" in t for t in titles)
    finally:
        await runner.cleanup()

    # SSRF endpoint_url must be rejected
    mod_ssrf = AWSS3AuditModule(
        target="my-bucket",
        options={"endpoint_url": "http://169.254.169.254/latest/meta-data/"},
    )
    ssrf_res = await mod_ssrf.run()
    assert ssrf_res.status == "error"
    assert "scoping policy" in (ssrf_res.error or "")


@pytest.mark.asyncio
async def test_aws_misconfig_audit_and_cloud_api_persistence():
    mod_bad = AWSMisconfigAuditModule(target="aws-prod")
    res_bad = await mod_bad.run()
    assert res_bad.status == "success"
    assert len(res_bad.findings) >= 5

    mod_clean = AWSMisconfigAuditModule(
        target="aws-hardened",
        options={
            "config_snapshot": {
                "security_groups": [{"group_id": "sg-1", "name": "internal", "cidr": "10.0.0.0/8", "port": 443}],
                "cloudtrail": {"enabled": True, "multi_region": True, "log_file_validation": True},
                "ebs_encrypted_default": True,
                "rds_instances": [{"id": "db-1", "publicly_accessible": False, "storage_encrypted": True}],
                "root_mfa_enabled": True,
                "kms_key_rotation": True,
                "iam_stale_keys_days": 15,
            }
        },
    )
    res_clean = await mod_clean.run()
    assert len(res_clean.findings) == 1
    assert "CIS Baseline Hardened" in res_clean.findings[0].title

    # Cloud API route persists simulation and returns it in /history
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    headers = {"X-API-Key": api_key_auth._API_KEY}
    code, body = await _asgi_request(
        "POST",
        "/api/v1/cloud/simulate",
        body={"module": "aws_misconfig_audit", "target": "aws-account-test"},
        headers=headers,
    )
    assert code == 200
    sim_payload = json.loads(body.decode("utf-8"))
    assert sim_payload["simulation_id"]
    assert len(sim_payload["findings"]) >= 5

    code_hist, body_hist = await _asgi_request("GET", "/api/v1/cloud/history", headers=headers)
    assert code_hist == 200
    hist_payload = json.loads(body_hist.decode("utf-8"))
    assert hist_payload["summary"]["iam_vectors_count"] == len(KNOWN_IAM_VECTORS)
    assert any(r["id"] == sim_payload["simulation_id"] for r in hist_payload["runs"])
