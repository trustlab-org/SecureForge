"""
Unit tests for Phase 5: Scoping & API Security Audit Suite.
Tests target scoping validator, OpenAPI spec parser, IDOR path rewriting, and OWASP API scanner.
"""
from aiohttp import web
import pytest

from bas_engine.attack_modules.api_audit.api_scanner import APISecurityScanner, _build_idor_path
from bas_engine.attack_modules.api_audit.openapi_parser import OpenAPIParser
from bas_engine.core.scoping import ScopingValidator


@pytest.mark.asyncio
async def test_scoping_validator():
    validator = ScopingValidator(allowed_ranges=["192.168.56.0/24", "10.0.0.1"])

    assert validator.is_target_in_scope("127.0.0.1")[0] is True
    assert validator.is_target_in_scope("192.168.56.102")[0] is True
    assert validator.is_target_in_scope("internal-api.corp.local")[0] is True

    # Out-of-scope IPs and cloud metadata must be rejected
    assert validator.is_target_in_scope("169.254.169.254")[0] is False
    assert validator.is_target_in_scope("http://169.254.169.254/latest/meta-data/")[0] is False
    assert validator.is_target_in_scope("metadata.google.internal")[0] is False
    assert validator.is_target_in_scope("172.16.0.5")[0] is False
    assert validator.is_target_in_scope("8.8.8.8")[0] is False

    # URL scheme validation
    assert validator.validate_url("http://192.168.56.102:8000/openapi.json")[0] is True
    assert validator.validate_url("file:///etc/passwd")[0] is False


@pytest.mark.asyncio
async def test_openapi_parser():
    mock_spec = {
        "openapi": "3.0.0",
        "info": {"title": "Test API", "version": "1.0"},
        "servers": [{"url": "http://localhost:8000"}],
        "paths": {
            "/api/v1/users": {
                "get": {
                    "operationId": "listUsers",
                    "summary": "List users",
                    "security": [{"BearerAuth": []}],
                    "parameters": [{"name": "page", "in": "query", "required": False}],
                },
                "post": {
                    "operationId": "createUser",
                    "summary": "Create user",
                    "security": [],
                },
            },
            "/api/v1/users/{id}": {
                "get": {
                    "operationId": "getUser",
                    "parameters": [{"name": "id", "in": "path", "required": True}],
                }
            },
        },
    }

    endpoints = OpenAPIParser.parse_spec(mock_spec)
    assert len(endpoints) == 3
    assert any(ep["path"] == "/api/v1/users" and ep["method"] == "GET" for ep in endpoints)
    assert any(ep["path"] == "/api/v1/users/{id}" and ep["method"] == "GET" for ep in endpoints)


def test_idor_path_builder_preserves_api_version_segment():
    assert _build_idor_path("/api/v1/users") is None
    assert _build_idor_path("/api/v1/results/1") == "/api/v1/results/999999"
    assert _build_idor_path("/api/v1/orders/{order_id}") == "/api/v1/orders/999999"


@pytest.mark.asyncio
async def test_api_scanner_mock():
    async def health(request):
        return web.json_response({"ok": True}, headers={"X-Content-Type-Options": "nosniff"})

    async def unauth_users(request):
        return web.json_response(
            {"users": []},
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        )

    async def get_user_by_id(request):
        return web.json_response({"id": request.match_info["uid"]})

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/api/v1/users", unauth_users)
    app.router.add_get("/api/v1/users/{uid}", get_user_by_id)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        scanner = APISecurityScanner()
        endpoints = [
            {"path": "/health", "method": "GET", "has_auth": False},
            {"path": "/api/v1/users", "method": "GET", "has_auth": True},
            {"path": "/api/v1/users/{id}", "method": "GET", "has_auth": True},
        ]

        result = await scanner.scan_endpoints(f"http://127.0.0.1:{port}", endpoints)
        assert result["stats"]["total_endpoints"] == 3
        titles = [f["title"] for f in result["vulnerabilities_found"]]
        assert any("Broken Authentication" in t for t in titles)
        assert any("CORS Misconfiguration" in t for t in titles)
        assert any("Potential BOLA" in t for t in titles)
    finally:
        await runner.cleanup()
