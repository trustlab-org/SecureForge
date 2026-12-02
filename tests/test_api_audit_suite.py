"""
Unit tests for Phase 5: Scoping & API Security Audit Suite.
Tests target scoping validator, OpenAPI spec parser, and OWASP API scanner.
"""
import pytest
from bas_engine.core.scoping import ScopingValidator
from bas_engine.attack_modules.api_audit.openapi_parser import OpenAPIParser
from bas_engine.attack_modules.api_audit.api_scanner import APISecurityScanner


@pytest.mark.asyncio
async def test_scoping_validator():
    validator = ScopingValidator(allowed_ranges=["192.168.56.0/24", "10.0.0.1"])

    in_scope, _ = validator.is_target_in_scope("127.0.0.1")
    assert in_scope is True

    in_scope_sub, _ = validator.is_target_in_scope("192.168.56.102")
    assert in_scope_sub is True

    in_scope_domain, _ = validator.is_target_in_scope("internal-api.corp.local")
    assert in_scope_domain is True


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
                    "parameters": [{"name": "page", "in": "query", "required": False}]
                },
                "post": {
                    "operationId": "createUser",
                    "summary": "Create user",
                    "security": []
                }
            },
            "/api/v1/users/{id}": {
                "get": {
                    "operationId": "getUser",
                    "parameters": [{"name": "id", "in": "path", "required": True}]
                }
            }
        }
    }

    endpoints = OpenAPIParser.parse_spec(mock_spec)
    assert len(endpoints) == 3
    assert any(ep["path"] == "/api/v1/users" and ep["method"] == "GET" for ep in endpoints)
    assert any(ep["path"] == "/api/v1/users/{id}" and ep["method"] == "GET" for ep in endpoints)


@pytest.mark.asyncio
async def test_api_scanner_mock():
    scanner = APISecurityScanner()
    endpoints = [
        {"path": "/health", "method": "GET", "has_auth": False},
        {"path": "/users/{id}", "method": "GET", "has_auth": True}
    ]

    result = await scanner.scan_endpoints("http://127.0.0.1:8000", endpoints)
    assert "endpoints_scanned" in result
    assert "vulnerabilities_found" in result
    assert "stats" in result
    assert result["stats"]["total_endpoints"] == 2
