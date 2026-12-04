"""
Unit and ASGI integration tests for Phase 4 / Issue #10: Phishing & Social Engineering Suite.
Tests campaign lifecycle, template rendering & XSS escaping, public tracking routes vs authenticated
management routes, campaign detail/status/delete endpoints, and registered PhishingSimModule.
"""
import json

import pytest
from sqlalchemy import select

from bas_engine.api.middleware import api_key_auth
from bas_engine.attack_modules.phishing.campaign_service import PhishingCampaignService
from bas_engine.attack_modules.phishing.phishing_module import PhishingSimModule
from bas_engine.attack_modules.registry import MODULE_REGISTRY
from bas_engine.database.connection import AsyncSessionLocal, Base, engine
from bas_engine.database.models import PhishingTargetDB
from bas_engine.main import app


async def _asgi_request(asgi_app, method: str, path: str, body: dict | None = None, headers: dict | None = None):
    payload = json.dumps(body).encode("utf-8") if body is not None else b""
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in hdrs.items()
    ]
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
    sent_empty = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []

    async def receive():
        nonlocal sent_empty
        if not sent_empty:
            sent_empty = True
            return {"type": "http.request", "body": payload, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            body_chunks.append(message.get("body", b""))

    await asgi_app(scope, receive, send)
    return status_code, resp_headers, b"".join(body_chunks)


@pytest.mark.asyncio
async def test_phishing_lifecycle_and_xss_escaping():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        targets = [
            {"email": "test.user@company.local", "first_name": "Test", "department": "DevOps"},
            {"email": "finance.lead@company.local", "first_name": "Finance", "department": "Finance"},
        ]
        camp = await PhishingCampaignService.create_campaign(
            session=session,
            name="Q4 Awareness Test",
            template_id="it_password_reset",
            targets=targets,
            created_by="Administrator",
        )

        assert camp.id is not None
        assert camp.sent_count == 2
        assert camp.opened_count == 0
        assert camp.clicked_count == 0

        stmt = select(PhishingTargetDB).where(PhishingTargetDB.campaign_id == camp.id)
        res = await session.execute(stmt)
        all_targets = res.scalars().all()
        assert len(all_targets) == 2
        test_token = all_targets[0].tracking_token

        rendered = PhishingCampaignService.render_lure_html(
            "it_password_reset",
            "https://phish.example.local",
            test_token,
            first_name="<script>alert(1)</script>",
            department="SecOps",
        )
        assert f"/api/v1/phishing/track/click/{test_token}" in rendered
        assert f"/api/v1/phishing/track/open/{test_token}" in rendered
        assert "<script>alert(1)</script>" not in rendered
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered

        assert await PhishingCampaignService.record_open(session, test_token) is True
        assert await PhishingCampaignService.record_click(session, test_token) == camp.id
        assert await PhishingCampaignService.record_submission(session, test_token) is True

        updated_camp = await PhishingCampaignService.get_campaign(session, camp.id)
        assert updated_camp.opened_count == 1
        assert updated_camp.clicked_count == 1
        assert updated_camp.submitted_count == 1


@pytest.mark.asyncio
async def test_phishing_unknown_template_rejected():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        with pytest.raises(ValueError, match="Unknown phishing template"):
            await PhishingCampaignService.create_campaign(
                session=session,
                name="Bad Template",
                template_id="nonexistent_template",
                targets=[{"email": "a@b.com"}],
            )


@pytest.mark.asyncio
async def test_phishing_tracking_and_management_routes():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        camp = await PhishingCampaignService.create_campaign(
            session=session,
            name="Tracking Route Test",
            template_id="cloud_billing_alert",
            targets=[{"email": "ops@company.local", "first_name": "Ops", "department": "SRE"}],
        )
        res = await session.execute(
            select(PhishingTargetDB).where(PhishingTargetDB.campaign_id == camp.id)
        )
        token = res.scalar_one().tracking_token

    # Management endpoints remain protected
    status_mgmt, _, _ = await _asgi_request(app, "GET", "/api/v1/phishing/campaigns")
    assert status_mgmt == 403

    # Public tracking endpoints work without API key
    status_open, hdrs_open, _ = await _asgi_request(app, "GET", f"/api/v1/phishing/track/open/{token}")
    assert status_open == 200
    assert hdrs_open.get("content-type", "").startswith("image/gif")

    status_click, _, body_click = await _asgi_request(app, "GET", f"/api/v1/phishing/track/click/{token}")
    assert status_click == 200
    assert f"/api/v1/phishing/track/submit/{token}".encode("utf-8") in body_click

    status_submit, _, body_submit = await _asgi_request(app, "POST", f"/api/v1/phishing/track/submit/{token}")
    assert status_submit == 200
    assert b"Training Acknowledged" in body_submit

    # Malformed/XSS token is rejected
    status_bad, _, _ = await _asgi_request(app, "GET", "/api/v1/phishing/track/click/<script>alert(1)</script>")
    assert status_bad in (400, 404)

    # Authenticated detail, preview, status update, and delete endpoints
    auth_hdrs = {"X-API-Key": api_key_auth._API_KEY}
    st_det, _, body_det = await _asgi_request(app, "GET", f"/api/v1/phishing/campaigns/{camp.id}", headers=auth_hdrs)
    assert st_det == 200
    det = json.loads(body_det.decode("utf-8"))
    assert det["targets"][0]["status"] == "SUBMITTED"
    assert det["department_breakdown"][0]["department"] == "SRE"

    st_prev, _, body_prev = await _asgi_request(
        app,
        "POST",
        "/api/v1/phishing/templates/preview",
        body={"template_id": "urgent_doc_sign", "first_name": "Sam"},
        headers=auth_hdrs,
    )
    assert st_prev == 200
    preview_html = json.loads(body_prev.decode("utf-8"))["html_preview"]
    assert "Sam" in preview_html
    assert "data:image/gif;base64," in preview_html
    assert "/track/open/" not in preview_html

    st_patch, _, _ = await _asgi_request(
        app,
        "PATCH",
        f"/api/v1/phishing/campaigns/{camp.id}/status",
        body={"status": "COMPLETED"},
        headers=auth_hdrs,
    )
    assert st_patch == 200

    st_del, _, _ = await _asgi_request(app, "DELETE", f"/api/v1/phishing/campaigns/{camp.id}", headers=auth_hdrs)
    assert st_del == 200


@pytest.mark.asyncio
async def test_phishing_sim_attack_module():
    assert "phishing_sim" in MODULE_REGISTRY

    # Domain lacking SPF and DMARC produces high-severity findings
    mod_weak = PhishingSimModule(
        target="corp.example.com",
        options={"dns_records": {"spf": [], "dmarc": []}},
    )
    res_weak = await mod_weak.run()
    assert res_weak.status == "success"
    titles = [f.title for f in res_weak.findings]
    assert any("Missing SPF" in t for t in titles)
    assert any("Missing DMARC" in t for t in titles)
    assert any("Phishing Lure" in t for t in titles)

    # Hardened domain (-all SPF + p=reject DMARC) produces only readiness finding
    mod_strong = PhishingSimModule(
        target="hardened.example.com",
        options={
            "dns_records": {
                "spf": ["v=spf1 include:_spf.example.com -all"],
                "dmarc": ["v=DMARC1; p=reject; adkim=s; aspf=s"],
            }
        },
    )
    res_strong = await mod_strong.run()
    assert res_strong.status == "success"
    assert len(res_strong.findings) == 1
    assert "Readiness Validated" in res_strong.findings[0].title
