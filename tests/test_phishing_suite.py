"""
Unit and ASGI integration tests for Phase 4: Phishing & Social Engineering Suite.
Tests campaign creation, template rendering, public tracking routes vs authenticated management routes, and XSS protection.
"""
import pytest
from sqlalchemy import select

from bas_engine.attack_modules.phishing.campaign_service import PhishingCampaignService
from bas_engine.database.connection import AsyncSessionLocal, Base, engine
from bas_engine.database.models import PhishingTargetDB
from bas_engine.main import app


async def _asgi_request(asgi_app, method: str, path: str, headers: dict | None = None):
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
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
            return {"type": "http.request", "body": b"", "more_body": False}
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
async def test_phishing_lifecycle():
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
            "it_password_reset", "https://phish.example.local", test_token
        )
        assert f"/api/v1/phishing/track/click/{test_token}" in rendered
        assert f"/api/v1/phishing/track/open/{test_token}" in rendered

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
async def test_phishing_tracking_routes_public_and_sanitized():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        camp = await PhishingCampaignService.create_campaign(
            session=session,
            name="Tracking Route Test",
            template_id="cloud_billing_alert",
            targets=[{"email": "ops@company.local"}],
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
