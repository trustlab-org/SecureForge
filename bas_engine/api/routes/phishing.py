"""
Phishing Suite API endpoints.
Separates authenticated campaign management (`router`) from public recipient tracking (`tracking_router`).
"""
import base64
import html
import logging
import re
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.attack_modules.phishing.campaign_service import LURE_TEMPLATES, PhishingCampaignService
from bas_engine.database.connection import AsyncSessionLocal

router = APIRouter()
tracking_router = APIRouter()
logger = logging.getLogger("secureforge.api.phishing")

# 1x1 Transparent GIF bytes
TRANSPARENT_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
_SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_-]{8,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s]{2,63}$")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


def _validate_token(token: str) -> str:
    if not _SAFE_TOKEN_RE.match(token or ""):
        raise HTTPException(status_code=400, detail="Invalid tracking token format")
    return token


class PhishingCampaignCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    template_id: str = Field(default="it_password_reset")
    targets: List[Dict[str, str]] = Field(default_factory=list, max_length=500)
    send_emails: bool = Field(default=False)
    base_url: Optional[str] = Field(default=None)

    @field_validator("targets")
    @classmethod
    def validate_targets(cls, v: List[Dict[str, str]]) -> List[Dict[str, str]]:
        for t in v:
            email = (t.get("email") or "").strip()
            if not _EMAIL_RE.match(email):
                raise ValueError(f"Invalid recipient email address: {email!r}")
        return v


class PhishingPreviewRequest(BaseModel):
    template_id: str = Field(default="it_password_reset")
    first_name: str = Field(default="Alex")
    department: str = Field(default="Finance")
    base_url: str = Field(default="http://localhost:8000")


class PhishingStatusUpdate(BaseModel):
    status: str = Field(..., description="DRAFT | ACTIVE | COMPLETED | ARCHIVED")


@router.get("/templates")
async def get_templates():
    """List available pre-configured phishing lure templates."""
    return {"status": "success", "templates": LURE_TEMPLATES}


@router.post("/templates/preview")
async def preview_template(payload: PhishingPreviewRequest):
    """Render a sanitized HTML preview of a phishing lure template."""
    try:
        tmpl = PhishingCampaignService.get_template(payload.template_id)
        rendered = PhishingCampaignService.render_lure_html(
            template_id=payload.template_id,
            base_url=payload.base_url,
            tracking_token="preview_token_1234",
            first_name=payload.first_name,
            department=payload.department,
            preview=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status": "success",
        "template_id": tmpl["id"],
        "name": tmpl["name"],
        "subject": tmpl["subject"],
        "sender": tmpl["sender"],
        "html_preview": rendered,
    }


@router.get("/campaigns")
async def list_campaigns(db: AsyncSession = Depends(get_db)):
    """List all phishing campaigns and their progress."""
    campaigns = await PhishingCampaignService.list_campaigns(db)
    return [
        {
            "id": c.id,
            "name": c.name,
            "template_id": c.template_id,
            "subject": c.subject,
            "sender_profile": c.sender_profile,
            "status": c.status,
            "target_count": c.target_count,
            "sent_count": c.sent_count,
            "opened_count": c.opened_count,
            "clicked_count": c.clicked_count,
            "submitted_count": c.submitted_count,
            "open_rate_percent": round((c.opened_count / max(c.sent_count, 1)) * 100, 1),
            "click_rate_percent": round((c.clicked_count / max(c.sent_count, 1)) * 100, 1),
            "compromise_rate_percent": round((c.submitted_count / max(c.sent_count, 1)) * 100, 1),
            "created_by": c.created_by,
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in campaigns
    ]


@router.post("/campaigns", status_code=status.HTTP_201_CREATED)
async def create_campaign(
    payload: PhishingCampaignCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Launch a new authorized phishing campaign simulation."""
    creator = getattr(request.state, "role", "Operator")
    targets = payload.targets
    if not targets:
        targets = [
            {"email": "alex.chen@company.local", "first_name": "Alex", "department": "Finance"},
            {"email": "sarah.smith@company.local", "first_name": "Sarah", "department": "DevOps"},
            {"email": "michael.j@company.local", "first_name": "Michael", "department": "Legal"},
            {"email": "emily.watson@company.local", "first_name": "Emily", "department": "Sales"},
        ]

    base_url = payload.base_url or str(request.base_url).rstrip("/")
    try:
        campaign = await PhishingCampaignService.create_campaign(
            session=db,
            name=payload.name,
            template_id=payload.template_id,
            targets=targets,
            created_by=creator,
            send_emails=payload.send_emails,
            base_url=base_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    event_bus = getattr(request.app.state, "event_bus", None)
    if event_bus:
        await event_bus.publish(
            "phishing.campaign_launched",
            {
                "campaign_id": campaign.id,
                "name": campaign.name,
                "template_id": campaign.template_id,
                "target_count": campaign.target_count,
            },
        )

    delivery = getattr(campaign, "_delivery_summary", {"mode": "simulation", "smtp_dispatched": 0})
    return {
        "status": "success",
        "message": f"Campaign '{campaign.name}' launched with {campaign.target_count} targets.",
        "campaign_id": campaign.id,
        "delivery": delivery,
    }


@router.get("/campaigns/{campaign_id}")
async def get_campaign_details(campaign_id: str, db: AsyncSession = Depends(get_db)):
    """Fetch full phishing campaign details including per-recipient tracking and department funnel."""
    details = await PhishingCampaignService.get_campaign_details(db, campaign_id)
    if not details:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return details


@router.patch("/campaigns/{campaign_id}/status")
async def update_campaign_status(
    campaign_id: str,
    payload: PhishingStatusUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update status of a phishing campaign (ACTIVE, COMPLETED, ARCHIVED)."""
    try:
        updated = await PhishingCampaignService.update_campaign_status(db, campaign_id, payload.status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return {"status": "success", "campaign_id": updated.id, "new_status": updated.status}


@router.delete("/campaigns/{campaign_id}")
async def delete_campaign(campaign_id: str, db: AsyncSession = Depends(get_db)):
    """Delete a phishing campaign and its recipient tracking records."""
    deleted = await PhishingCampaignService.delete_campaign(db, campaign_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return {"status": "success", "message": f"Campaign {campaign_id} deleted."}


@router.get("/campaigns/{campaign_id}/stats")
async def get_campaign_stats(campaign_id: str, db: AsyncSession = Depends(get_db)):
    """Fetch analytics for a specific phishing campaign."""
    c = await PhishingCampaignService.get_campaign(db, campaign_id)
    if not c:
        raise HTTPException(status_code=404, detail="Campaign not found")

    total = max(c.sent_count, 1)
    return {
        "id": c.id,
        "name": c.name,
        "metrics": {
            "sent": c.sent_count,
            "opened": c.opened_count,
            "clicked": c.clicked_count,
            "submitted": c.submitted_count,
            "open_rate": f"{round((c.opened_count / total) * 100, 1)}%",
            "click_rate": f"{round((c.clicked_count / total) * 100, 1)}%",
            "compromise_rate": f"{round((c.submitted_count / total) * 100, 1)}%",
            "employee_vulnerability_index": round(
                ((c.clicked_count * 1.5 + c.submitted_count * 3.0) / (total * 3.0)) * 100,
                1,
            ),
        },
    }


@tracking_router.get("/track/open/{token}")
async def track_open(token: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Public tracking pixel endpoint — returns 1x1 transparent GIF and records email open event."""
    safe_token = _validate_token(token)
    recorded = await PhishingCampaignService.record_open(db, safe_token)
    if recorded:
        event_bus = getattr(request.app.state, "event_bus", None)
        if event_bus:
            await event_bus.publish("phishing.opened", {"tracking_token": safe_token})
    return Response(content=TRANSPARENT_GIF, media_type="image/gif")


@tracking_router.get("/track/click/{token}", response_class=HTMLResponse)
async def track_click(token: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Public click tracking endpoint — records click and serves educational simulated landing page."""
    safe_token = _validate_token(token)
    campaign_id = await PhishingCampaignService.record_click(db, safe_token)
    if campaign_id:
        event_bus = getattr(request.app.state, "event_bus", None)
        if event_bus:
            await event_bus.publish("phishing.clicked", {"campaign_id": campaign_id, "tracking_token": safe_token})
    escaped_token = html.escape(safe_token, quote=True)
    status_note = (
        "Exercise telemetry recorded." if campaign_id else "Training landing page preview."
    )

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Security Awareness Alert | SecureForge</title>
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0a0a0c; color: #fff; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
            .card {{ background: #141418; border: 1px solid rgba(255,255,255,0.1); border-radius: 16px; padding: 40px; max-width: 520px; text-align: center; box-shadow: 0 20px 40px rgba(0,0,0,0.6); }}
            .badge {{ display: inline-block; padding: 6px 14px; background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.3); color: #f87171; border-radius: 999px; font-size: 12px; font-weight: bold; text-transform: uppercase; margin-bottom: 20px; }}
            h1 {{ font-size: 22px; margin-bottom: 12px; }}
            p {{ font-size: 14px; color: rgba(255,255,255,0.7); line-height: 1.6; margin-bottom: 24px; }}
            .meta {{ font-size: 12px; color: rgba(255,255,255,0.45); margin-bottom: 18px; }}
            .btn {{ display: inline-block; padding: 10px 24px; background: #6366f1; color: #fff; text-decoration: none; border-radius: 10px; font-size: 13px; font-weight: 600; cursor: pointer; border: none; }}
        </style>
    </head>
    <body>
        <div class="card">
            <div class="badge">Simulated Security Exercise</div>
            <h1>You Clicked on a Simulated Phishing Link</h1>
            <p>This exercise was conducted by your organization's Information Security team using <strong>SecureForge BAS</strong>. No credentials or corporate data were stolen.</p>
            <div class="meta">{status_note}</div>
            <form action="/api/v1/phishing/track/submit/{escaped_token}" method="POST">
                <button type="submit" class="btn">Acknowledge Training Completion</button>
            </form>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@tracking_router.post("/track/submit/{token}", response_class=HTMLResponse)
async def track_submit(token: str, request: Request, db: AsyncSession = Depends(get_db)):
    """Public simulated submission endpoint — records training acknowledgment / submission metric."""
    safe_token = _validate_token(token)
    recorded = await PhishingCampaignService.record_submission(db, safe_token)
    if recorded:
        event_bus = getattr(request.app.state, "event_bus", None)
        if event_bus:
            await event_bus.publish("phishing.submitted", {"tracking_token": safe_token})
    return HTMLResponse(
        content="""
        <body style="background:#0a0a0c;color:#10b981;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
            <div style="text-align:center;">
                <h2>Training Acknowledged</h2>
                <p style="color:#aaa;">Thank you for helping keep the organization secure. You may close this tab.</p>
            </div>
        </body>
        """
    )
