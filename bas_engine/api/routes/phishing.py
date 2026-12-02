"""
Phishing Suite API endpoints.
Provides campaign management, template catalog, tracking pixel, click handler, and awareness metrics.
"""
import base64
import logging
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.attack_modules.phishing.campaign_service import (
    PhishingCampaignService,
    LURE_TEMPLATES
)

router = APIRouter()
logger = logging.getLogger("secureforge.api.phishing")

# 1x1 Transparent GIF bytes
TRANSPARENT_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


class PhishingCampaignCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    template_id: str = Field(default="it_password_reset")
    targets: List[Dict[str, str]] = Field(default_factory=list)


@router.get("/templates")
async def get_templates():
    """List available pre-configured phishing lure templates."""
    return {"status": "success", "templates": LURE_TEMPLATES}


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
            "created_at": c.created_at.isoformat() if c.created_at else None
        }
        for c in campaigns
    ]


@router.post("/campaigns", status_code=status.HTTP_201_CREATED)
async def create_campaign(
    payload: PhishingCampaignCreate,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """Launch a new authorized phishing campaign simulation."""
    creator = getattr(request.state, "role", "Operator")
    targets = payload.targets
    if not targets:
        # Default mock group if none passed
        targets = [
            {"email": "alex.chen@company.local", "first_name": "Alex", "department": "Finance"},
            {"email": "sarah.smith@company.local", "first_name": "Sarah", "department": "DevOps"},
            {"email": "michael.j@company.local", "first_name": "Michael", "department": "Legal"},
            {"email": "emily.watson@company.local", "first_name": "Emily", "department": "Sales"}
        ]

    campaign = await PhishingCampaignService.create_campaign(
        session=db,
        name=payload.name,
        template_id=payload.template_id,
        targets=targets,
        created_by=creator
    )
    return {
        "status": "success",
        "message": f"Campaign '{campaign.name}' launched with {campaign.target_count} targets.",
        "campaign_id": campaign.id
    }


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
                ((c.clicked_count * 1.5 + c.submitted_count * 3.0) / (total * 3.0)) * 100, 1
            )
        }
    }


@router.get("/track/open/{token}")
async def track_open(token: str, db: AsyncSession = Depends(get_db)):
    """Tracking pixel endpoint — returns 1x1 transparent GIF and records email open event."""
    await PhishingCampaignService.record_open(db, token)
    return Response(content=TRANSPARENT_GIF, media_type="image/gif")


@router.get("/track/click/{token}", response_class=HTMLResponse)
async def track_click(token: str, db: AsyncSession = Depends(get_db)):
    """Click tracking endpoint — records click and serves educational simulated landing page."""
    campaign_id = await PhishingCampaignService.record_click(db, token)
    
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
            .btn {{ display: inline-block; padding: 10px 24px; background: #6366f1; color: #fff; text-decoration: none; border-radius: 10px; font-size: 13px; font-weight: 600; cursor: pointer; border: none; }}
        </style>
    </head>
    <body>
        <div class="card">
            <div class="badge">Simulated Security Exercise</div>
            <h1>You Clicked on a Simulated Phishing Link</h1>
            <p>This exercise was conducted by your organization's Information Security team using <strong>SecureForge BAS</strong>. No credentials or corporate data were stolen.</p>
            <form action="/api/v1/phishing/track/submit/{token}" method="POST">
                <button type="submit" class="btn">Acknowledge Training Completion</button>
            </form>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@router.post("/track/submit/{token}", response_class=HTMLResponse)
async def track_submit(token: str, db: AsyncSession = Depends(get_db)):
    """Simulated submission endpoint — records training acknowledgment / submission metric."""
    await PhishingCampaignService.record_submission(db, token)
    return HTMLResponse(content="""
        <body style="background:#0a0a0c;color:#10b981;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
            <div style="text-align:center;">
                <h2>✓ Training Acknowledged</h2>
                <p style="color:#aaa;">Thank you for helping keep the organization secure. You may close this tab.</p>
            </div>
        </body>
    """)
