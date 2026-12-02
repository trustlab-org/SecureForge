"""
Phishing Campaign Service.
Manages lure templates, recipient tokenization, email delivery simulation, and awareness metrics.
"""
import logging
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.database.models import PhishingCampaignDB, PhishingTargetDB

logger = logging.getLogger("secureforge.phishing")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


LURE_TEMPLATES = [
    {
        "id": "it_password_reset",
        "name": "Mandatory IT Password Expiration Warning",
        "category": "Corporate Credential Harvester",
        "subject": "ACTION REQUIRED: Your domain password expires in 2 hours",
        "sender": "IT Support Desk <it-security@corp-notification.internal>",
        "html_body": (
            "<p>Dear Employee,</p>"
            "<p>Your Active Directory domain password will expire today in 2 hours according to organizational security policy.</p>"
            "<p><a href='{{CLICK_URL}}' style='display:inline-block;padding:10px 18px;background:#2563eb;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;'>Retain Current Password Here</a></p>"
            "<p>If you fail to renew your password, you will be locked out of company VPN and email services.</p>"
            "<img src='{{TRACKING_PIXEL_URL}}' width='1' height='1' style='display:none;' />"
        ),
    },
    {
        "id": "cloud_billing_alert",
        "name": "AWS Cloud High Spend & Anomaly Alert",
        "category": "DevOps / Infrastructure Lure",
        "subject": "AWS Cloud Security Alert: $14,250 unexpected spike in us-east-1",
        "sender": "AWS Cost Management <billing-alerts@aws-finance.internal>",
        "html_body": (
            "<p>Attention Cloud Administrator,</p>"
            "<p>Unusual GPU compute instance activity was detected on your root production AWS account exceeding threshold by 420%.</p>"
            "<p><a href='{{CLICK_URL}}' style='display:inline-block;padding:10px 18px;background:#d97706;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;'>Review & Revoke Compromised IAM Access Keys</a></p>"
            "<img src='{{TRACKING_PIXEL_URL}}' width='1' height='1' style='display:none;' />"
        ),
    },
    {
        "id": "urgent_doc_sign",
        "name": "Executive Document Signature (DocuSign Lure)",
        "category": "Executive Impersonation",
        "subject": "DocuSign: Confidential Q4 Stock Option & Bonus Schedule for Review",
        "sender": "DocuSign Secure Envelope <docusign@hr-portal.internal>",
        "html_body": (
            "<p>Hello,</p>"
            "<p>Please review and electronically sign the attached compensation adjustment document.</p>"
            "<p><a href='{{CLICK_URL}}' style='display:inline-block;padding:10px 18px;background:#059669;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;'>Review Document Securely</a></p>"
            "<img src='{{TRACKING_PIXEL_URL}}' width='1' height='1' style='display:none;' />"
        ),
    },
]

_TEMPLATES_BY_ID = {t["id"]: t for t in LURE_TEMPLATES}


class PhishingCampaignService:

    @staticmethod
    def get_template(template_id: str) -> Dict[str, str]:
        tmpl = _TEMPLATES_BY_ID.get(template_id)
        if not tmpl:
            valid = ", ".join(sorted(_TEMPLATES_BY_ID.keys()))
            raise ValueError(f"Unknown phishing template '{template_id}'. Valid templates: {valid}")
        return tmpl

    @staticmethod
    def render_lure_html(template_id: str, base_url: str, tracking_token: str) -> str:
        tmpl = PhishingCampaignService.get_template(template_id)
        clean_base = base_url.rstrip("/")
        click_url = f"{clean_base}/api/v1/phishing/track/click/{tracking_token}"
        pixel_url = f"{clean_base}/api/v1/phishing/track/open/{tracking_token}"
        return (
            tmpl["html_body"]
            .replace("{{CLICK_URL}}", click_url)
            .replace("{{TRACKING_PIXEL_URL}}", pixel_url)
        )

    @staticmethod
    async def list_campaigns(session: AsyncSession) -> List[PhishingCampaignDB]:
        stmt = select(PhishingCampaignDB).order_by(PhishingCampaignDB.created_at.desc())
        res = await session.execute(stmt)
        return list(res.scalars().all())

    @staticmethod
    async def get_campaign(session: AsyncSession, campaign_id: str) -> Optional[PhishingCampaignDB]:
        stmt = select(PhishingCampaignDB).where(PhishingCampaignDB.id == campaign_id)
        res = await session.execute(stmt)
        return res.scalar_one_or_none()

    @staticmethod
    async def create_campaign(
        session: AsyncSession,
        name: str,
        template_id: str,
        targets: List[Dict[str, str]],
        created_by: str = "Operator",
    ) -> PhishingCampaignDB:
        tmpl = PhishingCampaignService.get_template(template_id)
        campaign = PhishingCampaignDB(
            name=name,
            template_id=tmpl["id"],
            subject=tmpl["subject"],
            sender_profile=tmpl["sender"],
            status="ACTIVE",
            target_count=len(targets),
            sent_count=len(targets),
            opened_count=0,
            clicked_count=0,
            submitted_count=0,
            created_by=created_by,
        )
        session.add(campaign)
        await session.flush()

        for t in targets:
            target_record = PhishingTargetDB(
                campaign_id=campaign.id,
                email=t.get("email", "employee@corp.local"),
                first_name=t.get("first_name", "Valued"),
                last_name=t.get("last_name", "Employee"),
                department=t.get("department", "Engineering"),
                tracking_token=uuid.uuid4().hex,
                status="SENT",
                sent_at=_utcnow(),
            )
            session.add(target_record)

        await session.commit()
        await session.refresh(campaign)
        return campaign

    @staticmethod
    async def record_open(session: AsyncSession, token: str) -> bool:
        stmt = select(PhishingTargetDB).where(PhishingTargetDB.tracking_token == token)
        res = await session.execute(stmt)
        target = res.scalar_one_or_none()
        if not target:
            return False

        if not target.opened_at:
            target.opened_at = _utcnow()
            if target.status == "SENT":
                target.status = "OPENED"

            c_stmt = (
                update(PhishingCampaignDB)
                .where(PhishingCampaignDB.id == target.campaign_id)
                .values(opened_count=PhishingCampaignDB.opened_count + 1)
            )
            await session.execute(c_stmt)
            await session.commit()
        return True

    @staticmethod
    async def record_click(session: AsyncSession, token: str) -> Optional[str]:
        stmt = select(PhishingTargetDB).where(PhishingTargetDB.tracking_token == token)
        res = await session.execute(stmt)
        target = res.scalar_one_or_none()
        if not target:
            return None

        if not target.clicked_at:
            target.clicked_at = _utcnow()
            if target.status in ["SENT", "OPENED"]:
                target.status = "CLICKED"

            c_stmt = (
                update(PhishingCampaignDB)
                .where(PhishingCampaignDB.id == target.campaign_id)
                .values(clicked_count=PhishingCampaignDB.clicked_count + 1)
            )
            await session.execute(c_stmt)
            await session.commit()
        return target.campaign_id

    @staticmethod
    async def record_submission(session: AsyncSession, token: str) -> bool:
        stmt = select(PhishingTargetDB).where(PhishingTargetDB.tracking_token == token)
        res = await session.execute(stmt)
        target = res.scalar_one_or_none()
        if not target:
            return False

        if not target.submitted_at:
            target.submitted_at = _utcnow()
            target.status = "SUBMITTED"

            c_stmt = (
                update(PhishingCampaignDB)
                .where(PhishingCampaignDB.id == target.campaign_id)
                .values(submitted_count=PhishingCampaignDB.submitted_count + 1)
            )
            await session.execute(c_stmt)
            await session.commit()
        return True
