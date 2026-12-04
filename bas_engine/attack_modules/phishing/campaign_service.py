"""
Phishing Campaign Service.
Manages lure templates, recipient tokenization, optional SMTP email delivery,
HTML-safe personalized rendering, and awareness metrics.
"""
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import html
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiosmtplib
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.database.models import PhishingCampaignDB, PhishingTargetDB

logger = logging.getLogger("secureforge.phishing")

_HTML_TAG_RE = re.compile(r"<[^>]+>")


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
            "<p>Dear {{FIRST_NAME}},</p>"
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
            "<p>Attention {{FIRST_NAME}} ({{DEPARTMENT}}),</p>"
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
            "<p>Hello {{FIRST_NAME}},</p>"
            "<p>Please review and electronically sign the attached compensation adjustment document for {{DEPARTMENT}}.</p>"
            "<p><a href='{{CLICK_URL}}' style='display:inline-block;padding:10px 18px;background:#059669;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;'>Review Document Securely</a></p>"
            "<img src='{{TRACKING_PIXEL_URL}}' width='1' height='1' style='display:none;' />"
        ),
    },
]

_TEMPLATES_BY_ID = {t["id"]: t for t in LURE_TEMPLATES}


_PREVIEW_PIXEL_DATA_URI = (
    "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
)


class PhishingCampaignService:

    @staticmethod
    def get_template(template_id: str) -> Dict[str, str]:
        tmpl = _TEMPLATES_BY_ID.get(template_id)
        if not tmpl:
            valid = ", ".join(sorted(_TEMPLATES_BY_ID.keys()))
            raise ValueError(f"Unknown phishing template '{template_id}'. Valid templates: {valid}")
        return tmpl

    @staticmethod
    def render_lure_html(
        template_id: str,
        base_url: str,
        tracking_token: str,
        first_name: str = "Employee",
        department: str = "Engineering",
        preview: bool = False,
    ) -> str:
        tmpl = PhishingCampaignService.get_template(template_id)
        clean_base = (base_url or "http://localhost:8000").rstrip("/")
        safe_token = html.escape(tracking_token, quote=True)
        safe_name = html.escape(first_name or "Employee", quote=True)
        safe_dept = html.escape(department or "Engineering", quote=True)
        click_url = f"{clean_base}/api/v1/phishing/track/click/{safe_token}"
        pixel_url = (
            _PREVIEW_PIXEL_DATA_URI
            if preview
            else f"{clean_base}/api/v1/phishing/track/open/{safe_token}"
        )
        return (
            tmpl["html_body"]
            .replace("{{CLICK_URL}}", click_url)
            .replace("{{TRACKING_PIXEL_URL}}", pixel_url)
            .replace("{{FIRST_NAME}}", safe_name)
            .replace("{{DEPARTMENT}}", safe_dept)
        )

    @staticmethod
    async def _send_smtp_lure(
        recipient_email: str,
        subject: str,
        sender_profile: str,
        html_body: str,
    ) -> bool:
        smtp_server = os.getenv("SMTP_SERVER", "").strip()
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER", "").strip()
        smtp_pass = os.getenv("SMTP_PASS", "").strip()
        if not all([smtp_server, smtp_user, smtp_pass, recipient_email]):
            return False

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = sender_profile or smtp_user
        msg["To"] = recipient_email
        plain_body = _HTML_TAG_RE.sub("", html_body)
        msg.attach(MIMEText(plain_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        await aiosmtplib.send(
            msg,
            hostname=smtp_server,
            port=smtp_port,
            username=smtp_user,
            password=smtp_pass,
            use_tls=False,
            start_tls=True,
        )
        return True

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
    async def get_campaign_details(session: AsyncSession, campaign_id: str) -> Optional[Dict[str, Any]]:
        campaign = await PhishingCampaignService.get_campaign(session, campaign_id)
        if not campaign:
            return None

        stmt = (
            select(PhishingTargetDB)
            .where(PhishingTargetDB.campaign_id == campaign_id)
            .order_by(PhishingTargetDB.created_at.asc())
        )
        res = await session.execute(stmt)
        targets = list(res.scalars().all())

        dept_map: Dict[str, Dict[str, int]] = {}
        for t in targets:
            dept = t.department or "General"
            bucket = dept_map.setdefault(
                dept,
                {"total": 0, "opened": 0, "clicked": 0, "submitted": 0},
            )
            bucket["total"] += 1
            if t.opened_at:
                bucket["opened"] += 1
            if t.clicked_at:
                bucket["clicked"] += 1
            if t.submitted_at:
                bucket["submitted"] += 1

        total = max(campaign.sent_count, 1)
        return {
            "id": campaign.id,
            "name": campaign.name,
            "template_id": campaign.template_id,
            "subject": campaign.subject,
            "sender_profile": campaign.sender_profile,
            "status": campaign.status,
            "target_count": campaign.target_count,
            "sent_count": campaign.sent_count,
            "opened_count": campaign.opened_count,
            "clicked_count": campaign.clicked_count,
            "submitted_count": campaign.submitted_count,
            "open_rate_percent": round((campaign.opened_count / total) * 100, 1),
            "click_rate_percent": round((campaign.clicked_count / total) * 100, 1),
            "compromise_rate_percent": round((campaign.submitted_count / total) * 100, 1),
            "created_by": campaign.created_by,
            "created_at": campaign.created_at.isoformat() if campaign.created_at else None,
            "department_breakdown": [
                {"department": dept, **counts}
                for dept, counts in sorted(dept_map.items())
            ],
            "targets": [
                {
                    "id": t.id,
                    "email": t.email,
                    "first_name": t.first_name,
                    "last_name": t.last_name,
                    "department": t.department,
                    "tracking_token": t.tracking_token,
                    "status": t.status,
                    "sent_at": t.sent_at.isoformat() if t.sent_at else None,
                    "opened_at": t.opened_at.isoformat() if t.opened_at else None,
                    "clicked_at": t.clicked_at.isoformat() if t.clicked_at else None,
                    "submitted_at": t.submitted_at.isoformat() if t.submitted_at else None,
                }
                for t in targets
            ],
        }

    @staticmethod
    async def create_campaign(
        session: AsyncSession,
        name: str,
        template_id: str,
        targets: List[Dict[str, str]],
        created_by: str = "Operator",
        send_emails: bool = False,
        base_url: str = "http://localhost:8000",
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

        smtp_dispatched = 0
        smtp_failed = 0
        smtp_configured = all(
            [
                os.getenv("SMTP_SERVER", "").strip(),
                os.getenv("SMTP_USER", "").strip(),
                os.getenv("SMTP_PASS", "").strip(),
            ]
        )

        for t in targets:
            token = uuid.uuid4().hex
            email_addr = (t.get("email") or "employee@corp.local").strip()
            first_name = (t.get("first_name") or "Valued").strip()
            last_name = (t.get("last_name") or "Employee").strip()
            department = (t.get("department") or "Engineering").strip()
            status_val = "SENT"

            if send_emails and smtp_configured:
                lure_html = PhishingCampaignService.render_lure_html(
                    template_id=tmpl["id"],
                    base_url=base_url,
                    tracking_token=token,
                    first_name=first_name,
                    department=department,
                )
                try:
                    sent_ok = await PhishingCampaignService._send_smtp_lure(
                        recipient_email=email_addr,
                        subject=tmpl["subject"],
                        sender_profile=tmpl["sender"],
                        html_body=lure_html,
                    )
                    if sent_ok:
                        smtp_dispatched += 1
                    else:
                        smtp_failed += 1
                except Exception as exc:
                    smtp_failed += 1
                    logger.warning(f"SMTP dispatch failed for {email_addr}: {exc}")

            target_record = PhishingTargetDB(
                campaign_id=campaign.id,
                email=email_addr,
                first_name=first_name,
                last_name=last_name,
                department=department,
                tracking_token=token,
                status=status_val,
                sent_at=_utcnow(),
            )
            session.add(target_record)

        await session.commit()
        await session.refresh(campaign)
        campaign._delivery_summary = {  # type: ignore[attr-defined]
            "mode": "smtp" if (send_emails and smtp_configured) else "simulation",
            "smtp_configured": smtp_configured,
            "smtp_dispatched": smtp_dispatched,
            "smtp_failed": smtp_failed,
        }
        return campaign

    @staticmethod
    async def update_campaign_status(
        session: AsyncSession,
        campaign_id: str,
        new_status: str,
    ) -> Optional[PhishingCampaignDB]:
        clean = new_status.strip().upper()
        if clean not in ("DRAFT", "ACTIVE", "COMPLETED", "ARCHIVED"):
            raise ValueError(f"Unsupported campaign status '{new_status}'.")
        campaign = await PhishingCampaignService.get_campaign(session, campaign_id)
        if not campaign:
            return None
        campaign.status = clean
        campaign.updated_at = _utcnow()
        await session.commit()
        await session.refresh(campaign)
        return campaign

    @staticmethod
    async def delete_campaign(session: AsyncSession, campaign_id: str) -> bool:
        campaign = await PhishingCampaignService.get_campaign(session, campaign_id)
        if not campaign:
            return False
        await session.delete(campaign)
        await session.commit()
        return True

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
