"""
Unit tests for Phase 4: Phishing & Social Engineering Suite.
Tests campaign creation, recipient tokenization, tracking open pixel, click handler, and awareness metrics.
"""
import pytest
from bas_engine.database.connection import AsyncSessionLocal, engine, Base
from bas_engine.attack_modules.phishing.campaign_service import (
    PhishingCampaignService,
    LURE_TEMPLATES
)


@pytest.mark.asyncio
async def test_phishing_lifecycle():
    # Setup in-memory tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        # 1. Create Campaign
        targets = [
            {"email": "test.user@company.local", "first_name": "Test", "department": "DevOps"},
            {"email": "finance.lead@company.local", "first_name": "Finance", "department": "Finance"}
        ]
        camp = await PhishingCampaignService.create_campaign(
            session=session,
            name="Q4 Awareness Test",
            template_id="it_password_reset",
            targets=targets,
            created_by="Administrator"
        )

        assert camp.id is not None
        assert camp.sent_count == 2
        assert camp.opened_count == 0
        assert camp.clicked_count == 0

        # Retrieve target record to get tracking token
        from bas_engine.database.models import PhishingTargetDB
        from sqlalchemy import select
        stmt = select(PhishingTargetDB).where(PhishingTargetDB.campaign_id == camp.id)
        res = await session.execute(stmt)
        all_targets = res.scalars().all()
        assert len(all_targets) == 2
        test_token = all_targets[0].tracking_token

        # 2. Record Open
        opened = await PhishingCampaignService.record_open(session, test_token)
        assert opened is True

        # 3. Record Click
        clicked_camp_id = await PhishingCampaignService.record_click(session, test_token)
        assert clicked_camp_id == camp.id

        # 4. Record Submission
        submitted = await PhishingCampaignService.record_submission(session, test_token)
        assert submitted is True

        # 5. Verify Campaign Stats Updated
        updated_camp = await PhishingCampaignService.get_campaign(session, camp.id)
        assert updated_camp.opened_count == 1
        assert updated_camp.clicked_count == 1
        assert updated_camp.submitted_count == 1
