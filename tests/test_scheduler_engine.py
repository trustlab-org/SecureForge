"""
Unit and integration tests for Phase 1: Dynamic Simulation Scheduling Engine.
"""
import pytest
from datetime import datetime, timezone, timedelta
try:
    from croniter import croniter
except ImportError:
    croniter = None

from bas_engine.core.scheduler_service import (
    is_valid_cron,
    compute_next_run,
    get_human_cron_description,
    SchedulerService
)
from bas_engine.models.schedule import ScheduleCreate, ScheduleStatus
from bas_engine.database.connection import AsyncSessionLocal, engine, Base
from bas_engine.database.models import SimulationScheduleDB


@pytest.mark.asyncio
async def test_cron_validation():
    # Valid crons
    assert is_valid_cron("0 2 * * 1")
    assert is_valid_cron("*/15 * * * *")
    assert is_valid_cron("0 0 * * *")
    assert is_valid_cron("30 4 1 * *")

    # Invalid crons
    assert not is_valid_cron("not-a-cron")
    assert not is_valid_cron("99 99 99 99 99")
    assert not is_valid_cron("")


@pytest.mark.asyncio
async def test_human_cron_description():
    assert "Every 15 minutes" in get_human_cron_description("*/15 * * * *")
    assert "Daily at midnight" in get_human_cron_description("0 0 * * *")
    assert "Weekly on Monday" in get_human_cron_description("0 2 * * 1")


@pytest.mark.asyncio
async def test_compute_next_run():
    base = datetime(2026, 1, 1, 12, 0, 0)
    # Next run for hourly should be 13:00
    next_run = compute_next_run("0 * * * *", base_time=base)
    assert next_run == datetime(2026, 1, 1, 13, 0, 0)

    # Next run for every 15 minutes should be 12:15
    next_15 = compute_next_run("*/15 * * * *", base_time=base)
    assert next_15 == datetime(2026, 1, 1, 12, 15, 0)


@pytest.mark.asyncio
async def test_scheduler_lifecycle():
    # Setup test DB tables in SQLite memory
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        # 1. Create schedule
        sched = await SchedulerService.create_schedule(
            session=session,
            name="Daily Recon Routine",
            cron_expression="0 2 * * *",
            target="192.168.56.102",
            modules=["owasp_web", "recon_exposure"],
            description="Nightly reconnaissance scan"
        )
        assert sched.id is not None
        assert sched.status == "ACTIVE"
        assert sched.next_run_at > datetime.now(timezone.utc).replace(tzinfo=None)

        # 2. Get schedule
        fetched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert fetched is not None
        assert fetched.name == "Daily Recon Routine"

        # 3. Pause schedule
        paused = await SchedulerService.pause_schedule(session, sched.id)
        assert paused.status == "PAUSED"

        # 4. Resume schedule
        resumed = await SchedulerService.resume_schedule(session, sched.id)
        assert resumed.status == "ACTIVE"

        # 5. Immediate trigger
        sim = await SchedulerService.trigger_schedule_now(session, sched.id)
        assert sim is not None
        assert "[Scheduled]" in sim.name
        assert sim.target == "192.168.56.102"

        # Check schedule was updated
        updated_sched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert updated_sched.last_run_at is not None
        assert updated_sched.last_simulation_id == sim.id

        # 6. Delete schedule
        deleted = await SchedulerService.delete_schedule(session, sched.id)
        assert deleted is True

        none_sched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert none_sched is None
