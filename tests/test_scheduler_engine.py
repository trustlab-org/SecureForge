"""
Unit and integration tests for Phase 2: Dynamic Simulation Scheduling Engine.
"""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from bas_engine.core.scheduler_service import (
    SchedulerService,
    compute_next_run,
    get_human_cron_description,
    is_valid_cron,
)
from bas_engine.database.connection import AsyncSessionLocal, Base, engine
from bas_engine.models.schedule import ScheduleCreate


@pytest.mark.asyncio
async def test_cron_validation():
    assert is_valid_cron("0 2 * * 1")
    assert is_valid_cron("*/15 * * * *")
    assert is_valid_cron("0 0 * * *")
    assert is_valid_cron("30 4 1 * *")
    assert is_valid_cron("@hourly")
    assert is_valid_cron("@daily")

    assert not is_valid_cron("not-a-cron")
    assert not is_valid_cron("99 99 99 99 99")
    assert not is_valid_cron("60 * * * *")
    assert not is_valid_cron("* 25 * * *")
    assert not is_valid_cron("* * 32 * *")
    assert not is_valid_cron("*/0 * * * *")
    assert not is_valid_cron("")


@pytest.mark.asyncio
async def test_human_cron_description():
    assert "Every 15 minutes" in get_human_cron_description("*/15 * * * *")
    assert "Daily at midnight" in get_human_cron_description("0 0 * * *")
    assert "Weekly on Monday" in get_human_cron_description("0 2 * * 1")


@pytest.mark.asyncio
async def test_compute_next_run():
    base = datetime(2026, 1, 1, 12, 0, 0)
    next_run = compute_next_run("0 * * * *", base_time=base)
    assert next_run == datetime(2026, 1, 1, 13, 0, 0)

    next_15 = compute_next_run("*/15 * * * *", base_time=base)
    assert next_15 == datetime(2026, 1, 1, 12, 15, 0)

    next_daily = compute_next_run("@daily", base_time=base)
    assert next_daily == datetime(2026, 1, 2, 0, 0, 0)


def test_schedule_create_requires_modules_or_scenario():
    with pytest.raises(ValueError):
        ScheduleCreate(name="Missing Work", cron_expression="0 * * * *", target="192.168.56.102", modules=[])

    valid_with_scenario = ScheduleCreate(
        name="Scenario Schedule",
        cron_expression="0 * * * *",
        target="192.168.56.102",
        modules=[],
        scenario_id="scen-123",
    )
    assert valid_with_scenario.scenario_id == "scen-123"


@pytest.mark.asyncio
async def test_scheduler_lifecycle(monkeypatch):
    monkeypatch.setenv("LAB_TARGETS", "192.168.56.102")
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
            description="Nightly reconnaissance scan",
        )
        assert sched.id is not None
        assert sched.status == "ACTIVE"
        assert sched.next_run_at > datetime.now(timezone.utc).replace(tzinfo=None)

        # 2. Get schedule
        fetched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert fetched is not None
        assert fetched.name == "Daily Recon Routine"

        # 3. Pause clears next_run_at
        paused = await SchedulerService.pause_schedule(session, sched.id)
        assert paused.status == "PAUSED"
        assert paused.next_run_at is None

        # 4. Resume restores next_run_at
        resumed = await SchedulerService.resume_schedule(session, sched.id)
        assert resumed.status == "ACTIVE"
        assert resumed.next_run_at is not None

        # 5. Immediate trigger (without orchestrator)
        sim = await SchedulerService.trigger_schedule_now(session, sched.id)
        assert sim is not None
        assert "[Scheduled]" in sim.name
        assert sim.target == "192.168.56.102"

        updated_sched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert updated_sched.last_run_at is not None
        assert updated_sched.last_simulation_id == sim.id

        # 6. Trigger with mock orchestrator verifies SimulationRequest dispatch
        launched = []

        class _MockOrchestrator:
            async def launch(self, req, role="Operator"):
                launched.append((req, role))
                return SimpleNamespace(id="sim-orch-001")

        sim_orch = await SchedulerService.trigger_schedule_now(
            session, sched.id, orchestrator=_MockOrchestrator()
        )
        assert sim_orch.id == "sim-orch-001"
        assert len(launched) == 1
        assert launched[0][0].modules == ["owasp_web", "recon_exposure"]

        # 7. Delete schedule
        deleted = await SchedulerService.delete_schedule(session, sched.id)
        assert deleted is True
        assert await SchedulerService.get_schedule_by_id(session, sched.id) is None
