"""
Unit and integration tests for Phase 2 / Issue #8: Dynamic Simulation Scheduling Engine.
Tests cron validation/preview, DAG scenario completion finalization, run history, and logical cloud scoping.
"""
import asyncio
from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from bas_engine.api.middleware import api_key_auth
from bas_engine.core.scheduler_service import (
    SchedulerService,
    compute_next_run,
    compute_next_runs,
    get_human_cron_description,
    is_valid_cron,
)
from bas_engine.core.scoping import ScopingValidator
from bas_engine.database.connection import AsyncSessionLocal, Base, engine
from bas_engine.database.models import AttackScenarioDB, SimulationDB
from bas_engine.main import app
from bas_engine.models.schedule import ScheduleCreate


async def _asgi_get(path: str, query: str = "", headers: dict | None = None):
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    sent = False
    status_code = 500
    chunks: list[bytes] = []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    async def send(msg):
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status_code, b"".join(chunks)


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
async def test_compute_next_run_and_multi_preview():
    base = datetime(2026, 1, 1, 12, 0, 0)
    next_run = compute_next_run("0 * * * *", base_time=base)
    assert next_run == datetime(2026, 1, 1, 13, 0, 0)

    next_15 = compute_next_run("*/15 * * * *", base_time=base)
    assert next_15 == datetime(2026, 1, 1, 12, 15, 0)

    next_daily = compute_next_run("@daily", base_time=base)
    assert next_daily == datetime(2026, 1, 2, 0, 0, 0)

    upcoming = compute_next_runs("0 * * * *", count=3, base_time=base)
    assert upcoming == [
        datetime(2026, 1, 1, 13, 0, 0),
        datetime(2026, 1, 1, 14, 0, 0),
        datetime(2026, 1, 1, 15, 0, 0),
    ]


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


def test_scoping_allows_logical_cloud_targets_only_for_cloud_modules():
    validator = ScopingValidator()
    assert validator.validate_target_for_modules("aws-account-prod-01", ["aws_iam_escalation"])[0] is True
    assert validator.validate_target_for_modules("corporate_users", ["phishing_sim"])[0] is True
    assert validator.validate_target_for_modules("aws-account-prod-01", ["nmap_scan"])[0] is False
    assert validator.validate_target_for_modules("169.254.169.254", ["aws_iam_escalation"])[0] is False


@pytest.mark.asyncio
async def test_scheduler_lifecycle(monkeypatch):
    monkeypatch.setenv("LAB_TARGETS", "192.168.56.102")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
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

        fetched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert fetched is not None
        assert fetched.name == "Daily Recon Routine"

        paused = await SchedulerService.pause_schedule(session, sched.id)
        assert paused.status == "PAUSED"
        assert paused.next_run_at is None

        resumed = await SchedulerService.resume_schedule(session, sched.id)
        assert resumed.status == "ACTIVE"
        assert resumed.next_run_at is not None

        sim = await SchedulerService.trigger_schedule_now(session, sched.id)
        assert sim is not None
        assert "[Scheduled]" in sim.name
        assert sim.target == "192.168.56.102"

        updated_sched = await SchedulerService.get_schedule_by_id(session, sched.id)
        assert updated_sched.last_run_at is not None
        assert updated_sched.last_simulation_id == sim.id

        # Run history returns triggered simulation
        runs = await SchedulerService.get_schedule_runs(session, sched.id)
        assert len(runs) >= 1
        assert any(r.id == sim.id for r in runs)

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

        deleted = await SchedulerService.delete_schedule(session, sched.id)
        assert deleted is True
        assert await SchedulerService.get_schedule_by_id(session, sched.id) is None


@pytest.mark.asyncio
async def test_scheduled_dag_scenario_finalizes_status():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        scenario = AttackScenarioDB(
            name="Scheduled Cloud Audit Chain",
            target="aws-account-prod",
            graph_data={
                "nodes": [
                    {"id": "t1", "type": "triggerNode", "data": {}},
                    {"id": "m1", "type": "moduleNode", "data": {"module_id": "aws_iam_escalation", "target": "aws-account-prod"}},
                ],
                "edges": [{"id": "e1", "source": "t1", "target": "m1"}],
            },
            status="PUBLISHED",
        )
        session.add(scenario)
        await session.commit()
        await session.refresh(scenario)

        sched = await SchedulerService.create_schedule(
            session=session,
            name="Cloud Scenario Schedule",
            cron_expression="0 3 * * *",
            target="aws-account-prod",
            modules=[],
            scenario_id=scenario.id,
        )

        mock_orch = SimpleNamespace(event_bus=None)
        sim = await SchedulerService.trigger_schedule_now(session, sched.id, orchestrator=mock_orch)
        assert sim is not None

        if SchedulerService._active_tasks:
            await asyncio.gather(*list(SchedulerService._active_tasks), return_exceptions=True)

        async with AsyncSessionLocal() as verify_sess:
            refreshed_sim = (
                await verify_sess.execute(select(SimulationDB).where(SimulationDB.id == sim.id))
            ).scalar_one()
            refreshed_sched = await SchedulerService.get_schedule_by_id(verify_sess, sched.id)
            assert refreshed_sim.status == "completed"
            assert refreshed_sim.finished_at is not None
            assert refreshed_sched.last_status == "COMPLETED"


@pytest.mark.asyncio
async def test_cron_preview_endpoint():
    headers = {"X-API-Key": api_key_auth._API_KEY}
    code, body = await _asgi_get("/api/v1/schedules/cron/preview", "expression=0+2+*+*+*&count=3", headers=headers)
    assert code == 200
    data = json.loads(body.decode("utf-8"))
    assert data["valid"] is True
    assert len(data["next_runs"]) == 3

    code_bad, body_bad = await _asgi_get("/api/v1/schedules/cron/preview", "expression=bad-cron", headers=headers)
    assert code_bad == 200
    data_bad = json.loads(body_bad.decode("utf-8"))
    assert data_bad["valid"] is False


def test_module_suite_schedule_blocks_loopback_consistently():
    validator = ScopingValidator(allow_loopback=False)
    in_scope, _ = validator.validate_target_for_modules("127.0.0.1", ["nmap_scan"])
    assert in_scope is False
