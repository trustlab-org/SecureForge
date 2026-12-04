"""
Dynamic Scheduling Engine for Continuous Security Validation (CSV).
Handles cron validation, next run estimation, execution dispatch, and background polling.
"""
import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import AttackScenarioDB, SimulationDB, SimulationScheduleDB
from bas_engine.models.simulation import SimulationRequest, SimulationStatus

try:
    from croniter import croniter
    _HAS_CRONITER = True
except ImportError:
    croniter = None
    _HAS_CRONITER = False

logger = logging.getLogger("secureforge.scheduler")

_CRON_PRESETS_MAP = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
}

_FIELD_BOUNDS = [
    (0, 59),   # minute
    (0, 23),   # hour
    (1, 31),   # day of month
    (1, 12),   # month
    (0, 7),    # day of week (0 and 7 both represent Sunday)
]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _expand_cron_field(field: str, min_val: int, max_val: int, is_dow: bool = False) -> Optional[set[int]]:
    """Parse and validate one cron field into a set of matching integer values, or None if invalid."""
    if not field:
        return None
    values: set[int] = set()
    for part in field.split(","):
        if not part:
            return None
        step = 1
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit():
                return None
            step = int(pieces[1])
            if step <= 0:
                return None
            range_part = pieces[0]
        else:
            range_part = part

        if range_part == "*":
            start, end = min_val, max_val
        elif "-" in range_part:
            bounds = range_part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                return None
            start, end = int(bounds[0]), int(bounds[1])
            if start > end or start < min_val or end > max_val:
                return None
        elif range_part.isdigit():
            val = int(range_part)
            if val < min_val or val > max_val:
                return None
            if "/" in part:
                start, end = val, max_val
            else:
                values.add(0 if (is_dow and val == 7) else val)
                continue
        else:
            return None

        for v in range(start, end + 1, step):
            values.add(0 if (is_dow and v == 7) else v)

    return values if values else None


def _normalize_cron_expression(cron_expr: str) -> str:
    expr = (cron_expr or "").strip()
    return _CRON_PRESETS_MAP.get(expr.lower(), expr)


def is_valid_cron(cron_expr: str) -> bool:
    """Validate 5-field standard cron expression or preset (@hourly/@daily/@weekly/@monthly)."""
    expr = _normalize_cron_expression(cron_expr)
    if not expr:
        return False
    parts = expr.split()
    if len(parts) != 5:
        return False

    for idx, part in enumerate(parts):
        min_v, max_v = _FIELD_BOUNDS[idx]
        if _expand_cron_field(part, min_v, max_v, is_dow=(idx == 4)) is None:
            return False

    if _HAS_CRONITER and croniter is not None:
        try:
            return bool(croniter.is_valid(expr))
        except Exception:
            pass
    return True


def compute_next_run(cron_expr: str, base_time: Optional[datetime] = None) -> datetime:
    """Calculate the next execution timestamp in naive UTC."""
    base = base_time or _utcnow()
    if base.tzinfo is not None:
        base = base.astimezone(timezone.utc).replace(tzinfo=None)

    expr = _normalize_cron_expression(cron_expr)
    if _HAS_CRONITER and croniter is not None:
        try:
            iter_cron = croniter(expr, base)
            next_timestamp = iter_cron.get_next(datetime)
            return next_timestamp.replace(tzinfo=None)
        except Exception as e:
            logger.debug(f"croniter calculation failed, using pure-Python solver: {e}")

    parts = expr.split()
    if len(parts) == 5:
        minutes = _expand_cron_field(parts[0], 0, 59)
        hours = _expand_cron_field(parts[1], 0, 23)
        doms = _expand_cron_field(parts[2], 1, 31)
        months = _expand_cron_field(parts[3], 1, 12)
        dows = _expand_cron_field(parts[4], 0, 7, is_dow=True)
        dom_wild = parts[2] == "*"
        dow_wild = parts[4] == "*"

        if minutes and hours and doms and months and dows:
            # Scan forward from base + 1 minute (bounded to 366 days)
            cand = (base + timedelta(minutes=1)).replace(second=0, microsecond=0)
            limit = base + timedelta(days=366)
            while cand <= limit:
                if cand.month not in months:
                    # Fast-forward to 1st of next month
                    if cand.month == 12:
                        cand = cand.replace(year=cand.year + 1, month=1, day=1, hour=0, minute=0)
                    else:
                        cand = cand.replace(month=cand.month + 1, day=1, hour=0, minute=0)
                    continue

                # Standard cron day matching: Sunday=0 (Python weekday() Mon=0..Sun=6 -> (weekday+1)%7)
                cron_dow = (cand.weekday() + 1) % 7
                dom_match = cand.day in doms
                dow_match = cron_dow in dows
                if dom_wild and dow_wild:
                    day_ok = True
                elif dom_wild:
                    day_ok = dow_match
                elif dow_wild:
                    day_ok = dom_match
                else:
                    # Standard Vixie cron OR semantics when both DOM and DOW are restricted
                    day_ok = dom_match or dow_match

                if not day_ok:
                    cand = (cand + timedelta(days=1)).replace(hour=0, minute=0)
                    continue

                if cand.hour not in hours:
                    cand = (cand + timedelta(hours=1)).replace(minute=0)
                    continue

                if cand.minute in minutes:
                    return cand
                cand += timedelta(minutes=1)

    return base + timedelta(hours=1)


def compute_next_runs(
    cron_expr: str,
    count: int = 5,
    base_time: Optional[datetime] = None,
) -> List[datetime]:
    """Calculate the next `count` scheduled UTC run timestamps."""
    runs: List[datetime] = []
    cursor = base_time or _utcnow()
    for _ in range(max(1, min(count, 10))):
        nxt = compute_next_run(cron_expr, base_time=cursor)
        runs.append(nxt)
        cursor = nxt
    return runs


def get_human_cron_description(cron_expr: str) -> str:
    """Generate friendly label for common cron patterns."""
    expr = (cron_expr or "").strip()
    presets = {
        "* * * * *": "Every minute",
        "@hourly": "Every hour (at minute 0)",
        "@daily": "Daily at midnight UTC",
        "@weekly": "Weekly on Sunday at midnight UTC",
        "@monthly": "Monthly on the 1st at midnight UTC",
        "*/5 * * * *": "Every 5 minutes",
        "*/15 * * * *": "Every 15 minutes",
        "*/30 * * * *": "Every 30 minutes",
        "0 * * * *": "Every hour (at minute 0)",
        "0 */2 * * *": "Every 2 hours",
        "0 */6 * * *": "Every 6 hours",
        "0 0 * * *": "Daily at midnight UTC",
        "0 2 * * *": "Daily at 02:00 AM UTC",
        "0 2 * * 1": "Weekly on Monday at 02:00 AM UTC",
        "0 0 1 * *": "Monthly on the 1st at midnight UTC",
    }
    if expr in presets:
        return presets[expr]

    parts = expr.split()
    if len(parts) == 5:
        m, h, dom, mon, dow = parts
        if m.startswith("*/") and h == "*" and dom == "*" and mon == "*" and dow == "*":
            return f"Every {m[2:]} minutes"
        if m == "0" and h.startswith("*/") and dom == "*" and mon == "*" and dow == "*":
            return f"Every {h[2:]} hours"
    return f"Custom schedule ({expr})"


class SchedulerService:
    """Unified service for managing simulation schedules and running the background polling loop."""

    _active_tasks: set[asyncio.Task] = set()

    def __init__(self, orchestrator=None, poll_interval_seconds: int = 15):
        self.orchestrator = orchestrator
        self.poll_interval_seconds = poll_interval_seconds
        self._running = False

    @staticmethod
    async def get_schedule_runs(
        session: AsyncSession,
        schedule_id: str,
        limit: int = 20,
    ) -> List[SimulationDB]:
        """Return recent simulations triggered by a specific schedule."""
        stmt = select(SimulationDB).order_by(SimulationDB.created_at.desc()).limit(200)
        res = await session.execute(stmt)
        matched = [
            s
            for s in res.scalars().all()
            if isinstance(s.metadata_json, dict) and s.metadata_json.get("schedule_id") == schedule_id
        ]
        return matched[: max(1, min(limit, 50))]

    @staticmethod
    async def get_schedules(session: AsyncSession, status: Optional[str] = None) -> List[SimulationScheduleDB]:
        query = select(SimulationScheduleDB).order_by(SimulationScheduleDB.created_at.desc())
        if status:
            query = query.where(SimulationScheduleDB.status == status.upper())
        result = await session.execute(query)
        return list(result.scalars().all())

    @staticmethod
    async def get_schedule_by_id(session: AsyncSession, schedule_id: str) -> Optional[SimulationScheduleDB]:
        query = select(SimulationScheduleDB).where(SimulationScheduleDB.id == schedule_id)
        result = await session.execute(query)
        return result.scalar_one_or_none()

    @staticmethod
    async def create_schedule(
        session: AsyncSession,
        name: str,
        cron_expression: str,
        target: str,
        modules: List[str],
        description: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        scenario_id: Optional[str] = None,
        created_by: str = "Operator",
    ) -> SimulationScheduleDB:
        clean_cron = cron_expression.strip()
        if not is_valid_cron(clean_cron):
            raise ValueError(f"Invalid cron expression: '{clean_cron}'.")

        next_run = compute_next_run(clean_cron)
        schedule = SimulationScheduleDB(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            cron_expression=clean_cron,
            target=target.strip(),
            modules=modules or [],
            options=options or {},
            scenario_id=scenario_id,
            status="ACTIVE",
            next_run_at=next_run,
            created_by=created_by,
            created_at=_utcnow(),
            updated_at=_utcnow(),
        )
        session.add(schedule)
        await session.commit()
        await session.refresh(schedule)
        logger.info(f"Created simulation schedule '{schedule.name}' ({schedule.id}), next run: {next_run}")
        return schedule

    @staticmethod
    async def update_schedule(
        session: AsyncSession,
        schedule_id: str,
        updates: Dict[str, Any],
    ) -> Optional[SimulationScheduleDB]:
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None

        if "cron_expression" in updates and updates["cron_expression"] is not None:
            if not is_valid_cron(updates["cron_expression"]):
                raise ValueError(f"Invalid cron expression: '{updates['cron_expression']}'.")

        cron_changed = (
            "cron_expression" in updates
            and updates["cron_expression"] is not None
            and updates["cron_expression"] != schedule.cron_expression
        )
        prev_status = schedule.status

        for k, v in updates.items():
            if v is not None and hasattr(schedule, k):
                setattr(schedule, k, v)

        if schedule.status in ("PAUSED", "DISABLED"):
            schedule.next_run_at = None
        elif schedule.status == "ACTIVE" and (cron_changed or prev_status != "ACTIVE" or schedule.next_run_at is None):
            schedule.next_run_at = compute_next_run(schedule.cron_expression)

        schedule.updated_at = _utcnow()
        await session.commit()
        await session.refresh(schedule)
        return schedule

    @staticmethod
    async def delete_schedule(session: AsyncSession, schedule_id: str) -> bool:
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return False
        await session.delete(schedule)
        await session.commit()
        logger.info(f"Deleted schedule {schedule_id}")
        return True

    @staticmethod
    async def pause_schedule(session: AsyncSession, schedule_id: str) -> Optional[SimulationScheduleDB]:
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None
        schedule.status = "PAUSED"
        schedule.next_run_at = None
        schedule.updated_at = _utcnow()
        await session.commit()
        await session.refresh(schedule)
        logger.info(f"Paused schedule {schedule_id}")
        return schedule

    @staticmethod
    async def resume_schedule(session: AsyncSession, schedule_id: str) -> Optional[SimulationScheduleDB]:
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None
        schedule.status = "ACTIVE"
        schedule.next_run_at = compute_next_run(schedule.cron_expression)
        schedule.updated_at = _utcnow()
        await session.commit()
        await session.refresh(schedule)
        logger.info(f"Resumed schedule {schedule_id}, next run: {schedule.next_run_at}")
        return schedule

    @staticmethod
    async def _execute_and_finalize_scenario(
        sim_id: str,
        schedule_id: str,
        scenario_id: str,
        graph_data: Dict[str, Any],
        target: str,
        override_params: Dict[str, Any],
        dag_engine,
    ) -> None:
        final_sim_status = SimulationStatus.COMPLETED.value
        final_sched_status = "COMPLETED"
        exec_summary: Dict[str, Any] = {}
        try:
            exec_summary = await dag_engine.execute_scenario(
                scenario_id=scenario_id,
                graph_data=graph_data,
                target=target,
                override_params=override_params,
            )
            if exec_summary.get("status") == "completed_with_errors":
                final_sim_status = SimulationStatus.FAILED.value
                final_sched_status = "FAILED"
        except Exception as exc:
            logger.error(f"Scheduled DAG execution failed for schedule {schedule_id}: {exc}")
            final_sim_status = SimulationStatus.FAILED.value
            final_sched_status = "FAILED"
            exec_summary = {"error": str(exc)}

        done_at = _utcnow()
        async with AsyncSessionLocal() as session:
            sim_res = await session.execute(select(SimulationDB).where(SimulationDB.id == sim_id))
            sim_row = sim_res.scalar_one_or_none()
            if sim_row:
                sim_row.status = final_sim_status
                sim_row.finished_at = done_at
                sim_row.updated_at = done_at
                meta = dict(sim_row.metadata_json or {})
                meta["dag_execution"] = exec_summary
                sim_row.metadata_json = meta

            sched_res = await session.execute(
                select(SimulationScheduleDB).where(SimulationScheduleDB.id == schedule_id)
            )
            sched_row = sched_res.scalar_one_or_none()
            if sched_row:
                sched_row.last_status = final_sched_status
                sched_row.updated_at = done_at

            await session.commit()

    @staticmethod
    async def trigger_schedule_now(
        session: AsyncSession,
        schedule_id: str,
        orchestrator=None,
    ) -> Optional[SimulationDB]:
        """Trigger immediate execution of a schedule (supports module simulations and linked DAG scenarios)."""
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None
        if schedule.status == "DISABLED":
            raise ValueError("Cannot trigger a DISABLED schedule; enable or resume it first.")

        now = _utcnow()
        sim_name = f"[Scheduled] {schedule.name} - {now.strftime('%Y-%m-%d %H:%M')}"

        # 1. If linked to a DAG scenario and orchestrator is available, run DAG execution
        if schedule.scenario_id and orchestrator is not None:
            scen_res = await session.execute(
                select(AttackScenarioDB).where(AttackScenarioDB.id == schedule.scenario_id)
            )
            scenario = scen_res.scalar_one_or_none()
            if scenario:
                from bas_engine.core.dag_engine import ScenarioDAGEngine

                dag_engine = ScenarioDAGEngine(
                    event_bus=getattr(orchestrator, "event_bus", None),
                    orchestrator=orchestrator,
                )
                sim_id = str(uuid.uuid4())
                simulation = SimulationDB(
                    id=sim_id,
                    name=sim_name,
                    target=schedule.target,
                    status=SimulationStatus.RUNNING.value,
                    created_by=f"Scheduler:{schedule.created_by}",
                    metadata_json={
                        "schedule_id": schedule.id,
                        "scenario_id": scenario.id,
                        "triggered_by": "manual_or_cron",
                        "cron_expression": schedule.cron_expression,
                    },
                    modules=schedule.modules or [],
                    created_at=now,
                    started_at=now,
                    updated_at=now,
                )
                session.add(simulation)
                schedule.last_run_at = now
                schedule.last_status = "RUNNING"
                schedule.last_simulation_id = sim_id
                schedule.next_run_at = compute_next_run(schedule.cron_expression, base_time=now)
                schedule.updated_at = now
                await session.commit()
                await session.refresh(simulation)
                await session.refresh(schedule)
                task = asyncio.create_task(
                    SchedulerService._execute_and_finalize_scenario(
                        sim_id=sim_id,
                        schedule_id=schedule.id,
                        scenario_id=scenario.id,
                        graph_data=scenario.graph_data or {},
                        target=schedule.target,
                        override_params=schedule.options or {},
                        dag_engine=dag_engine,
                    )
                )
                SchedulerService._active_tasks.add(task)
                task.add_done_callback(SchedulerService._active_tasks.discard)
                return simulation

        # 2. If orchestrator is attached, launch through AttackOrchestrator.launch()
        if orchestrator is not None:
            opts = schedule.options or {}
            try:
                req = SimulationRequest(
                    name=sim_name,
                    target=schedule.target,
                    modules=schedule.modules or ["recon_exposure"],
                    parallel=bool(opts.get("parallel", False)),
                    autonomous=bool(opts.get("autonomous", False)),
                    detailed_enumeration=bool(opts.get("detailed_enumeration", False)),
                    options=opts,
                    metadata={
                        "schedule_id": schedule.id,
                        "triggered_by": "manual_or_cron",
                        "cron_expression": schedule.cron_expression,
                    },
                )
                role = "Administrator" if schedule.created_by == "Administrator" else "Operator"
                sim_result = await orchestrator.launch(req, role=role)
                sim_id = sim_result.id
                schedule.last_run_at = now
                schedule.last_status = "QUEUED"
                schedule.last_simulation_id = sim_id
                schedule.next_run_at = compute_next_run(schedule.cron_expression, base_time=now)
                schedule.updated_at = now
                await session.commit()
                await session.refresh(schedule)
                sim_row = await session.execute(select(SimulationDB).where(SimulationDB.id == sim_id))
                sim_obj = sim_row.scalar_one_or_none()
                if sim_obj:
                    return sim_obj
                return SimulationDB(
                    id=sim_id,
                    name=sim_name,
                    target=schedule.target,
                    status=SimulationStatus.QUEUED.value,
                    modules=req.modules,
                    created_at=now,
                    updated_at=now,
                )
            except Exception as exc:
                logger.error(f"Orchestrator launch failed for schedule {schedule.id}: {exc}")
                schedule.last_run_at = now
                schedule.last_status = "FAILED"
                schedule.next_run_at = compute_next_run(schedule.cron_expression, base_time=now)
                schedule.updated_at = now
                await session.commit()
                raise

        # 3. Direct DB record creation (offline / unit-test mode when orchestrator is omitted)
        sim_id = str(uuid.uuid4())
        simulation = SimulationDB(
            id=sim_id,
            name=sim_name,
            target=schedule.target,
            status=SimulationStatus.QUEUED.value,
            created_by=f"Scheduler:{schedule.created_by}",
            metadata_json={
                "schedule_id": schedule.id,
                "triggered_by": "manual_or_cron",
                "cron_expression": schedule.cron_expression,
            },
            modules=schedule.modules or [],
            created_at=now,
            updated_at=now,
        )
        session.add(simulation)
        schedule.last_run_at = now
        schedule.last_status = "TRIGGERED"
        schedule.last_simulation_id = sim_id
        schedule.next_run_at = compute_next_run(schedule.cron_expression, base_time=now)
        schedule.updated_at = now

        await session.commit()
        await session.refresh(simulation)
        await session.refresh(schedule)
        logger.info(f"Triggered scheduled simulation {sim_id} for schedule '{schedule.name}'")
        return simulation

    async def check_due_schedules(self) -> int:
        """Evaluate active schedules due at or before now and dispatch them. Returns count triggered."""
        triggered = 0
        async with AsyncSessionLocal() as session:
            now = _utcnow()
            query = select(SimulationScheduleDB).where(
                SimulationScheduleDB.status == "ACTIVE",
                SimulationScheduleDB.next_run_at <= now,
            )
            result = await session.execute(query)
            due_schedules = list(result.scalars().all())
            for schedule in due_schedules:
                if schedule.last_status == "RUNNING":
                    logger.info(f"Schedule '{schedule.name}' ({schedule.id}) is still RUNNING; skipping overlap.")
                    continue
                logger.info(f"Schedule '{schedule.name}' ({schedule.id}) is due; triggering.")
                try:
                    await SchedulerService.trigger_schedule_now(
                        session, schedule.id, orchestrator=self.orchestrator
                    )
                    triggered += 1
                except Exception as exc:
                    logger.error(f"Error executing due schedule {schedule.id}: {exc}")
        return triggered

    async def start_loop(self):
        self._running = True
        logger.info("Simulation scheduler background worker started")
        while self._running:
            try:
                await self.check_due_schedules()
            except asyncio.CancelledError:
                logger.info("Scheduler background worker cancelled.")
                break
            except Exception as exc:
                logger.error(f"Scheduler check cycle error: {exc}")
            try:
                await asyncio.sleep(self.poll_interval_seconds)
            except asyncio.CancelledError:
                logger.info("Scheduler background worker sleep cancelled.")
                break

    def stop_loop(self):
        self._running = False


async def scheduler_background_worker(app_state, poll_interval_seconds: int = 15):
    """Convenience wrapper preserving background-worker entrypoint signature."""
    orchestrator = getattr(app_state, "orchestrator", None)
    service = SchedulerService(orchestrator=orchestrator, poll_interval_seconds=poll_interval_seconds)
    await service.start_loop()
