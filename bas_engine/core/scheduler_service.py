"""
Dynamic Scheduling Engine for Continuous Security Validation (CSV).
Handles cron computation, next run estimation, execution dispatch, and background polling.
"""
import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
try:
    from croniter import croniter
    _HAS_CRONITER = True
except ImportError:
    croniter = None
    _HAS_CRONITER = False
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import timedelta

from bas_engine.database.models import SimulationScheduleDB, SimulationDB
from bas_engine.models.simulation import SimulationStatus

logger = logging.getLogger("secureforge.scheduler")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_valid_cron(cron_expr: str) -> bool:
    """Validate 5-field standard cron expression."""
    expr = cron_expr.strip()
    if _HAS_CRONITER and croniter is not None:
        try:
            return croniter.is_valid(expr)
        except Exception:
            pass
    parts = expr.split()
    return len(parts) == 5


def compute_next_run(cron_expr: str, base_time: Optional[datetime] = None) -> datetime:
    """Calculate the next execution timestamp in naive UTC."""
    base = base_time or _utcnow()
    if base.tzinfo is not None:
        base = base.astimezone(timezone.utc).replace(tzinfo=None)
    
    expr = cron_expr.strip()
    if _HAS_CRONITER and croniter is not None:
        try:
            iter_cron = croniter(expr, base)
            next_timestamp = iter_cron.get_next(datetime)
            return next_timestamp.replace(tzinfo=None)
        except Exception as e:
            logger.debug(f"croniter calculation failed, using fallback: {e}")

    # Pure Python Cron calculation fallback
    parts = expr.split()
    if len(parts) == 5:
        m, h, dom, mon, dow = parts
        # Interval minute step: */N * * * *
        if m.startswith("*/"):
            try:
                step = int(m[2:])
                next_m = ((base.minute // step) + 1) * step
                if next_m >= 60:
                    return (base + timedelta(hours=next_m // 60)).replace(minute=next_m % 60, second=0, microsecond=0)
                return base.replace(minute=next_m, second=0, microsecond=0)
            except Exception:
                pass
        # Fixed hour and minute: 0 2 * * *
        try:
            target_m = int(m) if m != "*" else 0
            target_h = int(h) if h != "*" else base.hour
            cand = base.replace(hour=target_h, minute=target_m, second=0, microsecond=0)
            if cand <= base:
                cand += timedelta(days=1)
            return cand
        except Exception:
            pass

    return base + timedelta(hours=1)


def get_human_cron_description(cron_expr: str) -> str:
    """Generate friendly label for common cron patterns."""
    expr = cron_expr.strip()
    presets = {
        "* * * * *": "Every minute",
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
    """Service for managing simulation schedules and executing due jobs."""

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
        created_by: str = "Operator"
    ) -> SimulationScheduleDB:
        next_run = compute_next_run(cron_expression)
        schedule = SimulationScheduleDB(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            cron_expression=cron_expression.strip(),
            target=target.strip(),
            modules=modules or [],
            options=options or {},
            scenario_id=scenario_id,
            status="ACTIVE",
            next_run_at=next_run,
            created_by=created_by,
            created_at=_utcnow(),
            updated_at=_utcnow()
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
        updates: Dict[str, Any]
    ) -> Optional[SimulationScheduleDB]:
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None

        cron_changed = "cron_expression" in updates and updates["cron_expression"] != schedule.cron_expression
        for k, v in updates.items():
            if v is not None and hasattr(schedule, k):
                setattr(schedule, k, v)

        if cron_changed and schedule.status == "ACTIVE":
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
    async def trigger_schedule_now(
        session: AsyncSession,
        schedule_id: str,
        orchestrator=None
    ) -> Optional[SimulationDB]:
        """Manually trigger immediate execution of a schedule."""
        schedule = await SchedulerService.get_schedule_by_id(session, schedule_id)
        if not schedule:
            return None

        # Create a new SimulationDB run
        sim_id = str(uuid.uuid4())
        sim_name = f"[Scheduled] {schedule.name} - {_utcnow().strftime('%Y-%m-%d %H:%M')}"
        simulation = SimulationDB(
            id=sim_id,
            name=sim_name,
            target=schedule.target,
            status=SimulationStatus.QUEUED,
            created_by=f"Scheduler:{schedule.created_by}",
            metadata_json={
                "schedule_id": schedule.id,
                "triggered_by": "manual_or_cron",
                "cron_expression": schedule.cron_expression
            },
            modules=schedule.modules,
            created_at=_utcnow(),
            updated_at=_utcnow()
        )
        session.add(simulation)

        # Update schedule stats
        schedule.last_run_at = _utcnow()
        schedule.last_status = "TRIGGERED"
        schedule.last_simulation_id = sim_id
        schedule.next_run_at = compute_next_run(schedule.cron_expression)
        schedule.updated_at = _utcnow()

        await session.commit()
        await session.refresh(simulation)
        await session.refresh(schedule)

        logger.info(f"Triggered scheduled simulation {sim_id} for schedule '{schedule.name}'")

        # If orchestrator provided or Celery available, launch simulation
        if orchestrator:
            try:
                asyncio.create_task(orchestrator.run_simulation(
                    simulation_id=sim_id,
                    name=sim_name,
                    target=schedule.target,
                    modules=schedule.modules,
                    options=schedule.options or {}
                ))
            except Exception as e:
                logger.error(f"Error launching orchestrator for scheduled sim {sim_id}: {e}")

        return simulation


async def scheduler_background_worker(app_state, poll_interval_seconds: int = 15):
    """
    Background worker loop that evaluates active schedules and triggers them when due.
    """
    from bas_engine.database.connection import AsyncSessionLocal

    logger.info("Scheduler background evaluation worker started.")
    while True:
        try:
            async with AsyncSessionLocal() as session:
                now = _utcnow()
                query = select(SimulationScheduleDB).where(
                    SimulationScheduleDB.status == "ACTIVE",
                    SimulationScheduleDB.next_run_at <= now
                )
                result = await session.execute(query)
                due_schedules = list(result.scalars().all())

                for schedule in due_schedules:
                    logger.info(f"Schedule '{schedule.name}' ({schedule.id}) is due! Triggering...")
                    orchestrator = getattr(app_state, "orchestrator", None)
                    await SchedulerService.trigger_schedule_now(session, schedule.id, orchestrator=orchestrator)

        except asyncio.CancelledError:
            logger.info("Scheduler worker loop cancelled.")
            break
        except Exception as e:
            logger.error(f"Scheduler worker error: {e}")

        await asyncio.sleep(poll_interval_seconds)
