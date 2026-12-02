import asyncio
import logging
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any
import uuid

from sqlalchemy import select, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import SimulationScheduleDB, SimulationDB
from bas_engine.models.simulation import SimulationRequest, SimulationStatus

logger = logging.getLogger("secureforge.scheduler")


def compute_next_run(cron_expr: str, base_time: Optional[datetime] = None) -> datetime:
    """
    Computes the next execution timestamp based on cron expression or preset string.
    Supports:
      - @hourly (every hour on the hour)
      - @daily (every day at midnight UTC)
      - @weekly (every Sunday at midnight UTC)
      - Standard 5-field cron: 'minute hour day-of-month month day-of-week'
        e.g. '0 2 * * *' (2 AM daily)
             '*/15 * * * *' (every 15 mins)
             '0 */6 * * *' (every 6 hours)
    """
    now = base_time or datetime.now(timezone.utc).replace(tzinfo=None)
    cron_clean = cron_expr.strip().lower()

    if cron_clean == "@hourly":
        next_dt = (now + timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
        return next_dt
    if cron_clean == "@daily":
        next_dt = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return next_dt
    if cron_clean == "@weekly":
        days_ahead = 7 - (now.weekday() + 1) % 7
        if days_ahead == 0:
            days_ahead = 7
        next_dt = (now + timedelta(days=days_ahead)).replace(hour=0, minute=0, second=0, microsecond=0)
        return next_dt

    parts = cron_clean.split()
    if len(parts) != 5:
        # Fallback: run every 24 hours
        return now + timedelta(days=1)

    min_part, hr_part, dom_part, mon_part, dow_part = parts

    # Parse simple step interval for minutes: */N
    if min_part.startswith("*/"):
        try:
            step = int(min_part[2:])
            current_min = now.minute
            next_min = ((current_min // step) + 1) * step
            if next_min >= 60:
                hours_add = next_min // 60
                rem_min = next_min % 60
                return (now + timedelta(hours=hours_add)).replace(minute=rem_min, second=0, microsecond=0)
            return now.replace(minute=next_min, second=0, microsecond=0)
        except ValueError:
            pass

    # Parse fixed hour & minute: e.g. "0 2 * * *"
    try:
        target_min = int(min_part) if min_part != "*" else 0
        target_hr = int(hr_part) if hr_part != "*" else now.hour

        candidate = now.replace(hour=target_hr, minute=target_min, second=0, microsecond=0)
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate
    except Exception:
        # Safe default: 1 hour later
        return now + timedelta(hours=1)


class SchedulerService:
    def __init__(self, orchestrator=None):
        self.orchestrator = orchestrator
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def list_schedules(self, db: AsyncSession) -> List[SimulationScheduleDB]:
        stmt = select(SimulationScheduleDB).order_by(SimulationScheduleDB.created_at.desc())
        result = await db.execute(stmt)
        return list(result.scalars().all())

    async def get_schedule(self, db: AsyncSession, schedule_id: str) -> Optional[SimulationScheduleDB]:
        stmt = select(SimulationScheduleDB).where(SimulationScheduleDB.id == schedule_id)
        result = await db.execute(stmt)
        return result.scalars().first()

    async def create_schedule(
        self,
        db: AsyncSession,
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
            cron_expression=cron_expression,
            target=target,
            modules=modules,
            options=options or {},
            scenario_id=scenario_id,
            status="ACTIVE",
            next_run_at=next_run,
            created_by=created_by
        )
        db.add(schedule)
        await db.commit()
        await db.refresh(schedule)
        logger.info(f"Created schedule '{name}' (ID: {schedule.id}), next run: {next_run}")
        return schedule

    async def update_schedule(
        self,
        db: AsyncSession,
        schedule_id: str,
        update_data: Dict[str, Any]
    ) -> Optional[SimulationScheduleDB]:
        schedule = await self.get_schedule(db, schedule_id)
        if not schedule:
            return None

        if "cron_expression" in update_data and update_data["cron_expression"]:
            schedule.cron_expression = update_data["cron_expression"]
            schedule.next_run_at = compute_next_run(schedule.cron_expression)

        for field in ["name", "description", "target", "modules", "options", "scenario_id", "status"]:
            if field in update_data and update_data[field] is not None:
                setattr(schedule, field, update_data[field])

        schedule.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
        await db.commit()
        await db.refresh(schedule)
        return schedule

    async def delete_schedule(self, db: AsyncSession, schedule_id: str) -> bool:
        stmt = delete(SimulationScheduleDB).where(SimulationScheduleDB.id == schedule_id)
        res = await db.execute(stmt)
        await db.commit()
        return res.rowcount > 0

    async def toggle_status(self, db: AsyncSession, schedule_id: str, active: bool) -> Optional[SimulationScheduleDB]:
        new_status = "ACTIVE" if active else "PAUSED"
        schedule = await self.get_schedule(db, schedule_id)
        if not schedule:
            return None

        schedule.status = new_status
        if active:
            schedule.next_run_at = compute_next_run(schedule.cron_expression)
        else:
            schedule.next_run_at = None

        await db.commit()
        await db.refresh(schedule)
        logger.info(f"Schedule {schedule_id} status set to {new_status}")
        return schedule

    async def trigger_now(self, db: AsyncSession, schedule_id: str) -> Optional[str]:
        schedule = await self.get_schedule(db, schedule_id)
        if not schedule:
            return None

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        sim_name = f"[Scheduled] {schedule.name} - {now.strftime('%Y-%m-%d %H:%M')}"

        req = SimulationRequest(
            name=sim_name,
            target=schedule.target,
            modules=schedule.modules or ["recon_exposure"],
            detailed_enumeration=schedule.options.get("detailed_enumeration", False),
            stop_on_failure=schedule.options.get("stop_on_failure", False),
            rate_limit=schedule.options.get("rate_limit", 10),
            timeout=schedule.options.get("timeout", 60)
        )

        sim_id = None
        if self.orchestrator:
            try:
                sim_res = await self.orchestrator.launch(req, role=schedule.created_by or "Operator")
                sim_id = sim_res.id
                schedule.last_status = "RUNNING"
            except Exception as e:
                logger.error(f"Failed to launch scheduled simulation: {e}")
                schedule.last_status = "FAILED"
        else:
            sim_id = str(uuid.uuid4())
            schedule.last_status = "TRIGGERED"

        schedule.last_run_at = now
        schedule.last_simulation_id = sim_id
        schedule.next_run_at = compute_next_run(schedule.cron_expression, base_time=now)
        await db.commit()
        return sim_id

    async def check_due_schedules(self):
        """Finds and executes active schedules that have passed their next_run_at."""
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        async with AsyncSessionLocal() as db:
            stmt = select(SimulationScheduleDB).where(
                SimulationScheduleDB.status == "ACTIVE",
                SimulationScheduleDB.next_run_at <= now
            )
            result = await db.execute(stmt)
            due_schedules = result.scalars().all()

            for sched in due_schedules:
                logger.info(f"Executing due schedule '{sched.name}' (ID: {sched.id})")
                try:
                    await self.trigger_now(db, sched.id)
                except Exception as e:
                    logger.error(f"Error executing due schedule {sched.id}: {e}")

    async def start_loop(self):
        self._running = True
        logger.info("Simulation scheduler background worker started")
        while self._running:
            try:
                await self.check_due_schedules()
            except Exception as e:
                logger.error(f"Scheduler check cycle error: {e}")
            await asyncio.sleep(30)  # poll every 30 seconds

    def stop_loop(self):
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
