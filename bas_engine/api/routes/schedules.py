"""
Schedules API endpoints for Continuous Security Validation (CSV).
Supports CRUD, cron preview, pause/resume, immediate execution, and per-schedule run history.
"""
from datetime import datetime, timezone
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.core.scheduler_service import (
    SchedulerService,
    compute_next_runs,
    get_human_cron_description,
    is_valid_cron,
)
from bas_engine.core.scoping import ScopingValidator
from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import AttackScenarioDB, SimulationScheduleDB
from bas_engine.models.schedule import (
    CronPreviewResponse,
    ScheduleCreate,
    ScheduleResponse,
    ScheduleRunSummary,
    ScheduleStatus,
    ScheduleUpdate,
)

router = APIRouter()
logger = logging.getLogger("secureforge.api.schedules")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _to_response(db_item: SimulationScheduleDB) -> ScheduleResponse:
    return ScheduleResponse(
        id=db_item.id,
        name=db_item.name,
        description=db_item.description,
        cron_expression=db_item.cron_expression,
        human_cron=get_human_cron_description(db_item.cron_expression),
        target=db_item.target,
        modules=db_item.modules or [],
        options=db_item.options or {},
        scenario_id=db_item.scenario_id,
        status=ScheduleStatus(db_item.status),
        last_run_at=_as_utc(db_item.last_run_at),
        next_run_at=_as_utc(db_item.next_run_at),
        last_status=db_item.last_status,
        last_simulation_id=db_item.last_simulation_id,
        created_by=db_item.created_by,
        created_at=_as_utc(db_item.created_at),
        updated_at=_as_utc(db_item.updated_at),
    )


async def _resolve_scenario_modules(db: AsyncSession, scenario_id: Optional[str]) -> Optional[List[str]]:
    if not scenario_id:
        return None
    scen_res = await db.execute(select(AttackScenarioDB).where(AttackScenarioDB.id == scenario_id))
    scenario = scen_res.scalar_one_or_none()
    if not scenario:
        raise HTTPException(status_code=404, detail="Referenced scenario not found")
    nodes = (scenario.graph_data or {}).get("nodes", [])
    return [
        (n.get("data") or {}).get("module_id") or (n.get("data") or {}).get("id")
        for n in nodes
        if n.get("type", "moduleNode") == "moduleNode"
    ]


@router.get("/cron/preview", response_model=CronPreviewResponse)
async def preview_cron_expression(
    expression: str = Query(..., description="5-field cron expression or preset"),
    count: int = Query(5, ge=1, le=10),
):
    """Validate a cron expression and preview its upcoming UTC execution timestamps."""
    clean = (expression or "").strip()
    if not is_valid_cron(clean):
        return CronPreviewResponse(
            valid=False,
            cron_expression=clean,
            human_cron="Invalid cron expression",
            next_runs=[],
            error="Expected 5 standard cron fields (minute hour day month day-of-week) or preset (@hourly/@daily/@weekly/@monthly).",
        )
    runs = [_as_utc(r) for r in compute_next_runs(clean, count=count)]
    return CronPreviewResponse(
        valid=True,
        cron_expression=clean,
        human_cron=get_human_cron_description(clean),
        next_runs=[r for r in runs if r is not None],
    )


@router.get("", response_model=List[ScheduleResponse])
async def list_schedules(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by ACTIVE or PAUSED"),
    db: AsyncSession = Depends(get_db),
):
    """List all configured continuous simulation schedules."""
    items = await SchedulerService.get_schedules(db, status=status_filter)
    return [_to_response(item) for item in items]


@router.post("", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED)
async def create_schedule(
    request: Request,
    payload: ScheduleCreate,
    db: AsyncSession = Depends(get_db),
):
    """Create a new automated simulation schedule."""
    scenario_modules = await _resolve_scenario_modules(db, payload.scenario_id)
    effective_modules = payload.modules or scenario_modules or []

    in_scope, reason = ScopingValidator(allow_loopback=bool(payload.scenario_id)).validate_target_for_modules(
        payload.target, effective_modules
    )
    if not in_scope:
        raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    creator = getattr(request.state, "role", "Operator")
    try:
        schedule = await SchedulerService.create_schedule(
            session=db,
            name=payload.name,
            cron_expression=payload.cron_expression,
            target=payload.target,
            modules=payload.modules,
            description=payload.description,
            options=payload.options,
            scenario_id=payload.scenario_id,
            created_by=creator,
        )
        return _to_response(schedule)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create schedule: {e}")
        raise HTTPException(status_code=500, detail="Failed to create schedule")


@router.get("/{schedule_id}", response_model=ScheduleResponse)
async def get_schedule(schedule_id: str, db: AsyncSession = Depends(get_db)):
    """Fetch details of a specific simulation schedule."""
    schedule = await SchedulerService.get_schedule_by_id(db, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return _to_response(schedule)


@router.get("/{schedule_id}/runs", response_model=List[ScheduleRunSummary])
async def get_schedule_runs(
    schedule_id: str,
    limit: int = Query(20, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
):
    """Fetch execution history of simulations triggered by this schedule."""
    schedule = await SchedulerService.get_schedule_by_id(db, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    runs = await SchedulerService.get_schedule_runs(db, schedule_id, limit=limit)
    return [
        ScheduleRunSummary(
            id=r.id,
            name=r.name or "Scheduled Run",
            target=r.target or schedule.target,
            status=r.status or "unknown",
            modules=r.modules or [],
            soc_score=r.soc_score,
            created_at=_as_utc(r.created_at),
            finished_at=_as_utc(r.finished_at),
        )
        for r in runs
    ]


@router.put("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: str,
    payload: ScheduleUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update settings or timing for a schedule."""
    existing = await SchedulerService.get_schedule_by_id(db, schedule_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Schedule not found")

    updates = payload.model_dump(exclude_unset=True)
    next_scenario_id = updates.get("scenario_id", existing.scenario_id)
    next_modules = updates.get("modules", existing.modules or [])
    if not next_modules and not next_scenario_id:
        raise HTTPException(status_code=400, detail="Provide at least one attack module or a scenario_id.")

    scenario_modules = await _resolve_scenario_modules(db, next_scenario_id) if next_scenario_id else None
    effective_modules = next_modules or scenario_modules or []

    check_target = updates.get("target") or existing.target
    if updates.get("target") or updates.get("modules") is not None or "scenario_id" in updates:
        in_scope, reason = ScopingValidator(allow_loopback=bool(next_scenario_id)).validate_target_for_modules(
            check_target, effective_modules
        )
        if not in_scope:
            raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    if "status" in updates and updates["status"]:
        updates["status"] = updates["status"].value if hasattr(updates["status"], "value") else updates["status"]

    try:
        schedule = await SchedulerService.update_schedule(db, schedule_id, updates)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return _to_response(schedule)


@router.delete("/{schedule_id}", status_code=status.HTTP_200_OK)
async def delete_schedule(schedule_id: str, db: AsyncSession = Depends(get_db)):
    """Delete a simulation schedule permanently."""
    deleted = await SchedulerService.delete_schedule(db, schedule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return {"status": "success", "message": f"Schedule {schedule_id} deleted."}


@router.post("/{schedule_id}/pause", response_model=ScheduleResponse)
async def pause_schedule(schedule_id: str, db: AsyncSession = Depends(get_db)):
    """Pause an active schedule."""
    schedule = await SchedulerService.pause_schedule(db, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return _to_response(schedule)


@router.post("/{schedule_id}/resume", response_model=ScheduleResponse)
async def resume_schedule(schedule_id: str, db: AsyncSession = Depends(get_db)):
    """Resume a paused schedule and compute next run."""
    schedule = await SchedulerService.resume_schedule(db, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return _to_response(schedule)


@router.post("/{schedule_id}/trigger", status_code=status.HTTP_200_OK)
async def trigger_schedule_now(
    schedule_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Trigger an immediate ad-hoc simulation run for this schedule."""
    orchestrator = getattr(request.app.state, "orchestrator", None)
    try:
        simulation = await SchedulerService.trigger_schedule_now(db, schedule_id, orchestrator=orchestrator)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not simulation:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return {
        "status": "triggered",
        "schedule_id": schedule_id,
        "simulation_id": simulation.id,
        "name": simulation.name,
    }
