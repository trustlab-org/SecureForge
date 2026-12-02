"""
Schedules API endpoints for Continuous Security Validation (CSV).
"""
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.core.scheduler_service import SchedulerService, get_human_cron_description
from bas_engine.core.scoping import ScopingValidator
from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import AttackScenarioDB, SimulationScheduleDB
from bas_engine.models.schedule import ScheduleCreate, ScheduleResponse, ScheduleStatus, ScheduleUpdate

router = APIRouter()
logger = logging.getLogger("secureforge.api.schedules")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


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
        last_run_at=db_item.last_run_at,
        next_run_at=db_item.next_run_at,
        last_status=db_item.last_status,
        last_simulation_id=db_item.last_simulation_id,
        created_by=db_item.created_by,
        created_at=db_item.created_at,
        updated_at=db_item.updated_at,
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
    in_scope, reason = ScopingValidator().is_target_in_scope(payload.target)
    if not in_scope:
        raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    if payload.scenario_id:
        scen_res = await db.execute(
            select(AttackScenarioDB).where(AttackScenarioDB.id == payload.scenario_id)
        )
        if not scen_res.scalar_one_or_none():
            raise HTTPException(status_code=404, detail="Referenced scenario not found")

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


@router.put("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: str,
    payload: ScheduleUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update settings or timing for a schedule."""
    updates = payload.model_dump(exclude_unset=True)
    if updates.get("target"):
        in_scope, reason = ScopingValidator().is_target_in_scope(updates["target"])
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
