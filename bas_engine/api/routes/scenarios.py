"""
Scenarios API endpoints for Visual DAG Attack Chain Builder.
"""
import logging
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from bas_engine.core.dag_engine import DAGCycleError, ScenarioDAGEngine
from bas_engine.core.scoping import ScopingValidator
from bas_engine.database.connection import AsyncSessionLocal
from bas_engine.database.models import AttackScenarioDB
from bas_engine.models.scenario import (
    ScenarioCreate,
    ScenarioExecuteRequest,
    ScenarioResponse,
    ScenarioUpdate,
)

router = APIRouter()
logger = logging.getLogger("secureforge.api.scenarios")


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session


def _to_response(db_item: AttackScenarioDB) -> ScenarioResponse:
    return ScenarioResponse(
        id=db_item.id,
        name=db_item.name,
        description=db_item.description,
        target=db_item.target,
        graph_data=db_item.graph_data or {},
        status=db_item.status,
        version=db_item.version,
        created_by=db_item.created_by,
        created_at=db_item.created_at,
        updated_at=db_item.updated_at,
    )


@router.get("", response_model=List[ScenarioResponse])
async def list_scenarios(db: AsyncSession = Depends(get_db)):
    """List all saved visual attack scenarios."""
    stmt = select(AttackScenarioDB).order_by(AttackScenarioDB.updated_at.desc())
    res = await db.execute(stmt)
    return [_to_response(item) for item in res.scalars().all()]


@router.post("", response_model=ScenarioResponse, status_code=status.HTTP_201_CREATED)
async def create_scenario(
    request: Request,
    payload: ScenarioCreate,
    db: AsyncSession = Depends(get_db),
):
    """Save a new attack scenario graph."""
    module_ids = [
        (n.get("data") or {}).get("module_id") or (n.get("data") or {}).get("id") or ""
        for n in payload.graph_data.nodes
        if n.get("type", "moduleNode") == "moduleNode"
    ]
    if payload.target:
        in_scope, reason = ScopingValidator().validate_target_for_modules(payload.target, module_ids)
        if not in_scope:
            raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    creator = getattr(request.state, "role", "Operator")
    dag_engine = ScenarioDAGEngine()
    try:
        dag_engine.validate_dag(payload.graph_data.nodes, payload.graph_data.edges)
    except DAGCycleError as e:
        raise HTTPException(status_code=400, detail=f"Invalid graph structure: {str(e)}")

    scenario = AttackScenarioDB(
        name=payload.name,
        description=payload.description,
        target=payload.target,
        graph_data=payload.graph_data.model_dump(),
        status=payload.status or "PUBLISHED",
        created_by=creator,
    )
    db.add(scenario)
    await db.commit()
    await db.refresh(scenario)
    return _to_response(scenario)


@router.get("/{scenario_id}", response_model=ScenarioResponse)
async def get_scenario(scenario_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve full scenario data including graph nodes and edges."""
    stmt = select(AttackScenarioDB).where(AttackScenarioDB.id == scenario_id)
    res = await db.execute(stmt)
    item = res.scalar_one_or_none()
    if not item:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return _to_response(item)


@router.put("/{scenario_id}", response_model=ScenarioResponse)
async def update_scenario(
    scenario_id: str,
    payload: ScenarioUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update scenario metadata or graph configuration."""
    stmt = select(AttackScenarioDB).where(AttackScenarioDB.id == scenario_id)
    res = await db.execute(stmt)
    item = res.scalar_one_or_none()
    if not item:
        raise HTTPException(status_code=404, detail="Scenario not found")

    if payload.target is not None and payload.target.strip():
        nodes_to_check = (
            payload.graph_data.nodes
            if payload.graph_data is not None
            else (item.graph_data or {}).get("nodes", [])
        )
        module_ids = [
            (n.get("data") or {}).get("module_id") or (n.get("data") or {}).get("id") or ""
            for n in nodes_to_check
            if n.get("type", "moduleNode") == "moduleNode"
        ]
        in_scope, reason = ScopingValidator().validate_target_for_modules(payload.target, module_ids)
        if not in_scope:
            raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    if payload.graph_data is not None:
        dag_engine = ScenarioDAGEngine()
        try:
            dag_engine.validate_dag(payload.graph_data.nodes, payload.graph_data.edges)
        except DAGCycleError as e:
            raise HTTPException(status_code=400, detail=f"Invalid graph structure: {str(e)}")
        item.graph_data = payload.graph_data.model_dump()

    if payload.name is not None:
        item.name = payload.name
    if payload.description is not None:
        item.description = payload.description
    if payload.target is not None:
        item.target = payload.target
    if payload.status is not None:
        item.status = payload.status

    await db.commit()
    await db.refresh(item)
    return _to_response(item)


@router.delete("/{scenario_id}", status_code=status.HTTP_200_OK)
async def delete_scenario(scenario_id: str, db: AsyncSession = Depends(get_db)):
    """Delete an attack scenario."""
    stmt = delete(AttackScenarioDB).where(AttackScenarioDB.id == scenario_id)
    res = await db.execute(stmt)
    await db.commit()
    if res.rowcount == 0:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return {"status": "success", "message": "Scenario deleted"}


@router.post("/{scenario_id}/execute")
async def execute_scenario(
    scenario_id: str,
    payload: ScenarioExecuteRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Execute scenario DAG workflow."""
    stmt = select(AttackScenarioDB).where(AttackScenarioDB.id == scenario_id)
    res = await db.execute(stmt)
    item = res.scalar_one_or_none()
    if not item:
        raise HTTPException(status_code=404, detail="Scenario not found")

    target = (payload.target or item.target or "127.0.0.1").strip()
    module_ids = [
        (n.get("data") or {}).get("module_id") or (n.get("data") or {}).get("id") or ""
        for n in (item.graph_data or {}).get("nodes", [])
        if n.get("type", "moduleNode") == "moduleNode"
    ]
    in_scope, reason = ScopingValidator().validate_target_for_modules(target, module_ids)
    if not in_scope:
        raise HTTPException(status_code=400, detail=f"Target is out of authorized scope: {reason}")

    event_bus = getattr(request.app.state, "event_bus", None)
    orchestrator = getattr(request.app.state, "orchestrator", None)

    dag_engine = ScenarioDAGEngine(event_bus=event_bus, orchestrator=orchestrator)
    try:
        run_result = await dag_engine.execute_scenario(
            scenario_id=item.id,
            graph_data=item.graph_data or {},
            target=target,
            override_params=payload.override_params,
        )
        return {
            "status": "success",
            "message": f"Scenario '{item.name}' executed",
            "execution": run_result,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Scenario execution failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))
