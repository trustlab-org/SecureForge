"""
Pydantic v2 schemas for Dynamic Simulation Schedules.
"""
from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
try:
    from croniter import croniter
    _HAS_CRONITER = True
except ImportError:
    croniter = None
    _HAS_CRONITER = False


class ScheduleStatus(str, Enum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    DISABLED = "DISABLED"


class ScheduleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120, description="Schedule name")
    description: Optional[str] = Field(None, max_length=500, description="Optional description")
    cron_expression: str = Field(..., description="5-field cron string (e.g. '0 2 * * 1' or '*/30 * * * *')")
    target: str = Field(..., min_length=1, description="Target host, IP, or cloud resource")
    modules: List[str] = Field(default_factory=list, description="List of attack module names")
    options: Dict[str, Any] = Field(default_factory=dict, description="Simulation options")
    scenario_id: Optional[str] = Field(None, description="Optional link to a visual DAG scenario")

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, v: str) -> str:
        clean = v.strip()
        if _HAS_CRONITER and croniter is not None:
            if not croniter.is_valid(clean):
                raise ValueError(f"Invalid cron expression: '{clean}'. Expected 5 standard fields (minute hour day month day-of-week).")
        else:
            if len(clean.split()) != 5 and not clean.startswith("@"):
                raise ValueError(f"Invalid cron expression: '{clean}'. Expected 5 fields.")
        return clean

    @field_validator("modules")
    @classmethod
    def validate_modules_list(cls, v: List[str]) -> List[str]:
        if not v:
            # If scenario_id is provided, modules can be empty, otherwise at least one required
            return v
        from bas_engine.attack_modules.registry import MODULE_REGISTRY
        for mod in v:
            if mod not in MODULE_REGISTRY:
                raise ValueError(f"Invalid attack module: '{mod}'")
        return v


class ScheduleUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=120)
    description: Optional[str] = None
    cron_expression: Optional[str] = None
    target: Optional[str] = None
    modules: Optional[List[str]] = None
    options: Optional[Dict[str, Any]] = None
    scenario_id: Optional[str] = None
    status: Optional[ScheduleStatus] = None

    @field_validator("cron_expression")
    @classmethod
    def validate_cron(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        clean = v.strip()
        if _HAS_CRONITER and croniter is not None:
            if not croniter.is_valid(clean):
                raise ValueError(f"Invalid cron expression: '{clean}'.")
        else:
            if len(clean.split()) != 5 and not clean.startswith("@"):
                raise ValueError(f"Invalid cron expression: '{clean}'.")
        return clean


class ScheduleResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    cron_expression: str
    human_cron: str
    target: str
    modules: List[str] = []
    options: Dict[str, Any] = {}
    scenario_id: Optional[str] = None
    status: ScheduleStatus
    last_run_at: Optional[datetime] = None
    next_run_at: Optional[datetime] = None
    last_status: Optional[str] = None
    last_simulation_id: Optional[str] = None
    created_by: str
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    class Config:
        use_enum_values = True
        from_attributes = True
