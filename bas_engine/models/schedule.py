"""
Pydantic v2 schemas for Dynamic Simulation Schedules.
"""
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from bas_engine.core.scheduler_service import is_valid_cron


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
        if not is_valid_cron(clean):
            raise ValueError(
                f"Invalid cron expression: '{clean}'. Expected 5 standard fields (minute hour day month day-of-week) or preset."
            )
        return clean

    @field_validator("modules")
    @classmethod
    def validate_modules_list(cls, v: List[str]) -> List[str]:
        if not v:
            return v
        from bas_engine.attack_modules.registry import MODULE_REGISTRY

        for mod in v:
            if mod not in MODULE_REGISTRY:
                raise ValueError(f"Invalid attack module: '{mod}'")
        return v

    @model_validator(mode="after")
    def validate_modules_or_scenario(self) -> "ScheduleCreate":
        if not self.modules and not self.scenario_id:
            raise ValueError("Provide at least one attack module or a scenario_id.")
        return self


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
        if not is_valid_cron(clean):
            raise ValueError(f"Invalid cron expression: '{clean}'.")
        return clean

    @field_validator("modules")
    @classmethod
    def validate_modules_list(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if not v:
            return v
        from bas_engine.attack_modules.registry import MODULE_REGISTRY

        for mod in v:
            if mod not in MODULE_REGISTRY:
                raise ValueError(f"Invalid attack module: '{mod}'")
        return v


class ScheduleResponse(BaseModel):
    model_config = ConfigDict(use_enum_values=True, from_attributes=True)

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


class CronPreviewResponse(BaseModel):
    valid: bool
    cron_expression: str
    human_cron: str
    next_runs: List[datetime] = []
    error: Optional[str] = None


class ScheduleRunSummary(BaseModel):
    id: str
    name: str
    target: str
    status: str
    modules: List[str] = []
    soc_score: Optional[float] = None
    created_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
