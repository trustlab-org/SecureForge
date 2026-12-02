"""
Pydantic schemas for Visual Attack Scenario (DAG) Builder.
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ScenarioNode(BaseModel):
    id: str
    type: str  # moduleNode, conditionNode, triggerNode, actionNode
    data: Dict[str, Any] = Field(default_factory=dict)
    position: Optional[Dict[str, float]] = None


class ScenarioEdge(BaseModel):
    id: Optional[str] = None
    source: str
    target: str
    sourceHandle: Optional[str] = None
    targetHandle: Optional[str] = None
    label: Optional[str] = None


class ScenarioGraphData(BaseModel):
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    viewport: Optional[Dict[str, Any]] = None


class ScenarioCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: Optional[str] = None
    target: Optional[str] = None
    graph_data: ScenarioGraphData
    status: Optional[str] = "DRAFT"


class ScenarioUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    target: Optional[str] = None
    graph_data: Optional[ScenarioGraphData] = None
    status: Optional[str] = None


class ScenarioResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: Optional[str] = None
    target: Optional[str] = None
    graph_data: Dict[str, Any] = {}
    status: str
    version: str
    created_by: str
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class ScenarioExecuteRequest(BaseModel):
    target: Optional[str] = None
    override_params: Optional[Dict[str, Any]] = None
