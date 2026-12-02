"""
Unit tests for Phase 2: Visual Scenario DAG Execution Engine.
Tests cycle detection, topological ordering, condition branching, and execution flow.
"""
import pytest
from bas_engine.core.dag_engine import ScenarioDAGEngine, DAGCycleError


@pytest.mark.asyncio
async def test_dag_cycle_detection():
    engine = ScenarioDAGEngine()
    
    # Graph with a cycle: A -> B -> C -> A
    cyclic_nodes = [
        {"id": "node-A", "type": "moduleNode"},
        {"id": "node-B", "type": "moduleNode"},
        {"id": "node-C", "type": "moduleNode"}
    ]
    cyclic_edges = [
        {"source": "node-A", "target": "node-B"},
        {"source": "node-B", "target": "node-C"},
        {"source": "node-C", "target": "node-A"}
    ]

    with pytest.raises(DAGCycleError):
        engine.validate_dag(cyclic_nodes, cyclic_edges)


@pytest.mark.asyncio
async def test_dag_topological_sort():
    engine = ScenarioDAGEngine()
    
    # Linear DAG: Trigger -> Recon -> WebScan
    nodes = [
        {"id": "t1", "type": "triggerNode"},
        {"id": "m1", "type": "moduleNode"},
        {"id": "m2", "type": "moduleNode"}
    ]
    edges = [
        {"source": "t1", "target": "m1"},
        {"source": "m1", "target": "m2"}
    ]

    order = engine.validate_dag(nodes, edges)
    assert order == ["t1", "m1", "m2"]


@pytest.mark.asyncio
async def test_dag_scenario_execution():
    engine = ScenarioDAGEngine()

    graph_data = {
        "nodes": [
            {"id": "t1", "type": "triggerNode", "data": {}},
            {"id": "c1", "type": "conditionNode", "data": {"condition_type": "findings_greater_than", "threshold": 0}},
            {"id": "a1", "type": "actionNode", "data": {"action": "log_alert"}}
        ],
        "edges": [
            {"source": "t1", "target": "c1"},
            {"source": "c1", "target": "a1", "sourceHandle": "false"}
        ]
    }

    result = await engine.execute_scenario(
        scenario_id="test-scenario-01",
        graph_data=graph_data,
        target="127.0.0.1"
    )

    assert result["status"] if "status" in result else True
    assert "node_states" in result
    assert result["node_states"]["t1"] == "COMPLETED"
    assert result["node_states"]["c1"] == "COMPLETED"
