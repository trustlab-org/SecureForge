"""
Unit tests for Phase 3: Visual Scenario DAG Execution Engine.
Tests cycle detection, dangling edge checks, topological sorting, condition branching, and module execution.
"""
import pytest

from bas_engine.core.dag_engine import DAGCycleError, ScenarioDAGEngine


@pytest.mark.asyncio
async def test_dag_cycle_detection():
    engine = ScenarioDAGEngine()

    cyclic_nodes = [
        {"id": "node-A", "type": "moduleNode"},
        {"id": "node-B", "type": "moduleNode"},
        {"id": "node-C", "type": "moduleNode"},
    ]
    cyclic_edges = [
        {"source": "node-A", "target": "node-B"},
        {"source": "node-B", "target": "node-C"},
        {"source": "node-C", "target": "node-A"},
    ]

    with pytest.raises(DAGCycleError):
        engine.validate_dag(cyclic_nodes, cyclic_edges)


@pytest.mark.asyncio
async def test_dag_rejects_dangling_edges():
    engine = ScenarioDAGEngine()
    nodes = [{"id": "n1", "type": "triggerNode"}]
    edges = [{"source": "n1", "target": "missing-node"}]

    with pytest.raises(DAGCycleError):
        engine.validate_dag(nodes, edges)


@pytest.mark.asyncio
async def test_dag_topological_sort():
    engine = ScenarioDAGEngine()

    nodes = [
        {"id": "t1", "type": "triggerNode"},
        {"id": "m1", "type": "moduleNode"},
        {"id": "m2", "type": "moduleNode"},
    ]
    edges = [
        {"source": "t1", "target": "m1"},
        {"source": "m1", "target": "m2"},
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
            {"id": "a1", "type": "actionNode", "data": {"action": "log_alert"}},
        ],
        "edges": [
            {"source": "t1", "target": "c1"},
            {"source": "c1", "target": "a1", "sourceHandle": "false"},
        ],
    }

    result = await engine.execute_scenario(
        scenario_id="test-scenario-01",
        graph_data=graph_data,
        target="127.0.0.1",
    )

    assert result["status"] == "completed"
    assert result["node_states"]["t1"] == "COMPLETED"
    assert result["node_states"]["c1"] == "COMPLETED"
    assert result["node_states"]["a1"] == "COMPLETED"


@pytest.mark.asyncio
async def test_dag_executes_real_module_and_conditional_branching():
    engine = ScenarioDAGEngine()

    graph_data = {
        "nodes": [
            {"id": "t1", "type": "triggerNode", "data": {}},
            {"id": "m1", "type": "moduleNode", "data": {"module_id": "aws_iam_escalation", "target": "127.0.0.1"}},
            {"id": "c1", "type": "conditionNode", "data": {"condition_type": "findings_greater_than", "threshold": 0}},
            {"id": "a_true", "type": "actionNode", "data": {"action": "log_alert"}},
            {"id": "a_false", "type": "actionNode", "data": {"action": "noop"}},
        ],
        "edges": [
            {"id": "e1", "source": "t1", "target": "m1"},
            {"id": "e2", "source": "m1", "target": "c1"},
            {"id": "e3", "source": "c1", "target": "a_true", "sourceHandle": "true"},
            {"id": "e4", "source": "c1", "target": "a_false", "sourceHandle": "false"},
        ],
    }

    result = await engine.execute_scenario(
        scenario_id="test-scenario-02",
        graph_data=graph_data,
        target="127.0.0.1",
    )

    assert result["status"] == "completed"
    assert result["node_states"]["m1"] == "COMPLETED"
    assert result["results"]["m1"]["findings_count"] > 0
    assert result["node_states"]["a_true"] == "COMPLETED"
    assert result["node_states"]["a_false"] == "SKIPPED"


@pytest.mark.asyncio
async def test_dag_blocks_out_of_scope_target():
    engine = ScenarioDAGEngine()
    with pytest.raises(ValueError, match="out of authorized scope"):
        await engine.execute_scenario(
            scenario_id="test-ssrf",
            graph_data={"nodes": [{"id": "t1", "type": "triggerNode", "data": {}}], "edges": []},
            target="169.254.169.254",
        )
