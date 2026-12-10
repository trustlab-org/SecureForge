"""
Unit tests for Phase 3: Visual Scenario DAG Execution Engine.
Tests cycle detection, dangling edge checks, topological sorting, condition branching, and module execution.
"""
import json

import pytest

from bas_engine.api.middleware import api_key_auth
from bas_engine.core.dag_engine import DAGCycleError, ScenarioDAGEngine
from bas_engine.database.connection import Base, engine
from bas_engine.main import app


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


@pytest.mark.asyncio
async def test_dag_respects_in_scope_node_overrides_when_default_differs(monkeypatch):
    monkeypatch.setenv("LAB_TARGETS", "192.168.10.57")
    dag = ScenarioDAGEngine()

    graph_data = {
        "nodes": [
            {"id": "t1", "type": "triggerNode", "data": {}},
            {"id": "m1", "type": "moduleNode", "data": {"module_id": "aws_iam_escalation", "target": "aws-prod"}},
            {"id": "a1", "type": "actionNode", "data": {"action": "log_alert", "target": "192.168.10.57"}},
        ],
        "edges": [
            {"id": "e1", "source": "t1", "target": "m1"},
            {"id": "e2", "source": "m1", "target": "a1"},
        ],
    }

    # Unapproved fallback target 192.168.56.102 is ignored because every moduleNode specifies its own valid target
    result = await dag.execute_scenario(
        scenario_id="test-override-ok",
        graph_data=graph_data,
        target="192.168.56.102",
    )
    assert result["status"] == "completed"
    assert result["node_states"]["m1"] == "COMPLETED"


@pytest.mark.asyncio
async def test_dag_blocks_out_of_scope_per_node_override():
    dag = ScenarioDAGEngine()
    graph_data = {
        "nodes": [
            {"id": "m1", "type": "moduleNode", "data": {"module_id": "recon_exposure", "target": "169.254.169.254"}},
        ],
        "edges": [],
    }
    with pytest.raises(ValueError, match="out of authorized scope"):
        await dag.execute_scenario(scenario_id="test-node-ssrf", graph_data=graph_data, target="127.0.0.1")


@pytest.mark.asyncio
async def test_scenario_api_create_and_execute_with_node_overrides(monkeypatch):
    monkeypatch.setenv("LAB_TARGETS", "192.168.10.57")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    headers = [
        (b"x-api-key", api_key_auth._API_KEY.encode("latin-1")),
        (b"content-type", b"application/json"),
    ]

    async def call_asgi(method: str, path: str, body: dict):
        raw_body = json.dumps(body).encode("utf-8")
        sent = False
        status_code = 500
        chunks = []

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            nonlocal status_code
            if msg["type"] == "http.response.start":
                status_code = msg["status"]
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await app(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method,
                "scheme": "http",
                "path": path,
                "raw_path": path.encode("latin-1"),
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("testserver", 80),
            },
            receive,
            send,
        )
        return status_code, json.loads(b"".join(chunks).decode("utf-8"))

    create_code, created = await call_asgi(
        "POST",
        "/api/v1/scenarios",
        {
            "name": "Node Override DAG",
            "target": "192.168.56.102",
            "status": "PUBLISHED",
            "graph_data": {
                "nodes": [
                    {"id": "n1", "type": "moduleNode", "data": {"module_id": "phishing_sim", "target": "corp-lab"}},
                ],
                "edges": [],
            },
        },
    )
    assert create_code == 201
    assert created["status"] == "PUBLISHED"

    exec_code, executed = await call_asgi(
        "POST",
        f"/api/v1/scenarios/{created['id']}/execute",
        {"target": "192.168.56.102"},
    )
    assert exec_code == 200
    assert executed["execution"]["status"] == "completed"
