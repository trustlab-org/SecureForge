"""
Topological Scenario DAG Execution Engine.
Supports parallel step execution, conditional branching, context piping, and live telemetry.
"""
import asyncio
import logging
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional, Set

from bas_engine.core.event_bus import EventBus
from bas_engine.attack_modules.registry import MODULE_REGISTRY

logger = logging.getLogger("secureforge.dag_engine")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class DAGCycleError(ValueError):
    pass


class ScenarioDAGEngine:
    def __init__(self, event_bus: Optional[EventBus] = None, orchestrator=None):
        self.event_bus = event_bus
        self.orchestrator = orchestrator

    def validate_dag(self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> List[str]:
        """
        Validates graph structure and returns topological ordering of node IDs.
        Raises DAGCycleError if cycle is present.
        """
        node_ids = {n["id"] for n in nodes}
        in_degree = {nid: 0 for nid in node_ids}
        adj = defaultdict(list)

        for edge in edges:
            u = edge.get("source")
            v = edge.get("target")
            if u in node_ids and v in node_ids:
                adj[u].append(v)
                in_degree[v] += 1

        queue = deque([nid for nid, deg in in_degree.items() if deg == 0])
        order = []

        while queue:
            curr = queue.popleft()
            order.append(curr)
            for neighbor in adj[curr]:
                in_degree[neighbor] -= 1
                if in_degree[neighbor] == 0:
                    queue.append(neighbor)

        if len(order) != len(node_ids):
            raise DAGCycleError("Cyclic dependency detected in attack scenario graph.")

        return order

    async def execute_scenario(
        self,
        scenario_id: str,
        graph_data: Dict[str, Any],
        target: str,
        override_params: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Executes an attack scenario DAG step-by-step.
        """
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        if not nodes:
            return {"status": "completed", "nodes_executed": 0, "results": {}}

        # Validate & get execution order
        self.validate_dag(nodes, edges)

        node_map = {n["id"]: n for n in nodes}
        incoming_edges = defaultdict(list)
        outgoing_edges = defaultdict(list)
        for e in edges:
            outgoing_edges[e["source"]].append(e)
            incoming_edges[e["target"]].append(e)

        execution_id = str(uuid.uuid4())
        context: Dict[str, Any] = {
            "target": target,
            "params": override_params or {},
            "findings_count": 0,
            "node_outputs": {}
        }

        node_states: Dict[str, str] = {n["id"]: "PENDING" for n in nodes}
        node_results: Dict[str, Any] = {}

        await self._emit_event("scenario_started", {
            "scenario_id": scenario_id,
            "execution_id": execution_id,
            "target": target,
            "total_nodes": len(nodes)
        })

        # Track completed / skipped nodes
        completed_nodes: Set[str] = set()
        skipped_nodes: Set[str] = set()

        # Find initial ready nodes (in-degree 0)
        ready_queue = deque([
            n["id"] for n in nodes if len(incoming_edges[n["id"]]) == 0
        ])

        while ready_queue:
            curr_id = ready_queue.popleft()
            node = node_map[curr_id]
            node_type = node.get("type", "moduleNode")
            node_data = node.get("data", {})

            # Check if any required upstream parent was skipped or failed
            upstream_skipped = any(
                e["source"] in skipped_nodes for e in incoming_edges[curr_id]
            )

            if upstream_skipped:
                node_states[curr_id] = "SKIPPED"
                skipped_nodes.add(curr_id)
                await self._emit_node_event(execution_id, curr_id, "SKIPPED", {"reason": "Upstream condition skipped"})
            else:
                # Execute Node
                node_states[curr_id] = "RUNNING"
                await self._emit_node_event(execution_id, curr_id, "RUNNING", {"data": node_data})

                try:
                    res = await self._run_single_node(node_type, node_data, context, target)
                    node_states[curr_id] = "COMPLETED"
                    completed_nodes.add(curr_id)
                    node_results[curr_id] = res
                    context["node_outputs"][curr_id] = res

                    # If condition node, determine which branch edges to activate
                    if node_type == "conditionNode":
                        branch_val = bool(res.get("condition_met", True))
                        # mark edges not matching branch as skipped
                        for out_edge in outgoing_edges[curr_id]:
                            handle = out_edge.get("sourceHandle", "")
                            if (handle == "true" and not branch_val) or (handle == "false" and branch_val):
                                skipped_nodes.add(out_edge["target"])

                    await self._emit_node_event(execution_id, curr_id, "COMPLETED", res)
                except Exception as e:
                    logger.error(f"Error executing scenario node {curr_id}: {e}")
                    node_states[curr_id] = "FAILED"
                    node_results[curr_id] = {"error": str(e)}
                    await self._emit_node_event(execution_id, curr_id, "FAILED", {"error": str(e)})

            # Check downstream neighbors
            for out_edge in outgoing_edges[curr_id]:
                nxt_id = out_edge["target"]
                if nxt_id in node_states and node_states[nxt_id] == "PENDING":
                    # Check if all incoming parents have finished (completed or skipped)
                    all_parents_done = all(
                        (e["source"] in completed_nodes or e["source"] in skipped_nodes)
                        for e in incoming_edges[nxt_id]
                    )
                    if all_parents_done and nxt_id not in ready_queue:
                        ready_queue.append(nxt_id)

        await self._emit_event("scenario_completed", {
            "scenario_id": scenario_id,
            "execution_id": execution_id,
            "node_states": node_states,
            "total_executed": len(completed_nodes)
        })

        return {
            "execution_id": execution_id,
            "scenario_id": scenario_id,
            "target": target,
            "node_states": node_states,
            "results": node_results,
            "timestamp": _utcnow().isoformat()
        }

    async def _run_single_node(
        self,
        node_type: str,
        data: Dict[str, Any],
        context: Dict[str, Any],
        target: str
    ) -> Dict[str, Any]:
        """Runs the specific node logic based on its type."""
        # 1. Trigger Node
        if node_type == "triggerNode":
            return {"status": "triggered", "timestamp": _utcnow().isoformat()}

        # 2. Condition Node
        if node_type == "conditionNode":
            eval_type = data.get("condition_type", "findings_greater_than")
            threshold = int(data.get("threshold", 0))
            current_findings = context.get("findings_count", 0)

            condition_met = False
            if eval_type == "findings_greater_than":
                condition_met = current_findings > threshold
            elif eval_type == "findings_equal_to":
                condition_met = current_findings == threshold
            elif eval_type == "waf_detected":
                condition_met = context.get("waf_detected", False)
            else:
                condition_met = True

            return {
                "condition_type": eval_type,
                "condition_met": condition_met,
                "current_val": current_findings
            }

        # 3. Action Node
        if node_type == "actionNode":
            action = data.get("action", "log_alert")
            logger.info(f"Executing DAG Action: {action}")
            return {"action": action, "status": "executed"}

        # 4. Attack Module Node (e.g. recon_exposure, owasp_web, cloud_iam)
        module_id = data.get("module_id") or data.get("id") or "recon_exposure"
        mod_cls = MODULE_REGISTRY.get(module_id)

        if mod_cls:
            try:
                mod_inst = mod_cls()
                run_target = data.get("target") or target
                # execute attack module
                mod_result = await mod_inst.execute(run_target)
                findings = getattr(mod_result, "findings", [])
                context["findings_count"] = context.get("findings_count", 0) + len(findings)

                return {
                    "module": module_id,
                    "status": "success",
                    "findings_count": len(findings),
                    "details": [
                        {"title": f.title, "severity": f.severity} for f in findings[:5]
                    ]
                }
            except Exception as e:
                logger.error(f"Module {module_id} execution failure: {e}")
                return {"module": module_id, "status": "failed", "error": str(e)}

        # Simulation stub / custom module
        await asyncio.sleep(0.5)
        return {
            "module": module_id,
            "status": "success",
            "findings_count": 1,
            "simulated": True
        }

    async def _emit_event(self, event_type: str, payload: Dict[str, Any]):
        if self.event_bus:
            try:
                await self.event_bus.publish(event_type, payload)
            except Exception as e:
                logger.debug(f"EventBus emit error: {e}")

    async def _emit_node_event(self, execution_id: str, node_id: str, status: str, result_data: Dict[str, Any]):
        await self._emit_event("scenario_node_update", {
            "execution_id": execution_id,
            "node_id": node_id,
            "status": status,
            "data": result_data,
            "timestamp": _utcnow().isoformat()
        })
