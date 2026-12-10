"""
Topological Scenario DAG Execution Engine.
Supports parallel step execution, conditional branching, context piping, and live telemetry.
"""
import logging
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from bas_engine.attack_modules.registry import MODULE_REGISTRY
from bas_engine.core.event_bus import EventBus
from bas_engine.core.scoping import ScopingValidator

logger = logging.getLogger("secureforge.dag_engine")

_MODULE_ALIASES = {
    "cloud_iam_esc": "aws_iam_escalation",
    "phishing_campaign": "phishing_sim",
}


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
        Validate graph structure and return topological ordering of node IDs.
        Raises DAGCycleError if a cycle or unknown edge endpoint is detected.
        """
        node_ids = {n["id"] for n in nodes if "id" in n}
        if len(node_ids) != len(nodes):
            raise DAGCycleError("All scenario nodes must have unique non-empty 'id' fields.")

        in_degree = {nid: 0 for nid in node_ids}
        adj = defaultdict(list)

        for edge in edges:
            u = edge.get("source")
            v = edge.get("target")
            if u not in node_ids or v not in node_ids:
                raise DAGCycleError(f"Edge references unknown node endpoint: {u!r} -> {v!r}")
            if u == v:
                raise DAGCycleError(f"Self-loop detected on node {u!r}.")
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

    @staticmethod
    def validate_scenario_targets(nodes: List[Dict[str, Any]], fallback_target: Optional[str]) -> None:
        """Validate effective target scope per module node (respecting explicit per-node overrides)."""
        validator = ScopingValidator()
        fallback = (fallback_target or "").strip()
        module_nodes = [n for n in nodes if n.get("type", "moduleNode") == "moduleNode"]

        if not module_nodes:
            if fallback:
                in_scope, reason = validator.validate_target_for_modules(fallback, [])
                if not in_scope:
                    raise ValueError(f"Scenario target '{fallback}' is out of authorized scope: {reason}")
            return

        for node in module_nodes:
            data = node.get("data") or {}
            raw_mod = data.get("module_id") or data.get("id") or ""
            module_id = _MODULE_ALIASES.get(raw_mod, raw_mod)
            node_target = str(data.get("target") or "").strip()
            effective_target = node_target or fallback
            mods = [module_id] if module_id else []
            in_scope, reason = validator.validate_target_for_modules(effective_target, mods)
            if not in_scope:
                label = module_id or node.get("id") or "moduleNode"
                raise ValueError(
                    f"Scenario target '{effective_target}' for node '{label}' is out of authorized scope: {reason}"
                )

    async def execute_scenario(
        self,
        scenario_id: str,
        graph_data: Dict[str, Any],
        target: str,
        override_params: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Execute an attack scenario DAG step-by-step with conditional branching and telemetry.
        """
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        self.validate_scenario_targets(nodes, target)

        if not nodes:
            return {
                "status": "completed",
                "scenario_id": scenario_id,
                "target": target,
                "nodes_executed": 0,
                "node_states": {},
                "results": {},
            }

        self.validate_dag(nodes, edges)

        node_map = {n["id"]: n for n in nodes}
        incoming_edges: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        outgoing_edges: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for e in edges:
            outgoing_edges[e["source"]].append(e)
            incoming_edges[e["target"]].append(e)

        execution_id = str(uuid.uuid4())
        context: Dict[str, Any] = {
            "execution_id": execution_id,
            "target": target,
            "params": override_params or {},
            "findings_count": 0,
            "waf_detected": False,
            "node_outputs": {},
        }

        node_states: Dict[str, str] = {n["id"]: "PENDING" for n in nodes}
        node_results: Dict[str, Any] = {}

        await self._emit_event(
            "scenario_started",
            {
                "scenario_id": scenario_id,
                "execution_id": execution_id,
                "target": target,
                "total_nodes": len(nodes),
            },
        )

        done_nodes: Set[str] = set()
        skipped_nodes: Set[str] = set()
        skipped_edges: Set[Tuple[str, str, Optional[str]]] = set()

        ready_queue = deque([n["id"] for n in nodes if len(incoming_edges[n["id"]]) == 0])

        while ready_queue:
            curr_id = ready_queue.popleft()
            if node_states[curr_id] != "PENDING":
                continue

            node = node_map[curr_id]
            node_type = node.get("type", "moduleNode")
            node_data = node.get("data") or {}

            in_edges = incoming_edges[curr_id]
            all_incoming_skipped = bool(in_edges) and all(
                (e["source"] in skipped_nodes) or ((e["source"], curr_id, e.get("id")) in skipped_edges)
                for e in in_edges
            )

            if all_incoming_skipped:
                node_states[curr_id] = "SKIPPED"
                skipped_nodes.add(curr_id)
                done_nodes.add(curr_id)
                await self._emit_node_event(
                    execution_id, curr_id, "SKIPPED", {"reason": "Upstream condition skipped"}
                )
            else:
                node_states[curr_id] = "RUNNING"
                await self._emit_node_event(execution_id, curr_id, "RUNNING", {"data": node_data})

                try:
                    res = await self._run_single_node(node_type, node_data, context, target)
                    if res.get("status") == "failed":
                        node_states[curr_id] = "FAILED"
                        node_results[curr_id] = res
                        done_nodes.add(curr_id)
                        await self._emit_node_event(execution_id, curr_id, "FAILED", res)
                    else:
                        node_states[curr_id] = "COMPLETED"
                        done_nodes.add(curr_id)
                        node_results[curr_id] = res
                        context["node_outputs"][curr_id] = res

                        if node_type == "conditionNode":
                            branch_val = bool(res.get("condition_met", True))
                            for out_edge in outgoing_edges[curr_id]:
                                handle = (out_edge.get("sourceHandle") or "").lower()
                                label = (out_edge.get("label") or "").lower()
                                is_true_edge = handle == "true" or label.startswith("true")
                                is_false_edge = handle == "false" or label.startswith("false")
                                if (is_true_edge and not branch_val) or (is_false_edge and branch_val):
                                    skipped_edges.add((curr_id, out_edge["target"], out_edge.get("id")))

                        await self._emit_node_event(execution_id, curr_id, "COMPLETED", res)
                except Exception as exc:
                    logger.error(f"Error executing scenario node {curr_id}: {exc}")
                    node_states[curr_id] = "FAILED"
                    done_nodes.add(curr_id)
                    node_results[curr_id] = {"error": str(exc)}
                    await self._emit_node_event(execution_id, curr_id, "FAILED", {"error": str(exc)})

            for out_edge in outgoing_edges[curr_id]:
                nxt_id = out_edge["target"]
                if nxt_id in node_states and node_states[nxt_id] == "PENDING":
                    all_parents_done = all(e["source"] in done_nodes for e in incoming_edges[nxt_id])
                    if all_parents_done and nxt_id not in ready_queue:
                        ready_queue.append(nxt_id)

        has_failures = any(state == "FAILED" for state in node_states.values())
        final_status = "completed_with_errors" if has_failures else "completed"

        await self._emit_event(
            "scenario_completed",
            {
                "scenario_id": scenario_id,
                "execution_id": execution_id,
                "status": final_status,
                "node_states": node_states,
                "total_executed": sum(1 for s in node_states.values() if s == "COMPLETED"),
            },
        )

        return {
            "status": final_status,
            "execution_id": execution_id,
            "scenario_id": scenario_id,
            "target": target,
            "node_states": node_states,
            "results": node_results,
            "timestamp": _utcnow().isoformat(),
        }

    async def _run_single_node(
        self,
        node_type: str,
        data: Dict[str, Any],
        context: Dict[str, Any],
        target: str,
    ) -> Dict[str, Any]:
        """Run a single DAG node according to its type."""
        if node_type == "triggerNode":
            return {"status": "triggered", "timestamp": _utcnow().isoformat()}

        if node_type == "conditionNode":
            eval_type = data.get("condition_type", "findings_greater_than")
            threshold = int(data.get("threshold", 0))
            current_findings = context.get("findings_count", 0)

            if eval_type == "findings_greater_than":
                condition_met = current_findings > threshold
            elif eval_type == "findings_equal_to":
                condition_met = current_findings == threshold
            elif eval_type == "waf_detected":
                condition_met = bool(context.get("waf_detected", False))
            else:
                condition_met = True

            return {
                "condition_type": eval_type,
                "condition_met": condition_met,
                "current_val": current_findings,
            }

        if node_type == "actionNode":
            action = data.get("action", "log_alert")
            logger.info(f"Executing DAG Action: {action}")
            await self._emit_event(
                "scenario_action",
                {"action": action, "target": target, "findings_count": context.get("findings_count", 0)},
            )
            return {"action": action, "status": "executed"}

        raw_module_id = data.get("module_id") or data.get("id") or "recon_exposure"
        module_id = _MODULE_ALIASES.get(raw_module_id, raw_module_id)
        mod_cls = MODULE_REGISTRY.get(module_id)

        if mod_cls:
            run_target = (data.get("target") or "").strip() or target
            in_scope, reason = ScopingValidator().validate_target_for_modules(run_target, [module_id])
            if not in_scope:
                return {"module": module_id, "status": "failed", "error": f"Out of scope: {reason}"}

            opts = dict(context.get("params") or {})
            if isinstance(data.get("options"), dict):
                opts.update(data["options"])

            mod_inst = mod_cls(
                target=run_target,
                options=opts,
                sim_id=context.get("execution_id"),
                event_bus=self.event_bus,
            )
            mod_result = await mod_inst.run()
            findings = getattr(mod_result, "findings", []) or []
            context["findings_count"] = context.get("findings_count", 0) + len(findings)

            if module_id == "waf_detection":
                for f in findings:
                    raw = getattr(f, "raw_data", None) or {}
                    if raw.get("waf_detected"):
                        context["waf_detected"] = True

            return {
                "module": module_id,
                "status": mod_result.status,
                "error": mod_result.error,
                "findings_count": len(findings),
                "details": [
                    {
                        "title": f.title,
                        "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    }
                    for f in findings[:5]
                ],
            }

        return {
            "module": module_id,
            "status": "completed",
            "findings_count": 0,
            "simulated": True,
        }

    async def _emit_event(self, event_type: str, payload: Dict[str, Any]):
        if self.event_bus:
            try:
                await self.event_bus.publish(event_type, payload)
            except Exception as e:
                logger.debug(f"EventBus emit error: {e}")

    async def _emit_node_event(
        self,
        execution_id: str,
        node_id: str,
        status: str,
        result_data: Dict[str, Any],
    ):
        await self._emit_event(
            "scenario_node_update",
            {
                "execution_id": execution_id,
                "node_id": node_id,
                "status": status,
                "data": result_data,
                "timestamp": _utcnow().isoformat(),
            },
        )
