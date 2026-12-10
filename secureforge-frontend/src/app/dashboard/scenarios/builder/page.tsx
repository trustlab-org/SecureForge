"use client";

import { useState, useRef, useEffect, Suspense } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  Workflow,
  ArrowLeft,
  Play,
  Save,
  Plus,
  Trash2,
  Settings,
  Layers,
  ChevronRight,
  GitBranch,
  Target,
  Shield,
  Activity,
  Zap,
  CheckCircle2,
  Clock,
  Sparkles,
  X
} from "lucide-react";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface CanvasNode {
  id: string;
  type: "triggerNode" | "moduleNode" | "conditionNode" | "actionNode";
  title: string;
  subtitle: string;
  x: number;
  y: number;
  data: Record<string, any>;
  status?: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED" | "SKIPPED";
}

interface CanvasEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
}

const PALETTE_ITEMS = [
  {
    type: "triggerNode" as const,
    title: "Manual / Scheduled Trigger",
    subtitle: "Execution Entrypoint",
    color: "from-blue-500/20 to-indigo-500/20 text-blue-400 border-blue-500/30",
    icon: Zap,
    defaultData: { trigger_type: "manual" }
  },
  {
    type: "moduleNode" as const,
    title: "Recon & Surface Exposure",
    subtitle: "OSINT & DNS Enum",
    color: "from-violet-500/20 to-purple-500/20 text-violet-400 border-violet-500/30",
    icon: Target,
    defaultData: { module_id: "recon_exposure", target: "" }
  },
  {
    type: "moduleNode" as const,
    title: "OWASP Web Scan",
    subtitle: "SQLi, XSS, SSRF",
    color: "from-rose-500/20 to-pink-500/20 text-rose-400 border-rose-500/30",
    icon: Shield,
    defaultData: { module_id: "owasp_web", target: "" }
  },
  {
    type: "moduleNode" as const,
    title: "AWS Cloud IAM Escalation",
    subtitle: "Cloud Misconfig & PrivEsc",
    color: "from-amber-500/20 to-orange-500/20 text-amber-400 border-amber-500/30",
    icon: Layers,
    defaultData: { module_id: "aws_iam_escalation", target: "aws-production" }
  },
  {
    type: "moduleNode" as const,
    title: "AWS Misconfig Audit",
    subtitle: "SGs, CloudTrail, KMS, MFA",
    color: "from-cyan-500/20 to-blue-500/20 text-cyan-400 border-cyan-500/30",
    icon: Shield,
    defaultData: { module_id: "aws_misconfig_audit", target: "aws-production" }
  },
  {
    type: "moduleNode" as const,
    title: "Phishing Simulation",
    subtitle: "Email Spoofing & Lure Readiness",
    color: "from-emerald-500/20 to-teal-500/20 text-emerald-400 border-emerald-500/30",
    icon: Activity,
    defaultData: { module_id: "phishing_sim", target: "corporate_users" }
  },
  {
    type: "conditionNode" as const,
    title: "Vulnerability Branch",
    subtitle: "If findings > 0",
    color: "from-amber-500/20 to-yellow-500/20 text-yellow-400 border-yellow-500/30",
    icon: GitBranch,
    defaultData: { condition_type: "findings_greater_than", threshold: 0 }
  },
  {
    type: "actionNode" as const,
    title: "SIEM & SOC Alert",
    subtitle: "Emit Notification",
    color: "from-emerald-500/20 to-green-500/20 text-emerald-400 border-emerald-500/30",
    icon: CheckCircle2,
    defaultData: { action: "log_alert" }
  }
];

function ScenarioBuilderContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const existingId = searchParams.get("id");

  const [name, setName] = useState("APT29 Multi-Stage Emulation");
  const [description, setDescription] = useState("Automated kill chain chaining recon to web scan and cloud privesc");
  const [target, setTarget] = useState("192.168.56.102");
  const [nodes, setNodes] = useState<CanvasNode[]>([
    {
      id: "node-1",
      type: "triggerNode",
      title: "Attack Trigger",
      subtitle: "Scheduled / Manual",
      x: 80,
      y: 180,
      data: { trigger_type: "manual" },
      status: "COMPLETED"
    },
    {
      id: "node-2",
      type: "moduleNode",
      title: "Recon & Surface Exposure",
      subtitle: "Target Discovery",
      x: 360,
      y: 180,
      data: { module_id: "recon_exposure", target: "" },
      status: "PENDING"
    },
    {
      id: "node-3",
      type: "conditionNode",
      title: "Vulnerability Branch",
      subtitle: "If findings > 0",
      x: 660,
      y: 180,
      data: { condition_type: "findings_greater_than", threshold: 0 },
      status: "PENDING"
    },
    {
      id: "node-4",
      type: "moduleNode",
      title: "OWASP Web Scan",
      subtitle: "Deep Web Exploitation",
      x: 960,
      y: 100,
      data: { module_id: "owasp_web", target: "" },
      status: "PENDING"
    },
    {
      id: "node-5",
      type: "actionNode",
      title: "SIEM Alert & SOC Telemetry",
      subtitle: "Notify Blue Team",
      x: 960,
      y: 280,
      data: { action: "log_alert" },
      status: "PENDING"
    }
  ]);

  const [edges, setEdges] = useState<CanvasEdge[]>([
    { id: "e1-2", source: "node-1", target: "node-2" },
    { id: "e2-3", source: "node-2", target: "node-3" },
    { id: "e3-4", source: "node-3", target: "node-4", label: "True (Findings > 0)" },
    { id: "e3-5", source: "node-3", target: "node-5", label: "False (Clean)" }
  ]);

  const [selectedNode, setSelectedNode] = useState<CanvasNode | null>(null);
  const [connectingSource, setConnectingSource] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [draggedNode, setDraggedNode] = useState<string | null>(null);
  const dragOffset = useRef<{ x: number; y: number }>({ x: 0, y: 0 });

  useEffect(() => {
    if (!existingId) return;
    let cancelled = false;

    async function fetchScenario(id: string) {
      try {
        const res = await api.getScenario(id);
        if (cancelled) return;
        const data = res.data || res;
        if (data.name) setName(data.name);
        if (data.description) setDescription(data.description);
        if (data.target) setTarget(data.target);
        if (data.graph_data?.nodes?.length) {
          setNodes(data.graph_data.nodes);
          setEdges(data.graph_data.edges || []);
        }
      } catch (err) {
        console.error("Failed to load scenario:", err);
      }
    }

    fetchScenario(existingId);
    return () => {
      cancelled = true;
    };
  }, [existingId]);

  function handleAddNode(palette: typeof PALETTE_ITEMS[0]) {
    const newId = `node-${Date.now()}`;
    const newNode: CanvasNode = {
      id: newId,
      type: palette.type,
      title: palette.title,
      subtitle: palette.subtitle,
      x: 200 + Math.random() * 200,
      y: 120 + Math.random() * 200,
      data: { ...palette.defaultData },
      status: "PENDING"
    };
    setNodes([...nodes, newNode]);
    setSelectedNode(newNode);
  }

  function handleMouseDown(e: React.MouseEvent, id: string) {
    const node = nodes.find(n => n.id === id);
    if (!node) return;
    setDraggedNode(id);
    dragOffset.current = {
      x: e.clientX - node.x,
      y: e.clientY - node.y
    };
  }

  function handleMouseMove(e: React.MouseEvent) {
    if (!draggedNode) return;
    setNodes(nodes.map(n => {
      if (n.id === draggedNode) {
        return {
          ...n,
          x: Math.max(20, e.clientX - dragOffset.current.x),
          y: Math.max(20, e.clientY - dragOffset.current.y)
        };
      }
      return n;
    }));
  }

  function handleMouseUp() {
    setDraggedNode(null);
  }

  function handleScenarioTargetChange(nextTarget: string) {
    const prevTarget = target;
    setTarget(nextTarget);
    setNodes(prev =>
      prev.map(n => {
        const nodeTarget = (n.data?.target || "").trim();
        if (nodeTarget && nodeTarget === prevTarget.trim()) {
          return { ...n, data: { ...n.data, target: nextTarget } };
        }
        return n;
      })
    );
    if (selectedNode && (selectedNode.data?.target || "").trim() === prevTarget.trim()) {
      setSelectedNode(prev =>
        prev ? { ...prev, data: { ...prev.data, target: nextTarget } } : null
      );
    }
  }

  function handleApplyTargetToAllNodes() {
    setNodes(prev => prev.map(n => ({ ...n, data: { ...n.data, target: "" } })));
    if (selectedNode) {
      setSelectedNode(prev => (prev ? { ...prev, data: { ...prev.data, target: "" } } : null));
    }
    toast.info(`All nodes now inherit scenario target (${target})`);
  }

  function handleConnectClick(nodeId: string) {
    if (!connectingSource) {
      setConnectingSource(nodeId);
    } else if (connectingSource !== nodeId) {
      // Connect source to target (avoid duplicates)
      const exists = edges.some(
        e => e.source === connectingSource && e.target === nodeId
      );
      if (!exists) {
        const newEdge: CanvasEdge = {
          id: `e-${connectingSource}-${nodeId}`,
          source: connectingSource,
          target: nodeId
        };
        setEdges([...edges, newEdge]);
      }
      setConnectingSource(null);
    } else {
      setConnectingSource(null);
    }
  }

  function handleDeleteNode(id: string) {
    setNodes(nodes.filter(n => n.id !== id));
    setEdges(edges.filter(e => e.source !== id && e.target !== id));
    if (selectedNode?.id === id) setSelectedNode(null);
  }

  async function handleSave() {
    try {
      setIsSaving(true);
      const graphData = { nodes, edges };
      if (existingId) {
        await api.updateScenario(existingId, {
          name,
          description,
          target,
          graph_data: graphData,
          status: "PUBLISHED"
        });
      } else {
        await api.createScenario({
          name,
          description,
          target,
          graph_data: graphData,
          status: "PUBLISHED"
        });
      }
      toast.success("Attack scenario saved successfully!");
      router.push("/dashboard/scenarios");
    } catch (err: any) {
      toast.error(`Save failed: ${err.message || err}`);
    } finally {
      setIsSaving(false);
    }
  }

  async function handleExecute() {
    try {
      setIsRunning(true);
      setNodes(prev => prev.map(n => ({ ...n, status: "RUNNING" })));

      const graphData = { nodes, edges };
      let scenarioId = existingId;
      if (scenarioId) {
        await api.updateScenario(scenarioId, {
          name,
          description,
          target,
          graph_data: graphData,
          status: "PUBLISHED",
        });
      } else {
        const created = await api.createScenario({
          name,
          description,
          target,
          graph_data: graphData,
          status: "PUBLISHED",
        });
        scenarioId = created.id;
      }

      const res = await api.executeScenario(scenarioId!, { target });
      const nodeStates: Record<string, CanvasNode["status"]> =
        res?.execution?.node_states || {};
      setNodes(prev =>
        prev.map(n => ({
          ...n,
          status: nodeStates[n.id] || "COMPLETED",
        }))
      );
      toast.success(
        `DAG Scenario "${name}" executed (${res?.execution?.status || "completed"}).`
      );
      if (!existingId && scenarioId) {
        router.replace(`/dashboard/scenarios/builder?id=${scenarioId}`);
      }
    } catch (err: any) {
      setNodes(prev => prev.map(n => ({ ...n, status: "FAILED" })));
      toast.error(`Run failed: ${err.message || err}`);
    } finally {
      setIsRunning(false);
    }
  }

  return (
    <div
      className="h-[calc(100vh-5rem)] flex flex-col -m-6 overflow-hidden select-none"
      onMouseMove={handleMouseMove}
      onMouseUp={handleMouseUp}
    >
      {/* Top Action Bar */}
      <div className="min-h-14 py-2 px-4 sm:px-6 border-b border-white/[0.08] bg-black/80 backdrop-blur-xl flex flex-wrap items-center justify-between gap-3 z-20">
        <div className="flex items-center gap-3 min-w-0 flex-1">
          <Link
            href="/dashboard/scenarios"
            className="p-2 rounded-xl border border-white/[0.08] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors flex-shrink-0"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div className="min-w-0 flex-1">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              aria-label="Scenario Name"
              className="w-56 sm:w-72 max-w-full bg-transparent font-bold text-sm text-white focus:outline-none focus:border-b border-indigo-500 pb-0.5"
            />
            <div className="text-[11px] text-white/50 flex flex-wrap items-center gap-2 mt-0.5">
              <span>DAG Target:</span>
              <input
                type="text"
                value={target}
                onChange={(e) => handleScenarioTargetChange(e.target.value)}
                aria-label="Scenario Target Host or IP"
                placeholder="e.g. 192.168.10.57"
                className="w-44 px-2 py-0.5 rounded-md border border-indigo-500/30 bg-indigo-500/10 font-mono text-[11px] text-indigo-300 focus:outline-none focus:border-indigo-400"
              />
              <button
                type="button"
                onClick={handleApplyTargetToAllNodes}
                title="Clear node-level overrides so all nodes inherit this target"
                className="px-2 py-0.5 rounded-md border border-white/[0.1] bg-white/[0.03] hover:bg-white/[0.08] text-[10px] text-white/70 hover:text-white transition-colors"
              >
                Sync Nodes
              </button>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 sm:gap-3 flex-shrink-0">
          {connectingSource && (
            <div className="flex items-center gap-2 px-3 py-1 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-xs">
              <span className="animate-pulse">Click target node to connect</span>
              <button onClick={() => setConnectingSource(null)}>
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <button
            onClick={handleExecute}
            disabled={isRunning}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-xl bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-400 border border-emerald-500/30 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <Play className={`w-3.5 h-3.5 ${isRunning ? "animate-spin" : ""}`} />
            {isRunning ? "Running Chain..." : "Simulate Run"}
          </button>

          <button
            onClick={handleSave}
            disabled={isSaving}
            className="flex items-center gap-2 px-4 py-1.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-semibold text-white shadow-lg shadow-indigo-500/20 transition-all whitespace-nowrap"
          >
            <Save className="w-3.5 h-3.5" />
            {isSaving ? "Saving..." : "Save Scenario"}
          </button>
        </div>
      </div>

      {/* Main Workspace: Left Palette + Canvas + Right Inspector */}
      <div className="flex-1 flex overflow-hidden relative">
        {/* Left Node Palette */}
        <div className="w-64 border-r border-white/[0.08] bg-black/60 backdrop-blur-2xl p-4 flex flex-col gap-3 z-10 overflow-y-auto">
          <div className="text-[11px] font-bold text-white/40 uppercase tracking-wider mb-1">
            Module Palette (Click to Add)
          </div>
          {PALETTE_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.title}
                onClick={() => handleAddNode(item)}
                className="w-full text-left p-3 rounded-xl border border-white/[0.06] bg-white/[0.02] hover:bg-white/[0.05] hover:border-white/[0.15] transition-all group flex items-start gap-3"
              >
                <div className={`p-2 rounded-lg border bg-gradient-to-br ${item.color} flex-shrink-0`}>
                  <Icon className="w-4 h-4" />
                </div>
                <div>
                  <h4 className="font-semibold text-xs text-white/90 group-hover:text-white">
                    {item.title}
                  </h4>
                  <p className="text-[10px] text-white/40 mt-0.5">{item.subtitle}</p>
                </div>
              </button>
            );
          })}
        </div>

        {/* Center Interactive Canvas */}
        <div className="flex-1 relative bg-[#060608] bg-[radial-gradient(#ffffff0d_1px,transparent_1px)] [background-size:24px_24px] overflow-hidden">
          {/* SVG Connecting Edges */}
          <svg className="absolute inset-0 w-full h-full pointer-events-none z-0">
            {edges.map((edge) => {
              const src = nodes.find(n => n.id === edge.source);
              const tgt = nodes.find(n => n.id === edge.target);
              if (!src || !tgt) return null;
              const x1 = src.x + 220;
              const y1 = src.y + 36;
              const x2 = tgt.x;
              const y2 = tgt.y + 36;
              const dx = (x2 - x1) / 2;
              const pathData = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

              return (
                <g key={edge.id}>
                  <path
                    d={pathData}
                    fill="none"
                    stroke="rgba(129, 140, 248, 0.4)"
                    strokeWidth="2"
                    strokeDasharray="4 4"
                    className="animate-[dash_1s_linear_infinite]"
                  />
                  {edge.label && (
                    <text
                      x={(x1 + x2) / 2}
                      y={(y1 + y2) / 2 - 8}
                      fill="rgba(255, 255, 255, 0.6)"
                      fontSize="10"
                      textAnchor="middle"
                      className="font-mono bg-black"
                    >
                      {edge.label}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>

          {/* Interactive Nodes */}
          {nodes.map((node) => {
            const isSelected = selectedNode?.id === node.id;
            const isConnecting = connectingSource === node.id;

            return (
              <div
                key={node.id}
                style={{ transform: `translate(${node.x}px, ${node.y}px)` }}
                onMouseDown={(e) => handleMouseDown(e, node.id)}
                onClick={() => {
                  if (connectingSource && connectingSource !== node.id) {
                    handleConnectClick(node.id);
                  } else {
                    setSelectedNode(node);
                  }
                }}
                className={`absolute w-56 rounded-2xl border p-3.5 backdrop-blur-xl transition-shadow cursor-move z-10 ${
                  isSelected
                    ? "border-indigo-500 bg-[#121218] shadow-xl shadow-indigo-500/20"
                    : "border-white/[0.08] bg-[#0c0c10] hover:border-white/[0.2]"
                }`}
              >
                {/* Status Indicator */}
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[9px] font-mono uppercase tracking-wider text-white/40">
                    {node.type.replace("Node", "")}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        node.status === "COMPLETED"
                          ? "bg-emerald-400"
                          : node.status === "RUNNING"
                          ? "bg-indigo-400 animate-pulse"
                          : "bg-white/20"
                      }`}
                    />
                    <span className="text-[9px] font-mono text-white/50">{node.status || "IDLE"}</span>
                  </div>
                </div>

                <h4 className="font-semibold text-xs text-white/95">{node.title}</h4>
                <p className="text-[10px] text-white/40 mt-0.5 truncate">{node.subtitle}</p>

                {/* Ports / Connector Handles */}
                <div className="mt-3 pt-2 border-t border-white/[0.06] flex items-center justify-between">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleConnectClick(node.id);
                    }}
                    className={`text-[10px] px-2 py-0.5 rounded-md font-mono border transition-colors ${
                      isConnecting
                        ? "bg-amber-500/20 border-amber-500 text-amber-300"
                        : "bg-white/[0.04] border-white/[0.08] text-white/60 hover:text-white"
                    }`}
                  >
                    {isConnecting ? "Selected" : "Connect →"}
                  </button>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleDeleteNode(node.id);
                    }}
                    className="p-1 rounded text-white/30 hover:text-red-400 hover:bg-red-500/10 transition-colors"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {/* Right Inspector Drawer */}
        {selectedNode && (
          <div className="w-72 border-l border-white/[0.08] bg-black/70 backdrop-blur-2xl p-4 flex flex-col gap-4 z-10 overflow-y-auto">
            <div className="flex items-center justify-between pb-2 border-b border-white/[0.08]">
              <div className="flex items-center gap-2">
                <Settings className="w-4 h-4 text-indigo-400" />
                <h3 className="text-xs font-bold text-white">Node Inspector</h3>
              </div>
              <button
                onClick={() => setSelectedNode(null)}
                className="p-1 rounded text-white/40 hover:text-white"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-[10px] uppercase font-bold text-white/40 mb-1">
                  Node Title
                </label>
                <input
                  type="text"
                  value={selectedNode.title}
                  onChange={(e) => {
                    const updated = { ...selectedNode, title: e.target.value };
                    setSelectedNode(updated);
                    setNodes(nodes.map(n => n.id === updated.id ? updated : n));
                  }}
                  className="w-full px-3 py-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] text-xs text-white focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="block text-[10px] uppercase font-bold text-white/40">
                    Target Host / Resource Override
                  </label>
                  {selectedNode.data.target && (
                    <button
                      type="button"
                      onClick={() => {
                        const updated = {
                          ...selectedNode,
                          data: { ...selectedNode.data, target: "" }
                        };
                        setSelectedNode(updated);
                        setNodes(nodes.map(n => n.id === updated.id ? updated : n));
                      }}
                      className="text-[10px] text-indigo-400 hover:text-indigo-300"
                    >
                      Use Scenario Target
                    </button>
                  )}
                </div>
                <input
                  type="text"
                  value={selectedNode.data.target ?? ""}
                  placeholder={`Inherits ${target || "scenario target"}`}
                  onChange={(e) => {
                    const updated = {
                      ...selectedNode,
                      data: { ...selectedNode.data, target: e.target.value }
                    };
                    setSelectedNode(updated);
                    setNodes(nodes.map(n => n.id === updated.id ? updated : n));
                  }}
                  className="w-full px-3 py-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] text-xs font-mono text-white placeholder:text-white/30 focus:outline-none focus:border-indigo-500"
                />
              </div>

              {selectedNode.type === "conditionNode" && (
                <div>
                  <label className="block text-[10px] uppercase font-bold text-white/40 mb-1">
                    Condition Rule
                  </label>
                  <select
                    value={selectedNode.data.condition_type || "findings_greater_than"}
                    onChange={(e) => {
                      const updated = {
                        ...selectedNode,
                        data: { ...selectedNode.data, condition_type: e.target.value }
                      };
                      setSelectedNode(updated);
                      setNodes(nodes.map(n => n.id === updated.id ? updated : n));
                    }}
                    className="w-full px-3 py-1.5 rounded-lg border border-white/[0.1] bg-[#121218] text-xs text-white focus:outline-none focus:border-indigo-500"
                  >
                    <option value="findings_greater_than">Findings Count &gt; Threshold</option>
                    <option value="findings_equal_to">Findings Count == 0 (Clean)</option>
                    <option value="waf_detected">WAF Detected</option>
                  </select>
                </div>
              )}

              <div className="pt-3 border-t border-white/[0.06] text-[11px] text-white/40 space-y-1">
                <div>ID: <span className="font-mono text-white/60">{selectedNode.id}</span></div>
                <div>Position: <span className="font-mono text-white/60">({Math.round(selectedNode.x)}, {Math.round(selectedNode.y)})</span></div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default function ScenarioBuilderPage() {
  return (
    <Suspense fallback={<div className="p-12 text-center text-white/40">Loading scenario builder...</div>}>
      <ScenarioBuilderContent />
    </Suspense>
  );
}
