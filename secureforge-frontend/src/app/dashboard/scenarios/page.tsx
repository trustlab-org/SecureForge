"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Workflow,
  Plus,
  Play,
  Edit3,
  Trash2,
  Layers,
  ArrowRight,
  RefreshCw,
  Target,
  Sparkles,
  GitBranch,
  ShieldAlert,
  CheckCircle2,
  Clock
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface Scenario {
  id: string;
  name: string;
  description?: string;
  target?: string;
  graph_data: {
    nodes?: any[];
    edges?: any[];
  };
  status: string;
  version: string;
  created_by: string;
  updated_at?: string;
}

const TEMPLATE_SCENARIOS = [
  {
    name: "Full Kill Chain: Recon to Impact",
    desc: "Recon Exposure → OWASP Web Scan → Branch on Vulnerability → Host PrivEsc → Exfiltration Simulation.",
    nodes: 5,
    edges: 4,
    tags: ["MITRE Full Chain", "Comprehensive"]
  },
  {
    name: "Cloud-to-Host Pivot",
    desc: "AWS IMDSv1 Metadata Theft → AssumeRole Credential Steal → S3 Bucket Exfiltration Audit.",
    nodes: 4,
    edges: 3,
    tags: ["AWS Cloud", "Privilege Escalation"]
  },
  {
    name: "Credential Compromise & Lateral Movement",
    desc: "Simulated Phishing Harvest → Valid Credential Replay → SSH Service Bruteforce Validation.",
    nodes: 4,
    edges: 3,
    tags: ["Initial Access", "Lateral Movement"]
  }
];

export default function ScenariosPage() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  useEffect(() => {
    loadScenarios();
  }, []);

  async function loadScenarios() {
    try {
      setIsLoading(true);
      const res = await api.getScenarios();
      setScenarios(Array.isArray(res) ? res : []);
    } catch (err) {
      console.error("Failed to load scenarios:", err);
    } finally {
      setIsLoading(false);
    }
  }

  async function handleRun(id: string, name: string) {
    try {
      setRunningId(id);
      await api.executeScenario(id);
      toast.success(`Scenario "${name}" executed successfully! View details in Live Operations.`);
      await loadScenarios();
    } catch (err: any) {
      toast.error(`Scenario execution failed: ${err.message || err}`);
    } finally {
      setRunningId(null);
    }
  }

  async function handleDelete(id: string) {
    try {
      await api.deleteScenario(id);
      setConfirmDeleteId(null);
      toast.success("Scenario deleted.");
      await loadScenarios();
    } catch (err: any) {
      toast.error(`Delete failed: ${err.message || err}`);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <PageHeader
          title="Adversary Attack Scenario Chains"
          description="Design, chain, and orchestrate complex multi-stage attack scenarios using visual directed graph pipelines."
        />
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadScenarios()}
            disabled={isLoading}
            className="p-2.5 rounded-xl border border-white/[0.08] bg-white/[0.02] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
          </button>
          <Link
            href="/dashboard/scenarios/builder"
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-sm text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.02]"
          >
            <Plus className="w-4 h-4" />
            Launch Visual Builder
          </Link>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Custom Scenarios"
          value={scenarios.length}
          subtitle="Saved DAG attack workflows"
          icon={Workflow}
        />
        <MetricCard
          title="Pre-built Templates"
          value={TEMPLATE_SCENARIOS.length}
          subtitle="MITRE ATT&CK killchains"
          icon={GitBranch}
        />
        <MetricCard
          title="Execution Engine"
          value="Topological"
          subtitle="Parallel asynchronous DAG"
          icon={Layers}
        />
        <MetricCard
          title="Branch Logic"
          value="Conditional"
          subtitle="Dynamic if/else decision paths"
          icon={Sparkles}
        />
      </div>

      {/* Templates Section */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white/90 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-violet-400" />
            Recommended Scenario Templates
          </h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {TEMPLATE_SCENARIOS.map((tmpl) => (
            <div
              key={tmpl.name}
              className="p-5 rounded-2xl border border-white/[0.08] bg-gradient-to-b from-white/[0.03] to-white/[0.01] hover:border-violet-500/30 transition-all group flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="text-[10px] uppercase font-mono tracking-wider px-2 py-0.5 rounded-md bg-violet-500/10 text-violet-400 border border-violet-500/20">
                    {tmpl.tags[0]}
                  </span>
                  <span className="text-[11px] text-white/40">{tmpl.nodes} Nodes</span>
                </div>
                <h3 className="text-sm font-semibold text-white/95 group-hover:text-violet-300 transition-colors">
                  {tmpl.name}
                </h3>
                <p className="text-xs text-white/50 mt-1.5 leading-relaxed">{tmpl.desc}</p>
              </div>
              <Link
                href="/dashboard/scenarios/builder"
                className="mt-4 pt-3 border-t border-white/[0.06] flex items-center justify-between text-xs font-semibold text-indigo-400 group-hover:text-indigo-300"
              >
                <span>Load in Builder</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
              </Link>
            </div>
          ))}
        </div>
      </div>

      {/* Saved Scenarios List */}
      <div className="rounded-2xl border border-white/[0.08] bg-white/[0.02] overflow-hidden backdrop-blur-xl">
        <div className="px-6 py-4 border-b border-white/[0.06] flex items-center justify-between">
          <h2 className="font-semibold text-sm text-white/90">Your Custom Scenarios</h2>
          <span className="text-xs text-white/40">{scenarios.length} saved graphs</span>
        </div>

        {isLoading ? (
          <div className="p-12 text-center text-white/40 text-sm">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-3 text-indigo-400" />
            Loading attack scenarios...
          </div>
        ) : scenarios.length === 0 ? (
          <div className="p-12 text-center">
            <Workflow className="w-10 h-10 text-white/20 mx-auto mb-3" />
            <h3 className="text-white/80 font-medium text-sm">No custom scenarios created yet</h3>
            <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
              Use the drag-and-drop Scenario Builder to visually chain modules, triggers, and condition branches.
            </p>
            <Link
              href="/dashboard/scenarios/builder"
              className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 text-xs font-semibold text-white shadow-lg shadow-indigo-500/20"
            >
              <Plus className="w-3.5 h-3.5" />
              Open Visual Builder
            </Link>
          </div>
        ) : (
          <div className="divide-y divide-white/[0.04]">
            {scenarios.map((sc) => {
              const nodeCount = sc.graph_data?.nodes?.length || 0;
              const edgeCount = sc.graph_data?.edges?.length || 0;
              return (
                <div
                  key={sc.id}
                  className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-white/[0.02] transition-colors"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-3">
                      <h4 className="font-medium text-sm text-white/95">{sc.name}</h4>
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        {sc.status}
                      </span>
                      <span className="text-[10px] text-white/40 font-mono">v{sc.version}</span>
                    </div>
                    {sc.description && (
                      <p className="text-xs text-white/40 max-w-xl">{sc.description}</p>
                    )}
                    <div className="flex items-center gap-4 text-[11px] text-white/40 pt-1">
                      <span>{nodeCount} Nodes</span>
                      <span>•</span>
                      <span>{edgeCount} Connections</span>
                      <span>•</span>
                      <span>Target: {sc.target || "Dynamic"}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleRun(sc.id, sc.name)}
                      disabled={runningId === sc.id}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/30 text-xs font-semibold transition-colors"
                    >
                      <Play className="w-3.5 h-3.5" />
                      {runningId === sc.id ? "Launching..." : "Execute Chain"}
                    </button>
                    <Link
                      href={`/dashboard/scenarios/builder?id=${sc.id}`}
                      className="p-2 rounded-xl border border-white/[0.08] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors"
                      title="Edit in Visual Builder"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                    </Link>
                    {confirmDeleteId === sc.id ? (
                      <div className="flex items-center gap-1.5">
                        <button
                          onClick={() => handleDelete(sc.id)}
                          className="px-2.5 py-1.5 rounded-xl bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300 text-xs font-semibold transition-colors"
                        >
                          Confirm Delete
                        </button>
                        <button
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2.5 py-1.5 rounded-xl border border-white/[0.1] hover:bg-white/[0.06] text-white/60 text-xs transition-colors"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        onClick={() => setConfirmDeleteId(sc.id)}
                        className="p-2 rounded-xl border border-white/[0.08] hover:bg-red-500/10 text-white/70 hover:text-red-400 transition-colors"
                        title="Delete Scenario"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
