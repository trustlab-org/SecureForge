"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Clock,
  Play,
  Pause,
  Trash2,
  Plus,
  Calendar,
  Activity,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  Target,
  Edit3,
  History,
  Workflow,
  X,
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import { api } from "@/lib/api";

interface Schedule {
  id: string;
  name: string;
  description?: string;
  cron_expression: string;
  human_cron?: string;
  target: string;
  modules: string[];
  options: Record<string, any>;
  scenario_id?: string | null;
  status: "ACTIVE" | "PAUSED" | "DISABLED";
  last_run_at?: string | null;
  next_run_at?: string | null;
  last_status?: string | null;
  last_simulation_id?: string | null;
  created_by: string;
  created_at?: string;
}

interface ScenarioItem {
  id: string;
  name: string;
  target?: string;
}

interface ScheduleRun {
  id: string;
  name: string;
  target: string;
  status: string;
  modules: string[];
  soc_score?: number | null;
  created_at?: string | null;
  finished_at?: string | null;
}

const CRON_PRESETS = [
  { label: "Every 15 Minutes", cron: "*/15 * * * *" },
  { label: "Every Hour", cron: "0 * * * *" },
  { label: "Every 6 Hours", cron: "0 */6 * * *" },
  { label: "Daily at 02:00 UTC", cron: "0 2 * * *" },
  { label: "Weekly (Mon 02:00 UTC)", cron: "0 2 * * 1" },
  { label: "Custom Expression", cron: "" },
];

const FALLBACK_MODULES = [
  { id: "recon_exposure", name: "Recon & Surface Exposure" },
  { id: "nmap_scan", name: "Network Port & Service Discovery" },
  { id: "owasp_web", name: "OWASP Web Vulnerability Scan" },
  { id: "waf_detection", name: "WAF & Evasion Detection" },
  { id: "vuln_scanner", name: "Active Vulnerability Scanner" },
  { id: "apt_killchain", name: "APT Kill-Chain Emulation" },
  { id: "ssh_bruteforce", name: "Credential Audit & SSH Brute" },
  { id: "privilege_escalation", name: "Host Privilege Escalation" },
  { id: "impact_sim", name: "Data Exfiltration & Impact Simulation" },
  { id: "aws_imds_audit", name: "AWS IMDSv1/v2 Metadata Extraction" },
  { id: "aws_iam_escalation", name: "AWS IAM Privilege Escalation" },
  { id: "aws_s3_audit", name: "AWS S3 Bucket Security Audit" },
  { id: "aws_misconfig_audit", name: "AWS Misconfiguration Baseline" },
  { id: "phishing_sim", name: "Phishing & Email Initial Access" },
];

function parseUtcIso(iso?: string | null): Date | null {
  if (!iso) return null;
  const hasOffset = iso.endsWith("Z") || /[+-]\d{2}:\d{2}$/.test(iso);
  const d = new Date(hasOffset ? iso : `${iso}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

export default function SchedulesPage() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [moduleChoices, setModuleChoices] = useState<{ id: string; name: string }[]>(FALLBACK_MODULES);
  const [isLoading, setIsLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  // History Modal
  const [runsModalSchedule, setRunsModalSchedule] = useState<Schedule | null>(null);
  const [scheduleRuns, setScheduleRuns] = useState<ScheduleRun[]>([]);
  const [loadingRuns, setLoadingRuns] = useState(false);

  // Form State
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [presetIndex, setPresetIndex] = useState(3);
  const [customCron, setCustomCron] = useState("0 2 * * *");
  const [target, setTarget] = useState("");
  const [executionMode, setExecutionMode] = useState<"modules" | "scenario">("modules");
  const [selectedModules, setSelectedModules] = useState<string[]>(["recon_exposure", "owasp_web"]);
  const [selectedScenarioId, setSelectedScenarioId] = useState("");
  const [cronPreview, setCronPreview] = useState<{
    valid: boolean;
    human_cron?: string;
    next_runs?: string[];
    error?: string;
  } | null>(null);

  useEffect(() => {
    loadInitialData();
  }, []);

  const activeCron = presetIndex === 5 ? customCron : CRON_PRESETS[presetIndex].cron;

  useEffect(() => {
    if (!isModalOpen || !activeCron.trim()) {
      setCronPreview(null);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const res = await api.previewCron(activeCron, 3);
        if (!cancelled) setCronPreview(res);
      } catch {
        if (!cancelled) setCronPreview(null);
      }
    }, 250);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [isModalOpen, activeCron]);

  async function loadInitialData() {
    try {
      setIsLoading(true);
      const [schedRes, scenRes, modRes] = await Promise.allSettled([
        api.getSchedules(),
        api.getScenarios(),
        api.getModules(),
      ]);
      if (schedRes.status === "fulfilled") {
        const val = schedRes.value;
        setSchedules(Array.isArray(val) ? val : (val as any)?.data || []);
      } else {
        setStatusBanner({
          kind: "error",
          text: "Failed to connect to Schedules service. Please verify API connectivity.",
        });
      }
      if (scenRes.status === "fulfilled" && Array.isArray(scenRes.value)) {
        setScenarios(scenRes.value);
      }
      if (modRes.status === "fulfilled" && Array.isArray(modRes.value) && modRes.value.length > 0) {
        const labelMap = new Map(FALLBACK_MODULES.map((m) => [m.id, m.name]));
        setModuleChoices(
          modRes.value.map((m: any) => ({
            id: m.id,
            name: labelMap.get(m.id) || `${m.id} (${m.tactic || "Module"})`,
          }))
        );
      }
    } finally {
      setIsLoading(false);
    }
  }

  function openCreateModal() {
    setEditingId(null);
    setName("");
    setDescription("");
    setPresetIndex(3);
    setCustomCron("0 2 * * *");
    setTarget("");
    setExecutionMode("modules");
    setSelectedModules(["recon_exposure", "owasp_web"]);
    setSelectedScenarioId(scenarios[0]?.id || "");
    setIsModalOpen(true);
  }

  function openEditModal(item: Schedule) {
    setEditingId(item.id);
    setName(item.name);
    setDescription(item.description || "");
    const presetIdx = CRON_PRESETS.findIndex((p) => p.cron === item.cron_expression);
    if (presetIdx >= 0 && presetIdx < 5) {
      setPresetIndex(presetIdx);
      setCustomCron(item.cron_expression);
    } else {
      setPresetIndex(5);
      setCustomCron(item.cron_expression);
    }
    setTarget(item.target);
    if (item.scenario_id) {
      setExecutionMode("scenario");
      setSelectedScenarioId(item.scenario_id);
      setSelectedModules([]);
    } else {
      setExecutionMode("modules");
      setSelectedModules(item.modules || []);
      setSelectedScenarioId("");
    }
    setIsModalOpen(true);
  }

  async function handleSaveSchedule(e: React.FormEvent) {
    e.preventDefault();
    const cron = activeCron.trim();
    if (!name.trim() || !target.trim() || !cron) {
      setStatusBanner({ kind: "error", text: "Name, Target, and Cron expression are required." });
      return;
    }
    if (executionMode === "modules" && selectedModules.length === 0) {
      setStatusBanner({ kind: "error", text: "Select at least one attack module." });
      return;
    }
    if (executionMode === "scenario" && !selectedScenarioId) {
      setStatusBanner({ kind: "error", text: "Select a saved DAG scenario." });
      return;
    }

    const payload = {
      name: name.trim(),
      description: description.trim() || undefined,
      cron_expression: cron,
      target: target.trim(),
      modules: executionMode === "modules" ? selectedModules : [],
      scenario_id: executionMode === "scenario" ? selectedScenarioId : null,
      options: { detailed_enumeration: false, rate_limit: 10 },
    };

    try {
      setActionLoading("saving");
      if (editingId) {
        await api.updateSchedule(editingId, payload);
        setStatusBanner({ kind: "success", text: `Updated schedule "${payload.name}".` });
      } else {
        await api.createSchedule(payload);
        setStatusBanner({ kind: "success", text: `Created automated schedule "${payload.name}".` });
      }
      setIsModalOpen(false);
      await loadInitialData();
    } catch (err: any) {
      setStatusBanner({ kind: "error", text: `Save failed: ${err.message || err}` });
    } finally {
      setActionLoading(null);
    }
  }

  async function handleToggleStatus(schedule: Schedule) {
    try {
      setActionLoading(schedule.id);
      if (schedule.status === "ACTIVE") {
        await api.pauseSchedule(schedule.id);
        setStatusBanner({ kind: "success", text: `Paused "${schedule.name}".` });
      } else {
        await api.resumeSchedule(schedule.id);
        setStatusBanner({ kind: "success", text: `Resumed "${schedule.name}".` });
      }
      await loadInitialData();
    } catch (err: any) {
      setStatusBanner({ kind: "error", text: `Status update failed: ${err.message || err}` });
    } finally {
      setActionLoading(null);
    }
  }

  async function handleTriggerNow(schedule: Schedule) {
    try {
      setActionLoading(schedule.id);
      const res = await api.triggerSchedule(schedule.id);
      setStatusBanner({
        kind: "success",
        text: `Triggered "${schedule.name}" (Simulation ID: ${res.simulation_id || "Queued"}).`,
      });
      await loadInitialData();
    } catch (err: any) {
      setStatusBanner({ kind: "error", text: `Trigger failed: ${err.message || err}` });
    } finally {
      setActionLoading(null);
    }
  }

  async function handleDelete(id: string) {
    try {
      setActionLoading(id);
      await api.deleteSchedule(id);
      setConfirmDeleteId(null);
      setStatusBanner({ kind: "success", text: "Schedule deleted." });
      await loadInitialData();
    } catch (err: any) {
      setStatusBanner({ kind: "error", text: `Delete failed: ${err.message || err}` });
    } finally {
      setActionLoading(null);
    }
  }

  async function openRunsHistory(schedule: Schedule) {
    setRunsModalSchedule(schedule);
    setScheduleRuns([]);
    setLoadingRuns(true);
    try {
      const runs = await api.getScheduleRuns(schedule.id, 20);
      setScheduleRuns(Array.isArray(runs) ? runs : []);
    } catch (err: any) {
      setStatusBanner({ kind: "error", text: `Failed to load run history: ${err.message || err}` });
    } finally {
      setLoadingRuns(false);
    }
  }

  const activeCount = schedules.filter((s) => s.status === "ACTIVE").length;
  const nextUp = schedules
    .filter((s) => s.status === "ACTIVE" && s.next_run_at)
    .sort((a, b) => {
      const da = parseUtcIso(a.next_run_at)?.getTime() ?? Number.MAX_SAFE_INTEGER;
      const db = parseUtcIso(b.next_run_at)?.getTime() ?? Number.MAX_SAFE_INTEGER;
      return da - db;
    })[0];

  const nextUpDate = parseUtcIso(nextUp?.next_run_at);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <PageHeader
          title="Automated Simulation Schedules"
          description="Continuous Security Validation (CSV) with cron-driven adversary campaigns, DAG scenario scheduling, and run telemetry."
        />
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadInitialData()}
            disabled={isLoading}
            className="p-2.5 rounded-xl border border-white/[0.08] bg-white/[0.02] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors"
            title="Refresh"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
          </button>
          <button
            onClick={openCreateModal}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-sm text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.02]"
          >
            <Plus className="w-4 h-4" />
            New Schedule
          </button>
        </div>
      </div>

      {statusBanner && (
        <div
          className={`p-4 rounded-xl border text-sm flex items-center justify-between gap-3 ${
            statusBanner.kind === "error"
              ? "bg-red-500/10 border-red-500/20 text-red-400"
              : "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
          }`}
        >
          <div className="flex items-center gap-3">
            {statusBanner.kind === "error" ? (
              <AlertCircle className="w-5 h-5 flex-shrink-0" />
            ) : (
              <CheckCircle2 className="w-5 h-5 flex-shrink-0" />
            )}
            <span>{statusBanner.text}</span>
          </div>
          <button onClick={() => setStatusBanner(null)} className="text-white/50 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Schedules"
          value={schedules.length}
          subtitle="Configured automated jobs"
          icon={Calendar}
        />
        <MetricCard
          title="Active Schedules"
          value={activeCount}
          subtitle="Continuous jobs running"
          icon={Activity}
          trend={activeCount > 0 ? "healthy" : undefined}
        />
        <MetricCard
          title="Next Due Execution"
          value={
            nextUpDate
              ? nextUpDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
              : "None"
          }
          subtitle={nextUp ? `${nextUp.name}` : "No active schedules"}
          icon={Clock}
        />
        <MetricCard
          title="Cadence Mode"
          value="Autonomous"
          subtitle="Cron-driven CSV Engine"
          icon={CheckCircle2}
        />
      </div>

      {/* Schedules List Table */}
      <div className="rounded-2xl border border-white/[0.08] bg-white/[0.02] overflow-hidden backdrop-blur-xl">
        <div className="px-6 py-4 border-b border-white/[0.06] flex items-center justify-between">
          <h2 className="font-semibold text-sm text-white/90">Configured Schedules</h2>
          <span className="text-xs text-white/40">{schedules.length} total entries</span>
        </div>

        {isLoading ? (
          <div className="p-12 text-center text-white/40 text-sm">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-3 text-indigo-400" />
            Loading automated schedules...
          </div>
        ) : schedules.length === 0 ? (
          <div className="p-12 text-center">
            <Clock className="w-10 h-10 text-white/20 mx-auto mb-3" />
            <h3 className="text-white/80 font-medium text-sm">No schedules configured</h3>
            <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
              Automate your security posture validation by creating recurring attack simulation or DAG scenario jobs.
            </p>
            <button
              onClick={openCreateModal}
              className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-white/[0.06] hover:bg-white/[0.1] text-xs font-semibold text-white transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Create First Schedule
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-white/[0.01] text-white/40 uppercase text-[10px] tracking-wider border-b border-white/[0.04]">
                <tr>
                  <th className="px-6 py-3">Schedule Name</th>
                  <th className="px-6 py-3">Target</th>
                  <th className="px-6 py-3">Frequency</th>
                  <th className="px-6 py-3">Workload</th>
                  <th className="px-6 py-3">Next / Last Run</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {schedules.map((item) => {
                  const nextDt = parseUtcIso(item.next_run_at);
                  const lastDt = parseUtcIso(item.last_run_at);
                  const linkedScenario = scenarios.find((s) => s.id === item.scenario_id);
                  return (
                    <tr key={item.id} className="hover:bg-white/[0.02] transition-colors">
                      <td className="px-6 py-4">
                        <div className="font-medium text-white/90">{item.name}</div>
                        {item.description && (
                          <div className="text-xs text-white/40 mt-0.5 max-w-xs truncate">{item.description}</div>
                        )}
                      </td>
                      <td className="px-6 py-4">
                        <div className="flex items-center gap-1.5 font-mono text-xs text-white/80">
                          <Target className="w-3.5 h-3.5 text-white/40" />
                          {item.target}
                        </div>
                      </td>
                      <td className="px-6 py-4">
                        <div className="text-xs font-medium text-indigo-400">
                          {item.human_cron || item.cron_expression}
                        </div>
                        <div className="font-mono text-[10px] text-white/30 mt-0.5">{item.cron_expression}</div>
                      </td>
                      <td className="px-6 py-4">
                        {item.scenario_id ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md bg-violet-500/10 border border-violet-500/20 text-[11px] text-violet-300">
                            <Workflow className="w-3 h-3" />
                            {linkedScenario?.name || "DAG Scenario"}
                          </span>
                        ) : (
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {(item.modules || []).slice(0, 2).map((m) => (
                              <span
                                key={m}
                                className="px-2 py-0.5 rounded-md bg-white/[0.05] text-[10px] text-white/60 font-mono"
                              >
                                {m}
                              </span>
                            ))}
                            {(item.modules || []).length > 2 && (
                              <span className="px-1.5 py-0.5 rounded-md bg-white/[0.05] text-[10px] text-white/40">
                                +{item.modules.length - 2}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-6 py-4">
                        {item.status === "ACTIVE" && nextDt ? (
                          <div className="text-xs text-white/80">
                            Next:{" "}
                            {nextDt.toLocaleString([], {
                              month: "short",
                              day: "numeric",
                              hour: "2-digit",
                              minute: "2-digit",
                            })}
                          </div>
                        ) : (
                          <div className="text-xs text-white/30">Next: —</div>
                        )}
                        {lastDt && (
                          <div className="text-[11px] text-white/40 mt-0.5">
                            Last: {lastDt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                            {item.last_status ? ` (${item.last_status})` : ""}
                          </div>
                        )}
                      </td>
                      <td className="px-6 py-4">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold tracking-wider ${
                            item.status === "ACTIVE"
                              ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                              : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              item.status === "ACTIVE" ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                            }`}
                          />
                          {item.status}
                        </span>
                      </td>
                      <td className="px-6 py-4 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => handleTriggerNow(item)}
                            disabled={actionLoading === item.id}
                            className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-emerald-400 transition-colors"
                            title="Run Immediately"
                          >
                            <Play className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => handleToggleStatus(item)}
                            disabled={actionLoading === item.id}
                            className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-amber-400 transition-colors"
                            title={item.status === "ACTIVE" ? "Pause Schedule" : "Resume Schedule"}
                          >
                            {item.status === "ACTIVE" ? (
                              <Pause className="w-3.5 h-3.5" />
                            ) : (
                              <Play className="w-3.5 h-3.5" />
                            )}
                          </button>
                          <button
                            onClick={() => openEditModal(item)}
                            className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-indigo-400 transition-colors"
                            title="Edit Schedule"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => openRunsHistory(item)}
                            className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-cyan-400 transition-colors"
                            title="View Execution History"
                          >
                            <History className="w-3.5 h-3.5" />
                          </button>
                          {confirmDeleteId === item.id ? (
                            <button
                              onClick={() => handleDelete(item.id)}
                              disabled={actionLoading === item.id}
                              className="px-2 py-1 rounded-lg bg-red-500/20 border border-red-500/40 text-red-300 text-[10px] font-semibold"
                            >
                              Confirm
                            </button>
                          ) : (
                            <button
                              onClick={() => setConfirmDeleteId(item.id)}
                              disabled={actionLoading === item.id}
                              className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-red-500/10 text-white/70 hover:text-red-400 transition-colors"
                              title="Delete Schedule"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create / Edit Schedule Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="w-full max-w-xl max-h-[90vh] overflow-y-auto rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
              <div className="flex items-center gap-2">
                <Clock className="w-5 h-5 text-indigo-400" />
                <h3 className="font-bold text-base text-white">
                  {editingId ? "Edit Automated Schedule" : "Create Automated Schedule"}
                </h3>
              </div>
              <button
                onClick={() => setIsModalOpen(false)}
                className="p-1 rounded-lg text-white/40 hover:text-white hover:bg-white/[0.06] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveSchedule} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Schedule Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Nightly OWASP & Surface Scan"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Target Host / IP / Cloud ID *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 192.168.56.102, corp.local, or aws-account-prod"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Execution Cadence *</label>
                <div className="grid grid-cols-2 gap-2 mb-2">
                  {CRON_PRESETS.map((p, idx) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setPresetIndex(idx);
                        if (p.cron) setCustomCron(p.cron);
                      }}
                      className={`px-3 py-2 rounded-xl text-xs text-left font-medium border transition-all ${
                        presetIndex === idx
                          ? "border-indigo-500 bg-indigo-500/10 text-white"
                          : "border-white/[0.06] bg-white/[0.02] text-white/60 hover:text-white hover:bg-white/[0.04]"
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>

                {presetIndex === 5 && (
                  <div className="mt-2">
                    <input
                      type="text"
                      required
                      placeholder="e.g. 0 4 * * 1-5"
                      value={customCron}
                      onChange={(e) => setCustomCron(e.target.value)}
                      className="w-full px-3.5 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-xs font-mono focus:outline-none focus:border-indigo-500"
                    />
                    <p className="text-[11px] text-white/40 mt-1">Standard 5-field cron: minute hour dom month dow</p>
                  </div>
                )}

                {cronPreview && (
                  <div
                    className={`mt-2 p-2.5 rounded-xl border text-[11px] ${
                      cronPreview.valid
                        ? "border-emerald-500/20 bg-emerald-500/5 text-emerald-300"
                        : "border-red-500/20 bg-red-500/5 text-red-300"
                    }`}
                  >
                    {cronPreview.valid ? (
                      <>
                        <div className="font-semibold">{cronPreview.human_cron}</div>
                        {cronPreview.next_runs && cronPreview.next_runs.length > 0 && (
                          <div className="text-white/50 mt-1 font-mono text-[10px]">
                            Next UTC runs:{" "}
                            {cronPreview.next_runs
                              .slice(0, 3)
                              .map((r) => parseUtcIso(r)?.toISOString().slice(0, 16).replace("T", " "))
                              .join(" | ")}
                          </div>
                        )}
                      </>
                    ) : (
                      <div>{cronPreview.error || "Invalid cron expression"}</div>
                    )}
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-2">Workload Mode</label>
                <div className="grid grid-cols-2 gap-2 mb-3">
                  <button
                    type="button"
                    onClick={() => setExecutionMode("modules")}
                    className={`px-3 py-2 rounded-xl text-xs font-semibold border ${
                      executionMode === "modules"
                        ? "border-indigo-500 bg-indigo-500/10 text-white"
                        : "border-white/[0.06] bg-white/[0.02] text-white/60"
                    }`}
                  >
                    Attack Module Suite
                  </button>
                  <button
                    type="button"
                    onClick={() => setExecutionMode("scenario")}
                    className={`px-3 py-2 rounded-xl text-xs font-semibold border ${
                      executionMode === "scenario"
                        ? "border-violet-500 bg-violet-500/10 text-white"
                        : "border-white/[0.06] bg-white/[0.02] text-white/60"
                    }`}
                  >
                    Visual DAG Scenario
                  </button>
                </div>

                {executionMode === "modules" ? (
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {moduleChoices.map((m) => {
                      const isChecked = selectedModules.includes(m.id);
                      return (
                        <label
                          key={m.id}
                          className={`flex items-center justify-between p-2 rounded-xl border cursor-pointer text-xs transition-colors ${
                            isChecked
                              ? "border-indigo-500/40 bg-indigo-500/5 text-white"
                              : "border-white/[0.06] bg-white/[0.02] text-white/60 hover:bg-white/[0.04]"
                          }`}
                        >
                          <span>{m.name}</span>
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedModules([...selectedModules, m.id]);
                              } else {
                                setSelectedModules(selectedModules.filter((id) => id !== m.id));
                              }
                            }}
                            className="rounded border-white/20 text-indigo-600 focus:ring-0"
                          />
                        </label>
                      );
                    })}
                  </div>
                ) : scenarios.length === 0 ? (
                  <div className="p-3 rounded-xl border border-white/[0.06] bg-white/[0.02] text-xs text-white/50">
                    No saved DAG scenarios found.{" "}
                    <Link href="/dashboard/scenarios/builder" className="text-indigo-400 underline">
                      Create one in Scenario Builder
                    </Link>
                    .
                  </div>
                ) : (
                  <select
                    value={selectedScenarioId}
                    onChange={(e) => setSelectedScenarioId(e.target.value)}
                    className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-[#141418] text-white text-xs focus:outline-none focus:border-violet-500"
                  >
                    <option value="">Select a saved DAG scenario...</option>
                    {scenarios.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} {s.target ? `(${s.target})` : ""}
                      </option>
                    ))}
                  </select>
                )}
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Description (Optional)</label>
                <textarea
                  rows={2}
                  placeholder="Notes about SOC alerting expectations or target environment..."
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full px-3.5 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-xs focus:outline-none focus:border-indigo-500 resize-none"
                />
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-white/[0.08]">
                <button
                  type="button"
                  onClick={() => setIsModalOpen(false)}
                  className="px-4 py-2 rounded-xl border border-white/[0.08] hover:bg-white/[0.04] text-xs font-medium text-white/70 transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionLoading === "saving"}
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-semibold text-white shadow-lg shadow-indigo-500/20 transition-all"
                >
                  {actionLoading === "saving" ? "Saving..." : editingId ? "Update Schedule" : "Save Schedule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Execution History Modal */}
      {runsModalSchedule && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="w-full max-w-2xl max-h-[85vh] overflow-y-auto rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
              <div>
                <h3 className="font-bold text-base text-white">Run History: {runsModalSchedule.name}</h3>
                <p className="text-xs text-white/40 font-mono mt-0.5">{runsModalSchedule.cron_expression}</p>
              </div>
              <button
                onClick={() => setRunsModalSchedule(null)}
                className="p-1 rounded-lg text-white/40 hover:text-white hover:bg-white/[0.06]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {loadingRuns ? (
              <div className="p-8 text-center text-white/40 text-xs">Loading execution telemetry...</div>
            ) : scheduleRuns.length === 0 ? (
              <div className="p-8 text-center text-white/40 text-xs">
                No simulations have been triggered by this schedule yet.
              </div>
            ) : (
              <div className="space-y-2">
                {scheduleRuns.map((run) => {
                  const created = parseUtcIso(run.created_at);
                  return (
                    <div
                      key={run.id}
                      className="p-3.5 rounded-xl border border-white/[0.06] bg-white/[0.02] flex items-center justify-between gap-4"
                    >
                      <div>
                        <div className="text-xs font-semibold text-white/90">{run.name}</div>
                        <div className="text-[11px] text-white/40 font-mono mt-0.5">
                          {run.target} &bull; {created ? created.toLocaleString() : "—"}
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        {typeof run.soc_score === "number" && (
                          <span className="text-xs font-mono text-indigo-300">SOC: {run.soc_score}%</span>
                        )}
                        <span className="px-2.5 py-0.5 rounded-full text-[10px] font-semibold uppercase bg-white/[0.06] text-white/80">
                          {run.status}
                        </span>
                        <Link
                          href="/dashboard/reports"
                          className="text-xs text-indigo-400 hover:text-indigo-300 underline"
                        >
                          Reports
                        </Link>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
