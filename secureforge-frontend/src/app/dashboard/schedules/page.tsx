"use client";

import { useEffect, useState } from "react";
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
  Layers,
  X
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
  scenario_id?: string;
  status: "ACTIVE" | "PAUSED" | "DISABLED";
  last_run_at?: string;
  next_run_at?: string;
  last_status?: string;
  last_simulation_id?: string;
  created_by: string;
  created_at: string;
}

const CRON_PRESETS = [
  { label: "Every 15 Minutes", cron: "*/15 * * * *" },
  { label: "Every Hour", cron: "0 * * * *" },
  { label: "Every 6 Hours", cron: "0 */6 * * *" },
  { label: "Daily at 02:00 AM UTC", cron: "0 2 * * *" },
  { label: "Weekly (Every Monday 02:00 UTC)", cron: "0 2 * * 1" },
  { label: "Custom Expression", cron: "" },
];

const AVAILABLE_MODULES = [
  { id: "recon_exposure", name: "Recon & Surface Exposure" },
  { id: "nmap_scan", name: "Network Port & Service Discovery" },
  { id: "owasp_web", name: "OWASP Web Vulnerability Scan" },
  { id: "waf_detection", name: "WAF & Evasion Detection" },
  { id: "ssh_bruteforce", name: "Credential Audit & SSH Brute" },
  { id: "privilege_escalation", name: "Host Privilege Escalation" },
  { id: "impact_sim", name: "Data Exfiltration & Impact Simulation" },
  { id: "aws_imds_audit", name: "AWS IMDSv1/v2 Metadata Extraction" },
  { id: "aws_iam_escalation", name: "AWS IAM Privilege Escalation" },
  { id: "aws_s3_audit", name: "AWS S3 Bucket Security Audit" },
];

export default function SchedulesPage() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Form State
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [presetIndex, setPresetIndex] = useState(3); // Daily at 2 AM
  const [customCron, setCustomCron] = useState("0 2 * * *");
  const [target, setTarget] = useState("");
  const [selectedModules, setSelectedModules] = useState<string[]>([
    "recon_exposure",
    "owasp_web",
  ]);

  useEffect(() => {
    loadSchedules();
  }, []);

  async function loadSchedules() {
    try {
      setIsLoading(true);
      setErrorMsg(null);
      const res = await api.getSchedules();
      setSchedules(Array.isArray(res) ? res : (res as any)?.data || []);
    } catch (err: any) {
      console.error("Failed to load schedules:", err);
      setErrorMsg("Failed to connect to Schedules service. Please check API connection.");
    } finally {
      setIsLoading(false);
    }
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const cron = presetIndex === 5 ? customCron : CRON_PRESETS[presetIndex].cron;
    if (!name || !target || !cron) {
      alert("Please fill in all required fields (Name, Target, and Cron Schedule).");
      return;
    }

    try {
      setActionLoading("creating");
      await api.createSchedule({
        name,
        description,
        cron_expression: cron,
        target,
        modules: selectedModules,
        options: { detailed_enumeration: false, rate_limit: 10 }
      });
      setIsModalOpen(false);
      resetForm();
      await loadSchedules();
    } catch (err: any) {
      alert(`Error creating schedule: ${err.message || err}`);
    } finally {
      setActionLoading(null);
    }
  }

  function resetForm() {
    setName("");
    setDescription("");
    setPresetIndex(3);
    setCustomCron("0 2 * * *");
    setTarget("");
    setSelectedModules(["recon_exposure", "owasp_web"]);
  }

  async function handleToggleStatus(schedule: Schedule) {
    try {
      setActionLoading(schedule.id);
      if (schedule.status === "ACTIVE") {
        await api.pauseSchedule(schedule.id);
      } else {
        await api.resumeSchedule(schedule.id);
      }
      await loadSchedules();
    } catch (err: any) {
      alert(`Failed to update schedule status: ${err.message || err}`);
    } finally {
      setActionLoading(null);
    }
  }

  async function handleTriggerNow(id: string) {
    try {
      setActionLoading(id);
      const res = await api.triggerSchedule(id);
      alert(`Simulation launched! ID: ${res.simulation_id || "Queued"}`);
      await loadSchedules();
    } catch (err: any) {
      alert(`Trigger failed: ${err.message || err}`);
    } finally {
      setActionLoading(null);
    }
  }

  async function handleDelete(id: string) {
    if (!confirm("Are you sure you want to delete this automated schedule?")) return;
    try {
      setActionLoading(id);
      await api.deleteSchedule(id);
      await loadSchedules();
    } catch (err: any) {
      alert(`Delete failed: ${err.message || err}`);
    } finally {
      setActionLoading(null);
    }
  }

  const activeCount = schedules.filter((s) => s.status === "ACTIVE").length;
  const nextUp = schedules
    .filter((s) => s.status === "ACTIVE" && s.next_run_at)
    .sort((a, b) => new Date(a.next_run_at!).getTime() - new Date(b.next_run_at!).getTime())[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <PageHeader
          title="Automated Simulation Schedules"
          description="Continuous Security Validation (CSV) with cron-based and interval-driven automated adversary campaigns."
        />
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadSchedules()}
            disabled={isLoading}
            className="p-2.5 rounded-xl border border-white/[0.08] bg-white/[0.02] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors"
            title="Refresh"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
          </button>
          <button
            onClick={() => setIsModalOpen(true)}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-sm text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.02]"
          >
            <Plus className="w-4 h-4" />
            New Schedule
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertCircle className="w-5 h-5 flex-shrink-0" />
          <span>{errorMsg}</span>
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
          value={nextUp ? new Date(nextUp.next_run_at!).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : "None"}
          subtitle={nextUp ? `${nextUp.name} (UTC)` : "No active schedules"}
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
              Automate your security posture validation by creating recurring attack simulation jobs.
            </p>
            <button
              onClick={() => setIsModalOpen(true)}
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
                  <th className="px-6 py-3">Modules</th>
                  <th className="px-6 py-3">Next Run</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {schedules.map((item) => (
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
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {(item.modules || []).slice(0, 2).map((m) => (
                          <span key={m} className="px-2 py-0.5 rounded-md bg-white/[0.05] text-[10px] text-white/60 font-mono">
                            {m}
                          </span>
                        ))}
                        {(item.modules || []).length > 2 && (
                          <span className="px-1.5 py-0.5 rounded-md bg-white/[0.05] text-[10px] text-white/40">
                            +{item.modules.length - 2}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      {item.status === "ACTIVE" && item.next_run_at ? (
                        <div className="text-xs text-white/70">
                          {new Date(item.next_run_at).toLocaleString([], {
                            month: "short",
                            day: "numeric",
                            hour: "2-digit",
                            minute: "2-digit"
                          })}
                        </div>
                      ) : (
                        <span className="text-xs text-white/30">—</span>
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
                      <div className="flex items-center justify-end gap-2">
                        <button
                          onClick={() => handleTriggerNow(item.id)}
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
                          onClick={() => handleDelete(item.id)}
                          disabled={actionLoading === item.id}
                          className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-red-500/10 text-white/70 hover:text-red-400 transition-colors"
                          title="Delete Schedule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create Schedule Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="w-full max-w-xl rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
              <div className="flex items-center gap-2">
                <Clock className="w-5 h-5 text-indigo-400" />
                <h3 className="font-bold text-base text-white">Create Automated Schedule</h3>
              </div>
              <button
                onClick={() => setIsModalOpen(false)}
                className="p-1 rounded-lg text-white/40 hover:text-white hover:bg-white/[0.06] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreate} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Schedule Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Nightly OWASP & Surface Scan"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500 transition-colors"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Target Host / IP *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 192.168.56.102 or internal-api.corp"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500 transition-colors font-mono"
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
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-2">Attack Modules to Run</label>
                <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                  {AVAILABLE_MODULES.map((m) => {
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
                  disabled={actionLoading === "creating"}
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-semibold text-white shadow-lg shadow-indigo-500/20 transition-all"
                >
                  {actionLoading === "creating" ? "Creating..." : "Save Schedule"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
