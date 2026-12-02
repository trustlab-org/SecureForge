"use client";

import { useEffect, useState } from "react";
import {
  Mail,
  Send,
  Users,
  Eye,
  MousePointer,
  AlertOctagon,
  Plus,
  RefreshCw,
  CheckCircle2,
  TrendingDown,
  ShieldAlert,
  X,
  FileText
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import { api } from "@/lib/api";

interface Campaign {
  id: string;
  name: string;
  template_id: string;
  subject: string;
  sender_profile: string;
  status: string;
  target_count: number;
  sent_count: number;
  opened_count: number;
  clicked_count: number;
  submitted_count: number;
  open_rate_percent: number;
  click_rate_percent: number;
  compromise_rate_percent: number;
  created_at: string;
}

interface Template {
  id: string;
  name: string;
  category: string;
  subject: string;
  sender: string;
}

export default function PhishingPage() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);

  // Form State
  const [name, setName] = useState("");
  const [selectedTemplateId, setSelectedTemplateId] = useState("it_password_reset");

  useEffect(() => {
    loadData();
  }, []);

  async function loadData() {
    try {
      setIsLoading(true);
      const [campRes, tmplRes] = await Promise.all([
        api.getPhishingCampaigns(),
        api.getPhishingTemplates()
      ]);
      setCampaigns(Array.isArray(campRes) ? campRes : []);
      setTemplates(Array.isArray(tmplRes) ? tmplRes : (tmplRes as any)?.templates || []);
    } catch (err) {
      console.error("Failed to load phishing data:", err);
    } finally {
      setIsLoading(false);
    }
  }

  async function handleLaunchCampaign(e: React.FormEvent) {
    e.preventDefault();
    if (!name) return;
    try {
      setActionLoading(true);
      await api.createPhishingCampaign({
        name,
        template_id: selectedTemplateId
      });
      setIsModalOpen(false);
      setName("");
      await loadData();
    } catch (err: any) {
      alert(`Launch failed: ${err.message || err}`);
    } finally {
      setActionLoading(false);
    }
  }

  const totalSent = campaigns.reduce((acc, c) => acc + (c.sent_count || 0), 0);
  const totalClicked = campaigns.reduce((acc, c) => acc + (c.clicked_count || 0), 0);
  const totalSubmitted = campaigns.reduce((acc, c) => acc + (c.submitted_count || 0), 0);
  const avgClickRate = totalSent > 0 ? ((totalClicked / totalSent) * 100).toFixed(1) : "0.0";
  const avgCompromiseRate = totalSent > 0 ? ((totalSubmitted / totalSent) * 100).toFixed(1) : "0.0";

  const selectedTemplate = templates.find((t) => t.id === selectedTemplateId);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <PageHeader
          title="Social Engineering & Phishing Suite"
          description="Simulate real-world adversary spear-phishing campaigns to measure organizational click-through resilience and initial access risks."
        />
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadData()}
            disabled={isLoading}
            className="p-2.5 rounded-xl border border-white/[0.08] bg-white/[0.02] hover:bg-white/[0.06] text-white/70 hover:text-white transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
          </button>
          <button
            onClick={() => setIsModalOpen(true)}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-sm text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.02]"
          >
            <Plus className="w-4 h-4" />
            Launch Campaign
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Active Campaigns"
          value={campaigns.length}
          subtitle="Awareness exercises run"
          icon={Mail}
        />
        <MetricCard
          title="Simulated Lures Sent"
          value={totalSent}
          subtitle="Corporate recipients reached"
          icon={Send}
        />
        <MetricCard
          title="Avg. Click-Through Rate"
          value={`${avgClickRate}%`}
          subtitle="Link clicks recorded"
          icon={MousePointer}
          trend={Number(avgClickRate) > 20 ? "warning" : "healthy"}
        />
        <MetricCard
          title="Compromise Index"
          value={`${avgCompromiseRate}%`}
          subtitle="Simulated cred submissions"
          icon={AlertOctagon}
          trend={Number(avgCompromiseRate) > 10 ? "critical" : "healthy"}
        />
      </div>

      {/* Campaigns Table */}
      <div className="rounded-2xl border border-white/[0.08] bg-white/[0.02] overflow-hidden backdrop-blur-xl">
        <div className="px-6 py-4 border-b border-white/[0.06] flex items-center justify-between">
          <h2 className="font-semibold text-sm text-white/90">Campaign History & Awareness Funnel</h2>
          <span className="text-xs text-white/40">{campaigns.length} total campaigns</span>
        </div>

        {isLoading ? (
          <div className="p-12 text-center text-white/40 text-sm">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-3 text-indigo-400" />
            Loading phishing campaigns...
          </div>
        ) : campaigns.length === 0 ? (
          <div className="p-12 text-center">
            <Mail className="w-10 h-10 text-white/20 mx-auto mb-3" />
            <h3 className="text-white/80 font-medium text-sm">No campaigns launched yet</h3>
            <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
              Test your workforce with non-destructive, educational email phishing lures.
            </p>
            <button
              onClick={() => setIsModalOpen(true)}
              className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-white/[0.06] hover:bg-white/[0.1] text-xs font-semibold text-white transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Launch First Campaign
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-white/[0.01] text-white/40 uppercase text-[10px] tracking-wider border-b border-white/[0.04]">
                <tr>
                  <th className="px-6 py-3">Campaign Name & Subject</th>
                  <th className="px-6 py-3">Target Size</th>
                  <th className="px-6 py-3">Open Rate</th>
                  <th className="px-6 py-3">Click Rate</th>
                  <th className="px-6 py-3">Compromise Rate</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {campaigns.map((c) => (
                  <tr key={c.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4">
                      <div className="font-medium text-white/95">{c.name}</div>
                      <div className="text-xs text-white/40 mt-0.5 truncate max-w-xs">{c.subject}</div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center gap-1.5 text-xs text-white/80 font-mono">
                        <Users className="w-3.5 h-3.5 text-white/40" />
                        {c.sent_count} employees
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-white/90">{c.open_rate_percent}%</span>
                        <div className="w-16 h-1.5 rounded-full bg-white/10 overflow-hidden">
                          <div
                            className="h-full bg-blue-500 rounded-full"
                            style={{ width: `${Math.min(c.open_rate_percent, 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-amber-400">{c.click_rate_percent}%</span>
                        <div className="w-16 h-1.5 rounded-full bg-white/10 overflow-hidden">
                          <div
                            className="h-full bg-amber-500 rounded-full"
                            style={{ width: `${Math.min(c.click_rate_percent, 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-rose-400">{c.compromise_rate_percent}%</span>
                        <div className="w-16 h-1.5 rounded-full bg-white/10 overflow-hidden">
                          <div
                            className="h-full bg-rose-500 rounded-full"
                            style={{ width: `${Math.min(c.compromise_rate_percent, 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                        {c.status}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-right text-xs text-white/40 font-mono">
                      {new Date(c.created_at).toLocaleDateString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Launch Campaign Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="w-full max-w-lg rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
              <div className="flex items-center gap-2">
                <Mail className="w-5 h-5 text-indigo-400" />
                <h3 className="font-bold text-base text-white">Launch Phishing Simulation</h3>
              </div>
              <button
                onClick={() => setIsModalOpen(false)}
                className="p-1 rounded-lg text-white/40 hover:text-white hover:bg-white/[0.06] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleLaunchCampaign} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Campaign Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Q4 Executive Phishing Resilience Assessment"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500 transition-colors"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">Select Lure Template *</label>
                <div className="space-y-2">
                  {templates.map((t) => (
                    <div
                      key={t.id}
                      onClick={() => setSelectedTemplateId(t.id)}
                      className={`p-3 rounded-xl border cursor-pointer transition-all ${
                        selectedTemplateId === t.id
                          ? "border-indigo-500 bg-indigo-500/10 text-white"
                          : "border-white/[0.06] bg-white/[0.02] text-white/70 hover:bg-white/[0.04]"
                      }`}
                    >
                      <div className="flex items-center justify-between mb-0.5">
                        <span className="text-xs font-semibold">{t.name}</span>
                        <span className="text-[10px] text-white/40 font-mono">{t.category}</span>
                      </div>
                      <p className="text-[11px] text-white/40 truncate">{t.subject}</p>
                    </div>
                  ))}
                </div>
              </div>

              {selectedTemplate && (
                <div className="p-3 rounded-xl bg-black/40 border border-white/[0.06] text-xs space-y-1">
                  <div className="text-white/40 font-mono text-[10px]">SENDER PROFILE:</div>
                  <div className="text-white/80 font-mono text-[11px]">{selectedTemplate.sender}</div>
                </div>
              )}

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
                  disabled={actionLoading}
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 text-xs font-semibold text-white shadow-lg shadow-indigo-500/20 transition-all"
                >
                  {actionLoading ? "Launching..." : "Dispatch Campaign"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
