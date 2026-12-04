"use client";

import { useEffect, useState } from "react";
import {
  Mail,
  Send,
  Users,
  MousePointer,
  AlertOctagon,
  Plus,
  RefreshCw,
  X,
  Eye,
  Trash2,
  CheckCircle2,
  AlertCircle,
  ExternalLink,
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

const DEFAULT_RECIPIENTS_CSV = [
  "alex.chen@company.local,Alex,Finance",
  "sarah.smith@company.local,Sarah,DevOps",
  "michael.j@company.local,Michael,Legal",
  "emily.watson@company.local,Emily,Sales",
].join("\n");

function parseRecipientsCsv(raw: string): { email: string; first_name: string; department: string }[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [email = "", first_name = "Employee", department = "General"] = line
        .split(",")
        .map((s) => s.trim());
      return { email, first_name: first_name || "Employee", department: department || "General" };
    });
}

export default function PhishingPage() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [banner, setBanner] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  // Create Form State
  const [name, setName] = useState("");
  const [selectedTemplateId, setSelectedTemplateId] = useState("it_password_reset");
  const [recipientsCsv, setRecipientsCsv] = useState(DEFAULT_RECIPIENTS_CSV);
  const [sendEmails, setSendEmails] = useState(false);
  const [previewHtml, setPreviewHtml] = useState<string>("");

  // Campaign Detail Modal
  const [detailCampaign, setDetailCampaign] = useState<any | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  useEffect(() => {
    if (!isModalOpen) return;
    let cancelled = false;
    api
      .previewPhishingTemplate({ template_id: selectedTemplateId, first_name: "Alex", department: "Finance" })
      .then((res) => {
        if (!cancelled && res?.html_preview) setPreviewHtml(res.html_preview);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isModalOpen, selectedTemplateId]);

  async function loadData() {
    try {
      setIsLoading(true);
      const [campRes, tmplRes] = await Promise.all([
        api.getPhishingCampaigns(),
        api.getPhishingTemplates(),
      ]);
      setCampaigns(Array.isArray(campRes) ? campRes : []);
      setTemplates(Array.isArray(tmplRes) ? tmplRes : (tmplRes as any)?.templates || []);
    } catch (err: any) {
      setBanner({ kind: "error", text: `Failed to load phishing campaigns: ${err.message || err}` });
    } finally {
      setIsLoading(false);
    }
  }

  async function handleLaunchCampaign(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    const targets = parseRecipientsCsv(recipientsCsv);
    if (targets.length === 0) {
      setBanner({ kind: "error", text: "Provide at least one target recipient line (email,first_name,department)." });
      return;
    }

    try {
      setActionLoading(true);
      const res = await api.createPhishingCampaign({
        name: name.trim(),
        template_id: selectedTemplateId,
        targets,
        send_emails: sendEmails,
        base_url: typeof window !== "undefined" ? `${window.location.origin}/api/proxy` : undefined,
      });
      setIsModalOpen(false);
      setName("");
      setBanner({
        kind: "success",
        text: `${res?.message || "Campaign launched"} (mode: ${res?.delivery?.mode || "simulation"})`,
      });
      await loadData();
    } catch (err: any) {
      setBanner({ kind: "error", text: `Launch failed: ${err.message || err}` });
    } finally {
      setActionLoading(false);
    }
  }

  async function openCampaignDetail(id: string) {
    try {
      setLoadingDetail(true);
      const details = await api.getPhishingCampaign(id);
      setDetailCampaign(details);
    } catch (err: any) {
      setBanner({ kind: "error", text: `Failed to load campaign details: ${err.message || err}` });
    } finally {
      setLoadingDetail(false);
    }
  }

  async function handleCompleteCampaign(id: string) {
    try {
      await api.updatePhishingCampaignStatus(id, "COMPLETED");
      setBanner({ kind: "success", text: "Campaign marked COMPLETED." });
      await loadData();
      if (detailCampaign?.id === id) await openCampaignDetail(id);
    } catch (err: any) {
      setBanner({ kind: "error", text: `Update failed: ${err.message || err}` });
    }
  }

  async function handleDeleteCampaign(id: string) {
    try {
      await api.deletePhishingCampaign(id);
      if (detailCampaign?.id === id) setDetailCampaign(null);
      setBanner({ kind: "success", text: "Campaign deleted." });
      await loadData();
    } catch (err: any) {
      setBanner({ kind: "error", text: `Delete failed: ${err.message || err}` });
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
          description="Email-based initial access campaigns (T1566) with custom recipient funnels, SMTP/simulation delivery, and live tracking telemetry."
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

      {banner && (
        <div
          className={`p-4 rounded-xl border text-sm flex items-center justify-between gap-3 ${
            banner.kind === "error"
              ? "bg-red-500/10 border-red-500/20 text-red-400"
              : "bg-emerald-500/10 border-emerald-500/20 text-emerald-400"
          }`}
        >
          <div className="flex items-center gap-3">
            {banner.kind === "error" ? (
              <AlertCircle className="w-5 h-5 flex-shrink-0" />
            ) : (
              <CheckCircle2 className="w-5 h-5 flex-shrink-0" />
            )}
            <span>{banner.text}</span>
          </div>
          <button onClick={() => setBanner(null)} className="text-white/50 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Campaigns"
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
          <h2 className="font-semibold text-sm text-white/90">Campaign History &amp; Awareness Funnel</h2>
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
                  <th className="px-6 py-3">Campaign Name &amp; Subject</th>
                  <th className="px-6 py-3">Target Size</th>
                  <th className="px-6 py-3">Open Rate</th>
                  <th className="px-6 py-3">Click Rate</th>
                  <th className="px-6 py-3">Compromise Rate</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Actions</th>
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
                        {c.sent_count} targets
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
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold ${
                          c.status === "ACTIVE"
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : "bg-white/[0.06] text-white/70 border border-white/[0.1]"
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            c.status === "ACTIVE" ? "bg-emerald-400" : "bg-white/40"
                          }`}
                        />
                        {c.status}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => openCampaignDetail(c.id)}
                          className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-indigo-400 transition-colors"
                          title="Inspect Target Funnel"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                        {c.status === "ACTIVE" && (
                          <button
                            onClick={() => handleCompleteCampaign(c.id)}
                            className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-white/[0.08] text-white/70 hover:text-emerald-400 transition-colors"
                            title="Mark Completed"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                        <button
                          onClick={() => handleDeleteCampaign(c.id)}
                          className="p-1.5 rounded-lg border border-white/[0.08] hover:bg-red-500/10 text-white/70 hover:text-red-400 transition-colors"
                          title="Delete Campaign"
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

      {/* Launch Campaign Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-5">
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
                  className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-sm focus:outline-none focus:border-indigo-500"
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

              {selectedTemplate && previewHtml && (
                <div className="rounded-xl bg-black/40 border border-white/[0.06] p-3 space-y-2">
                  <div className="flex items-center justify-between text-[10px] font-mono text-white/40">
                    <span>SENDER: {selectedTemplate.sender}</span>
                    <span>SANDBOXED LURE PREVIEW</span>
                  </div>
                  <iframe
                    title="Phishing Lure Preview"
                    sandbox=""
                    srcDoc={`<div style="font-family:sans-serif;color:#e5e7eb;font-size:13px;padding:8px;">${previewHtml}</div>`}
                    className="w-full h-36 rounded-lg bg-[#141418] border border-white/[0.06]"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-white/70 mb-1.5">
                  Target Recipients (CSV: email,first_name,department) *
                </label>
                <textarea
                  rows={4}
                  value={recipientsCsv}
                  onChange={(e) => setRecipientsCsv(e.target.value)}
                  className="w-full px-3.5 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-white text-xs font-mono focus:outline-none focus:border-indigo-500"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-white/70 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sendEmails}
                  onChange={(e) => setSendEmails(e.target.checked)}
                  className="rounded border-white/20"
                />
                Dispatch live emails via configured SMTP_SERVER (leave unchecked for safe simulation telemetry)
              </label>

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

      {/* Campaign Target Funnel Detail Modal */}
      {(detailCampaign || loadingDetail) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-2xl border border-white/[0.1] bg-[#0c0c0e] p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
              <div>
                <h3 className="font-bold text-base text-white">
                  {detailCampaign ? detailCampaign.name : "Loading Campaign..."}
                </h3>
                {detailCampaign && (
                  <p className="text-xs text-white/40 mt-0.5">{detailCampaign.subject}</p>
                )}
              </div>
              <button
                onClick={() => setDetailCampaign(null)}
                className="p-1 rounded-lg text-white/40 hover:text-white hover:bg-white/[0.06]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {loadingDetail ? (
              <div className="p-10 text-center text-xs text-white/40">Loading recipient funnel...</div>
            ) : (
              detailCampaign && (
                <>
                  {Array.isArray(detailCampaign.department_breakdown) &&
                    detailCampaign.department_breakdown.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-white/70 mb-2">Department Breakdown</h4>
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                          {detailCampaign.department_breakdown.map((d: any) => (
                            <div
                              key={d.department}
                              className="p-3 rounded-xl border border-white/[0.06] bg-white/[0.02] text-xs"
                            >
                              <div className="font-semibold text-white/90">{d.department}</div>
                              <div className="text-[11px] text-white/50 mt-1">
                                Sent: {d.total} &bull; Clicked: {d.clicked} &bull; Sub: {d.submitted}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  <div>
                    <h4 className="text-xs font-semibold text-white/70 mb-2">Recipient Funnel</h4>
                    <div className="space-y-2">
                      {(detailCampaign.targets || []).map((t: any) => (
                        <div
                          key={t.id}
                          className="p-3 rounded-xl border border-white/[0.06] bg-white/[0.02] flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                        >
                          <div>
                            <div className="text-xs font-medium text-white/90">
                              {t.first_name} ({t.email})
                            </div>
                            <div className="text-[11px] text-white/40">{t.department}</div>
                          </div>
                          <div className="flex items-center gap-3">
                            <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-white/[0.06] text-white/80">
                              {t.status}
                            </span>
                            <a
                              href={`/api/proxy/api/v1/phishing/track/click/${t.tracking_token}`}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] text-indigo-400 hover:underline"
                            >
                              Test Click <ExternalLink className="w-3 h-3" />
                            </a>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
}
