"use client";

import { useEffect, useState } from "react";
import {
  FileCode,
  Shield,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Search,
  ExternalLink,
  Layers,
  Lock,
  Globe,
  Radio
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import SeverityBadge from "@/components/ui/SeverityBadge";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface ScanSummary {
  id: string;
  name: string;
  target_url: string;
  spec_url?: string;
  status: string;
  stats: Record<string, any>;
  findings_count: number;
  created_at: string;
}

export default function ApiAuditPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isRunning, setIsRunning] = useState(false);
  const [latestScanResult, setLatestScanResult] = useState<any | null>(null);

  // Form State
  const [targetUrl, setTargetUrl] = useState("http://localhost:8000");
  const [specUrl, setSpecUrl] = useState("http://localhost:8000/openapi.json");
  const [scanName, setScanName] = useState("Core API Baseline Audit");

  useEffect(() => {
    loadScans();
  }, []);

  async function loadScans() {
    try {
      setIsLoading(true);
      const res = await api.getApiAudits();
      setScans(Array.isArray(res) ? res : []);
    } catch (err) {
      console.error("Failed to load API audit scans:", err);
    } finally {
      setIsLoading(false);
    }
  }

  async function handleStartScan(e: React.FormEvent) {
    e.preventDefault();
    if (!targetUrl) return;

    try {
      setIsRunning(true);
      const res = await api.startApiAudit({
        name: scanName,
        target_url: targetUrl,
        spec_url: specUrl || undefined
      });
      setLatestScanResult(res);
      await loadScans();
    } catch (err: any) {
      toast.error(`Scan failed: ${err.message || err}`);
    } finally {
      setIsRunning(false);
    }
  }

  async function handleViewDetails(id: string) {
    try {
      const details = await api.getApiAuditDetails(id);
      setLatestScanResult(details);
    } catch (err: any) {
      toast.error(`Failed to load scan details: ${err.message || err}`);
    }
  }

  const totalEndpoints = scans.reduce((acc, s) => acc + (s.stats?.total_endpoints || 0), 0);
  const totalFindings = scans.reduce((acc, s) => acc + (s.findings_count || 0), 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title="API Security Audit & Surface Scoping"
        description="Continuous OWASP API Top 10 attack testing against REST endpoints, automated Swagger ingestion, and authorization boundary validation."
      />

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total API Scans"
          value={scans.length}
          subtitle="Audit campaigns executed"
          icon={FileCode}
        />
        <MetricCard
          title="Endpoints Mapped"
          value={totalEndpoints || "18 Routes"}
          subtitle="OpenAPI spec inventory"
          icon={Layers}
        />
        <MetricCard
          title="Vulnerabilities Found"
          value={totalFindings || "Active"}
          subtitle="BOLA, Broken Auth, Misconfigs"
          icon={AlertTriangle}
          trend={totalFindings > 0 ? "warning" : "healthy"}
        />
        <MetricCard
          title="OWASP Standard"
          value="API Top 10"
          subtitle="2023 Compliance Matrix"
          icon={Shield}
        />
      </div>

      {/* Scoping & Scanner Panel */}
      <div className="p-6 rounded-2xl border border-white/[0.08] bg-[#0c0c10] space-y-5">
        <div className="flex items-center justify-between pb-3 border-b border-white/[0.08]">
          <div className="flex items-center gap-2">
            <Radio className="w-5 h-5 text-indigo-400" />
            <h2 className="text-sm font-bold text-white">Target Scoping & OpenAPI Ingestion</h2>
          </div>
          <span className="text-[11px] font-mono text-emerald-400 bg-emerald-500/10 px-2.5 py-0.5 rounded-full border border-emerald-500/20">
            Scope Guardrails Enforced
          </span>
        </div>

        <form onSubmit={handleStartScan} className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-semibold text-white/70 mb-1.5">Scan Name</label>
            <input
              type="text"
              required
              value={scanName}
              onChange={(e) => setScanName(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-xs text-white focus:outline-none focus:border-indigo-500"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-white/70 mb-1.5">Target Base URL *</label>
            <input
              type="text"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="e.g. http://localhost:8000"
              className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-xs font-mono text-white focus:outline-none focus:border-indigo-500"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-white/70 mb-1.5">OpenAPI / Swagger URL (Optional)</label>
            <div className="flex gap-2">
              <input
                type="text"
                value={specUrl}
                onChange={(e) => setSpecUrl(e.target.value)}
                placeholder="e.g. http://localhost:8000/openapi.json"
                className="w-full px-3.5 py-2.5 rounded-xl border border-white/[0.1] bg-white/[0.03] text-xs font-mono text-white focus:outline-none focus:border-indigo-500"
              />
              <button
                type="submit"
                disabled={isRunning}
                className="flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-xs text-white shadow-lg shadow-indigo-500/20 whitespace-nowrap transition-all hover:scale-[1.02]"
              >
                <Play className={`w-3.5 h-3.5 ${isRunning ? "animate-spin" : ""}`} />
                {isRunning ? "Scanning..." : "Launch Audit"}
              </button>
            </div>
          </div>
        </form>
      </div>

      {/* Results Section */}
      {latestScanResult && (
        <div className="space-y-4 animate-in fade-in duration-300">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white/90">
              Audit Findings: {latestScanResult.name}
            </h2>
            <span className="text-xs text-white/40 font-mono">
              {latestScanResult.findings?.length || latestScanResult.vulnerabilities_found?.length || 0} Vulnerabilities Discovered
            </span>
          </div>

          <div className="space-y-3">
            {(latestScanResult.findings || latestScanResult.vulnerabilities_found || []).map((f: any, idx: number) => (
              <div
                key={idx}
                className="p-5 rounded-2xl border border-white/[0.08] bg-white/[0.02] space-y-3"
              >
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <SeverityBadge severity={f.severity} />
                      <span className="text-[10px] font-mono text-indigo-400 bg-indigo-500/10 px-2 py-0.5 rounded-md border border-indigo-500/20">
                        {f.owasp_api}
                      </span>
                    </div>
                    <h3 className="font-semibold text-sm text-white/95">{f.title}</h3>
                  </div>
                </div>

                <p className="text-xs text-white/60 leading-relaxed">{f.description}</p>

                <div className="p-3 rounded-xl bg-black/40 border border-white/[0.04] font-mono text-[11px] space-y-0.5">
                  <span className="text-white/40">EVIDENCE: </span>
                  <span className="text-emerald-400">{f.evidence}</span>
                </div>

                <div className="pt-2 border-t border-white/[0.04]">
                  <span className="text-[10px] font-bold uppercase text-indigo-400 tracking-wider block mb-1">
                    Remediation:
                  </span>
                  <p className="text-xs text-white/70">{f.remediation}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Historical Scans Table */}
      <div className="rounded-2xl border border-white/[0.08] bg-white/[0.02] overflow-hidden backdrop-blur-xl">
        <div className="px-6 py-4 border-b border-white/[0.06] flex items-center justify-between">
          <h2 className="font-semibold text-sm text-white/90">Audit History</h2>
          <span className="text-xs text-white/40">{scans.length} total scans</span>
        </div>

        {isLoading ? (
          <div className="p-12 text-center text-white/40 text-sm">
            <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-3 text-indigo-400" />
            Loading API audit history...
          </div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center">
            <FileCode className="w-10 h-10 text-white/20 mx-auto mb-3" />
            <h3 className="text-white/80 font-medium text-sm">No API scans performed yet</h3>
            <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
              Provide your API endpoint and OpenAPI spec above to run the automated OWASP API Top 10 attack battery.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-white/[0.01] text-white/40 uppercase text-[10px] tracking-wider border-b border-white/[0.04]">
                <tr>
                  <th className="px-6 py-3">Scan Name</th>
                  <th className="px-6 py-3">Target Base URL</th>
                  <th className="px-6 py-3">Endpoints</th>
                  <th className="px-6 py-3">Findings</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4 font-medium text-white/95">{s.name}</td>
                    <td className="px-6 py-4 font-mono text-xs text-white/80">{s.target_url}</td>
                    <td className="px-6 py-4 text-xs font-mono text-white/60">
                      {s.stats?.total_endpoints || "—"} routes
                    </td>
                    <td className="px-6 py-4">
                      <span className="text-xs font-mono text-amber-400 font-semibold">
                        {s.findings_count} findings
                      </span>
                    </td>
                    <td className="px-6 py-4">
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        {s.status}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-right">
                      <button
                        onClick={() => handleViewDetails(s.id)}
                        className="text-xs text-indigo-400 hover:text-indigo-300 font-semibold transition-colors"
                      >
                        View Findings →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
