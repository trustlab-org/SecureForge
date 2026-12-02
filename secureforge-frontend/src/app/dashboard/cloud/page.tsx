"use client";

import { useEffect, useState } from "react";
import {
  Cloud,
  Layers,
  Shield,
  Target,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
  Lock,
  Unlock,
  Key,
  HardDrive
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import SeverityBadge from "@/components/ui/SeverityBadge";
import { api } from "@/lib/api";

const CLOUD_VECTORS = [
  {
    id: "aws_iam_escalation",
    name: "IAM Privilege Escalation Chains",
    subtitle: "Pacu-style escalation paths (CreatePolicyVersion, AttachPolicy, PassRole)",
    tactic: "Privilege Escalation",
    mitre: "T1078.004",
    defaultTarget: "aws-account-prod-01",
    icon: Key,
    color: "from-amber-500/20 to-orange-500/20 text-amber-400 border-amber-500/30"
  },
  {
    id: "aws_imds_audit",
    name: "AWS IMDSv1 vs IMDSv2 Token Access",
    subtitle: "SSRF-to-Metadata temporary credential extraction simulation",
    tactic: "Credential Access",
    mitre: "T1552.005",
    defaultTarget: "169.254.169.254",
    icon: Unlock,
    color: "from-rose-500/20 to-pink-500/20 text-rose-400 border-rose-500/30"
  },
  {
    id: "aws_s3_audit",
    name: "S3 Bucket Public Exposure & ACL Leak",
    subtitle: "Anonymous object listing and bucket policy vulnerability scan",
    tactic: "Collection",
    mitre: "T1530",
    defaultTarget: "secureforge-backup-eval",
    icon: HardDrive,
    color: "from-blue-500/20 to-indigo-500/20 text-blue-400 border-blue-500/30"
  }
];

export default function CloudVectorsPage() {
  const [selectedVector, setSelectedVector] = useState(CLOUD_VECTORS[0]);
  const [target, setTarget] = useState(CLOUD_VECTORS[0].defaultTarget);
  const [isRunning, setIsRunning] = useState(false);
  const [results, setResults] = useState<any | null>(null);

  function handleSelectVector(v: typeof CLOUD_VECTORS[0]) {
    setSelectedVector(v);
    setTarget(v.defaultTarget);
    setResults(null);
  }

  async function handleSimulate() {
    try {
      setIsRunning(true);
      const res = await api.runCloudSimulation({
        module: selectedVector.id,
        target
      });
      setResults(res);
    } catch (err: any) {
      alert(`Simulation failed: ${err.message || err}`);
    } finally {
      setIsRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud Attack Vectors (AWS)"
        description="Continuous adversary emulation for AWS cloud infrastructure, IAM privilege escalation chains, and bucket access control."
      />

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Cloud Vectors"
          value="3 Active"
          subtitle="IAM, IMDS, S3 Modules"
          icon={Cloud}
        />
        <MetricCard
          title="IAM Escalation Paths"
          value="12 Chains"
          subtitle="Pacu / Rhino Security Suite"
          icon={Key}
        />
        <MetricCard
          title="IMDS Policy"
          value="IMDSv2 Enforced"
          subtitle="Hop limit: 1 / Tokens required"
          icon={Lock}
          trend="healthy"
        />
        <MetricCard
          title="GuardDuty Coverage"
          value="Validated"
          subtitle="CloudTrail telemetry active"
          icon={Shield}
        />
      </div>

      {/* Main Interactive Studio */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Vector Selection Palette */}
        <div className="lg:col-span-1 space-y-4">
          <h2 className="text-sm font-semibold text-white/90">Select Cloud Attack Vector</h2>
          <div className="space-y-3">
            {CLOUD_VECTORS.map((v) => {
              const Icon = v.icon;
              const isSelected = selectedVector.id === v.id;
              return (
                <div
                  key={v.id}
                  onClick={() => handleSelectVector(v)}
                  className={`p-4 rounded-2xl border cursor-pointer transition-all ${
                    isSelected
                      ? "border-indigo-500 bg-white/[0.04] shadow-lg shadow-indigo-500/10"
                      : "border-white/[0.06] bg-white/[0.02] hover:bg-white/[0.04]"
                  }`}
                >
                  <div className="flex items-start gap-3">
                    <div className={`p-2 rounded-xl border bg-gradient-to-br ${v.color} flex-shrink-0`}>
                      <Icon className="w-4 h-4" />
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[10px] font-mono uppercase tracking-wider text-white/40">
                          {v.mitre}
                        </span>
                        <span className="text-[10px] font-medium text-indigo-400">
                          {v.tactic}
                        </span>
                      </div>
                      <h3 className="font-semibold text-xs text-white/95">{v.name}</h3>
                      <p className="text-[11px] text-white/40 mt-1 leading-relaxed">{v.subtitle}</p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Launcher Panel */}
          <div className="p-5 rounded-2xl border border-white/[0.08] bg-[#0c0c10] space-y-4">
            <h3 className="text-xs font-semibold text-white/80">Configure & Launch Simulation</h3>
            <div>
              <label className="block text-[11px] font-medium text-white/60 mb-1.5">
                Target Resource / Account
              </label>
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="Target identifier"
                className="w-full px-3 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-xs font-mono text-white focus:outline-none focus:border-indigo-500"
              />
            </div>
            <button
              onClick={handleSimulate}
              disabled={isRunning || !target}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-xs text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.01]"
            >
              <Play className={`w-3.5 h-3.5 ${isRunning ? "animate-spin" : ""}`} />
              {isRunning ? "Simulating Cloud Attack..." : "Launch Cloud Vector"}
            </button>
          </div>
        </div>

        {/* Right: Telemetry & Findings Window */}
        <div className="lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white/90">Emulation Findings & Evidence</h2>
            {results && (
              <span className="text-xs text-white/40 font-mono">
                Duration: {results.duration_s?.toFixed(2)}s • {results.findings?.length || 0} Findings
              </span>
            )}
          </div>

          {isRunning ? (
            <div className="p-16 rounded-2xl border border-white/[0.08] bg-white/[0.02] text-center">
              <RefreshCw className="w-8 h-8 animate-spin mx-auto mb-3 text-indigo-400" />
              <h3 className="text-sm font-semibold text-white/80">Simulating {selectedVector.name}</h3>
              <p className="text-xs text-white/40 mt-1 max-w-sm mx-auto">
                Validating cloud detection barriers, CloudTrail events, and IAM boundary permissions...
              </p>
            </div>
          ) : results ? (
            <div className="space-y-3">
              {(results.findings || []).map((finding: any, idx: number) => (
                <div
                  key={idx}
                  className="p-5 rounded-2xl border border-white/[0.08] bg-white/[0.02] space-y-3"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={finding.severity} />
                        <span className="text-[10px] font-mono text-white/40">{finding.mitre_id}</span>
                      </div>
                      <h4 className="font-semibold text-sm text-white/95">{finding.title}</h4>
                    </div>
                  </div>

                  <p className="text-xs text-white/60 leading-relaxed">{finding.description}</p>

                  <div className="p-3 rounded-xl bg-black/40 border border-white/[0.04] space-y-1 font-mono text-[11px]">
                    <div className="text-white/40">EVIDENCE TELEMETRY:</div>
                    <div className="text-emerald-400">{finding.evidence}</div>
                  </div>

                  <div className="pt-2 border-t border-white/[0.04]">
                    <span className="text-[10px] font-bold uppercase text-indigo-400 tracking-wider block mb-1">
                      Remediation Action:
                    </span>
                    <p className="text-xs text-white/70">{finding.remediation}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-16 rounded-2xl border border-white/[0.08] bg-white/[0.02] text-center">
              <Cloud className="w-10 h-10 text-white/20 mx-auto mb-3" />
              <h3 className="text-white/80 font-medium text-sm">Ready for Cloud Emulation</h3>
              <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
                Select a vector from the left palette and click &ldquo;Launch Cloud Vector&rdquo; to test your AWS detection barriers.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
