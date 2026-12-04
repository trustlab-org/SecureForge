"use client";

import { useEffect, useState } from "react";
import {
  Cloud,
  Shield,
  Play,
  RefreshCw,
  Lock,
  Unlock,
  Key,
  HardDrive,
  AlertCircle,
  History,
  Settings2,
} from "lucide-react";
import PageHeader from "@/components/ui/PageHeader";
import MetricCard from "@/components/MetricCard";
import SeverityBadge from "@/components/ui/SeverityBadge";
import { api } from "@/lib/api";

interface CloudVectorMeta {
  id: string;
  name: string;
  subtitle: string;
  tactic: string;
  mitre: string;
  defaultTarget: string;
  icon: any;
  color: string;
}

const CLOUD_VECTORS: CloudVectorMeta[] = [
  {
    id: "aws_iam_escalation",
    name: "IAM Privilege Escalation Chains",
    subtitle: "Pacu/Rhino escalation paths + explicit Deny & wildcard policy evaluation",
    tactic: "Privilege Escalation",
    mitre: "T1078.004",
    defaultTarget: "aws-account-prod-01",
    icon: Key,
    color: "from-amber-500/20 to-orange-500/20 text-amber-400 border-amber-500/30",
  },
  {
    id: "aws_imds_audit",
    name: "AWS IMDSv1 vs IMDSv2 Token Access",
    subtitle: "SSRF-to-Metadata credential extraction & IMDSv2 hop-limit checks",
    tactic: "Credential Access",
    mitre: "T1552.005",
    defaultTarget: "169.254.169.254",
    icon: Unlock,
    color: "from-rose-500/20 to-pink-500/20 text-rose-400 border-rose-500/30",
  },
  {
    id: "aws_s3_audit",
    name: "S3 Bucket Public Exposure, ACL & Policy Leak",
    subtitle: "Anonymous object listing, bucket ACL/policy leak & sensitive key probes",
    tactic: "Collection",
    mitre: "T1530",
    defaultTarget: "secureforge-backup-eval",
    icon: HardDrive,
    color: "from-blue-500/20 to-indigo-500/20 text-blue-400 border-blue-500/30",
  },
  {
    id: "aws_misconfig_audit",
    name: "AWS Infrastructure Misconfiguration Baseline",
    subtitle: "Open Security Groups, CloudTrail, EBS/RDS encryption, KMS & Root MFA",
    tactic: "Defense Evasion",
    mitre: "T1562.008",
    defaultTarget: "aws-account-prod-01",
    icon: Settings2,
    color: "from-cyan-500/20 to-teal-500/20 text-cyan-400 border-cyan-500/30",
  },
];

const SAMPLE_IAM_POLICY_PRIV_ESC = JSON.stringify(
  {
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: ["iam:AttachRolePolicy", "iam:PassRole", "ec2:RunInstances"], Resource: "*" },
    ],
  },
  null,
  2
);

const SAMPLE_IAM_POLICY_DENY_GUARDED = JSON.stringify(
  {
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: ["s3:GetObject", "iam:AttachUserPolicy"], Resource: "*" },
      { Effect: "Deny", Action: ["iam:AttachUserPolicy"], Resource: "*" },
    ],
  },
  null,
  2
);

const SAMPLE_HARDENED_CONFIG = JSON.stringify(
  {
    security_groups: [{ group_id: "sg-0secure", name: "app-private", cidr: "10.0.0.0/8", port: 443 }],
    cloudtrail: { enabled: true, multi_region: true, log_file_validation: true },
    ebs_encrypted_default: true,
    rds_instances: [{ id: "prod-db-01", publicly_accessible: false, storage_encrypted: true }],
    root_mfa_enabled: true,
    kms_key_rotation: true,
    iam_stale_keys_days: 30,
  },
  null,
  2
);

export default function CloudVectorsPage() {
  const [selectedVector, setSelectedVector] = useState<CloudVectorMeta>(CLOUD_VECTORS[0]);
  const [target, setTarget] = useState(CLOUD_VECTORS[0].defaultTarget);
  const [isRunning, setIsRunning] = useState(false);
  const [results, setResults] = useState<any | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Live backend state
  const [iamCatalogCount, setIamCatalogCount] = useState<number>(12);
  const [moduleCount, setModuleCount] = useState<number>(CLOUD_VECTORS.length);
  const [historySummary, setHistorySummary] = useState<any>({
    total_runs: 0,
    total_findings: 0,
    imds_posture: "Not Tested",
    iam_vectors_count: 12,
  });
  const [historyRuns, setHistoryRuns] = useState<any[]>([]);

  // Per-vector options
  const [iamPolicyText, setIamPolicyText] = useState("");
  const [s3EndpointUrl, setS3EndpointUrl] = useState("");
  const [s3CheckSensitiveKeys, setS3CheckSensitiveKeys] = useState(false);
  const [configSnapshotText, setConfigSnapshotText] = useState("");

  useEffect(() => {
    loadCloudMetadata();
  }, []);

  async function loadCloudMetadata() {
    try {
      const [profRes, histRes] = await Promise.allSettled([
        api.getCloudProfiles(),
        api.getCloudHistory(10),
      ]);
      if (profRes.status === "fulfilled" && profRes.value) {
        const prof = profRes.value;
        if (Array.isArray(prof.modules)) setModuleCount(prof.modules.length);
        if (Array.isArray(prof.iam_vectors_catalog)) setIamCatalogCount(prof.iam_vectors_catalog.length);
      }
      if (histRes.status === "fulfilled" && histRes.value) {
        if (histRes.value.summary) setHistorySummary(histRes.value.summary);
        if (Array.isArray(histRes.value.runs)) setHistoryRuns(histRes.value.runs);
      }
    } catch (err) {
      console.error("Failed to fetch cloud telemetry:", err);
    }
  }

  function handleSelectVector(v: CloudVectorMeta) {
    setSelectedVector(v);
    setTarget(v.defaultTarget);
    setResults(null);
    setErrorMsg(null);
  }

  async function handleSimulate() {
    setErrorMsg(null);
    const options: Record<string, any> = {};

    if (selectedVector.id === "aws_iam_escalation" && iamPolicyText.trim()) {
      try {
        options.iam_policy = JSON.parse(iamPolicyText);
      } catch {
        setErrorMsg("Invalid IAM Policy JSON syntax. Leave blank for full vector catalog audit.");
        return;
      }
    }
    if (selectedVector.id === "aws_s3_audit") {
      if (s3EndpointUrl.trim()) options.endpoint_url = s3EndpointUrl.trim();
      if (s3CheckSensitiveKeys) options.check_sensitive_keys = true;
    }
    if (selectedVector.id === "aws_misconfig_audit" && configSnapshotText.trim()) {
      try {
        options.config_snapshot = JSON.parse(configSnapshotText);
      } catch {
        setErrorMsg("Invalid AWS Config Snapshot JSON syntax. Leave blank for baseline audit.");
        return;
      }
    }

    try {
      setIsRunning(true);
      const res = await api.runCloudSimulation({
        module: selectedVector.id,
        target: target.trim(),
        options,
      });
      setResults(res);
      await loadCloudMetadata();
    } catch (err: any) {
      setErrorMsg(`Simulation failed: ${err.message || err}`);
    } finally {
      setIsRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud Attack Vectors (AWS)"
        description="Enterprise adversary emulation for AWS IAM escalation chains, IMDSv1/v2 metadata SSRF, S3 exposure, and CIS infrastructure misconfigurations."
      />

      {errorMsg && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertCircle className="w-5 h-5 flex-shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Live Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Cloud Vectors"
          value={`${moduleCount} Active`}
          subtitle="IAM, IMDS, S3, Misconfig"
          icon={Cloud}
        />
        <MetricCard
          title="IAM Escalation Paths"
          value={`${iamCatalogCount} Chains`}
          subtitle="Pacu / Rhino Security Suite"
          icon={Key}
        />
        <MetricCard
          title="IMDS Posture"
          value={historySummary.imds_posture || "Not Tested"}
          subtitle="Derived from persisted runs"
          icon={Lock}
          trend={
            historySummary.imds_posture === "IMDSv2 Enforced"
              ? "healthy"
              : historySummary.imds_posture === "IMDSv1 Exposed"
              ? "critical"
              : undefined
          }
        />
        <MetricCard
          title="Cloud Audits Run"
          value={historySummary.total_runs ?? 0}
          subtitle={`${historySummary.total_findings ?? 0} findings persisted`}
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
                        <span className="text-[10px] font-medium text-indigo-400">{v.tactic}</span>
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
            <h3 className="text-xs font-semibold text-white/80">Configure &amp; Launch Simulation</h3>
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

            {selectedVector.id === "aws_iam_escalation" && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-white/60">
                    IAM Policy Document JSON (Optional)
                  </label>
                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      onClick={() => setIamPolicyText(SAMPLE_IAM_POLICY_PRIV_ESC)}
                      className="text-[10px] text-amber-400 hover:underline"
                    >
                      Risky Sample
                    </button>
                    <button
                      type="button"
                      onClick={() => setIamPolicyText(SAMPLE_IAM_POLICY_DENY_GUARDED)}
                      className="text-[10px] text-emerald-400 hover:underline"
                    >
                      Deny Guarded
                    </button>
                  </div>
                </div>
                <textarea
                  rows={4}
                  value={iamPolicyText}
                  onChange={(e) => setIamPolicyText(e.target.value)}
                  placeholder="Leave blank to list all 12 Pacu escalation paths..."
                  className="w-full px-3 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-[11px] font-mono text-white focus:outline-none focus:border-indigo-500 resize-y"
                />
              </div>
            )}

            {selectedVector.id === "aws_s3_audit" && (
              <div className="space-y-2.5">
                <div>
                  <label className="block text-[11px] font-medium text-white/60 mb-1">
                    Custom S3 / LocalStack Endpoint URL (Optional)
                  </label>
                  <input
                    type="text"
                    value={s3EndpointUrl}
                    onChange={(e) => setS3EndpointUrl(e.target.value)}
                    placeholder="e.g. http://127.0.0.1:4566/my-bucket"
                    className="w-full px-3 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-[11px] font-mono text-white focus:outline-none focus:border-indigo-500"
                  />
                </div>
                <label className="flex items-center gap-2 text-[11px] text-white/70 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={s3CheckSensitiveKeys}
                    onChange={(e) => setS3CheckSensitiveKeys(e.target.checked)}
                    className="rounded border-white/20"
                  />
                  Probe common sensitive artifacts (.env, terraform.tfstate, backup.sql)
                </label>
              </div>
            )}

            {selectedVector.id === "aws_misconfig_audit" && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-white/60">
                    AWS Config Snapshot JSON (Optional)
                  </label>
                  <button
                    type="button"
                    onClick={() => setConfigSnapshotText(SAMPLE_HARDENED_CONFIG)}
                    className="text-[10px] text-emerald-400 hover:underline"
                  >
                    Hardened Sample
                  </button>
                </div>
                <textarea
                  rows={4}
                  value={configSnapshotText}
                  onChange={(e) => setConfigSnapshotText(e.target.value)}
                  placeholder="Leave blank to run default insecure lab posture baseline..."
                  className="w-full px-3 py-2 rounded-xl border border-white/[0.1] bg-white/[0.03] text-[11px] font-mono text-white focus:outline-none focus:border-indigo-500 resize-y"
                />
              </div>
            )}

            <button
              onClick={handleSimulate}
              disabled={isRunning || !target.trim()}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-600 hover:from-violet-500 hover:to-indigo-500 font-semibold text-xs text-white shadow-lg shadow-indigo-500/20 transition-all hover:scale-[1.01]"
            >
              <Play className={`w-3.5 h-3.5 ${isRunning ? "animate-spin" : ""}`} />
              {isRunning ? "Simulating Cloud Attack..." : "Launch Cloud Vector"}
            </button>
          </div>
        </div>

        {/* Right: Telemetry & Findings Window */}
        <div className="lg:col-span-2 space-y-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white/90">Emulation Findings &amp; Evidence</h2>
              {results && (
                <span className="text-xs text-white/40 font-mono">
                  Duration: {results.duration_s?.toFixed(2)}s &bull; {results.findings?.length || 0} Findings
                  {typeof results.soc_score === "number" ? ` • SOC: ${results.soc_score}%` : ""}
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
                      <div className="text-emerald-400 break-all">{finding.evidence}</div>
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
              <div className="p-12 rounded-2xl border border-white/[0.08] bg-white/[0.02] text-center">
                <Cloud className="w-10 h-10 text-white/20 mx-auto mb-3" />
                <h3 className="text-white/80 font-medium text-sm">Ready for Cloud Emulation</h3>
                <p className="text-white/40 text-xs mt-1 max-w-sm mx-auto">
                  Select a vector from the left palette and click &ldquo;Launch Cloud Vector&rdquo; to evaluate your AWS controls.
                </p>
              </div>
            )}
          </div>

          {/* Persisted Cloud Run History */}
          <div className="rounded-2xl border border-white/[0.08] bg-white/[0.02] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-white/[0.06] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-indigo-400" />
                <h3 className="text-xs font-semibold text-white/90">Persisted Cloud Audit History</h3>
              </div>
              <span className="text-[11px] text-white/40">{historyRuns.length} recent runs</span>
            </div>
            {historyRuns.length === 0 ? (
              <div className="p-6 text-center text-xs text-white/40">No persisted cloud simulations yet.</div>
            ) : (
              <div className="divide-y divide-white/[0.04]">
                {historyRuns.map((run) => (
                  <div
                    key={run.id}
                    onClick={() =>
                      setResults({
                        module: run.module,
                        target: run.target,
                        duration_s: run.duration_s || 0,
                        soc_score: run.soc_score,
                        findings: run.findings || [],
                      })
                    }
                    className="px-5 py-3 hover:bg-white/[0.03] cursor-pointer flex items-center justify-between gap-4 transition-colors"
                  >
                    <div>
                      <div className="text-xs font-semibold text-white/90 font-mono">{run.module}</div>
                      <div className="text-[11px] text-white/40 mt-0.5">
                        Target: {run.target} &bull;{" "}
                        {run.created_at ? new Date(run.created_at).toLocaleString() : "—"}
                      </div>
                    </div>
                    <div className="flex items-center gap-3">
                      {typeof run.soc_score === "number" && (
                        <span className="text-[11px] font-mono text-indigo-300">SOC {run.soc_score}%</span>
                      )}
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-white/[0.06] text-white/80">
                        {run.findings_count} findings
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
