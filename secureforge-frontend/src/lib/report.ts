export function buildExecutiveReport(
  simulation: any
) {
  const dv = simulation?.metadata?.detection_validation ?? {};
  const detSim = dv?.detection_simulation;
  const attackSurf = dv?.attack_surface;
  const legacySoc = dv?.soc_score;

  const blindspots = dv?.blindspots;

  const detectionScore =
    detSim?.detection_score ?? legacySoc?.soc_score ?? "N/A";
  const exposureScore =
    attackSurf?.exposure_score ?? "N/A";
  const nistTier =
    detSim?.nist_maturity_tier ?? legacySoc?.rating ?? "N/A";
  const coverageStrength =
    detSim?.tactics_detected !== undefined
      ? `${detSim.tactics_detected} tactics`
      : legacySoc?.coverage_strength ?? "N/A";

  const findings =
    simulation?.module_results?.flatMap(
      (result: any) =>
        result.findings || []
    ) || [];

  return `
SECUREFORGE BAS EXECUTIVE REPORT
================================

Simulation:
${simulation.name}

Target:
${simulation.target}

Status:
${simulation.status}

Detection Score:
${detectionScore}

Exposure Score:
${exposureScore}

NIST Maturity Tier:
${nistTier}

Coverage Strength:
${coverageStrength}

Risk Level:
${blindspots?.risk_level ?? "N/A"}

Blind Spots:
${blindspots?.blind_spot_count ?? 0}

Coverage:
${blindspots?.coverage_percent ?? 0}%

================================
FINDINGS
================================

${findings
  .map(
    (finding: any) => `
Title: ${finding.title}
Severity: ${finding.severity}
MITRE ID: ${finding.mitre_id}
Description: ${finding.description}
`
  )
  .join("\n")}
`;
}