import jsPDF from "jspdf";

export function generatePdfReport(
  simulation: any
) {
  const pdf = new jsPDF();

  const dv = simulation?.metadata?.detection_validation ?? {};
  const detSim = dv?.detection_simulation;
  const attackSurf = dv?.attack_surface;
  const legacySoc = dv?.soc_score;

  const blindspots = dv?.blindspots;

  const detectionScore =
    detSim?.detection_score ?? legacySoc?.soc_score ?? "N/A";
  const exposureScore =
    attackSurf?.exposure_score ?? "N/A";
  const ratingOrTier =
    detSim?.nist_maturity_tier ?? legacySoc?.rating ?? "N/A";

  const findings =
    simulation?.module_results?.flatMap(
      (result: any) =>
        result.findings || []
    ) || [];

  let y = 20;

  pdf.setFontSize(22);
  pdf.text(
    "SecureForge BAS Report",
    20,
    y
  );

  y += 15;

  pdf.setFontSize(12);

  pdf.text(
    `Simulation: ${simulation.name}`,
    20,
    y
  );

  y += 8;

  pdf.text(
    `Target: ${simulation.target}`,
    20,
    y
  );

  y += 8;

  pdf.text(
    `Status: ${simulation.status}`,
    20,
    y
  );

  y += 15;

  pdf.setFontSize(16);
  pdf.text(
    "SOC Validation",
    20,
    y
  );

  y += 10;

  pdf.setFontSize(12);

  pdf.text(
    `Detection Score: ${detectionScore}`,
    20,
    y
  );

  y += 8;

  pdf.text(
    `Exposure Score: ${exposureScore}`,
    20,
    y
  );

  y += 8;

  pdf.text(
    `NIST Tier: ${ratingOrTier}`,
    20,
    y
  );

  y += 8;

  pdf.text(
    `Risk Level: ${
      blindspots?.risk_level ??
      "N/A"
    }`,
    20,
    y
  );

  y += 15;

  pdf.setFontSize(16);

  pdf.text(
    "Findings",
    20,
    y
  );

  y += 10;

  pdf.setFontSize(10);

  findings.forEach(
    (
      finding: any,
      index: number
    ) => {
      if (y > 260) {
        pdf.addPage();
        y = 20;
      }

      pdf.text(
        `${index + 1}. ${
          finding.title
        }`,
        20,
        y
      );

      y += 6;

      pdf.text(
        `Severity: ${
          finding.severity
        }`,
        25,
        y
      );

      y += 6;

      pdf.text(
        `MITRE: ${
          finding.mitre_id
        }`,
        25,
        y
      );

      y += 8;
    }
  );

  pdf.save(
    `${simulation.name}.pdf`
  );
}