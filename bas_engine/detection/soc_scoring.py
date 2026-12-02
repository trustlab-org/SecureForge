import math

from bas_engine.detection.constants import MITRE_ATTACK_TACTICS
from bas_engine.detection.coverage_engine import CoverageEngine
from bas_engine.detection.mitre_mapper import get_tactic
from bas_engine.detection.sigma_generator import SigmaGenerator

# High-visibility telemetry tactics (process, auth, file, endpoint/perimeter logs)
# mapped to corresponding MITRE D3FEND countermeasures.
HIGH_VISIBILITY_D3FEND = {
    "Initial Access": "D3-NTA (Network Traffic Analysis)",
    "Execution": "D3-PRA (Process Analysis)",
    "Persistence": "D3-FA (File Analysis)",
    "Privilege Escalation": "D3-LAM (Local Account Monitoring)",
    "Defense Evasion": "D3-SBV (System Behavioral Validation)",
    "Credential Access": "D3-CAM (Credential Access Monitoring)",
}


def _normalize_severity(raw_severity) -> str:
    if hasattr(raw_severity, "value"):
        return str(raw_severity.value).lower()
    val = str(raw_severity or "").lower()
    if val.startswith("severity."):
        val = val.split(".", 1)[1]
    return val


class SOCScoringEngine:

    def __init__(self):
        self.coverage_engine = CoverageEngine()

    # ------------------------------------------------
    # CALCULATE SOC SCORE
    # ------------------------------------------------

    def calculate_score(
        self,
        findings: list,
        executed_modules: list = None
    ):
        if executed_modules is None:
            executed_modules = []

        coverage_data = self.coverage_engine.calculate_coverage(findings)
        coverage = coverage_data["coverage"]
        tactics_detected = coverage_data["tactics_detected"]
        simulated_detection_rate = coverage_data.get("simulated_detection_rate", 0.0)

        if len(executed_modules) == 0:
            return {
                "exposure_score": 0.0,
                "detection_score": 0.0,
                "nist_maturity_tier": "Tier 1: Minimal",
                "coverage_strength": f"{tactics_detected} tactics",
                "d3fend_mappings": [],
                "logging_gaps": [],
                "critical_findings": 0,
                "high_findings": 0,
                "medium_findings": 0,
                "low_findings": 0,
                "blind_spots": len(MITRE_ATTACK_TACTICS),
                "coverage": coverage,
                "simulated_detection_rate": 0.0,
            }

        # --------------------------------------------
        # SEVERITY ANALYSIS
        # --------------------------------------------

        critical = 0
        high = 0
        medium = 0
        low = 0

        for finding in findings:
            severity = _normalize_severity(finding.get("severity", ""))
            if severity == "critical":
                critical += 1
            elif severity == "high":
                high += 1
            elif severity == "medium":
                medium += 1
            elif severity == "low":
                low += 1

        # --------------------------------------------
        # EXPOSURE SCORE (0 - 100, lower is better)
        # --------------------------------------------

        exposure_raw = (critical * 10) + (high * 5) + (medium * 2) + (low * 1)
        # Log-normalize with +1 offset so a single low finding (raw=1) scores > 0.0
        if exposure_raw > 0:
            exposure_score = min(round((math.log10(exposure_raw + 1) / 2) * 100, 2), 100.0)
        else:
            exposure_score = 0.0

        # --------------------------------------------
        # ENTERPRISE SOC DETECTION CAPABILITY (SIMULATED)
        # --------------------------------------------

        # Inspect tactics from findings; if zero exploitable vulnerabilities were found
        # and findings carry no MITRE tags (hardened/prevented target), evaluate Sigma
        # telemetry coverage across the MITRE techniques exercised by executed_modules.
        analyzed_tactics = [t for t in coverage.keys() if t and t != "Unknown"]
        effective_detection_rate = simulated_detection_rate

        if not findings and exposure_raw == 0:
            exercised_techniques = self.coverage_engine.get_module_techniques(executed_modules)
            if exercised_techniques:
                supported = set(SigmaGenerator().supported_tactics)
                matched = sum(
                    1
                    for tech in exercised_techniques
                    if tech in supported or tech.split(".")[0] in supported
                )
                effective_detection_rate = round((matched / len(exercised_techniques)) * 100, 2)
                exercised_tactics = []
                for tech in exercised_techniques:
                    tactic = get_tactic(tech)
                    if tactic != "Unknown" and tactic not in exercised_tactics:
                        exercised_tactics.append(tactic)
                analyzed_tactics = exercised_tactics
            else:
                # Attacks ran cleanly with zero exploitable exposure
                effective_detection_rate = 100.0

        d3fend_mappings = []
        logging_gaps = []
        high_visibility_hits = 0

        for tactic in analyzed_tactics:
            countermeasure = HIGH_VISIBILITY_D3FEND.get(tactic)
            if countermeasure:
                d3fend_mappings.append(f"{countermeasure} for {tactic}")
                high_visibility_hits += 1
            else:
                logging_gaps.append(
                    f"Missing deep visibility for {tactic} (e.g. Zeek/Sysmon telemetry)"
                )

        if analyzed_tactics:
            visibility_rate = (high_visibility_hits / len(analyzed_tactics)) * 100.0
        elif exposure_raw == 0 and not findings:
            visibility_rate = 100.0
        else:
            visibility_rate = 0.0

        if findings and not coverage_data.get("detected_techniques") and exposure_raw > 0:
            # Exploitable findings occurred with zero MITRE technique attribution / telemetry
            detection_score = 0.0
        elif exposure_raw == 0 and not findings:
            # Hardened target prevented all attacks; combine Sigma coverage & prevention posture
            detection_score = round(min(100.0, (0.85 * effective_detection_rate) + 15.0), 2)
        else:
            # Weight Sigma rule match rate (85%) + high-visibility log coverage (15%)
            detection_score = round(
                min(100.0, (0.85 * effective_detection_rate) + (0.15 * visibility_rate)),
                2,
            )

        if detection_score < 20:
            nist_tier = "Tier 1: Partial / Minimal Logging"
        elif detection_score < 50:
            nist_tier = "Tier 2: Risk Informed / Basic SIEM"
        elif detection_score < 75:
            nist_tier = "Tier 3: Repeatable / Active SOC"
        elif detection_score < 90:
            nist_tier = "Tier 4: Adaptive / Advanced Hunt"
        else:
            nist_tier = "Tier 5: Automated / Proactive"

        # --------------------------------------------
        # BLIND SPOTS
        # --------------------------------------------

        blind_spots = max(len(MITRE_ATTACK_TACTICS) - tactics_detected, 0)

        return {
            "exposure_score": exposure_score,
            "detection_score": detection_score,
            "nist_maturity_tier": nist_tier,
            "coverage_strength": f"{tactics_detected} tactics",
            "d3fend_mappings": d3fend_mappings,
            "logging_gaps": logging_gaps,
            "critical_findings": critical,
            "high_findings": high,
            "medium_findings": medium,
            "low_findings": low,
            "blind_spots": blind_spots,
            "coverage": coverage,
            "simulated_detection_rate": effective_detection_rate,
        }