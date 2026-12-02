import pytest

from bas_engine.detection.soc_scoring import SOCScoringEngine
from bas_engine.detection.validation_engine import DetectionValidationEngine


def test_soc_scoring_no_modules():
    engine = SOCScoringEngine()
    result = engine.calculate_score(findings=[], executed_modules=[])
    assert result["exposure_score"] == 0.0
    assert result["detection_score"] == 0.0
    assert result["nist_maturity_tier"] == "Tier 1: Minimal"
    assert result["d3fend_mappings"] == []
    assert result["logging_gaps"] == []


def test_soc_scoring_perfect_defense():
    engine = SOCScoringEngine()
    result = engine.calculate_score(
        findings=[],
        executed_modules=["nmap_scan", "owasp_web"],
    )
    assert result["exposure_score"] == 0.0
    assert result["detection_score"] >= 90.0
    assert result["simulated_detection_rate"] == pytest.approx(100.0)
    assert result["nist_maturity_tier"] == "Tier 5: Automated / Proactive"


def test_soc_scoring_with_critical():
    engine = SOCScoringEngine()
    findings = [
        {"severity": "critical", "mitre_id": "T1190"},
        {"severity": "high", "mitre_id": "T1046"},
    ]
    result = engine.calculate_score(findings=findings, executed_modules=["nmap_scan", "owasp_web"])
    # exposure_raw = 10 + 5 = 15 -> log10(16) / 2 * 100 = 60.21 (> 60 alert threshold)
    assert result["exposure_score"] == pytest.approx(60.21)
    assert result["critical_findings"] == 1
    assert result["high_findings"] == 1
    assert result["simulated_detection_rate"] == pytest.approx(100.0)
    assert result["detection_score"] == pytest.approx(92.5)
    assert result["nist_maturity_tier"] == "Tier 5: Automated / Proactive"
    assert any("D3-NTA" in item and "Initial Access" in item for item in result["d3fend_mappings"])
    assert any("Discovery" in gap for gap in result["logging_gaps"])


def test_soc_scoring_exposure_monotonicity():
    engine = SOCScoringEngine()
    low_res = engine.calculate_score(
        findings=[{"severity": "low", "mitre_id": "T1046"}],
        executed_modules=["nmap_scan"],
    )
    med_res = engine.calculate_score(
        findings=[{"severity": "medium", "mitre_id": "T1046"}],
        executed_modules=["nmap_scan"],
    )
    high_res = engine.calculate_score(
        findings=[{"severity": "high", "mitre_id": "T1190"}],
        executed_modules=["owasp_web"],
    )
    crit_res = engine.calculate_score(
        findings=[{"severity": "critical", "mitre_id": "T1190"}],
        executed_modules=["owasp_web"],
    )

    assert 0.0 < low_res["exposure_score"] < med_res["exposure_score"]
    assert med_res["exposure_score"] < high_res["exposure_score"] < crit_res["exposure_score"]
    # Non-critical finding with full Sigma + visibility must not be artificially penalized vs critical
    assert high_res["detection_score"] == pytest.approx(crit_res["detection_score"])


def test_soc_scoring_unmapped_and_partial_detection():
    engine = SOCScoringEngine()
    # Unmapped findings carry no MITRE attribution -> 0% simulated detection telemetry
    unmapped = engine.calculate_score(
        findings=[{"severity": "critical"}, {"severity": "high"}],
        executed_modules=["nmap_scan"],
    )
    assert unmapped["exposure_score"] == pytest.approx(60.21)
    assert unmapped["detection_score"] == pytest.approx(0.0)
    assert unmapped["nist_maturity_tier"] == "Tier 1: Partial / Minimal Logging"

    # 1 covered technique + 1 novel/unmapped technique -> 50% Sigma detection rate
    partial = engine.calculate_score(
        findings=[
            {"severity": "high", "mitre_id": "T1110"},
            {"severity": "medium", "mitre_id": "T9999"},
        ],
        executed_modules=["ssh_bruteforce"],
    )
    assert partial["simulated_detection_rate"] == pytest.approx(50.0)
    assert 40.0 <= partial["detection_score"] <= 60.0


def test_validation_engine_end_to_end():
    validator = DetectionValidationEngine()
    output = validator.validate(
        findings=[{"severity": "high", "mitre_id": "T1190", "title": "SQLi", "evidence": "Payload: ' OR 1=1"}],
        executed_modules=["owasp_web"],
    )
    assert output["attack_surface"]["exposure_score"] > 0
    assert output["detection_simulation"]["detection_score"] >= 90.0
    assert len(output["detection_simulation"]["d3fend_mappings"]) >= 1
    assert len(output["detection_simulation"]["sigma_rules"]) == 1
