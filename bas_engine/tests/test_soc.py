import pytest

from bas_engine.detection.soc_scoring import SOCScoringEngine


def test_soc_scoring_no_modules():
    engine = SOCScoringEngine()
    result = engine.calculate_score(findings=[], executed_modules=[])
    # No modules executed: calculate_score() returns the early-exit result.
    assert result["exposure_score"] == 0
    assert result["detection_score"] == 0
    assert result["nist_maturity_tier"] == "Tier 1: Minimal"


def test_soc_scoring_perfect_defense():
    engine = SOCScoringEngine()
    result = engine.calculate_score(
        findings=[], executed_modules=["nmap_scan", "owasp_web"]
    )
    # No findings means no exposure. With no simulated detections
    # the detection score stays at 0 and the tier is the lowest one.
    assert result["exposure_score"] == pytest.approx(0.0)
    assert result["detection_score"] == pytest.approx(0.0)
    assert result["nist_maturity_tier"] == "Tier 1: Partial / Minimal Logging"


def test_soc_scoring_with_critical():
    engine = SOCScoringEngine()
    findings = [{"severity": "critical"}, {"severity": "high"}]
    result = engine.calculate_score(
        findings=findings, executed_modules=["nmap_scan"]
    )
    # exposure_raw = 1 * 10 (critical) + 1 * 5 (high) = 15
    # exposure_score = log10(15) / 2 * 100 = 58.8 (rounded to 2 decimals)
    assert result["exposure_score"] == pytest.approx(58.8)
    assert result["critical_findings"] == 1
    assert result["high_findings"] == 1
    # These findings carry no detection data, so the detection score is 0.
    assert result["detection_score"] == pytest.approx(0.0)
    assert result["nist_maturity_tier"] == "Tier 1: Partial / Minimal Logging"