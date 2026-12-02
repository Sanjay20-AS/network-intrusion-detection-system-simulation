from app.ids.alert_engine import (
    RiskScoringConfig,
    classify_severity,
    compute_risk_score,
    generate_alerts,
)
from app.ids.detection_models import DetectionFinding


def test_severity_band_boundaries() -> None:
    assert classify_severity(0) == "Informational"
    assert classify_severity(19) == "Informational"
    assert classify_severity(20) == "Low"
    assert classify_severity(39) == "Low"
    assert classify_severity(40) == "Medium"
    assert classify_severity(64) == "Medium"
    assert classify_severity(65) == "High"
    assert classify_severity(84) == "High"
    assert classify_severity(85) == "Critical"
    assert classify_severity(100) == "Critical"


def test_risk_score_clamped_0_to_100() -> None:
    cfg = RiskScoringConfig(base_scores={"RULE-999": 150, "RULE-000": -20})
    high_score, _ = compute_risk_score({"rule_id": "RULE-999", "category": "test"}, cfg)
    low_score, _ = compute_risk_score({"rule_id": "RULE-000", "category": "test"}, cfg)
    assert high_score == 100
    assert low_score == 0


def test_alert_generation_deduplication_determinism_and_sorting() -> None:
    f1 = DetectionFinding(
        rule_id="RULE-002",
        rule_name="Repeated Connection Attempts",
        category="brute_force_or_flood",
        source_ip="192.168.1.10",
        destination_ip="10.0.0.5",
        timestamp="2026-01-01T12:00:00+00:00",
        evidence={"connection_count": 6},
        explanation="6 attempts",
    )
    f1_dup = DetectionFinding(
        rule_id="RULE-002",
        rule_name="Repeated Connection Attempts",
        category="brute_force_or_flood",
        source_ip="192.168.1.10",
        destination_ip="10.0.0.5",
        timestamp="2026-01-01T12:00:00+00:00",
        evidence={"connection_count": 6},
        explanation="6 attempts",
    )
    f2 = DetectionFinding(
        rule_id="RULE-001",
        rule_name="Port-Scan-Like Activity",
        category="reconnaissance",
        source_ip="192.168.1.20",
        destination_ip=None,
        timestamp="2026-01-01T12:00:01+00:00",
        evidence={"distinct_destination_ports": 8},
        explanation="8 ports",
    )

    alerts_a = generate_alerts([f1, f1_dup, f2])
    alerts_b = generate_alerts([f1, f2])

    assert len(alerts_a) == 2
    assert [a["alert_id"] for a in alerts_a] == [a["alert_id"] for a in alerts_b]
    # Sorted descending by risk_score (RULE-001=75 before RULE-002=55)
    assert alerts_a[0]["rule_id"] == "RULE-001"
    assert alerts_a[1]["rule_id"] == "RULE-002"
    assert alerts_a[0]["evidence"] == {"distinct_destination_ports": 8}
