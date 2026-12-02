"""Alert generation engine with deterministic IDs and explainable risk scoring."""

from dataclasses import dataclass, field
import hashlib
from typing import Any

from app.ids.detection_models import DetectionFinding

DEFAULT_BASE_SCORES: dict[str, int] = {
    "RULE-001": 75,
    "RULE-002": 55,
    "RULE-003": 65,
    "RULE-004": 70,
    "RULE-005": 60,
    "statistical_anomaly": 50,
    "ml_anomaly": 55,
}

RECOMMENDED_ACTIONS: dict[str, str] = {
    "reconnaissance": "Review firewall logs and verify whether the source IP is authorized for port scanning.",
    "brute_force_or_flood": "Inspect connection rate limits and check for automated retry or credential-stuffing behavior.",
    "access_anomaly": "Verify authentication/service logs for repeated failed access attempts from this source.",
    "volume_anomaly": "Inspect traffic volume and destination to confirm whether a legitimate bulk transfer occurred.",
    "dns_anomaly": "Check DNS query logs for potential tunneling, misconfiguration, or excessive lookups.",
    "statistical_anomaly": "Compare the flagged flow metrics against expected baseline traffic for this host.",
    "ml_anomaly": "Review the outlier flow features alongside rule-based findings to assess whether behavior is benign.",
}


@dataclass(frozen=True)
class RiskScoringConfig:
    """Centralized, configurable risk scoring and severity thresholds (0-100)."""

    base_scores: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_BASE_SCORES))
    default_score: int = 40
    critical_threshold: int = 85
    high_threshold: int = 65
    medium_threshold: int = 40
    low_threshold: int = 20


def classify_severity(score: int, config: RiskScoringConfig | None = None) -> str:
    """Map a 0-100 numeric risk score to a severity band."""
    cfg = config or RiskScoringConfig()
    if score >= cfg.critical_threshold:
        return "Critical"
    if score >= cfg.high_threshold:
        return "High"
    if score >= cfg.medium_threshold:
        return "Medium"
    if score >= cfg.low_threshold:
        return "Low"
    return "Informational"


def compute_risk_score(
    finding: DetectionFinding | dict[str, Any],
    config: RiskScoringConfig | None = None,
) -> tuple[int, str]:
    """Compute a clamped 0-100 risk score and an explanation."""
    cfg = config or RiskScoringConfig()
    f = finding.to_dict() if isinstance(finding, DetectionFinding) else finding

    rule_id = str(f.get("rule_id", ""))
    category = str(f.get("category", ""))

    if rule_id in cfg.base_scores:
        base = cfg.base_scores[rule_id]
        source = f"rule_id '{rule_id}'"
    elif category in cfg.base_scores:
        base = cfg.base_scores[category]
        source = f"category '{category}'"
    else:
        base = cfg.default_score
        source = "default baseline"

    score = max(0, min(100, int(base)))
    explanation = f"Assigned simulation risk score {score}/100 from {source}."
    return score, explanation


def _deterministic_alert_id(f: dict[str, Any]) -> str:
    evidence = f.get("evidence") or {}
    flow_id = evidence.get("flow_id", "")
    key = "|".join([
        str(f.get("rule_id", "")),
        str(f.get("source_ip", "")),
        str(f.get("destination_ip", "")),
        str(f.get("timestamp", "")),
        str(flow_id),
    ])
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"ALT-{digest}"


def generate_alerts(
    findings: list[DetectionFinding | dict[str, Any]],
    config: RiskScoringConfig | None = None,
) -> list[dict[str, Any]]:
    """Convert detection findings into deduplicated, risk-sorted alerts."""
    cfg = config or RiskScoringConfig()
    alerts_by_id: dict[str, dict[str, Any]] = {}

    for item in findings:
        f = item.to_dict() if isinstance(item, DetectionFinding) else item
        alert_id = _deterministic_alert_id(f)
        if alert_id in alerts_by_id:
            continue

        score, score_explanation = compute_risk_score(f, cfg)
        severity = classify_severity(score, cfg)
        category = str(f.get("category", "unknown"))

        alerts_by_id[alert_id] = {
            "alert_id": alert_id,
            "title": str(f.get("rule_name", "Security Alert")),
            "description": str(f.get("explanation", "")),
            "rule_id": str(f.get("rule_id", "")),
            "category": category,
            "severity": severity,
            "risk_score": score,
            "score_explanation": score_explanation,
            "detection_method": str(f.get("detection_method", "rule_based")),
            "source_ip": f.get("source_ip"),
            "destination_ip": f.get("destination_ip"),
            "timestamp": f.get("timestamp"),
            "evidence": f.get("evidence", {}),
            "recommended_action": RECOMMENDED_ACTIONS.get(
                category,
                "Review the associated network flow evidence and verify host activity.",
            ),
        }

    return sorted(
        alerts_by_id.values(),
        key=lambda a: (-a["risk_score"], a["alert_id"]),
    )
