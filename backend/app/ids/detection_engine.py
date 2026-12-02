"""Core intrusion detection engine orchestrating rules and statistical checks."""

from typing import Any

import pandas as pd

from app.ids.detection_models import DetectionConfig, DetectionFinding
from app.ids.detection_rules import (
    detect_high_volume_traffic,
    detect_port_scan,
    detect_repeated_connections,
    detect_repeated_failed_connections,
    detect_suspicious_dns,
)
from app.ids.feature_engineering import extract_features
from app.ids.preprocessing import preprocess_traffic
from app.ids.statistical_detector import detect_statistical_anomalies


def run_detection(
    df: pd.DataFrame,
    config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """Run rule-based and statistical detection on a traffic DataFrame.

    Strictly removes ground_truth_label before any detection logic runs.
    """
    cfg = config or DetectionConfig()
    if df.empty:
        return {
            "total_flows_analyzed": 0,
            "total_findings": 0,
            "rule_based_findings": 0,
            "statistical_findings": 0,
            "findings": [],
        }

    # Prevent data leakage: strip ground_truth_label before preprocessing/detection
    detection_input = df.drop(columns=["ground_truth_label"], errors="ignore")
    cleaned_df = preprocess_traffic(detection_input)
    features_df = extract_features(cleaned_df)

    rule_findings: list[DetectionFinding] = []
    rule_findings.extend(detect_port_scan(cleaned_df, cfg))
    rule_findings.extend(detect_repeated_connections(cleaned_df, cfg))
    rule_findings.extend(detect_repeated_failed_connections(cleaned_df, cfg))
    rule_findings.extend(detect_high_volume_traffic(cleaned_df, features_df, cfg))
    rule_findings.extend(detect_suspicious_dns(cleaned_df, cfg))

    stat_findings = detect_statistical_anomalies(cleaned_df, features_df, cfg)
    all_findings = rule_findings + stat_findings

    return {
        "total_flows_analyzed": int(len(cleaned_df)),
        "total_findings": len(all_findings),
        "rule_based_findings": len(rule_findings),
        "statistical_findings": len(stat_findings),
        "findings": [f.to_dict() for f in all_findings],
    }
