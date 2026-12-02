"""Lightweight statistical anomaly detection using robust modified z-scores."""

import numpy as np
import pandas as pd

from app.ids.detection_models import DetectionConfig, DetectionFinding


def detect_statistical_anomalies(
    df: pd.DataFrame,
    features_df: pd.DataFrame,
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Identify unusually high feature values using Median + MAD modified z-score.

    Handles small datasets, zero variance (MAD == 0), and missing values safely.
    """
    findings: list[DetectionFinding] = []
    if df.empty or features_df.empty or len(features_df) < config.stat_min_samples:
        return findings

    seen_keys: set[tuple[str, str | None]] = set()

    for feature in config.stat_features:
        if feature not in features_df.columns:
            continue

        series = pd.to_numeric(features_df[feature], errors="coerce").dropna()
        if len(series) < config.stat_min_samples:
            continue

        median = float(np.median(series))
        mad = float(np.median(np.abs(series - median)))

        if mad > 0.0:
            scale = mad / 0.6745
            method_used = "modified_z_mad"
            detection_method = "statistical_mad"
        else:
            # Genuinely constant feature: skip safely
            if series.nunique() <= 1:
                continue
            # Nonconstant feature with MAD == 0: fallback to Mean Absolute Deviation
            mean_ad = float(np.mean(np.abs(series - median)))
            if mean_ad <= 0.0:
                continue
            scale = 1.2533 * mean_ad
            method_used = "mean_ad_fallback"
            detection_method = "statistical_mean_ad_fallback"

        for idx, value in series.items():
            score = (float(value) - median) / scale
            if score >= config.stat_z_threshold:
                row = df.loc[idx]
                src_ip = (
                    str(row["source_ip"])
                    if "source_ip" in row and not pd.isna(row["source_ip"])
                    else None
                )
                dedup_key = (feature, src_ip)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                dst_ip = (
                    str(row["destination_ip"])
                    if "destination_ip" in row and not pd.isna(row["destination_ip"])
                    else None
                )
                ts = (
                    str(row["timestamp"])
                    if "timestamp" in row and not pd.isna(row["timestamp"])
                    else None
                )

                findings.append(
                    DetectionFinding(
                        rule_id=f"STAT-{feature.upper()}",
                        rule_name=f"Statistical Anomaly: {feature}",
                        category="statistical_anomaly",
                        source_ip=src_ip,
                        destination_ip=dst_ip,
                        timestamp=ts,
                        evidence={
                            "feature": feature,
                            "observed_value": round(float(value), 4),
                            "baseline_median": round(median, 4),
                            "modified_z_score": round(score, 4),
                            "threshold": config.stat_z_threshold,
                            "method": method_used,
                        },
                        explanation=(
                            f"Feature '{feature}' observed value {round(float(value), 2)} "
                            f"exceeded baseline median {round(median, 2)} "
                            f"(score {round(score, 2)} >= {config.stat_z_threshold}, method={method_used})."
                        ),
                        detection_method=detection_method,
                    )
                )

    return findings
