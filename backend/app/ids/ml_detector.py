"""Optional Isolation Forest anomaly detector with lazy Scikit-learn import."""

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from app.ids.detection_models import DetectionFinding
from app.ids.feature_engineering import FEATURE_COLUMNS


@dataclass(frozen=True)
class MLConfig:
    """Configuration for optional Isolation Forest anomaly detection."""

    enabled: bool = False
    contamination: float = 0.1
    random_state: int = 42
    min_samples: int = 10
    feature_columns: tuple[str, ...] = tuple(FEATURE_COLUMNS)


def run_ml_detection(
    df: pd.DataFrame,
    features_df: pd.DataFrame,
    config: MLConfig | None = None,
) -> tuple[list[DetectionFinding], dict[str, Any]]:
    """Run optional Isolation Forest on engineered numeric features.

    Returns (findings, ml_status). Never uses ground_truth_label or identifiers.
    """
    cfg = config or MLConfig()

    if not cfg.enabled:
        return [], {
            "enabled": False,
            "status": "disabled",
            "reason": "ML detection is disabled by default.",
            "findings_count": 0,
        }

    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return [], {
            "enabled": True,
            "status": "unavailable",
            "reason": "scikit-learn is not installed. Install backend/requirements-ml.txt to enable ML.",
            "findings_count": 0,
        }

    if df.empty or features_df.empty or len(features_df) < cfg.min_samples:
        return [], {
            "enabled": True,
            "status": "skipped_insufficient_data",
            "reason": f"At least {cfg.min_samples} samples are required (got {len(features_df)}).",
            "findings_count": 0,
        }

    usable_cols = [c for c in cfg.feature_columns if c in features_df.columns]
    if not usable_cols:
        return [], {
            "enabled": True,
            "status": "skipped_insufficient_data",
            "reason": "No permitted numeric feature columns available.",
            "findings_count": 0,
        }

    X = features_df[usable_cols].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    model = IsolationForest(
        contamination=cfg.contamination,
        random_state=cfg.random_state,
    )
    preds = model.fit_predict(X)
    scores = model.decision_function(X)

    findings: list[DetectionFinding] = []
    seen_sources: set[str | None] = set()

    for pos, (idx, pred) in enumerate(zip(X.index, preds)):
        if int(pred) != -1:
            continue

        row = df.loc[idx]
        src_ip = (
            str(row["source_ip"])
            if "source_ip" in row and not pd.isna(row["source_ip"])
            else None
        )
        if src_ip in seen_sources:
            continue
        seen_sources.add(src_ip)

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
        anomaly_score = round(float(-scores[pos]), 4)

        findings.append(
            DetectionFinding(
                rule_id="ML-ISOFOREST",
                rule_name="Isolation Forest Anomaly",
                category="ml_anomaly",
                source_ip=src_ip,
                destination_ip=dst_ip,
                timestamp=ts,
                evidence={
                    "anomaly_score": anomaly_score,
                    "contamination": cfg.contamination,
                    "features": {col: round(float(X.loc[idx, col]), 4) for col in usable_cols},
                },
                explanation=(
                    f"Isolation Forest flagged flow from {src_ip} as an outlier "
                    f"(anomaly_score={anomaly_score})."
                ),
                detection_method="ml_isolation_forest",
            )
        )

    return findings, {
        "enabled": True,
        "status": "executed",
        "reason": f"Isolation Forest analyzed {len(X)} flows.",
        "findings_count": len(findings),
    }
