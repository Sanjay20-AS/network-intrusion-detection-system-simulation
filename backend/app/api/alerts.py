from collections import Counter
from typing import Any

from fastapi import APIRouter, HTTPException
import pandas as pd
from pydantic import BaseModel, Field

from app.ids.alert_engine import generate_alerts
from app.ids.data_validator import validate_traffic_dataframe
from app.ids.detection_engine import run_detection
from app.ids.feature_engineering import extract_features
from app.ids.ml_detector import MLConfig, run_ml_detection
from app.ids.preprocessing import preprocess_traffic
from app.ids.traffic_generator import generate_synthetic_traffic

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AnalyzeAlertsRequest(BaseModel):
    records: list[dict[str, Any]] | None = Field(default=None)
    use_sample: bool = Field(default=False)
    sample_size: int = Field(default=100, ge=1, le=1000)
    seed: int = Field(default=42)
    enable_ml: bool = Field(default=False)
    ml_contamination: float = Field(default=0.1, gt=0.0, lt=0.5)


@router.post("/analyze")
def analyze_alerts(payload: AnalyzeAlertsRequest) -> dict[str, Any]:
    """Run detection (and optional ML) and return prioritized alerts."""
    if payload.use_sample:
        records = generate_synthetic_traffic(
            num_records=payload.sample_size, seed=payload.seed
        )
    elif payload.records is not None:
        records = payload.records
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'records' or set 'use_sample=true'.",
        )

    if not records:
        raise HTTPException(status_code=400, detail="Traffic records list cannot be empty.")

    df = pd.DataFrame(records)
    validation = validate_traffic_dataframe(df)
    if not validation.is_valid:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Traffic dataset validation failed.",
                "errors": validation.errors[:10],
            },
        )

    detection_result = run_detection(df)
    combined_findings: list[Any] = list(detection_result["findings"])

    # Prepare label-free features for optional ML
    detection_input = df.drop(columns=["ground_truth_label"], errors="ignore")
    cleaned_df = preprocess_traffic(detection_input)
    features_df = extract_features(cleaned_df)

    ml_cfg = MLConfig(
        enabled=payload.enable_ml,
        contamination=payload.ml_contamination,
        random_state=payload.seed,
    )
    ml_findings, ml_status = run_ml_detection(cleaned_df, features_df, ml_cfg)
    combined_findings.extend(ml_findings)

    alerts = generate_alerts(combined_findings)
    severity_counts = dict(Counter(a["severity"] for a in alerts))

    return {
        "total_flows_analyzed": detection_result["total_flows_analyzed"],
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "ml_status": ml_status,
        "alerts": alerts,
    }
