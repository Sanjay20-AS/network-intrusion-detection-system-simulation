from collections import Counter
import sqlite3
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
import pandas as pd
from pydantic import BaseModel, Field, field_validator

from app.database.alert_repository import (
    add_investigation_note,
    get_alert_by_id,
    get_alerts_summary,
    list_alerts,
    save_analysis_run_and_alerts,
    update_alert_status,
)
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

    try:
        run_id = save_analysis_run_and_alerts(
            total_flows_analyzed=detection_result["total_flows_analyzed"],
            alerts=alerts,
            severity_counts=severity_counts,
            ml_enabled=payload.enable_ml,
            ml_status=ml_status["status"],
        )
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=500,
            detail="Failed to persist analysis results to the database.",
        ) from exc

    return {
        "run_id": run_id,
        "total_flows_analyzed": detection_result["total_flows_analyzed"],
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "ml_status": ml_status,
        "alerts": alerts,
    }


class UpdateStatusRequest(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class CreateNoteRequest(BaseModel):
    note_text: str = Field(..., min_length=1, max_length=2000)

    @field_validator("note_text")
    @classmethod
    def must_not_be_blank(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Note text cannot be empty or whitespace.")
        return stripped


@router.get("")
def get_alerts(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    """Retrieve persisted alerts with optional filtering and pagination."""
    return list_alerts(
        severity=severity,
        status=status,
        category=category,
        source_ip=source_ip,
        rule_id=rule_id,
        start_time=start_time,
        end_time=end_time,
        page=page,
        page_size=page_size,
    )


@router.get("/summary")
def get_summary() -> dict[str, Any]:
    """Return aggregate statistics from persisted alerts and analysis runs."""
    return get_alerts_summary()


@router.get("/{alert_id}")
def get_alert_detail(alert_id: str) -> dict[str, Any]:
    """Return full details and investigation notes for a single alert."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return alert


@router.patch("/{alert_id}/status")
def patch_alert_status(alert_id: str, payload: UpdateStatusRequest) -> dict[str, Any]:
    """Update an alert's SOC investigation status."""
    updated = update_alert_status(alert_id, payload.status)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return updated


@router.post("/{alert_id}/notes", status_code=201)
def post_alert_note(alert_id: str, payload: CreateNoteRequest) -> dict[str, Any]:
    """Add an investigation note to an existing alert."""
    note = add_investigation_note(alert_id, payload.note_text)
    if note is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return note
