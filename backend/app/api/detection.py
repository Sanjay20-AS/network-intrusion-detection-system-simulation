from typing import Any

from fastapi import APIRouter, HTTPException
import pandas as pd
from pydantic import BaseModel, Field

from app.ids.data_validator import validate_traffic_dataframe
from app.ids.detection_engine import run_detection
from app.ids.traffic_generator import generate_synthetic_traffic

router = APIRouter(prefix="/detection", tags=["detection"])


class AnalyzeTrafficRequest(BaseModel):
    records: list[dict[str, Any]] | None = Field(default=None)
    use_sample: bool = Field(default=False)
    sample_size: int = Field(default=100, ge=1, le=1000)
    seed: int = Field(default=42)


@router.post("/analyze")
def analyze_traffic(payload: AnalyzeTrafficRequest) -> dict[str, Any]:
    """Validate and analyze supplied or sample synthetic traffic records."""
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

    return run_detection(df)
