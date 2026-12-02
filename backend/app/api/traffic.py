from collections import Counter

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.ids.traffic_generator import generate_synthetic_traffic
from app.ids.traffic_scenarios import get_scenario_names

router = APIRouter(prefix="/traffic", tags=["traffic"])


class GenerateTrafficRequest(BaseModel):
    num_records: int = Field(default=50, ge=1, le=1000)
    seed: int = Field(default=42)
    scenarios: list[str] | None = Field(default=None)


@router.get("/summary")
def get_traffic_summary() -> dict:
    """Return a summary of a small default synthetic traffic sample."""
    records = generate_synthetic_traffic(num_records=50, seed=42)
    protocol_counts = dict(Counter(r["protocol"] for r in records))
    label_counts = dict(Counter(r["ground_truth_label"] for r in records))
    return {
        "total_records": len(records),
        "available_scenarios": get_scenario_names(),
        "protocol_distribution": protocol_counts,
        "label_distribution": label_counts,
    }


@router.post("/generate")
def generate_traffic(payload: GenerateTrafficRequest) -> dict:
    """Generate synthetic network-flow records on demand."""
    try:
        records = generate_synthetic_traffic(
            num_records=payload.num_records,
            seed=payload.seed,
            scenarios=payload.scenarios,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "count": len(records),
        "seed": payload.seed,
        "records": records,
    }
