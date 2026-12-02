"""CSV dataset loading and saving utilities for network-flow records."""

from pathlib import Path
from typing import Any

import pandas as pd

from app.ids.traffic_generator import FLOW_COLUMNS

REQUIRED_COLUMNS: tuple[str, ...] = tuple(FLOW_COLUMNS)


def save_traffic_csv(
    data: list[dict[str, Any]] | pd.DataFrame,
    file_path: str | Path,
) -> Path:
    """Save synthetic or processed traffic records to a CSV file."""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    df = data if isinstance(data, pd.DataFrame) else pd.DataFrame(data)
    if df.empty:
        raise ValueError("Cannot save an empty traffic dataset.")

    df.to_csv(path, index=False)
    return path


def load_traffic_csv(file_path: str | Path) -> pd.DataFrame:
    """Load a traffic CSV dataset and validate required columns.

    Raises:
        FileNotFoundError: If the CSV file does not exist.
        ValueError: If the file is empty, malformed, or missing required columns.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Traffic dataset not found: {path}")

    try:
        df = pd.read_csv(path)
    except Exception as exc:
        raise ValueError(f"Failed to parse CSV file '{path}': {exc}") from exc

    if df.empty:
        raise ValueError(f"Traffic dataset '{path}' is empty.")

    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValueError(
            f"Missing required column(s) in '{path}': {', '.join(missing_cols)}"
        )

    return df
