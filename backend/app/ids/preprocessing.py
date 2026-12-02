"""Reusable preprocessing utilities for network-flow datasets."""

import pandas as pd

NUMERIC_COLUMNS = (
    "duration",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "source_port",
    "destination_port",
)


def normalize_column_names(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of the DataFrame with normalized snake_case column names."""
    cleaned = df.copy()
    cleaned.columns = [
        str(col).strip().lower().replace(" ", "_") for col in cleaned.columns
    ]
    return cleaned


def preprocess_traffic(df: pd.DataFrame) -> pd.DataFrame:
    """Clean and standardize a traffic DataFrame for feature engineering.

    Rules:
    - Column names are normalized to lowercase snake_case.
    - Timestamps are parsed as UTC datetime values.
    - Numeric fields are coerced safely; missing counts/durations default to 0.
    - Port numbers for portless protocols (e.g., ICMP) remain NaN.
    - String fields (protocol, connection_state, ground_truth_label) are trimmed.
    """
    cleaned = normalize_column_names(df)

    if "timestamp" in cleaned.columns:
        cleaned["timestamp"] = pd.to_datetime(
            cleaned["timestamp"], errors="coerce", utc=True
        )

    for col in ("duration", "packets_sent", "packets_received", "bytes_sent", "bytes_received"):
        if col in cleaned.columns:
            cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").fillna(0)

    for port_col in ("source_port", "destination_port"):
        if port_col in cleaned.columns:
            cleaned[port_col] = pd.to_numeric(cleaned[port_col], errors="coerce")

    if "protocol" in cleaned.columns:
        cleaned["protocol"] = cleaned["protocol"].astype(str).str.strip().str.upper()

    if "connection_state" in cleaned.columns:
        cleaned["connection_state"] = (
            cleaned["connection_state"].fillna("UNKNOWN").astype(str).str.strip().str.upper()
        )

    if "ground_truth_label" in cleaned.columns:
        cleaned["ground_truth_label"] = (
            cleaned["ground_truth_label"].astype(str).str.strip().str.lower()
        )

    return cleaned
