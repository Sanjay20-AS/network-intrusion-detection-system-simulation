"""Validation utilities for synthetic network-flow datasets."""

from dataclasses import dataclass, field
import ipaddress
from typing import Any

import pandas as pd

from app.ids.traffic_generator import FLOW_COLUMNS

VALID_PROTOCOLS = {"TCP", "UDP", "ICMP", "DNS"}
VALID_LABELS = {"normal", "suspicious"}
PORTLESS_PROTOCOLS = {"ICMP"}


@dataclass
class ValidationResult:
    is_valid: bool
    total_records: int
    valid_records: int
    invalid_records: int
    errors: list[str] = field(default_factory=list)


def _is_valid_ip(value: Any) -> bool:
    if pd.isna(value):
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _is_valid_port(value: Any) -> bool:
    if pd.isna(value):
        return False
    try:
        port = int(float(value))
        return 0 <= port <= 65535
    except (ValueError, TypeError):
        return False


def _is_nonnegative_number(value: Any) -> bool:
    if pd.isna(value):
        return False
    try:
        return float(value) >= 0
    except (ValueError, TypeError):
        return False


def validate_traffic_dataframe(df: pd.DataFrame) -> ValidationResult:
    """Validate all rows and required columns in a traffic DataFrame."""
    missing_cols = [col for col in FLOW_COLUMNS if col not in df.columns]
    if missing_cols:
        return ValidationResult(
            is_valid=False,
            total_records=len(df),
            valid_records=0,
            invalid_records=len(df),
            errors=[f"Missing required column(s): {', '.join(missing_cols)}"],
        )

    errors: list[str] = []
    invalid_row_indices: set[int] = set()

    for idx, row in df.iterrows():
        row_errors: list[str] = []

        if pd.isna(row["flow_id"]) or not str(row["flow_id"]).strip():
            row_errors.append("missing flow_id")

        if pd.isna(pd.to_datetime(row["timestamp"], errors="coerce", utc=True)):
            row_errors.append("invalid timestamp")

        if not _is_valid_ip(row["source_ip"]):
            row_errors.append("invalid source_ip")

        if not _is_valid_ip(row["destination_ip"]):
            row_errors.append("invalid destination_ip")

        protocol = str(row["protocol"]).strip().upper() if not pd.isna(row["protocol"]) else ""
        if protocol not in VALID_PROTOCOLS:
            row_errors.append(f"invalid protocol '{row['protocol']}'")
        elif protocol not in PORTLESS_PROTOCOLS:
            if not _is_valid_port(row["source_port"]):
                row_errors.append("invalid source_port")
            if not _is_valid_port(row["destination_port"]):
                row_errors.append("invalid destination_port")

        for num_col in ("duration", "packets_sent", "packets_received", "bytes_sent", "bytes_received"):
            if not _is_nonnegative_number(row[num_col]):
                row_errors.append(f"invalid or negative {num_col}")

        label = str(row["ground_truth_label"]).strip().lower() if not pd.isna(row["ground_truth_label"]) else ""
        if label not in VALID_LABELS:
            row_errors.append(f"invalid ground_truth_label '{row['ground_truth_label']}'")

        if row_errors:
            invalid_row_indices.add(int(idx))
            errors.append(f"Row {idx}: " + "; ".join(row_errors))

    total = len(df)
    invalid_count = len(invalid_row_indices)
    return ValidationResult(
        is_valid=invalid_count == 0,
        total_records=total,
        valid_records=total - invalid_count,
        invalid_records=invalid_count,
        errors=errors,
    )
