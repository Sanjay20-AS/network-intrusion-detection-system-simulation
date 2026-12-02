"""Feature engineering for network-flow detection modules.

Maintains strict separation between detection input features and ground-truth
labels to prevent data leakage.
"""

import numpy as np
import pandas as pd

FEATURE_COLUMNS: list[str] = [
    "total_packets",
    "total_bytes",
    "average_packet_size",
    "packets_per_second",
    "bytes_per_second",
    "connection_duration",
    "source_port_numeric",
    "destination_port_numeric",
]


def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extract detection-ready numeric features from a preprocessed DataFrame.

    Ground-truth labels and scenario metadata are intentionally excluded.
    Zero-duration flows are handled safely without division-by-zero errors.
    """
    features = pd.DataFrame(index=df.index)

    packets_sent = pd.to_numeric(df["packets_sent"], errors="coerce").fillna(0.0)
    packets_received = pd.to_numeric(df["packets_received"], errors="coerce").fillna(0.0)
    bytes_sent = pd.to_numeric(df["bytes_sent"], errors="coerce").fillna(0.0)
    bytes_received = pd.to_numeric(df["bytes_received"], errors="coerce").fillna(0.0)
    duration = pd.to_numeric(df["duration"], errors="coerce").fillna(0.0).clip(lower=0.0)

    total_packets = packets_sent + packets_received
    total_bytes = bytes_sent + bytes_received

    features["total_packets"] = total_packets
    features["total_bytes"] = total_bytes
    features["average_packet_size"] = np.where(
        total_packets > 0, total_bytes / total_packets, 0.0
    )
    features["packets_per_second"] = np.where(
        duration > 0, total_packets / duration, 0.0
    )
    features["bytes_per_second"] = np.where(
        duration > 0, total_bytes / duration, 0.0
    )
    features["connection_duration"] = duration
    features["source_port_numeric"] = (
        pd.to_numeric(df["source_port"], errors="coerce").fillna(-1).astype(int)
    )
    features["destination_port_numeric"] = (
        pd.to_numeric(df["destination_port"], errors="coerce").fillna(-1).astype(int)
    )

    return features[FEATURE_COLUMNS]


def split_features_and_labels(
    df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.Series]:
    """Return (features_df, labels_series) with ground-truth labels separated."""
    if "ground_truth_label" not in df.columns:
        raise ValueError("DataFrame must contain 'ground_truth_label' column.")
    features = extract_features(df)
    labels = df["ground_truth_label"].copy()
    return features, labels
