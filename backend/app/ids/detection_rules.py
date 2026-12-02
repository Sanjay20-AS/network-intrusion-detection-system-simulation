"""Explainable rule-based intrusion detection checks.

All rules operate strictly on preprocessed network-flow features and metadata,
never on ground_truth_label.
"""

import pandas as pd

from app.ids.detection_models import DetectionConfig, DetectionFinding

FAILED_STATES = {"FAILED", "REJECTED", "RESET", "TIMEOUT"}


def _ts_str(value: object) -> str | None:
    if pd.isna(value):
        return None
    return str(value)


def _with_window_bucket(df: pd.DataFrame, window_seconds: int) -> pd.DataFrame:
    """Return a copy of df with a deterministic UTC tumbling window bucket."""
    windowed = df.copy()
    if "timestamp" not in windowed.columns or window_seconds <= 0:
        windowed["_window_bucket"] = "all"
        return windowed

    parsed_ts = pd.to_datetime(windowed["timestamp"], errors="coerce", utc=True)
    windowed["_window_bucket"] = parsed_ts.dt.floor(f"{window_seconds}s")
    return windowed


def detect_port_scan(
    df: pd.DataFrame, config: DetectionConfig
) -> list[DetectionFinding]:
    """Detect sources targeting unusually many distinct destination ports."""
    findings: list[DetectionFinding] = []
    if df.empty or "source_ip" not in df.columns or "destination_port" not in df.columns:
        return findings

    valid_ports = _with_window_bucket(
        df.dropna(subset=["source_ip", "destination_port"]),
        config.observation_window_seconds,
    )
    valid_ports = valid_ports.dropna(subset=["_window_bucket"])
    for (src_ip, window_bucket), group in valid_ports.groupby(["source_ip", "_window_bucket"]):
        distinct_ports = int(group["destination_port"].nunique())
        if distinct_ports >= config.port_scan_distinct_ports_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="RULE-001",
                    rule_name="Port-Scan-Like Activity",
                    category="reconnaissance",
                    source_ip=str(src_ip),
                    destination_ip=None,
                    timestamp=_ts_str(group["timestamp"].min()) if "timestamp" in group else None,
                    evidence={
                        "distinct_destination_ports": distinct_ports,
                        "threshold": config.port_scan_distinct_ports_threshold,
                        "flow_count": int(len(group)),
                        "observation_window_seconds": config.observation_window_seconds,
                        "window_start": _ts_str(window_bucket),
                    },
                    explanation=(
                        f"Source {src_ip} targeted {distinct_ports} distinct destination ports "
                        f"within {config.observation_window_seconds}s window "
                        f"(threshold: {config.port_scan_distinct_ports_threshold})."
                    ),
                    detection_method="rule_based",
                )
            )
    return findings


def detect_repeated_connections(
    df: pd.DataFrame, config: DetectionConfig
) -> list[DetectionFinding]:
    """Detect unusually frequent connection attempts between a source and destination."""
    findings: list[DetectionFinding] = []
    if df.empty or "source_ip" not in df.columns or "destination_ip" not in df.columns:
        return findings

    valid = _with_window_bucket(
        df.dropna(subset=["source_ip", "destination_ip"]),
        config.observation_window_seconds,
    )
    valid = valid.dropna(subset=["_window_bucket"])
    for (src_ip, dst_ip, window_bucket), group in valid.groupby(
        ["source_ip", "destination_ip", "_window_bucket"]
    ):
        count = int(len(group))
        if count >= config.repeated_conn_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="RULE-002",
                    rule_name="Repeated Connection Attempts",
                    category="brute_force_or_flood",
                    source_ip=str(src_ip),
                    destination_ip=str(dst_ip),
                    timestamp=_ts_str(group["timestamp"].min()) if "timestamp" in group else None,
                    evidence={
                        "connection_count": count,
                        "threshold": config.repeated_conn_threshold,
                        "observation_window_seconds": config.observation_window_seconds,
                        "window_start": _ts_str(window_bucket),
                    },
                    explanation=(
                        f"{count} connection attempts observed from {src_ip} to {dst_ip} "
                        f"within {config.observation_window_seconds}s window "
                        f"(threshold: {config.repeated_conn_threshold})."
                    ),
                    detection_method="rule_based",
                )
            )
    return findings


def detect_repeated_failed_connections(
    df: pd.DataFrame, config: DetectionConfig
) -> list[DetectionFinding]:
    """Detect concentrations of failed/rejected/reset/timeout connection states."""
    findings: list[DetectionFinding] = []
    if df.empty or "source_ip" not in df.columns or "connection_state" not in df.columns:
        return findings

    failed = df[df["connection_state"].astype(str).str.upper().isin(FAILED_STATES)]
    for src_ip, group in failed.groupby("source_ip"):
        count = int(len(group))
        if count >= config.failed_conn_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="RULE-003",
                    rule_name="Repeated Failed Connections",
                    category="access_anomaly",
                    source_ip=str(src_ip),
                    destination_ip=None,
                    timestamp=_ts_str(group["timestamp"].min()) if "timestamp" in group else None,
                    evidence={
                        "failed_connection_count": count,
                        "threshold": config.failed_conn_threshold,
                        "states": sorted(group["connection_state"].astype(str).unique().tolist()),
                    },
                    explanation=(
                        f"Source {src_ip} recorded {count} failed/unsuccessful connections "
                        f"(threshold: {config.failed_conn_threshold})."
                    ),
                    detection_method="rule_based",
                )
            )
    return findings


def detect_high_volume_traffic(
    df: pd.DataFrame, features_df: pd.DataFrame, config: DetectionConfig
) -> list[DetectionFinding]:
    """Detect flows with unusually high byte or packet counts."""
    findings: list[DetectionFinding] = []
    if df.empty or features_df.empty:
        return findings

    seen_flows: set[tuple[str | None, str | None, str | None, str | None]] = set()
    for idx, feat in features_df.iterrows():
        total_bytes = float(feat.get("total_bytes", 0.0))
        total_packets = float(feat.get("total_packets", 0.0))
        if (
            total_bytes >= config.high_volume_bytes_threshold
            or total_packets >= config.high_volume_packets_threshold
        ):
            row = df.loc[idx]
            flow_id = str(row["flow_id"]) if "flow_id" in row and not pd.isna(row["flow_id"]) else str(idx)
            src_ip = str(row["source_ip"]) if "source_ip" in row and not pd.isna(row["source_ip"]) else None
            dst_ip = str(row["destination_ip"]) if "destination_ip" in row and not pd.isna(row["destination_ip"]) else None
            ts = _ts_str(row["timestamp"]) if "timestamp" in row else None

            dedup_key = (flow_id, src_ip, dst_ip, ts)
            if dedup_key in seen_flows:
                continue
            seen_flows.add(dedup_key)

            findings.append(
                DetectionFinding(
                    rule_id="RULE-004",
                    rule_name="High-Volume Traffic",
                    category="volume_anomaly",
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    timestamp=ts,
                    evidence={
                        "flow_id": flow_id,
                        "total_bytes": int(total_bytes),
                        "total_packets": int(total_packets),
                        "bytes_threshold": config.high_volume_bytes_threshold,
                        "packets_threshold": config.high_volume_packets_threshold,
                    },
                    explanation=(
                        f"Flow {flow_id} from {src_ip} to {dst_ip} transferred {int(total_bytes)} bytes "
                        f"({int(total_packets)} packets), exceeding volume thresholds."
                    ),
                    detection_method="rule_based",
                )
            )
    return findings


def detect_suspicious_dns(
    df: pd.DataFrame, config: DetectionConfig
) -> list[DetectionFinding]:
    """Detect unusual DNS request frequency from a single source."""
    findings: list[DetectionFinding] = []
    if df.empty or "protocol" not in df.columns or "source_ip" not in df.columns:
        return findings

    dns_flows = _with_window_bucket(
        df[df["protocol"].astype(str).str.upper() == "DNS"].dropna(subset=["source_ip"]),
        config.observation_window_seconds,
    )
    dns_flows = dns_flows.dropna(subset=["_window_bucket"])
    for (src_ip, window_bucket), group in dns_flows.groupby(["source_ip", "_window_bucket"]):
        count = int(len(group))
        if count >= config.dns_burst_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="RULE-005",
                    rule_name="Suspicious DNS Activity",
                    category="dns_anomaly",
                    source_ip=str(src_ip),
                    destination_ip=None,
                    timestamp=_ts_str(group["timestamp"].min()) if "timestamp" in group else None,
                    evidence={
                        "dns_flow_count": count,
                        "threshold": config.dns_burst_threshold,
                        "observation_window_seconds": config.observation_window_seconds,
                        "window_start": _ts_str(window_bucket),
                    },
                    explanation=(
                        f"Source {src_ip} generated {count} DNS flows "
                        f"within {config.observation_window_seconds}s window "
                        f"(threshold: {config.dns_burst_threshold})."
                    ),
                    detection_method="rule_based",
                )
            )
    return findings
