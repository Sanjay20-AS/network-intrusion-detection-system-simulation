import pandas as pd

from app.ids.detection_engine import run_detection
from app.ids.detection_models import DetectionConfig
from app.ids.traffic_generator import generate_synthetic_traffic


def _make_flow(
    idx: int,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "10.0.0.5",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    protocol: str = "TCP",
    duration: float = 1.0,
    packets_sent: int = 5,
    packets_received: int = 5,
    bytes_sent: int = 500,
    bytes_received: int = 500,
    state: str = "ESTABLISHED",
    label: str = "normal",
) -> dict:
    return {
        "flow_id": f"flow-{idx:04d}",
        "timestamp": f"2026-01-01T12:00:{idx % 60:02d}+00:00",
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
        "protocol": protocol,
        "duration": duration,
        "packets_sent": packets_sent,
        "packets_received": packets_received,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "connection_state": state,
        "ground_truth_label": label,
    }


def test_empty_dataset_returns_zero_findings() -> None:
    result = run_detection(pd.DataFrame())
    assert result["total_flows_analyzed"] == 0
    assert result["total_findings"] == 0
    assert result["findings"] == []


def test_normal_traffic_triggers_no_rules() -> None:
    flows = [_make_flow(i, dst_port=443, dst_ip=f"10.0.0.{i}") for i in range(1, 5)]
    result = run_detection(pd.DataFrame(flows))
    assert result["rule_based_findings"] == 0


def test_port_scan_rule_and_deduplication() -> None:
    flows = [_make_flow(i, dst_port=20 + i, state="SYN_SENT") for i in range(1, 8)]
    cfg = DetectionConfig(port_scan_distinct_ports_threshold=5, repeated_conn_threshold=20, failed_conn_threshold=20)
    result = run_detection(pd.DataFrame(flows), cfg)
    rule_ids = [f["rule_id"] for f in result["findings"]]
    assert rule_ids.count("RULE-001") == 1


def test_repeated_connections_and_failed_connections_rules() -> None:
    flows = [_make_flow(i, state="FAILED") for i in range(1, 6)]
    cfg = DetectionConfig(repeated_conn_threshold=5, failed_conn_threshold=3)
    result = run_detection(pd.DataFrame(flows), cfg)
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "RULE-002" in rule_ids
    assert "RULE-003" in rule_ids


def test_high_volume_and_suspicious_dns_rules() -> None:
    flows = [
        _make_flow(1, bytes_sent=600_000, packets_sent=500),
    ] + [
        _make_flow(i, protocol="DNS", dst_port=53, dst_ip=f"10.0.0.{i}")
        for i in range(2, 13)
    ]
    cfg = DetectionConfig(dns_burst_threshold=10)
    result = run_detection(pd.DataFrame(flows), cfg)
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "RULE-004" in rule_ids
    assert "RULE-005" in rule_ids


def test_statistical_anomaly_and_zero_variance_safety() -> None:
    # Zero variance: all identical flows -> should not crash or raise
    identical = [_make_flow(i) for i in range(1, 8)]
    zero_var_res = run_detection(pd.DataFrame(identical))
    assert zero_var_res["statistical_findings"] == 0

    # Clear outlier with normal baseline
    with_outlier = [_make_flow(i, src_ip=f"192.168.1.{i}", bytes_sent=500 + i) for i in range(1, 10)]
    with_outlier.append(_make_flow(10, src_ip="192.168.1.99", bytes_sent=9_000_000, packets_sent=5000))
    outlier_res = run_detection(pd.DataFrame(with_outlier))
    assert outlier_res["statistical_findings"] >= 1


def test_ground_truth_label_independence() -> None:
    df = pd.DataFrame(generate_synthetic_traffic(num_records=80, seed=42))
    res_original = run_detection(df)

    df_flipped = df.copy()
    df_flipped["ground_truth_label"] = df_flipped["ground_truth_label"].map(
        {"normal": "suspicious", "suspicious": "normal"}
    )
    res_flipped = run_detection(df_flipped)

    assert res_original == res_flipped


def test_observation_window_isolates_events_across_windows() -> None:
    # 5 port-scan flows within the same 60s window -> triggers RULE-001
    same_window = [
        _make_flow(i, dst_port=20 + i, state="SYN_SENT") | {"timestamp": f"2026-01-01T12:00:0{i}+00:00"}
        for i in range(1, 6)
    ]
    cfg = DetectionConfig(observation_window_seconds=60, port_scan_distinct_ports_threshold=5)
    res_inside = run_detection(pd.DataFrame(same_window), cfg)
    assert any(f["rule_id"] == "RULE-001" for f in res_inside["findings"])

    # 5 port-scan flows spread across 5 different 60s windows -> does NOT trigger RULE-001
    spread_windows = [
        _make_flow(i, dst_port=20 + i, state="SYN_SENT") | {"timestamp": f"2026-01-01T12:0{i}:00+00:00"}
        for i in range(1, 6)
    ]
    res_outside = run_detection(pd.DataFrame(spread_windows), cfg)
    assert not any(f["rule_id"] == "RULE-001" for f in res_outside["findings"])


def test_multiple_high_volume_flows_same_source_different_destinations() -> None:
    flows = [
        _make_flow(1, src_ip="192.168.1.50", dst_ip="10.0.0.1", bytes_sent=600_000, packets_sent=500),
        _make_flow(2, src_ip="192.168.1.50", dst_ip="10.0.0.2", bytes_sent=700_000, packets_sent=600),
        # Exact duplicate of flow 1 should be deduplicated
        _make_flow(1, src_ip="192.168.1.50", dst_ip="10.0.0.1", bytes_sent=600_000, packets_sent=500),
    ]
    res = run_detection(pd.DataFrame(flows))
    hv_findings = [f for f in res["findings"] if f["rule_id"] == "RULE-004"]
    assert len(hv_findings) == 2
    assert {f["destination_ip"] for f in hv_findings} == {"10.0.0.1", "10.0.0.2"}


def test_zero_mad_nonconstant_distribution_fallback_and_small_dataset() -> None:
    # Small dataset (< stat_min_samples=5) -> 0 statistical findings
    small = [_make_flow(i, bytes_sent=500) for i in range(1, 4)]
    assert run_detection(pd.DataFrame(small))["statistical_findings"] == 0

    # Nonconstant with MAD == 0: 9 identical flows + 1 extreme outlier
    nonconstant_zero_mad = [
        _make_flow(i, src_ip=f"192.168.1.{i}", bytes_sent=500, packets_sent=5)
        for i in range(1, 10)
    ]
    nonconstant_zero_mad.append(
        _make_flow(10, src_ip="192.168.1.99", bytes_sent=5_000_000, packets_sent=5000)
    )
    res = run_detection(pd.DataFrame(nonconstant_zero_mad))
    stat_findings = [f for f in res["findings"] if f["category"] == "statistical_anomaly"]
    assert len(stat_findings) >= 1
    assert any(f["evidence"]["method"] == "mean_ad_fallback" for f in stat_findings)
