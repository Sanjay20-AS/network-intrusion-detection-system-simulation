import ipaddress

from app.ids.traffic_generator import FLOW_COLUMNS, generate_synthetic_traffic


def test_reproducible_generation_with_fixed_seed() -> None:
    first = generate_synthetic_traffic(num_records=30, seed=123)
    second = generate_synthetic_traffic(num_records=30, seed=123)
    assert first == second


def test_record_structure_and_valid_private_ips() -> None:
    records = generate_synthetic_traffic(num_records=25, seed=7)
    assert len(records) == 25
    for record in records:
        assert list(record.keys()) == FLOW_COLUMNS
        src_ip = ipaddress.ip_address(record["source_ip"])
        dst_ip = ipaddress.ip_address(record["destination_ip"])
        assert src_ip.is_private
        assert dst_ip.is_private


def test_protocol_and_scenario_coverage() -> None:
    records = generate_synthetic_traffic(num_records=150, seed=42)
    protocols = {r["protocol"] for r in records}
    labels = {r["ground_truth_label"] for r in records}
    assert protocols == {"TCP", "UDP", "ICMP", "DNS"}
    assert labels == {"normal", "suspicious"}
