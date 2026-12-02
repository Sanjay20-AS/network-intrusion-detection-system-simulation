"""Synthetic offline network-flow traffic generator.

Generates reproducible synthetic flow records using private IPv4 addresses.
Does not send real packets, open sockets, or interact with external networks.
"""

from datetime import datetime, timedelta, timezone
import random
from typing import Any

from app.ids.traffic_scenarios import SCENARIO_PROFILES, ScenarioProfile

FLOW_COLUMNS: list[str] = [
    "flow_id",
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "duration",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "connection_state",
    "ground_truth_label",
]


def _random_private_ip(rng: random.Random, subnet_prefix: str = "192.168") -> str:
    """Generate a synthetic private IPv4 address."""
    if subnet_prefix == "10":
        return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if subnet_prefix == "172.16":
        return f"172.{rng.randint(16, 31)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return f"192.168.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


def _generate_single_flow(
    rng: random.Random,
    flow_index: int,
    base_time: datetime,
    profile: ScenarioProfile,
) -> dict[str, Any]:
    """Create one synthetic network-flow record for a given scenario profile."""
    timestamp = (base_time + timedelta(seconds=flow_index * rng.uniform(0.1, 2.5))).isoformat()
    source_ip = _random_private_ip(rng, "192.168")
    destination_ip = _random_private_ip(rng, rng.choice(["10", "172.16", "192.168"]))

    if profile.protocol == "ICMP":
        source_port = None
        destination_port = None
    else:
        source_port = rng.randint(1024, 65535)
        destination_port = rng.choice(profile.dest_ports)

    duration = round(rng.uniform(*profile.duration_range), 4)
    packets_sent = rng.randint(*profile.packets_sent_range)
    packets_received = rng.randint(*profile.packets_received_range)

    bpp_sent = rng.randint(*profile.bytes_per_packet_range)
    bpp_recv = rng.randint(*profile.bytes_per_packet_range)
    bytes_sent = packets_sent * bpp_sent
    bytes_received = packets_received * bpp_recv

    return {
        "flow_id": f"flow-{flow_index:06d}",
        "timestamp": timestamp,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": profile.protocol,
        "duration": duration,
        "packets_sent": packets_sent,
        "packets_received": packets_received,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "connection_state": rng.choice(profile.connection_states),
        "ground_truth_label": profile.ground_truth_label,
    }


def generate_synthetic_traffic(
    num_records: int = 100,
    seed: int = 42,
    scenarios: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Generate a reproducible list of synthetic network-flow records.

    Args:
        num_records: Number of flow records to generate (must be >= 1).
        seed: Random seed for reproducibility.
        scenarios: Optional list of scenario names to sample from. Defaults to all.
    """
    if num_records < 1:
        raise ValueError("num_records must be at least 1")

    selected_names = scenarios if scenarios else list(SCENARIO_PROFILES.keys())
    unknown = [name for name in selected_names if name not in SCENARIO_PROFILES]
    if unknown:
        raise ValueError(f"Unknown scenario(s): {', '.join(unknown)}")

    profiles = [SCENARIO_PROFILES[name] for name in selected_names]
    weights = [p.weight for p in profiles]

    rng = random.Random(seed)
    base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    records: list[dict[str, Any]] = []
    for idx in range(1, num_records + 1):
        profile = rng.choices(profiles, weights=weights, k=1)[0]
        records.append(_generate_single_flow(rng, idx, base_time, profile))

    return records
