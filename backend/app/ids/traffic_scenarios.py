"""Definitions for synthetic network traffic scenarios.

Each scenario describes a safe, offline traffic pattern (normal or simulated
suspicious) with realistic protocol, port, packet, byte, and state ranges.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ScenarioProfile:
    name: str
    ground_truth_label: str  # "normal" or "suspicious"
    protocol: str  # "TCP", "UDP", "ICMP", or "DNS"
    dest_ports: tuple[int, ...]  # empty for protocols without ports (ICMP)
    duration_range: tuple[float, float]
    packets_sent_range: tuple[int, int]
    packets_received_range: tuple[int, int]
    bytes_per_packet_range: tuple[int, int]
    connection_states: tuple[str, ...]
    weight: float = 1.0


SCENARIO_PROFILES: dict[str, ScenarioProfile] = {
    "normal_browsing": ScenarioProfile(
        name="normal_browsing",
        ground_truth_label="normal",
        protocol="TCP",
        dest_ports=(80, 443, 8080, 8443),
        duration_range=(0.05, 12.0),
        packets_sent_range=(4, 40),
        packets_received_range=(4, 60),
        bytes_per_packet_range=(64, 1400),
        connection_states=("ESTABLISHED", "CLOSED"),
        weight=0.40,
    ),
    "dns_traffic": ScenarioProfile(
        name="dns_traffic",
        ground_truth_label="normal",
        protocol="DNS",
        dest_ports=(53,),
        duration_range=(0.005, 0.25),
        packets_sent_range=(1, 4),
        packets_received_range=(1, 4),
        bytes_per_packet_range=(48, 512),
        connection_states=("COMPLETED",),
        weight=0.20,
    ),
    "repeated_connections": ScenarioProfile(
        name="repeated_connections",
        ground_truth_label="suspicious",
        protocol="TCP",
        dest_ports=(22, 3389, 445),
        duration_range=(0.01, 1.5),
        packets_sent_range=(3, 15),
        packets_received_range=(1, 5),
        bytes_per_packet_range=(40, 256),
        connection_states=("SYN_SENT", "RESET", "CLOSED"),
        weight=0.08,
    ),
    "port_scan": ScenarioProfile(
        name="port_scan",
        ground_truth_label="suspicious",
        protocol="TCP",
        dest_ports=(21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080),
        duration_range=(0.0, 0.05),
        packets_sent_range=(1, 2),
        packets_received_range=(0, 1),
        bytes_per_packet_range=(40, 64),
        connection_states=("SYN_SENT", "REJECTED", "RESET"),
        weight=0.10,
    ),
    "high_volume": ScenarioProfile(
        name="high_volume",
        ground_truth_label="suspicious",
        protocol="UDP",
        dest_ports=(5000, 5001, 9000, 12345),
        duration_range=(1.0, 15.0),
        packets_sent_range=(500, 3000),
        packets_received_range=(0, 20),
        bytes_per_packet_range=(512, 1460),
        connection_states=("ACTIVE", "TIMEOUT"),
        weight=0.08,
    ),
    "repeated_failed": ScenarioProfile(
        name="repeated_failed",
        ground_truth_label="suspicious",
        protocol="TCP",
        dest_ports=(22, 23, 445, 5432),
        duration_range=(0.001, 0.5),
        packets_sent_range=(2, 6),
        packets_received_range=(0, 1),
        bytes_per_packet_range=(40, 120),
        connection_states=("FAILED", "REJECTED", "TIMEOUT"),
        weight=0.08,
    ),
    "unusual_pattern": ScenarioProfile(
        name="unusual_pattern",
        ground_truth_label="suspicious",
        protocol="ICMP",
        dest_ports=(),
        duration_range=(0.01, 5.0),
        packets_sent_range=(20, 150),
        packets_received_range=(0, 20),
        bytes_per_packet_range=(64, 1024),
        connection_states=("ACTIVE", "TIMEOUT"),
        weight=0.06,
    ),
}


def get_scenario_names() -> list[str]:
    """Return all supported scenario names."""
    return list(SCENARIO_PROFILES.keys())
