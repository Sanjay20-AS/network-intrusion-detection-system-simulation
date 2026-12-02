"""Data models and configurable thresholds for the Phase 3 detection engine."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for rule-based and statistical detection."""

    # Rule-based thresholds
    observation_window_seconds: int = 60
    port_scan_distinct_ports_threshold: int = 5
    repeated_conn_threshold: int = 5
    failed_conn_threshold: int = 3
    high_volume_bytes_threshold: int = 500_000
    high_volume_packets_threshold: int = 400
    dns_burst_threshold: int = 10

    # Statistical anomaly thresholds (modified z-score / robust z-score)
    stat_z_threshold: float = 3.5
    stat_min_samples: int = 5
    stat_features: tuple[str, ...] = (
        "total_bytes",
        "total_packets",
        "average_packet_size",
        "bytes_per_second",
    )


@dataclass
class DetectionFinding:
    """Structured finding produced by a detection rule or statistical check."""

    rule_id: str
    rule_name: str
    category: str
    source_ip: str | None
    destination_ip: str | None
    timestamp: str | None
    evidence: dict[str, Any] = field(default_factory=dict)
    explanation: str = ""
    detection_method: str = "rule_based"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "timestamp": self.timestamp,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "detection_method": self.detection_method,
        }
