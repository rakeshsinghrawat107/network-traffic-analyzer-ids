"""Core data types for the Network Traffic Analyzer / rule-based IDS."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field


@dataclass
class PacketEvent:
    """One observed packet, normalised across capture sources.

    Live capture (Scapy), offline pcap replay, and the built-in traffic
    simulator all produce PacketEvents, so the rule engine never cares
    where a packet came from.
    """

    src_ip: str
    dst_ip: str
    protocol: str  # TCP, UDP, ICMP, DNS, ARP, OTHER
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""  # e.g. "S", "SA", "A", "F", "R"
    length: int = 0
    dns_query: str | None = None
    src_mac: str | None = None  # link-layer source, when known (ARP rule needs it)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    """A rule match, with enough context to investigate."""

    rule: str
    severity: str  # low, medium, high, critical
    title: str
    detail: str
    src_ip: str
    dst_ip: str
    timestamp: float = field(default_factory=time.time)
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
