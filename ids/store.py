"""In-memory alert store and traffic statistics for the dashboard."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter, deque
from pathlib import Path

from .events import Alert, PacketEvent


class Store:
    def __init__(self, max_alerts: int = 500, max_packets: int = 2000) -> None:
        self._lock = threading.Lock()
        self.alerts: deque[Alert] = deque(maxlen=max_alerts)
        self.packets: deque[PacketEvent] = deque(maxlen=max_packets)
        self.started = time.time()
        self.total_packets = 0
        self.total_bytes = 0

    def add_packet(self, pkt: PacketEvent) -> None:
        with self._lock:
            self.packets.append(pkt)
            self.total_packets += 1
            self.total_bytes += pkt.length

    def add_alerts(self, alerts: list[Alert]) -> None:
        with self._lock:
            self.alerts.extend(alerts)

    def export_alerts_json(self, path: str | Path) -> int:
        """Write all stored alerts to a JSON file. Returns the count written.

        The file is a plain list of alert objects (oldest first) so it can be
        loaded by jq, a SIEM ingest script, or a report generator without
        any custom parsing.
        """
        with self._lock:
            alerts = [a.to_dict() for a in self.alerts]
        Path(path).write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")
        return len(alerts)

    def snapshot(self) -> dict:
        with self._lock:
            packets = list(self.packets)
            alerts = list(self.alerts)
            total_packets, total_bytes = self.total_packets, self.total_bytes
        now = time.time()
        recent = [p for p in packets if now - p.timestamp <= 60]
        protocols = Counter(p.protocol for p in packets)
        talkers = Counter(p.src_ip for p in packets)
        ports = Counter(p.dst_port for p in packets if p.dst_port)
        severities = Counter(a.severity for a in alerts)
        # packets per second over the last 30 seconds, 1s buckets
        buckets = [0] * 30
        for p in packets:
            age = int(now - p.timestamp)
            if 0 <= age < 30:
                buckets[29 - age] += 1
        return {
            "uptime_s": round(now - self.started),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "packets_last_minute": len(recent),
            "total_alerts": len(alerts),
            "alerts_by_severity": dict(severities),
            "protocols": dict(protocols),
            "top_talkers": talkers.most_common(6),
            "top_ports": ports.most_common(6),
            "pps_series": buckets,
            "alerts": [a.to_dict() for a in reversed(alerts[-50:])],
            "recent_packets": [p.to_dict() for p in reversed(packets[-25:])],
        }
