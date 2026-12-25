"""Rule-based detection engine.

Each rule watches a sliding time window of PacketEvents and raises an
Alert when its threshold is crossed. Rules are deliberately simple and
explainable: every alert states exactly what was counted, over what
window, so an analyst can verify it by hand.
"""

from __future__ import annotations

from collections import defaultdict, deque

from .events import Alert, PacketEvent

# Ports where repeated connection attempts usually mean credential guessing.
SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 445: "SMB"}


class RuleEngine:
    def __init__(
        self,
        port_scan_ports: int = 15,
        port_scan_window: float = 10.0,
        brute_force_attempts: int = 8,
        brute_force_window: float = 30.0,
        icmp_flood_packets: int = 50,
        icmp_flood_window: float = 5.0,
        dns_tunnel_length: int = 50,
        arp_window: float = 120.0,
        cooldown: float = 60.0,
    ) -> None:
        self.port_scan_ports = port_scan_ports
        self.port_scan_window = port_scan_window
        self.brute_force_attempts = brute_force_attempts
        self.brute_force_window = brute_force_window
        self.icmp_flood_packets = icmp_flood_packets
        self.icmp_flood_window = icmp_flood_window
        self.dns_tunnel_length = dns_tunnel_length
        self.arp_window = arp_window
        self.cooldown = cooldown

        # (src, dst) -> deque[(timestamp, dst_port)]
        self._syn_ports: dict[tuple[str, str], deque] = defaultdict(deque)
        # (src, dst, port) -> deque[timestamp]
        self._syn_attempts: dict[tuple[str, str, int], deque] = defaultdict(deque)
        # src -> deque[timestamp]
        self._icmp: dict[str, deque] = defaultdict(deque)
        # claimed IP -> deque[(timestamp, MAC)] seen in ARP replies
        self._arp_bindings: dict[str, deque] = defaultdict(deque)
        # (rule, src, dst) -> last alert timestamp, to avoid alert spam
        self._last_alert: dict[tuple[str, str, str], float] = {}

    # -- helpers ---------------------------------------------------------
    def _prune(self, dq: deque, now: float, window: float) -> None:
        while dq and now - dq[0][0] > window:
            dq.popleft()

    def _cooling_down(self, rule: str, src: str, dst: str, now: float) -> bool:
        last = self._last_alert.get((rule, src, dst), 0.0)
        if now - last < self.cooldown:
            return True
        self._last_alert[(rule, src, dst)] = now
        return False

    # -- main entry ------------------------------------------------------
    def inspect(self, pkt: PacketEvent) -> list[Alert]:
        alerts: list[Alert] = []
        now = pkt.timestamp

        if pkt.protocol == "TCP" and pkt.tcp_flags == "S" and pkt.dst_port:
            alerts += self._check_port_scan(pkt, now)
            alerts += self._check_brute_force(pkt, now)
        if pkt.protocol == "ICMP":
            alerts += self._check_icmp_flood(pkt, now)
        if pkt.protocol == "DNS" and pkt.dns_query:
            alerts += self._check_dns_tunnel(pkt, now)
        if pkt.protocol == "ARP" and pkt.src_mac:
            alerts += self._check_arp_spoofing(pkt, now)
        return alerts

    # -- rules -----------------------------------------------------------
    def _check_port_scan(self, pkt: PacketEvent, now: float) -> list[Alert]:
        dq = self._syn_ports[(pkt.src_ip, pkt.dst_ip)]
        dq.append((now, pkt.dst_port))
        self._prune(dq, now, self.port_scan_window)
        distinct = {port for _, port in dq}
        if len(distinct) < self.port_scan_ports:
            return []
        if self._cooling_down("port-scan", pkt.src_ip, pkt.dst_ip, now):
            return []
        return [
            Alert(
                rule="port-scan",
                severity="high",
                title="Possible port scan",
                detail=(
                    f"{pkt.src_ip} sent SYN packets to {len(distinct)} distinct "
                    f"ports on {pkt.dst_ip} within {self.port_scan_window:.0f}s "
                    f"(threshold {self.port_scan_ports})."
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=now,
                evidence={"ports": sorted(distinct)[:50], "window_s": self.port_scan_window},
            )
        ]

    def _check_brute_force(self, pkt: PacketEvent, now: float) -> list[Alert]:
        service = SENSITIVE_PORTS.get(pkt.dst_port)
        if not service:
            return []
        dq = self._syn_attempts[(pkt.src_ip, pkt.dst_ip, pkt.dst_port)]
        dq.append((now, pkt.dst_port))
        self._prune(dq, now, self.brute_force_window)
        if len(dq) < self.brute_force_attempts:
            return []
        if self._cooling_down(f"brute-force-{pkt.dst_port}", pkt.src_ip, pkt.dst_ip, now):
            return []
        return [
            Alert(
                rule="brute-force",
                severity="critical",
                title=f"Possible {service} brute force",
                detail=(
                    f"{pkt.src_ip} made {len(dq)} connection attempts to "
                    f"{service} ({pkt.dst_ip}:{pkt.dst_port}) within "
                    f"{self.brute_force_window:.0f}s "
                    f"(threshold {self.brute_force_attempts})."
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=now,
                evidence={"service": service, "port": pkt.dst_port, "attempts": len(dq)},
            )
        ]

    def _check_icmp_flood(self, pkt: PacketEvent, now: float) -> list[Alert]:
        dq = self._icmp[pkt.src_ip]
        dq.append((now, 0))
        self._prune(dq, now, self.icmp_flood_window)
        if len(dq) < self.icmp_flood_packets:
            return []
        if self._cooling_down("icmp-flood", pkt.src_ip, pkt.dst_ip, now):
            return []
        return [
            Alert(
                rule="icmp-flood",
                severity="medium",
                title="ICMP flood",
                detail=(
                    f"{pkt.src_ip} sent {len(dq)} ICMP packets within "
                    f"{self.icmp_flood_window:.0f}s "
                    f"(threshold {self.icmp_flood_packets})."
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=now,
                evidence={"packets": len(dq), "window_s": self.icmp_flood_window},
            )
        ]

    def _check_dns_tunnel(self, pkt: PacketEvent, now: float) -> list[Alert]:
        labels = pkt.dns_query.rstrip(".").split(".")
        longest = max((len(label) for label in labels), default=0)
        if longest < self.dns_tunnel_length:
            return []
        if self._cooling_down("dns-tunnelling", pkt.src_ip, pkt.dst_ip, now):
            return []
        return [
            Alert(
                rule="dns-tunnelling",
                severity="high",
                title="Possible DNS tunnelling",
                detail=(
                    f"{pkt.src_ip} queried a domain with a {longest}-character "
                    f"label — long, high-entropy labels are a classic sign of "
                    f"data being smuggled inside DNS queries."
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=now,
                evidence={"query": pkt.dns_query[:120], "label_length": longest},
            )
        ]

    def _check_arp_spoofing(self, pkt: PacketEvent, now: float) -> list[Alert]:
        # One IP should map to one MAC. If two different MACs claim the same
        # IP inside a short window, someone is likely poisoning ARP caches
        # to intercept traffic (classic man-in-the-middle setup). Legitimate
        # causes exist (failover, VM migration), hence "possible".
        dq = self._arp_bindings[pkt.src_ip]
        dq.append((now, pkt.src_mac.lower()))
        self._prune(dq, now, self.arp_window)
        macs = {mac for _, mac in dq}
        if len(macs) < 2:
            return []
        if self._cooling_down("arp-spoofing", pkt.src_ip, pkt.dst_ip, now):
            return []
        return [
            Alert(
                rule="arp-spoofing",
                severity="critical",
                title="Possible ARP spoofing",
                detail=(
                    f"{pkt.src_ip} was claimed by {len(macs)} different MAC "
                    f"addresses ({', '.join(sorted(macs))}) within "
                    f"{self.arp_window:.0f}s. One IP should map to one MAC — "
                    f"this is the classic sign of ARP cache poisoning."
                ),
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                timestamp=now,
                evidence={"macs": sorted(macs), "window_s": self.arp_window},
            )
        ]
