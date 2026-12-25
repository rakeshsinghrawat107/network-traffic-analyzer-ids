"""Traffic sources: live capture, pcap replay, and a built-in simulator.

The simulator exists so the dashboard and rules can be demonstrated and
tested without root privileges or a live network. It generates realistic
background traffic plus periodic attack patterns (port scan, SSH brute
force, ICMP flood, DNS tunnelling) and is always labelled as simulated.
"""

from __future__ import annotations

import random
import string
import time
from collections.abc import Iterator

from .events import PacketEvent

HOSTS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.20"]
SERVERS = ["192.168.1.1", "93.184.216.34", "140.82.121.4", "142.250.72.14"]
ATTACKER = "203.0.113.66"
WEB_PORTS = [80, 443, 443, 443, 53, 8080]
DOMAINS = ["example.com", "github.com", "google.com", "wikipedia.org", "cloudflare.com"]


def _background(rng: random.Random, now: float) -> PacketEvent:
    src = rng.choice(HOSTS)
    dst = rng.choice(SERVERS)
    roll = rng.random()
    if roll < 0.15:
        return PacketEvent(src, "192.168.1.1", "DNS", rng.randint(1024, 65535), 53,
                           length=rng.randint(60, 120), dns_query=rng.choice(DOMAINS),
                           timestamp=now)
    if roll < 0.2:
        return PacketEvent(src, dst, "ICMP", length=64, timestamp=now)
    return PacketEvent(src, dst, "TCP", rng.randint(1024, 65535), rng.choice(WEB_PORTS),
                       tcp_flags=rng.choice(["S", "SA", "A", "A", "PA"]),
                       length=rng.randint(60, 1400), timestamp=now)


def simulate(rate: float = 6.0, seed: int | None = None) -> Iterator[PacketEvent]:
    """Yield simulated packets at roughly `rate` packets/second, forever."""
    rng = random.Random(seed)
    tick = 0
    while True:
        now = time.time()
        tick += 1
        # Attack bursts, staggered so the dashboard shows each rule firing.
        if tick % 90 == 30:  # port scan
            for port in rng.sample(range(1, 1024), 25):
                yield PacketEvent(ATTACKER, "192.168.1.20", "TCP",
                                  rng.randint(1024, 65535), port, tcp_flags="S",
                                  length=60, timestamp=time.time())
        elif tick % 90 == 55:  # SSH brute force
            for _ in range(12):
                yield PacketEvent(ATTACKER, "192.168.1.10", "TCP",
                                  rng.randint(1024, 65535), 22, tcp_flags="S",
                                  length=60, timestamp=time.time())
        elif tick % 90 == 75:  # ICMP flood
            for _ in range(70):
                yield PacketEvent(ATTACKER, "192.168.1.11", "ICMP",
                                  length=64, timestamp=time.time())
        elif tick % 90 == 10:  # ARP spoofing: attacker claims the gateway IP
            yield PacketEvent("192.168.1.1", "192.168.1.10", "ARP", length=42,
                              src_mac="aa:bb:cc:00:00:01", timestamp=now)
            yield PacketEvent("192.168.1.1", "192.168.1.10", "ARP", length=42,
                              src_mac="de:ad:be:ef:00:66", timestamp=now)
        elif tick % 90 == 85:  # DNS tunnelling
            payload = "".join(rng.choices(string.ascii_lowercase + string.digits, k=60))
            yield PacketEvent("192.168.1.12", "8.8.8.8", "DNS",
                              rng.randint(1024, 65535), 53, length=140,
                              dns_query=f"{payload}.exfil.example.net", timestamp=now)
        else:
            yield _background(rng, now)
        time.sleep(1.0 / rate)


def _scapy_to_event(pkt) -> PacketEvent | None:
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP  # local import: optional dep

    if ARP in pkt:
        arp = pkt[ARP]
        return PacketEvent(arp.psrc, arp.pdst, "ARP", length=len(pkt),
                           src_mac=arp.hwsrc, timestamp=float(pkt.time))
    if IP not in pkt:
        return None
    ip = pkt[IP]
    now = float(pkt.time)
    if DNS in pkt and pkt[DNS].qd is not None:
        try:
            query = pkt[DNS].qd.qname.decode(errors="ignore")
        except Exception:
            query = None
        return PacketEvent(ip.src, ip.dst, "DNS",
                           pkt[UDP].sport if UDP in pkt else None, 53,
                           length=len(pkt), dns_query=query, timestamp=now)
    if TCP in pkt:
        return PacketEvent(ip.src, ip.dst, "TCP", pkt[TCP].sport, pkt[TCP].dport,
                           tcp_flags=str(pkt[TCP].flags), length=len(pkt), timestamp=now)
    if UDP in pkt:
        return PacketEvent(ip.src, ip.dst, "UDP", pkt[UDP].sport, pkt[UDP].dport,
                           length=len(pkt), timestamp=now)
    if ICMP in pkt:
        return PacketEvent(ip.src, ip.dst, "ICMP", length=len(pkt), timestamp=now)
    return PacketEvent(ip.src, ip.dst, "OTHER", length=len(pkt), timestamp=now)


def live_capture(interface: str | None = None) -> Iterator[PacketEvent]:
    """Capture live traffic with Scapy. Needs admin/root on most systems."""
    try:
        from scapy.all import sniff
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Run: pip install scapy "
            "(or use --demo for the built-in simulator)."
        ) from exc
    queue: list[PacketEvent] = []

    def handle(pkt):
        event = _scapy_to_event(pkt)
        if event:
            queue.append(event)

    # sniff in short bursts so the generator stays responsive
    while True:
        sniff(iface=interface, prn=handle, store=False, timeout=1)
        while queue:
            yield queue.pop(0)


def pcap_replay(path: str) -> Iterator[PacketEvent]:
    """Replay a recorded .pcap file through the same rule engine."""
    try:
        from scapy.all import rdpcap
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed. Run: pip install scapy") from exc
    for pkt in rdpcap(path):
        event = _scapy_to_event(pkt)
        if event:
            yield event
