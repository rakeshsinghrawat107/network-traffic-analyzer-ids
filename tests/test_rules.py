"""Unit tests for the detection rules. Run: python -m pytest tests/ -q
(or plain: python tests/test_rules.py)"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from ids.events import PacketEvent
from ids.rules import RuleEngine


def syn(src, dst, port, t):
    return PacketEvent(src, dst, "TCP", 40000, port, tcp_flags="S", length=60, timestamp=t)


def test_port_scan_detected():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for i, port in enumerate(range(20, 45)):  # 25 distinct ports, fast
        alerts += engine.inspect(syn("203.0.113.66", "192.168.1.20", port, now + i * 0.1))
    assert any(a.rule == "port-scan" for a in alerts), alerts


def test_normal_browsing_no_alert():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for i in range(10):  # a few HTTPS connections, spread out
        alerts += engine.inspect(syn("192.168.1.10", "93.184.216.34", 443, now + i * 5))
    assert alerts == [], alerts


def test_ssh_brute_force_detected():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for i in range(12):
        alerts += engine.inspect(syn("203.0.113.66", "192.168.1.10", 22, now + i))
    assert any(a.rule == "brute-force" and a.severity == "critical" for a in alerts), alerts


def test_icmp_flood_detected():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for i in range(70):
        alerts += engine.inspect(
            PacketEvent("203.0.113.66", "192.168.1.11", "ICMP", length=64,
                        timestamp=now + i * 0.05))
    assert any(a.rule == "icmp-flood" for a in alerts), alerts


def test_dns_tunnelling_detected():
    engine = RuleEngine()
    pkt = PacketEvent("192.168.1.12", "8.8.8.8", "DNS", 53000, 53, length=140,
                      dns_query="a" * 60 + ".exfil.example.net", timestamp=time.time())
    alerts = engine.inspect(pkt)
    assert any(a.rule == "dns-tunnelling" for a in alerts), alerts


def test_normal_dns_no_alert():
    engine = RuleEngine()
    pkt = PacketEvent("192.168.1.12", "8.8.8.8", "DNS", 53000, 53, length=80,
                      dns_query="www.google.com", timestamp=time.time())
    assert engine.inspect(pkt) == []


def test_alert_cooldown_prevents_spam():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for round_ in range(3):  # same scan repeated inside the cooldown window
        for i, port in enumerate(range(20, 45)):
            alerts += engine.inspect(
                syn("203.0.113.66", "192.168.1.20", port, now + round_ + i * 0.01))
    scans = [a for a in alerts if a.rule == "port-scan"]
    assert len(scans) == 1, scans


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n{len(tests)} tests passed.")
