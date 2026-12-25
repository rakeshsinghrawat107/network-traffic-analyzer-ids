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


def arp(ip, mac, t, dst="192.168.1.10"):
    return PacketEvent(ip, dst, "ARP", length=42, src_mac=mac, timestamp=t)


def test_arp_spoofing_detected():
    engine = RuleEngine()
    now = time.time()
    alerts = engine.inspect(arp("192.168.1.1", "aa:bb:cc:00:00:01", now))
    assert alerts == [], alerts  # first claim is normal
    alerts = engine.inspect(arp("192.168.1.1", "de:ad:be:ef:00:66", now + 5))
    assert any(a.rule == "arp-spoofing" and a.severity == "critical" for a in alerts), alerts
    assert set(alerts[0].evidence["macs"]) == {"aa:bb:cc:00:00:01", "de:ad:be:ef:00:66"}


def test_arp_same_mac_no_alert():
    engine = RuleEngine()
    now = time.time()
    alerts = []
    for i in range(5):  # gateway re-announcing itself is normal
        alerts += engine.inspect(arp("192.168.1.1", "aa:bb:cc:00:00:01", now + i * 10))
    assert alerts == [], alerts


def test_arp_mac_change_after_window_no_alert():
    engine = RuleEngine(arp_window=60.0)
    now = time.time()
    engine.inspect(arp("192.168.1.1", "aa:bb:cc:00:00:01", now))
    # NIC replaced an hour later: outside the window, not spoofing
    alerts = engine.inspect(arp("192.168.1.1", "de:ad:be:ef:00:66", now + 3600))
    assert alerts == [], alerts


def test_alert_export_json(tmp_path=None):
    import json
    import tempfile
    from pathlib import Path

    from ids.events import Alert
    from ids.store import Store

    store = Store()
    store.add_alerts([
        Alert("port-scan", "high", "Possible port scan", "detail",
              "203.0.113.66", "192.168.1.20", evidence={"ports": [22, 80]}),
        Alert("arp-spoofing", "critical", "Possible ARP spoofing", "detail",
              "192.168.1.1", "192.168.1.10", evidence={"macs": ["aa", "bb"]}),
    ])
    out = Path(tmp_path or tempfile.mkdtemp()) / "alerts.json"
    assert store.export_alerts_json(out) == 2
    data = json.loads(out.read_text())
    assert [a["rule"] for a in data] == ["port-scan", "arp-spoofing"]
    assert data[0]["evidence"]["ports"] == [22, 80]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n{len(tests)} tests passed.")
