# Network Traffic Analyzer with Rule-Based IDS

A network traffic analyzer with a rule-based intrusion detection engine and a
live web dashboard — built to watch traffic the way a SOC analyst would:
count what crosses a threshold, raise an alert, and show the evidence.

Every alert states exactly what was counted, over what time window, and the
threshold crossed, so it can be verified by hand. No black boxes.

## What it detects

| Rule | Signal | Default threshold | Severity |
|---|---|---|---|
| Port scan | SYN packets to many distinct ports on one host | 15 ports / 10s | High |
| Brute force | Repeated connection attempts to SSH, RDP, FTP, Telnet or SMB | 8 attempts / 30s | Critical |
| ICMP flood | Burst of ICMP packets from one source | 50 packets / 5s | Medium |
| DNS tunnelling | DNS query with a very long, high-entropy label | label ≥ 50 chars | High |

Thresholds are constructor parameters on `RuleEngine` (`ids/rules.py`), and a
60-second per-rule cooldown stops one attack from flooding the alert feed.

## Dashboard

A dark, SOC-style dashboard served by the Python standard library — no web
framework, no build step:

- live packets-per-second chart (30-second rolling window)
- alert feed with severity colours, plain-English explanations and evidence
- top talkers, top destination ports, protocol breakdown
- recent-packets table, updated every 1.5 seconds

## Quick start

Demo mode needs nothing but Python 3.10+ — it runs a built-in traffic
simulator (normal browsing plus periodic port-scan, brute-force, ICMP-flood
and DNS-tunnelling bursts) so every rule can be seen firing:

```bash
python run.py --demo
# open http://127.0.0.1:8080
```

Live capture and pcap replay use [Scapy](https://scapy.net/):

```bash
pip install scapy
sudo python run.py --live            # capture on the default interface
sudo python run.py --live -i eth0    # specific interface
python run.py --pcap capture.pcap    # replay a recorded capture
```

> Only capture traffic on networks you own or have permission to monitor.

## Architecture

```mermaid
flowchart LR
    A[Live capture<br/>Scapy] --> D[PacketEvent<br/>normalisation]
    B[PCAP replay] --> D
    C[Traffic simulator<br/>demo mode] --> D
    D --> E[Rule engine<br/>sliding windows + thresholds]
    D --> F[Store<br/>packets · alerts · stats]
    E --> F
    F --> G[Dashboard<br/>stdlib HTTP + JSON API]
```

All three traffic sources produce the same `PacketEvent` type, so the rules
behave identically in demo, live, and replay modes — which is also what makes
them unit-testable without a network.

## Project layout

```
run.py                  entry point (--demo / --live / --pcap)
ids/
  events.py             PacketEvent and Alert types
  rules.py              detection rules (sliding-window thresholds)
  capture.py            live capture, pcap replay, traffic simulator
  store.py              in-memory store and dashboard statistics
  server.py             dashboard HTTP server (standard library only)
  static/index.html     dashboard UI
tests/
  test_rules.py         rule tests using synthetic packet events
```

## Tests

```bash
python tests/test_rules.py     # or: python -m pytest tests/ -q
```

Covers each rule firing on attack traffic, staying silent on normal
browsing/DNS, and the alert cooldown preventing spam.

## Author

**Rakesh Singh Rawat** — B.Tech Cybersecurity, Graphic Era Hill University.
[GitHub](https://github.com/rakeshsinghrawat107) ·
[LinkedIn](https://www.linkedin.com/in/rakeshsinghrawat107)
