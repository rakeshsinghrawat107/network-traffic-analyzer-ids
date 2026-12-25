#!/usr/bin/env python3
"""Network Traffic Analyzer with rule-based IDS.

Usage:
    python run.py --demo                 # built-in traffic simulator + dashboard
    python run.py --live                 # capture live traffic (needs admin/root + scapy)
    python run.py --live -i eth0         # capture on a specific interface
    python run.py --pcap capture.pcap    # replay a recorded capture
    python run.py --demo --port 9000     # dashboard on a different port
"""

from __future__ import annotations

import argparse
import threading

from ids.capture import live_capture, pcap_replay, simulate
from ids.rules import RuleEngine
from ids.server import serve
from ids.store import Store


def pipeline(source, store: Store, engine: RuleEngine) -> None:
    for pkt in source:
        store.add_packet(pkt)
        alerts = engine.inspect(pkt)
        if alerts:
            store.add_alerts(alerts)
            for alert in alerts:
                print(f"[{alert.severity.upper()}] {alert.title}: {alert.detail}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true",
                       help="run the built-in traffic simulator (no privileges needed)")
    group.add_argument("--live", action="store_true",
                       help="capture live traffic with Scapy (admin/root required)")
    group.add_argument("--pcap", metavar="FILE",
                       help="replay a .pcap file through the rule engine")
    parser.add_argument("-i", "--interface", help="network interface for --live")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    if args.demo:
        source, mode = simulate(), "DEMO — SIMULATED TRAFFIC"
    elif args.live:
        source, mode = live_capture(args.interface), "LIVE CAPTURE"
    else:
        source, mode = pcap_replay(args.pcap), f"PCAP REPLAY — {args.pcap}"

    store = Store()
    engine = RuleEngine()
    worker = threading.Thread(target=pipeline, args=(source, store, engine), daemon=True)
    worker.start()
    serve(store, mode, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
