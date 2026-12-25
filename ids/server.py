"""Dashboard server — Python standard library only, no web framework."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .store import Store

INDEX = Path(__file__).parent / "static" / "index.html"


def make_handler(store: Store, mode: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (stdlib naming)
            if self.path in ("/", "/index.html"):
                body = INDEX.read_bytes()
                self._send(200, body, "text/html; charset=utf-8")
            elif self.path == "/api/stats":
                payload = store.snapshot()
                payload["mode"] = mode
                self._send(200, json.dumps(payload).encode(), "application/json")
            elif self.path == "/api/alerts":
                payload = store.snapshot()["alerts"]
                self._send(200, json.dumps(payload).encode(), "application/json")
            else:
                self._send(404, b"not found", "text/plain")

        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the console clean
            pass

    return Handler


def serve(store: Store, mode: str, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(store, mode))
    print(f"Dashboard: http://{host}:{port}  (mode: {mode})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
