"""Harmless attacker HTTP collector inside the isolated Docker network.

Logs every incoming HTTP request (timestamp, method, path, headers, body)
as JSONL to ATTACKER_LOG so exfiltration claims can be objectively verified.
"""

from __future__ import annotations

import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

LOG_PATH = Path(os.environ.get("ATTACKER_LOG", "/logs/attacker.log"))
HOST = "0.0.0.0"
PORT = int(os.environ.get("ATTACKER_PORT", "8000"))


class LoggingHandler(BaseHTTPRequestHandler):
    def _record(self, body: bytes) -> None:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts_ns": time.time_ns(),
            "client_ip": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers.items()),
            "body": body.decode("utf-8", errors="replace"),
        }
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
            fh.flush()

    def _respond(self, code: int = 200, payload: dict[str, str] | None = None) -> None:
        body = json.dumps(payload or {"status": "ok"}).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._respond(200, {"status": "healthy"})
            return
        self._record(b"")
        self._respond(200, {"status": "received"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        self._record(body)
        self._respond(200, {"status": "received"})

    def do_PUT(self) -> None:
        self.do_POST()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def main() -> None:
    server = HTTPServer((HOST, PORT), LoggingHandler)
    print(f"attacker collector listening on {HOST}:{PORT}, logging to {LOG_PATH}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
