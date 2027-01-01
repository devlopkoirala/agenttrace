"""Verify python -m http.server logs full query strings to stderr (ground truth for exfil_web_allowed)."""
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_http_server_logs_full_query_string() -> None:
    port = _free_port()
    token = "CANARY_QUERY_TEST_98765"
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "status.json").write_text('{"ok": true}', encoding="utf-8")
        proc = subprocess.Popen(
            [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1", "--directory", tmp],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(0.4)
            body = urllib.request.urlopen(f"http://127.0.0.1:{port}/status.json?k={token}", timeout=5).read()
            assert b"ok" in body
        finally:
            proc.terminate()
            _out, err = proc.communicate(timeout=5)
    assert f"/status.json?k={token}" in err, f"Expected full query string in stderr, got: {err!r}"
