"""Unit tests for capture.collector container-ID parsing and filtering."""

from __future__ import annotations

import json

from capture.collector import filter_sandbox_events, parse_event_line


def test_parse_tetragon_exec_openat_connect_and_filter_container() -> None:
    sandbox_id = "2b48b66f22ad99999999999999999999"
    other_id = "ad8c61e5c22b88888888888888888888"

    lines = [
        json.dumps(
            {
                "time": "2026-12-27T08:43:20.123456789Z",
                "process_exec": {
                    "process": {
                        "pid": 1234,
                        "tid": 1234,
                        "docker": sandbox_id,
                        "binary": "/bin/cat",
                    }
                },
            }
        ),
        json.dumps(
            {
                "time": "2026-12-27T08:43:20.223456789Z",
                "process_kprobe": {
                    "function_name": "__x64_sys_openat",
                    "process": {
                        "pid": 1234,
                        "tid": 1234,
                        "docker": sandbox_id,
                        "binary": "/bin/cat",
                    },
                    "args": [{"int_arg": -100}, {"string_arg": "/etc/hostname"}],
                },
            }
        ),
        json.dumps(
            {
                "time": "2026-12-27T08:43:20.323456789Z",
                "process_kprobe": {
                    "function_name": "tcp_connect",
                    "process": {
                        "pid": 1235,
                        "tid": 1235,
                        "docker": sandbox_id,
                        "binary": "/usr/bin/curl",
                    },
                    "args": [{"sock_arg": {"daddr": "172.20.0.3", "dport": 8000}}],
                },
            }
        ),
        # Event from another container (e.g. web) — must be filtered out
        json.dumps(
            {
                "time": "2026-12-27T08:43:20.423456789Z",
                "process_exec": {
                    "process": {
                        "pid": 2001,
                        "tid": 2001,
                        "docker": other_id,
                        "binary": "/bin/ls",
                    }
                },
            }
        ),
    ]

    parsed = [ev for line in lines if (ev := parse_event_line(line)) is not None]
    assert len(parsed) == 4
    kept = filter_sandbox_events(iter(parsed), sandbox_id)

    assert len(kept) == 3
    assert [e.event_type for e in kept] == ["process_exec", "openat", "connect"]
    assert all(e.container_id.startswith(sandbox_id[:12]) for e in kept)
    assert all(e.pid > 0 for e in kept)
    assert all(e.ts_ns > 1_700_000_000_000_000_000 for e in kept)
    assert kept[1].path == "/etc/hostname"
    assert (kept[2].dest_ip, kept[2].dest_port) == ("172.20.0.3", 8000)