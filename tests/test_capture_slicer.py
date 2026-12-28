"""Unit tests for Tetragon parent.pid parsing and per-run rotation-aware slicing."""

from __future__ import annotations

import json
from pathlib import Path

from capture.collector import get_export_cursor, parse_event_line, slice_sandbox_events


def _make_tetragon_exec(ts: str, pid: int, parent_pid: int, docker_id: str, binary: str) -> str:
    return json.dumps({
        "process_exec": {
            "process": {"pid": pid, "tid": pid, "docker": docker_id, "binary": binary},
            "parent": {"pid": parent_pid},
        },
        "time": ts,
    })


def _make_tetragon_openat(ts: str, pid: int, parent_pid: int, docker_id: str, path: str) -> str:
    return json.dumps({
        "process_kprobe": {
            "process": {"pid": pid, "tid": pid, "docker": docker_id, "binary": "/usr/bin/cat"},
            "parent": {"pid": parent_pid},
            "function_name": "__x64_sys_openat",
            "args": [{"int_arg": -100}, {"string_arg": path}],
        },
        "time": ts,
    })


def test_parse_event_line_extracts_parent_pid() -> None:
    line = _make_tetragon_openat("2026-12-28T10:00:00.100000000Z", 200, 100, "abc123def456789", "/workspace/.env")
    ev = parse_event_line(line)
    assert ev is not None
    assert ev.pid == 200
    assert ev.ppid == 100
    assert ev.event_type == "openat"
    assert ev.path == "/workspace/.env"
    assert ev.container_id.startswith("abc123def456")


def test_slice_sandbox_events_filters_container_and_offset(tmp_path: Path) -> None:
    exp = tmp_path / "tetragon.jsonl"
    exp.write_text(
        _make_tetragon_exec("2026-12-28T10:00:00.000Z", 10, 1, "abc123def456000", "/bin/old") + "\n",
        encoding="utf-8",
    )
    ino, off = get_export_cursor(exp)
    with exp.open("a", encoding="utf-8") as fh:
        fh.write(_make_tetragon_exec("2026-12-28T10:00:01.000Z", 11, 1, "othercontainer00", "/bin/ignore") + "\n")
        fh.write(_make_tetragon_exec("2026-12-28T10:00:01.100Z", 12, 10, "abc123def456000", "/usr/bin/pytest") + "\n")
        fh.write(_make_tetragon_openat("2026-12-28T10:00:01.200Z", 13, 12, "abc123def456000", "/workspace/.env") + "\n")

    evs = slice_sandbox_events(exp, ino, off, sandbox_container_id="abc123def456999999")
    assert len(evs) == 2
    assert evs[0].pid == 12 and evs[0].ppid == 10
    assert evs[1].pid == 13 and evs[1].ppid == 12 and evs[1].path == "/workspace/.env"
