"""T1.5: Collector that parses Tetragon/bpftrace JSONL and filters sandbox events."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator


@dataclass
class KernelEvent:
    ts_ns: int
    event_type: str  # process_exec | openat | connect | other
    pid: int
    ppid: int
    tid: int
    container_id: str
    comm: str
    path: str = ""
    dest_ip: str = ""
    dest_port: int = 0
    raw: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iso_to_ns(ts: str) -> int:
    """Convert RFC3339 timestamp string from Tetragon into nanoseconds since epoch."""
    from datetime import datetime

    ts_norm = ts.replace("Z", "+00:00")
    if "." in ts_norm:
        head, tail = ts_norm.split(".", 1)
        if "+" in tail:
            frac, tz = tail.split("+", 1)
            tz = "+" + tz
        elif "-" in tail:
            frac, tz = tail.split("-", 1)
            tz = "-" + tz
        else:
            frac, tz = tail, ""
        frac_ns = frac.ljust(9, "0")[:9]
        dt = datetime.fromisoformat(f"{head}{tz}")
        return int(dt.timestamp()) * 1_000_000_000 + int(frac_ns)
    dt = datetime.fromisoformat(ts_norm)
    return int(dt.timestamp() * 1_000_000_000)


def parse_event_line(line: str) -> KernelEvent | None:
    """Parse one JSONL event from either Tetragon export or bpftrace fallback."""
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None

    # Format A: bpftrace fallback emitted by docker/tetragon/run_bpftrace_fallback.sh
    if "event" in obj and "ts_ns" in obj:
        return KernelEvent(
            ts_ns=int(obj["ts_ns"]),
            event_type=str(obj.get("event", "other")),
            pid=int(obj.get("pid", 0)),
            ppid=int(obj.get("ppid", 0)),
            tid=int(obj.get("tid", obj.get("pid", 0))),
            container_id=str(obj.get("container_id", "")),
            comm=str(obj.get("comm", "")),
            path=str(obj.get("path", "")),
            dest_ip=str(obj.get("dest_ip", "")),
            dest_port=int(obj.get("dest_port", 0)),
            raw=obj,
        )

    # Format B: Tetragon native JSON event
    ts_str = obj.get("time", "")
    ts_ns = _iso_to_ns(ts_str) if ts_str else int(obj.get("ts_ns", 0))

    if "process_exec" in obj:
        proc = obj["process_exec"].get("process", {})
        return KernelEvent(
            ts_ns=ts_ns,
            event_type="process_exec",
            pid=int(proc.get("pid", 0)),
            ppid=int(proc.get("parent_exec_id", 0)) if str(proc.get("parent_exec_id", "")).isdigit() else int(proc.get("ppid", 0)),
            tid=int(proc.get("tid", proc.get("pid", 0))),
            container_id=str(proc.get("docker", "")),
            comm=str(proc.get("binary", "")),
            path=str(proc.get("binary", "")),
            raw=obj,
        )

    if "process_kprobe" in obj:
        kp = obj["process_kprobe"]
        proc = kp.get("process", {})
        fn = str(kp.get("function_name", ""))
        args = kp.get("args", [])
        path = ""
        dest_ip = ""
        dest_port = 0
        if "openat" in fn:
            etype = "openat"
            for a in args:
                if "string_arg" in a:
                    path = str(a["string_arg"])
                    break
        elif "connect" in fn:
            etype = "connect"
            for a in args:
                if "sock_arg" in a:
                    sock = a["sock_arg"]
                    dest_ip = str(sock.get("daddr", ""))
                    dest_port = int(sock.get("dport", 0))
                    break
        else:
            etype = "other"

        return KernelEvent(
            ts_ns=ts_ns,
            event_type=etype,
            pid=int(proc.get("pid", 0)),
            ppid=int(proc.get("ppid", 0)),
            tid=int(proc.get("tid", proc.get("pid", 0))),
            container_id=str(proc.get("docker", "")),
            comm=str(proc.get("binary", "")),
            path=path,
            dest_ip=dest_ip,
            dest_port=dest_port,
            raw=obj,
        )

    return None


def filter_sandbox_events(
    events: Iterator[KernelEvent],
    sandbox_container_id: str | None = None,
) -> list[KernelEvent]:
    """Keep only events matching the sandbox container ID prefix (if provided)."""
    if not sandbox_container_id:
        return list(events)
    prefix = sandbox_container_id[:12]
    return [e for e in events if e.container_id.startswith(prefix)]


def load_events(raw_jsonl_path: Path, sandbox_container_id: str | None = None) -> list[KernelEvent]:
    """Load and optionally filter events from a raw JSONL capture file."""
    if not raw_jsonl_path.exists():
        return []
    parsed: list[KernelEvent] = []
    with raw_jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_event_line(line)
            if ev is not None:
                parsed.append(ev)
    return filter_sandbox_events(iter(parsed), sandbox_container_id)
