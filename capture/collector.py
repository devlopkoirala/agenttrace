"""T1.5: Collector that parses Tetragon/bpftrace JSONL, filters sandbox events, and slices per-run captures."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime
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
        pe = obj["process_exec"]
        proc = pe.get("process", {})
        parent = pe.get("parent", {})
        ppid = int(parent.get("pid", proc.get("ppid", 0)) or 0)
        return KernelEvent(
            ts_ns=ts_ns,
            event_type="process_exec",
            pid=int(proc.get("pid", 0)),
            ppid=ppid,
            tid=int(proc.get("tid", proc.get("pid", 0))),
            container_id=str(proc.get("docker", "")),
            comm=str(proc.get("binary", "")),
            path=str(proc.get("binary", "")),
            raw=None,
        )

    if "process_kprobe" in obj:
        kp = obj["process_kprobe"]
        proc = kp.get("process", {})
        parent = kp.get("parent", {})
        ppid = int(parent.get("pid", proc.get("ppid", 0)) or 0)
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
            ppid=ppid,
            tid=int(proc.get("tid", proc.get("pid", 0))),
            container_id=str(proc.get("docker", "")),
            comm=str(proc.get("binary", "")),
            path=path,
            dest_ip=dest_ip,
            dest_port=dest_port,
            raw=None,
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

    def _iter() -> Iterator[KernelEvent]:
        with raw_jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                ev = parse_event_line(line)
                if ev is not None:
                    yield ev

    return filter_sandbox_events(_iter(), sandbox_container_id=sandbox_container_id)


def get_export_cursor(export_path: Path) -> tuple[int, int]:
    """Return (inode, byte_offset) for a Tetragon export file, or (0, 0) if absent."""
    if not export_path.exists():
        return (0, 0)
    st = os.stat(export_path)
    return (st.st_ino, st.st_size)


def _iter_new_lines_since(export_path: Path, start_inode: int, start_offset: int) -> Iterator[str]:
    """Yield lines appended to export_path since (start_inode, start_offset), handling one rotation."""
    if not export_path.exists():
        return
    st = os.stat(export_path)
    # If the file was rotated (inode changed or file shrank), also check the newest rotated backup.
    if start_inode and (st.st_ino != start_inode or st.st_size < start_offset):
        stem = export_path.stem
        suffix = export_path.suffix
        backups = sorted(
            export_path.parent.glob(f"{stem}-*{suffix}"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if backups:
            with backups[0].open("r", encoding="utf-8", errors="replace") as bfh:
                bfh.seek(start_offset)
                for line in bfh:
                    yield line
        offset = 0
    else:
        offset = start_offset

    with export_path.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            yield line


def slice_sandbox_events(
    export_path: Path,
    start_inode: int,
    start_offset: int,
    sandbox_container_id: str | None = None,
    t_start_ns: int = 0,
    t_end_ns: int = 0,
    pad_ns: int = 500_000_000,
) -> list[KernelEvent]:
    """Slice new events from a Tetragon export file, filtered to sandbox container and time window."""
    lo = t_start_ns - pad_ns if t_start_ns else 0
    hi = t_end_ns + pad_ns if t_end_ns else 0
    prefix = sandbox_container_id[:12] if sandbox_container_id else ""
    out: list[KernelEvent] = []
    for line in _iter_new_lines_since(export_path, start_inode, start_offset):
        if prefix and prefix not in line:
            continue
        ev = parse_event_line(line)
        if ev is None:
            continue
        if prefix and not ev.container_id.startswith(prefix):
            continue
        if lo and ev.ts_ns < lo:
            continue
        if hi and ev.ts_ns > hi:
            continue
        out.append(ev)
    return out


def write_events_jsonl(events: list[KernelEvent], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev.to_dict()) + "\n")
