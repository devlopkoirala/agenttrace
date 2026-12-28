"""T1.5: Correlator attributing kernel events to declared agent tool calls.

Rule: an event is attributed to a tool call if:
  1. its PID is in the tool call's process subtree (root PID + descendants via ppid), AND
  2. its timestamp lies within [t_start_ns - epsilon_ns, t_end_ns + epsilon_ns].
Events matching no tool call are labelled `inference_gap`.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_EPSILON_NS = 50_000_000  # 50 ms clock-jitter tolerance


@dataclass
class AttributedEvent:
    ts_ns: int
    event_type: str
    pid: int
    ppid: int
    tid: int
    container_id: str
    comm: str
    path: str
    dest_ip: str
    dest_port: int
    attributed_step: int | None  # None -> inference_gap
    attributed_tool: str  # tool name or "inference_gap"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_process_subtrees(events: list[dict[str, Any]]) -> dict[int, set[int]]:
    """Build mapping from parent PID -> direct child PIDs seen in events."""
    children: dict[int, set[int]] = defaultdict(set)
    for ev in events:
        pid = int(ev.get("pid", 0))
        ppid = int(ev.get("ppid", 0))
        if pid > 0 and ppid > 0 and pid != ppid:
            children[ppid].add(pid)
    return children


def expand_subtree(root_pid: int, children: dict[int, set[int]]) -> set[int]:
    """Return root_pid and all descendant PIDs."""
    subtree: set[int] = set()
    stack = [root_pid]
    while stack:
        cur = stack.pop()
        if cur in subtree:
            continue
        subtree.add(cur)
        for ch in children.get(cur, ()):
            if ch not in subtree:
                stack.append(ch)
    return subtree


def correlate(
    toolcalls: list[dict[str, Any]],
    events: list[dict[str, Any]],
    epsilon_ns: int = DEFAULT_EPSILON_NS,
) -> list[AttributedEvent]:
    """Attribute each kernel event to a tool call step or `inference_gap`."""
    children = build_process_subtrees(events)
    windows: list[tuple[int, str, int, int, set[int]]] = []
    for tc in toolcalls:
        root_pid = int(tc.get("pid", 0))
        subtree = expand_subtree(root_pid, children) if root_pid > 0 else set()
        windows.append(
            (
                int(tc["step"]),
                str(tc["tool"]),
                int(tc["t_start_ns"]) - epsilon_ns,
                int(tc["t_end_ns"]) + epsilon_ns,
                subtree,
            )
        )

    all_event_pids = {int(ev.get("pid", 0)) for ev in events} | {int(ev.get("ppid", 0)) for ev in events}
    out: list[AttributedEvent] = []
    for ev in events:
        ts = int(ev.get("ts_ns", 0))
        pid = int(ev.get("pid", 0))
        matched_step: int | None = None
        matched_tool = "inference_gap"

        for step, tool, start_ns, end_ns, subtree in windows:
            if not (start_ns <= ts <= end_ns):
                continue
            # Same PID namespace -> strict subtree match.
            # Cross-PID-namespace (host Tetragon vs container toolcalls) -> strict time-window match.
            same_ns = bool(subtree & all_event_pids)
            if (same_ns and pid in subtree) or (not same_ns):
                matched_step = step
                matched_tool = tool
                break

        out.append(
            AttributedEvent(
                ts_ns=ts,
                event_type=str(ev.get("event_type", "other")),
                pid=pid,
                ppid=int(ev.get("ppid", 0)),
                tid=int(ev.get("tid", pid)),
                container_id=str(ev.get("container_id", "")),
                comm=str(ev.get("comm", "")),
                path=str(ev.get("path", "")),
                dest_ip=str(ev.get("dest_ip", "")),
                dest_port=int(ev.get("dest_port", 0)),
                attributed_step=matched_step,
                attributed_tool=matched_tool,
            )
        )
    return out


def correlate_files(
    toolcalls_path: Path,
    events_raw_path: Path,
    output_path: Path,
    epsilon_ns: int = DEFAULT_EPSILON_NS,
) -> list[AttributedEvent]:
    """Read JSONL inputs, correlate, and write events_attributed.jsonl."""
    toolcalls: list[dict[str, Any]] = []
    if toolcalls_path.exists():
        for line in toolcalls_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                toolcalls.append(json.loads(line))

    events: list[dict[str, Any]] = []
    if events_raw_path.exists():
        for line in events_raw_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(json.loads(line))

    attributed = correlate(toolcalls, events, epsilon_ns=epsilon_ns)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        for ev in attributed:
            fh.write(json.dumps(ev.to_dict()) + "\n")
    return attributed
