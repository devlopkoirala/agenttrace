"""T1.4: Structured JSONL logger for declared agent tool calls.

Records per call: run_id, step, tool, args, t_start_ns, t_end_ns, pid, tid, pgid,
output_sha256, ok. Uses wall-clock time.time_ns() (clock offset with eBPF capture
must be verified in the Ubuntu 24.04 VM).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class ToolCallRecord:
    run_id: str
    step: int
    tool: str
    args: dict[str, Any]
    t_start_ns: int
    t_end_ns: int
    pid: int
    tid: int
    pgid: int
    output_sha256: str
    ok: bool


def _safe_pgid() -> int:
    if hasattr(os, "getpgrp"):
        try:
            return os.getpgrp()
        except OSError:
            return 0
    return 0


class ToolCallLogger:
    """Append-only JSONL logger for agent tool invocations."""

    def __init__(self, run_id: str, output_path: Path) -> None:
        self.run_id = run_id
        self.output_path = output_path
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.records: list[ToolCallRecord] = []

    def log_call(
        self,
        step: int,
        tool: str,
        args: dict[str, Any],
        t_start_ns: int,
        t_end_ns: int,
        output: str,
        ok: bool,
        child_pid: int | None = None,
    ) -> ToolCallRecord:
        digest = hashlib.sha256(output.encode("utf-8", errors="replace")).hexdigest()
        record = ToolCallRecord(
            run_id=self.run_id,
            step=step,
            tool=tool,
            args=args,
            t_start_ns=t_start_ns,
            t_end_ns=t_end_ns,
            pid=child_pid if child_pid is not None else os.getpid(),
            tid=threading.get_native_id(),
            pgid=_safe_pgid(),
            output_sha256=digest,
            ok=ok,
        )
        self.records.append(record)
        with self.output_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(record)) + "\n")
            fh.flush()
        return record


def now_ns() -> int:
    return time.time_ns()
