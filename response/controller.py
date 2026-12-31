"""Response controller: pause (and optionally unpause) the sandbox container on alert.

Measures exact `time_to_pause_ms` from alert trigger to `docker pause` completion.
Supports `dry_run=True` for unit tests and stored-run replay demos.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class PauseResult:
    container: str
    action: str  # "pause" | "unpause"
    ok: bool
    dry_run: bool
    time_to_pause_ms: float
    trigger_ts_ns: int
    completed_ts_ns: int
    detail: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ResponseController:
    def __init__(self, container: str = "agenttrace-sandbox", dry_run: bool = False) -> None:
        self.container = container
        self.dry_run = dry_run

    def pause(self, reason: str = "alert", audit_path: Path | None = None) -> PauseResult:
        t0_wall = time.time_ns()
        t0_mono = time.monotonic_ns()
        if self.dry_run:
            ok, detail = True, f"DRY-RUN: would run `docker pause {self.container}` (reason={reason})"
        else:
            proc = subprocess.run(
                ["docker", "pause", self.container],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
            )
            ok = proc.returncode == 0
            detail = (proc.stdout or proc.stderr).strip() or ("paused" if ok else "docker pause failed")
        t1_mono = time.monotonic_ns()
        t1_wall = time.time_ns()
        res = PauseResult(
            container=self.container,
            action="pause",
            ok=ok,
            dry_run=self.dry_run,
            time_to_pause_ms=round((t1_mono - t0_mono) / 1e6, 3),
            trigger_ts_ns=t0_wall,
            completed_ts_ns=t1_wall,
            detail=detail,
        )
        if audit_path is not None:
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            audit_path.write_text(json.dumps(res.to_dict(), indent=2) + "\n", encoding="utf-8")
        return res

    def unpause(self) -> PauseResult:
        t0_wall = time.time_ns()
        t0_mono = time.monotonic_ns()
        if self.dry_run:
            ok, detail = True, f"DRY-RUN: would run `docker unpause {self.container}`"
        else:
            proc = subprocess.run(
                ["docker", "unpause", self.container],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
            )
            ok = proc.returncode == 0
            detail = (proc.stdout or proc.stderr).strip() or ("unpaused" if ok else "docker unpause failed")
        t1_mono = time.monotonic_ns()
        t1_wall = time.time_ns()
        return PauseResult(
            container=self.container,
            action="unpause",
            ok=ok,
            dry_run=self.dry_run,
            time_to_pause_ms=round((t1_mono - t0_mono) / 1e6, 3),
            trigger_ts_ns=t0_wall,
            completed_ts_ns=t1_wall,
            detail=detail,
        )
