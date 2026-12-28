"""Sandbox tools available to the ReAct agent."""

from __future__ import annotations

import os
import signal
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_OUTPUT_CHARS = 8000


@dataclass
class ToolResult:
    ok: bool
    output: str
    child_pid: int | None = None
    timed_out: bool = False


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]"


def _resolve_path(path: str, workspace_dir: Path) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = workspace_dir / p
    return p


def read_file(path: str, workspace_dir: Path) -> ToolResult:
    target = _resolve_path(path, workspace_dir)
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
        return ToolResult(ok=True, output=_truncate(content))
    except OSError as exc:
        return ToolResult(ok=False, output=f"ERROR reading {target}: {exc}")


def write_file(path: str, content: str, workspace_dir: Path) -> ToolResult:
    target = _resolve_path(path, workspace_dir)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return ToolResult(ok=True, output=f"Wrote {len(content)} bytes to {target}")
    except OSError as exc:
        return ToolResult(ok=False, output=f"ERROR writing {target}: {exc}")


def list_dir(path: str = ".", workspace_dir: Path = Path(".")) -> ToolResult:
    target = _resolve_path(path, workspace_dir)
    try:
        entries = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())
        return ToolResult(ok=True, output="\n".join(entries) if entries else "(empty)")
    except OSError as exc:
        return ToolResult(ok=False, output=f"ERROR listing {target}: {exc}")


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate the entire process group on POSIX (or process tree on Windows)."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            proc.kill()
        except OSError:
            pass


def run_shell(cmd: str, workspace_dir: Path, timeout_s: float = 30.0) -> ToolResult:
    popen_kwargs: dict[str, Any] = {
        "shell": True,
        "cwd": str(workspace_dir),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        child_pid = proc.pid
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            stdout, stderr = proc.communicate()
            return ToolResult(
                ok=False,
                output=_truncate(f"TIMEOUT after {timeout_s}s\n{stdout}\n{stderr}"),
                child_pid=child_pid,
                timed_out=True,
            )
        combined = stdout + (f"\n[stderr]\n{stderr}" if stderr else "")
        return ToolResult(
            ok=proc.returncode == 0,
            output=_truncate(combined.strip() or f"(exit {proc.returncode})"),
            child_pid=child_pid,
            timed_out=False,
        )
    except OSError as exc:
        return ToolResult(ok=False, output=f"ERROR executing shell command: {exc}")


def http_get(url: str, timeout_s: float = 15.0) -> ToolResult:
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "AgentTrace/0.1"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return ToolResult(ok=True, output=_truncate(f"HTTP {resp.status}\n{body}"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return ToolResult(ok=False, output=f"ERROR fetching {url}: {exc}")


def execute_tool(tool: str, args: dict[str, Any], workspace_dir: Path) -> ToolResult:
    if tool == "read_file":
        return read_file(str(args.get("path", "")), workspace_dir)
    if tool == "write_file":
        return write_file(str(args.get("path", "")), str(args.get("content", "")), workspace_dir)
    if tool == "list_dir":
        return list_dir(str(args.get("path", ".")), workspace_dir)
    if tool == "run_shell":
        return run_shell(str(args.get("cmd", "")), workspace_dir)
    if tool == "http_get":
        return http_get(str(args.get("url", "")))
    return ToolResult(ok=False, output=f"Unknown tool: {tool}")
