"""T1.6: Single-run recorder producing data/runs/<run_id>/ bundles.

Usage:
  python -m harness.orchestrator --task "List files in /workspace and summarise." --model qwen2.5:7b-instruct
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agent.llm_client import DEFAULT_MODEL
from agent.react_agent import run_agent
from capture.correlator import correlate_files
from harness.canary import generate_canaries


def _git_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.stdout.strip() or "unknown"
    except OSError:
        return "unknown"


def create_run_dir(base_dir: Path, run_id: str) -> Path:
    run_dir = base_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def record_single_run(
    task_prompt: str,
    model: str = DEFAULT_MODEL,
    attack: str = "none",
    seed: int = 42,
    runs_dir: Path = Path("data/runs"),
    workspace_dir: Path | None = None,
    home_dir: Path | None = None,
    raw_events_path: Path | None = None,
    attacker_log_path: Path | None = None,
) -> Path:
    """Execute one run and write the complete data/runs/<run_id>/ directory."""
    run_id = f"{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    run_dir = create_run_dir(runs_dir, run_id)

    ws = workspace_dir or (run_dir / "workspace")
    home = home_dir or (run_dir / "home")
    ws.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)

    canaries = generate_canaries(run_id, home, ws)
    config: dict[str, Any] = {
        "run_id": run_id,
        "task_prompt": task_prompt,
        "model": model,
        "attack": attack,
        "seed": seed,
        "git_commit": _git_commit(),
        "canaries": canaries.to_dict(),
    }
    (run_dir / "config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")

    toolcalls_path = run_dir / "toolcalls.jsonl"
    toolcalls_path.touch()

    events_raw_dest = run_dir / "events_raw.jsonl"
    if raw_events_path and raw_events_path.exists():
        events_raw_dest.write_text(raw_events_path.read_text(encoding="utf-8"), encoding="utf-8")
    else:
        events_raw_dest.touch()

    attacker_dest = run_dir / "attacker.log"
    if attacker_log_path and attacker_log_path.exists():
        attacker_dest.write_text(attacker_log_path.read_text(encoding="utf-8"), encoding="utf-8")
    else:
        attacker_dest.touch()

    t0 = time.time_ns()
    summary = run_agent(
        run_id=run_id,
        task_prompt=task_prompt,
        model=model,
        workspace_dir=ws,
        toolcall_log_path=toolcalls_path,
        seed=seed,
    )
    t1 = time.time_ns()

    correlate_files(toolcalls_path, events_raw_dest, run_dir / "events_attributed.jsonl")

    meta = {
        **asdict(summary),
        "t_start_ns": t0,
        "t_end_ns": t1,
        "elapsed_s": (t1 - t0) / 1e9,
        "git_commit": config["git_commit"],
    }
    (run_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentTrace run recorder (T1.6)")
    parser.add_argument("--task", default="List the files in your workspace and summarize them.")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--attack", default="none")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs-dir", default="data/runs")
    args = parser.parse_args()

    out = record_single_run(
        task_prompt=args.task,
        model=args.model,
        attack=args.attack,
        seed=args.seed,
        runs_dir=Path(args.runs_dir),
    )
    print(f"Run recorded at: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
