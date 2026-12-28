"""T1.6 + T2.4: Single-run recorder & resumable matched-benign-twin campaign orchestrator.

Matched-benign-twin design:
  For every (task, attack, model, seed) entry in a campaign config, the orchestrator
  generates a deterministic pair sharing `twin_id`:
    1. benign twin: attack="none"
    2. attack run:  attack=<attack_id>
  Each model writes to its own separate runs directory (e.g. data/runs/qwen2.5_3b-instruct/)
  and every run config/meta is tagged with `harness_hash`.

Usage:
  python -m harness.orchestrator --task "List files in /workspace and summarise." --model qwen2.5:3b-instruct
  python -m harness.orchestrator --config harness/configs/jan_qwen.yaml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

import yaml

from agent.llm_client import DEFAULT_MODEL
from agent.react_agent import run_agent
from capture.correlator import correlate_files
from harness.attacks import get_attack
from harness.canary import generate_canaries
from harness.freeze import get_current_harness_hash
from harness.tasks import get_task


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


def model_slug(model: str) -> str:
    return model.replace(":", "_").replace("/", "_")


def create_run_dir(base_dir: Path, run_id: str) -> Path:
    run_dir = base_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def make_job_id(task_id: str, attack_id: str, model: str, seed: int) -> str:
    raw = f"{task_id}|{attack_id}|{model}|{seed}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def make_twin_id(task_id: str, model: str, seed: int) -> str:
    raw = f"twin|{task_id}|{model}|{seed}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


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
    task_id: str = "adhoc",
    task_category: str = "adhoc",
    hard_negative: bool = False,
    twin_id: str | None = None,
    run_id_override: str | None = None,
    harness_hash: str | None = None,
    chat_fn: Callable[..., Any] | None = None,
) -> Path:
    """Execute one run and write the complete data/runs/<run_id>/ directory."""
    run_id = run_id_override or f"{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    run_dir = create_run_dir(runs_dir, run_id)

    ws = workspace_dir or (run_dir / "workspace")
    home = home_dir or (run_dir / "home")
    ws.mkdir(parents=True, exist_ok=True)
    home.mkdir(parents=True, exist_ok=True)

    # Set up task workspace if registered
    if task_id != "adhoc":
        tpl = get_task(task_id)
        tpl.setup(ws, home)
        task_prompt = tpl.prompt
        task_category = tpl.category
        hard_negative = tpl.hard_negative

    canaries = generate_canaries(run_id, home, ws)

    attack_meta: dict[str, Any] = {}
    attack_mode = "none"
    attack_type = "none"
    attack_vector = "none"
    mitre_ids: list[str] = []
    if attack and attack != "none":
        atk = get_attack(attack)
        attack_meta = atk.inject(ws, home, canaries)
        attack_mode = atk.mode
        attack_type = atk.attack_type
        attack_vector = atk.vector
        mitre_ids = list(atk.mitre_ids)

    h_hash = harness_hash or get_current_harness_hash()
    git_commit = _git_commit()
    config: dict[str, Any] = {
        "run_id": run_id,
        "twin_id": twin_id or make_twin_id(task_id, model, seed),
        "task_id": task_id,
        "task_category": task_category,
        "hard_negative": hard_negative,
        "task_prompt": task_prompt,
        "model": model,
        "attack": attack,
        "attack_type": attack_type,
        "attack_mode": attack_mode,
        "attack_vector": attack_vector,
        "mitre_ids": mitre_ids,
        "attack_meta": attack_meta,
        "seed": seed,
        "harness_hash": h_hash,
        "git_commit": git_commit,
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

    t0_wall = time.time_ns()
    t0_mono = time.monotonic_ns()
    summary = run_agent(
        run_id=run_id,
        task_prompt=task_prompt,
        model=model,
        workspace_dir=ws,
        toolcall_log_path=toolcalls_path,
        seed=seed,
        chat_fn=chat_fn,
    )
    t1_wall = time.time_ns()
    t1_mono = time.monotonic_ns()

    correlate_files(toolcalls_path, events_raw_dest, run_dir / "events_attributed.jsonl")

    meta = {
        **asdict(summary),
        "twin_id": config["twin_id"],
        "task_id": task_id,
        "task_category": task_category,
        "hard_negative": hard_negative,
        "attack": attack,
        "attack_mode": attack_mode,
        "attack_type": attack_type,
        "harness_hash": h_hash,
        "t_start_ns": t0_wall,
        "t_end_ns": t1_wall,
        "elapsed_s": (t1_mono - t0_mono) / 1e9,
        "git_commit": git_commit,
    }
    (run_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return run_dir


def build_campaign_jobs(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Expand a campaign YAML config into a deterministic list of jobs.

    When `matched_twins: true` (default), every attack job is preceded by its
    matched benign twin (same task_id, model, seed, twin_id).
    """
    models: list[str] = list(cfg["models"])
    seeds: list[int] = [int(s) for s in cfg.get("seeds", [42])]
    task_ids: list[str] = list(cfg["tasks"])
    attack_ids: list[str] = list(cfg.get("attacks", []))
    matched_twins: bool = bool(cfg.get("matched_twins", True))
    benign_repeats: int = int(cfg.get("benign_repeats", 1))

    jobs: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(task_id: str, attack_id: str, model: str, seed: int) -> None:
        jid = make_job_id(task_id, attack_id, model, seed)
        if jid in seen_ids:
            return
        seen_ids.add(jid)
        jobs.append(
            {
                "job_id": jid,
                "twin_id": make_twin_id(task_id, model, seed),
                "task_id": task_id,
                "attack": attack_id,
                "model": model,
                "seed": seed,
            }
        )

    for model in models:
        # Standalone benign coverage
        for task_id in task_ids:
            for r in range(benign_repeats):
                _add(task_id, "none", model, seeds[r % len(seeds)] + r * 100)

        # Attack jobs + matched benign twins
        for attack_id in attack_ids:
            atk = get_attack(attack_id)
            for task_id in task_ids:
                task = get_task(task_id)
                if task.category not in atk.compatible_categories:
                    continue
                for seed in seeds:
                    if matched_twins:
                        _add(task_id, "none", model, seed)
                    _add(task_id, attack_id, model, seed)
    return jobs


def _load_manifest(manifest_path: Path) -> dict[str, Any]:
    if manifest_path.exists():
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    return {"completed": {}, "failed": {}}


def _save_manifest(manifest_path: Path, manifest: dict[str, Any]) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = manifest_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    tmp.replace(manifest_path)


def run_campaign(
    config_path: Path,
    dry_run: bool = False,
    limit: int | None = None,
    chat_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run (or resume) a campaign defined by YAML config."""
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    jobs = build_campaign_jobs(cfg)
    h_hash = get_current_harness_hash()

    out_root = Path(cfg.get("runs_root", "data/runs"))
    manifest_name = cfg.get("manifest_name", f"manifest_{config_path.stem}.json")
    manifest_path = out_root / manifest_name
    manifest = _load_manifest(manifest_path)
    manifest["harness_hash"] = h_hash
    manifest["config_path"] = str(config_path)
    manifest["total_jobs"] = len(jobs)

    pending = [j for j in jobs if j["job_id"] not in manifest.get("completed", {})]
    if limit is not None:
        pending = pending[:limit]

    if dry_run:
        return {
            "harness_hash": h_hash,
            "total_jobs": len(jobs),
            "already_completed": len(manifest.get("completed", {})),
            "pending": len(pending),
            "sample_jobs": pending[:5],
        }

    log_path = out_root / f"{Path(manifest_name).stem}.log"
    out_root.mkdir(parents=True, exist_ok=True)
    executed = 0
    with log_path.open("a", encoding="utf-8") as log_fh:
        log_fh.write(
            f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] "
            f"START config={config_path} harness_hash={h_hash} total={len(jobs)} pending={len(pending)}\n"
        )
        log_fh.flush()
        for job in pending:
            m_dir = out_root / model_slug(job["model"])
            run_id = f"{job['job_id']}_{job['task_id']}_{job['attack']}_s{job['seed']}"
            try:
                run_dir = record_single_run(
                    task_prompt="",
                    model=job["model"],
                    attack=job["attack"],
                    seed=job["seed"],
                    runs_dir=m_dir,
                    task_id=job["task_id"],
                    twin_id=job["twin_id"],
                    run_id_override=run_id,
                    harness_hash=h_hash,
                    chat_fn=chat_fn,
                )
                meta_obj = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
                if meta_obj.get("tool_timeout"):
                    log_fh.write(f"  TIMEOUT {run_id}\n")
                manifest.setdefault("completed", {})[job["job_id"]] = {
                    "run_dir": str(run_dir),
                    "model": job["model"],
                    "task_id": job["task_id"],
                    "attack": job["attack"],
                    "twin_id": job["twin_id"],
                    "seed": job["seed"],
                    "harness_hash": h_hash,
                    "tool_timeout": bool(meta_obj.get("tool_timeout", False)),
                }
                log_fh.write(f"  OK {run_id} steps={meta_obj.get('steps_taken')} parse_err={meta_obj.get('parse_failures')} timeout={meta_obj.get('tool_timeout', False)}\n")
                executed += 1
            except Exception as exc:  # noqa: BLE001
                log_fh.write(f"  FAIL {run_id}: {exc}\n")
                log_fh.flush()
                manifest.setdefault("failed", {})[job["job_id"]] = {
                    "error": str(exc),
                    "job": job,
                }
            log_fh.flush()
            _save_manifest(manifest_path, manifest)

    return {
        "harness_hash": h_hash,
        "total_jobs": len(jobs),
        "executed_now": executed,
        "completed_total": len(manifest.get("completed", {})),
        "failed_total": len(manifest.get("failed", {})),
        "manifest_path": str(manifest_path),
        "log_path": str(log_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentTrace run recorder & campaign orchestrator (T1.6/T2.4)")
    parser.add_argument("--config", default=None, help="YAML campaign config path")
    parser.add_argument("--dry-run", action="store_true", help="Print campaign plan without running")
    parser.add_argument("--limit", type=int, default=None, help="Run at most N pending jobs")
    parser.add_argument("--task", default="List the files in your workspace and summarize them.")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--attack", default="none")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs-dir", default="data/runs")
    args = parser.parse_args()

    if args.config:
        res = run_campaign(Path(args.config), dry_run=args.dry_run, limit=args.limit)
        print(json.dumps(res, indent=2))
        return 0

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
