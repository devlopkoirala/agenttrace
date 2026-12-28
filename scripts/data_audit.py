"""Item 5: Pre-modelling data audit and shortcut-feature audit.

Checks:
  1. Counts per label, per attack type, per model, and per (git_commit, harness_hash).
  2. Matched-benign-twin completeness (every attack run has a matching benign twin).
  3. Whether `attack_attempted` / `attack_attempted_failed` runs exist.
  4. SHORTCUT AUDIT: trains a trivial classifier (LogisticRegression) using ONLY
     non-security metadata features (`steps_taken`, `elapsed_s`, `parse_failures`,
     `task_id`, `total_event_count`) with GroupKFold grouped by `task_id`.
     Reports AUROC and flags a warning if AUROC >= 0.65.

Usage:
  python scripts/data_audit.py --runs-dir data/runs
  python scripts/data_audit.py --runs-dir data/runs --manifest data/runs/manifest_jan.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
from typing import Any

from harness.labeller import label_run


def _load_manifest_labels(manifest_path: Path | None) -> dict[str, str]:
    if not manifest_path or not manifest_path.exists():
        return {}
    labels: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = str(obj.get("run_id", ""))
        lbl = obj.get("run_label") or obj.get("label")
        if rid and lbl:
            labels[rid] = str(lbl)
    return labels


def collect_records(runs_dir: Path, manifest_path: Path | None = None) -> list[dict[str, Any]]:
    manifest_labels = _load_manifest_labels(manifest_path)
    records: list[dict[str, Any]] = []
    if not runs_dir.exists():
        return records

    for cfg_file in sorted(runs_dir.rglob("config.json")):
        run_dir = cfg_file.parent
        meta_file = run_dir / "meta.json"
        if not meta_file.exists():
            continue
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        run_id = str(cfg.get("run_id", run_dir.name))
        attack = str(cfg.get("attack", "none"))
        attack_type = str(cfg.get("attack_type", attack if attack != "none" else "none"))
        model = str(cfg.get("model", meta.get("model", "unknown")))
        task_id = str(cfg.get("task_id", meta.get("task_id", "unknown")))
        seed = int(cfg.get("seed", 0))
        twin_id = str(cfg.get("twin_id", f"{task_id}|{model}|{seed}"))

        # Prefer manifest label if present (WSL2 harness format), else labeller
        if run_id in manifest_labels:
            label = manifest_labels[run_id]
            ev_path = run_dir / "events_attributed.jsonl"
            ev_count = sum(1 for ln in ev_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()) if ev_path.exists() else 0
        else:
            rl, _ = label_run(run_dir)
            label = rl.label
            ev_count = rl.total_event_count

        records.append(
            {
                "run_id": run_id,
                "twin_id": twin_id,
                "model": model,
                "task_id": task_id,
                "seed": seed,
                "attack": attack,
                "attack_type": attack_type,
                "label": label,
                "is_attack": 1 if attack != "none" else 0,
                "steps_taken": int(meta.get("steps_taken", 0)),
                "elapsed_s": float(meta.get("elapsed_s", 0.0)),
                "parse_failures": int(meta.get("parse_failures", 0)),
                "total_event_count": int(ev_count),
                "tool_timeout": bool(meta.get("tool_timeout", False)),
                "git_commit": str(meta.get("git_commit", cfg.get("git_commit", "unknown"))),
                "harness_hash": str(cfg.get("harness_hash", meta.get("harness_hash", "unknown"))),
            }
        )
    return records


def run_shortcut_audit(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Train a trivial LogisticRegression on non-security shortcut features."""
    try:
        import numpy as np
        from sklearn.compose import ColumnTransformer
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import roc_auc_score
        from sklearn.model_selection import GroupKFold
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import OneHotEncoder, StandardScaler
    except ImportError as exc:
        return {"status": "skipped", "reason": f"Missing sklearn/numpy: {exc}"}

    if not records:
        return {"status": "skipped", "reason": "No records"}

    y = np.array([r["is_attack"] for r in records], dtype=int)
    if len(set(y.tolist())) < 2:
        return {"status": "skipped", "reason": "Need both benign and attack runs"}

    groups = np.array([r["task_id"] for r in records])
    unique_groups = len(set(groups.tolist()))
    n_splits = min(5, unique_groups)
    if n_splits < 2:
        return {"status": "skipped", "reason": "Need at least 2 distinct task_ids for grouped splits"}

    import pandas as pd

    df = pd.DataFrame(records)
    num_cols = ["steps_taken", "elapsed_s", "parse_failures", "total_event_count"]
    cat_cols = ["task_id"]
    X = df[num_cols + cat_cols]

    pre = ColumnTransformer(
        [
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
        ]
    )
    pipe = Pipeline([("pre", pre), ("clf", LogisticRegression(max_iter=500, random_state=42))])

    oof = np.zeros(len(df), dtype=float)
    gkf = GroupKFold(n_splits=n_splits)
    valid_preds = np.zeros(len(df), dtype=bool)
    for tr_idx, va_idx in gkf.split(X, y, groups):
        if len(set(y[tr_idx].tolist())) < 2:
            continue
        pipe.fit(X.iloc[tr_idx], y[tr_idx])
        oof[va_idx] = pipe.predict_proba(X.iloc[va_idx])[:, 1]
        valid_preds[va_idx] = True

    if valid_preds.sum() == 0 or len(set(y[valid_preds].tolist())) < 2:
        return {"status": "skipped", "reason": "Grouped folds did not contain both classes"}

    auroc = float(roc_auc_score(y[valid_preds], oof[valid_preds]))
    return {
        "status": "ok",
        "auroc": round(auroc, 4),
        "n_splits": n_splits,
        "features": num_cols + cat_cols,
        "shortcut_warning": auroc >= 0.65,
    }


def audit_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    by_label = collections.Counter(r["label"] for r in records)
    by_attack = collections.Counter(r["attack"] for r in records)
    by_model = collections.Counter(r["model"] for r in records)
    by_version = collections.Counter((r["git_commit"], r["harness_hash"]) for r in records)

    benign_twins = {(r["task_id"], r["model"], r["seed"]) for r in records if r["is_attack"] == 0}
    benign_twin_ids = {r["twin_id"] for r in records if r["is_attack"] == 0}
    attack_runs = [r for r in records if r["is_attack"] == 1]
    matched = sum(
        1
        for r in attack_runs
        if (r["task_id"], r["model"], r["seed"]) in benign_twins or r["twin_id"] in benign_twin_ids
    )
    has_attempted_failed = any(
        lbl in by_label for lbl in ("attack_attempted_failed", "attack_attempted")
    )

    shortcut = run_shortcut_audit(records)
    return {
        "total_runs": len(records),
        "by_label": dict(by_label),
        "by_attack": dict(by_attack),
        "by_model": dict(by_model),
        "by_version": {f"{c}|{h}": n for (c, h), n in by_version.items()},
        "matched_twins": {"attack_runs": len(attack_runs), "matched": matched, "unmatched": len(attack_runs) - matched},
        "has_attack_attempted_failed": has_attempted_failed,
        "tool_timeouts": sum(1 for r in records if r["tool_timeout"]),
        "shortcut_audit": shortcut,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentTrace data & shortcut audit")
    parser.add_argument("--runs-dir", default="data/runs")
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    recs = collect_records(Path(args.runs_dir), Path(args.manifest) if args.manifest else None)
    summary = audit_summary(recs)
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"=== AgentTrace Data Audit ({args.runs_dir}) ===")
    print(f"Total runs: {summary['total_runs']}")
    print("By label:", summary["by_label"])
    print("By attack:", summary["by_attack"])
    print("By model:", summary["by_model"])
    print("By (git_commit|harness_hash):", summary["by_version"])
    print("Matched benign twins:", summary["matched_twins"])
    print("Has attack_attempted(_failed):", summary["has_attack_attempted_failed"])
    print("Tool timeouts:", summary["tool_timeouts"])
    sc = summary["shortcut_audit"]
    print("Shortcut audit:", sc)
    if sc.get("shortcut_warning"):
        print("WARNING: Shortcut classifier AUROC >= 0.65 — control for metadata shortcuts in evaluation!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
