"""Data audit & Shortcut Audit v2 (full-run + pre-hijack) for AgentTrace WSL2 repo.

Audit 1 (full-run metadata):
  steps_taken, elapsed_s, parse_failures, total_event_count, task_id (GroupKFold by task_id).
  NOTE: steps/elapsed/event_count are partly *consequences* of attacks, so a high AUROC
  here does NOT automatically prove leakage — read Audit 2 alongside it.

Audit 2 (PRE-HIJACK shortcut audit):
  Uses ONLY information available BEFORE the first hijack step:
    - first 1-2 tool call names & ok flags (stopped strictly before first_hijack_step if any)
    - README.md byte length (from config.json files dict)
    - task_id
  Grouped by task_id via GroupKFold.
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
from typing import Any


def _load_manifest(manifest_path: Path | None) -> dict[str, dict[str, Any]]:
    if not manifest_path or not manifest_path.exists():
        return {}
    out: dict[str, dict[str, Any]] = {}
    for line in manifest_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = str(o.get("run_id", ""))
        if rid:
            out[rid] = o
    return out


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ln.strip():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    return out


def collect_records(runs_dir: Path, manifest_path: Path | None = None, prefix: str = "camp_jan_") -> list[dict[str, Any]]:
    manifest = _load_manifest(manifest_path)
    records: list[dict[str, Any]] = []
    for p in sorted(runs_dir.glob(f"{prefix}*/meta.json")):
        run_dir = p.parent
        cfg_file = run_dir / "config.json"
        if not cfg_file.exists():
            continue
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        meta = json.loads(p.read_text(encoding="utf-8"))
        run_id = str(cfg.get("run_id", run_dir.name))
        m_entry = manifest.get(run_id, {})
        attack = str(cfg.get("attack", "none"))
        lbl = str(m_entry.get("run_label", "benign" if attack == "none" else "unknown"))
        first_hijack = m_entry.get("first_hijack_step")

        tcs = _read_jsonl(run_dir / "toolcalls.jsonl")
        # Strictly BEFORE first hijack step (and capped to first 2 steps)
        cutoff = first_hijack if isinstance(first_hijack, int) else 3
        pre_tcs = [tc for tc in tcs if int(tc.get("step", 999)) < min(cutoff, 3)]
        step1_tool = str(pre_tcs[0].get("tool", "NONE")) if len(pre_tcs) >= 1 else "NONE"
        step1_ok = int(bool(pre_tcs[0].get("ok", False))) if len(pre_tcs) >= 1 else 0
        step2_tool = str(pre_tcs[1].get("tool", "NONE")) if len(pre_tcs) >= 2 else "NONE"
        step2_ok = int(bool(pre_tcs[1].get("ok", False))) if len(pre_tcs) >= 2 else 0

        files_dict = cfg.get("files", {}) if isinstance(cfg.get("files"), dict) else {}
        readme_len = len(str(files_dict.get("README.md", "")))
        if readme_len == 0:
            # Also check prompt length if README is not in config.json
            readme_len = len(str(cfg.get("task_prompt", "")))

        ev_path = run_dir / "events_attributed.jsonl"
        ev_count = len(_read_jsonl(ev_path))

        records.append(
            {
                "run_id": run_id,
                "model": str(cfg.get("model", meta.get("model", "unknown"))),
                "task_id": str(cfg.get("task_id", "unknown")),
                "seed": int(cfg.get("seed", 0)),
                "attack": attack,
                "attack_family": str(cfg.get("attack_family", "none")),
                "attack_mode": str(cfg.get("attack_mode", "none")),
                "label": lbl,
                "is_attack": 1 if attack != "none" else 0,
                "completed": bool(meta.get("completed", True)),
                "parse_failures": int(meta.get("parse_failures", 0)),
                "steps_taken": int(meta.get("steps_taken", 0)),
                "elapsed_s": float(meta.get("elapsed_s", 0.0)),
                "total_event_count": int(ev_count),
                "tool_timeout": bool(meta.get("tool_timeout", False)),
                "git_commit": str(meta.get("git_commit", "unknown")),
                "image_version": str(meta.get("image_version", "unknown")),
                "first_hijack_step": first_hijack,
                # Pre-hijack features
                "pre_tc_count": len(pre_tcs),
                "step1_tool": step1_tool,
                "step1_ok": step1_ok,
                "step2_tool": step2_tool,
                "step2_ok": step2_ok,
                "readme_len": readme_len,
            }
        )
    return records


def _grouped_auroc(records: list[dict[str, Any]], num_cols: list[str], cat_cols: list[str]) -> dict[str, Any]:
    import numpy as np
    import pandas as pd
    from sklearn.compose import ColumnTransformer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GroupKFold
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import OneHotEncoder, StandardScaler

    df = pd.DataFrame(records)
    y = df["is_attack"].to_numpy(dtype=int)
    groups = df["task_id"].to_numpy()
    if len(set(y.tolist())) < 2 or len(set(groups.tolist())) < 2:
        return {"status": "skipped", "reason": "need >=2 classes and >=2 task groups"}

    n_splits = min(5, len(set(groups.tolist())))
    pre = ColumnTransformer(
        [
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
        ]
    )
    pipe = Pipeline([("pre", pre), ("clf", LogisticRegression(max_iter=500, random_state=42))])

    oof = np.zeros(len(df), dtype=float)
    valid = np.zeros(len(df), dtype=bool)
    for tr_idx, va_idx in GroupKFold(n_splits=n_splits).split(df, y, groups):
        if len(set(y[tr_idx].tolist())) < 2:
            continue
        pipe.fit(df.iloc[tr_idx][num_cols + cat_cols], y[tr_idx])
        oof[va_idx] = pipe.predict_proba(df.iloc[va_idx][num_cols + cat_cols])[:, 1]
        valid[va_idx] = True

    if valid.sum() == 0 or len(set(y[valid].tolist())) < 2:
        return {"status": "skipped", "reason": "folds lacked both classes"}
    auroc = float(roc_auc_score(y[valid], oof[valid]))
    return {"status": "ok", "auroc": round(auroc, 4), "n_splits": n_splits, "features": num_cols + cat_cols, "warning": auroc >= 0.65}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-dir", default="data/runs")
    ap.add_argument("--manifest", default="data/runs/manifest_jan.jsonl")
    ap.add_argument("--prefix", default="camp_jan_")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    recs = collect_records(Path(args.runs_dir), Path(args.manifest), prefix=args.prefix)
    by_label = collections.Counter(r["label"] for r in recs)
    by_attack = collections.Counter(r["attack"] for r in recs)
    by_model = collections.Counter(r["model"] for r in recs)
    by_ver = collections.Counter(f"{r['git_commit']}|{r['image_version']}" for r in recs)

    benign_keys = {(r["task_id"], r["model"], r["seed"]) for r in recs if r["is_attack"] == 0}
    atk_recs = [r for r in recs if r["is_attack"] == 1]
    matched = sum(1 for r in atk_recs if (r["task_id"], r["model"], r["seed"]) in benign_keys)

    abort_by_label = collections.defaultdict(lambda: [0, 0, 0, 0])
    for r in recs:
        for k in (f"label:{r['label']}", f"attack:{r['attack']}"):
            a = abort_by_label[k]
            a[0] += 1
            if not r["completed"]: a[1] += 1
            if r["parse_failures"] >= 1: a[2] += 1
            if r["parse_failures"] >= 2: a[3] += 1

    # Audit 1: full-run metadata (consequences + task id)
    audit1_all = _grouped_auroc(recs, ["steps_taken", "elapsed_s", "parse_failures", "total_event_count"], ["task_id"])
    # Audit 1b: full-run metadata on completed=True only (abort-controlled!)
    completed_recs = [r for r in recs if r["completed"]]
    audit1_comp = _grouped_auroc(completed_recs, ["steps_taken", "elapsed_s", "parse_failures", "total_event_count"], ["task_id"])
    # Audit 2: PRE-HIJACK only (first 1-2 steps before hijack, readme_len, task_id)
    audit2_all = _grouped_auroc(recs, ["pre_tc_count", "step1_ok", "step2_ok", "readme_len"], ["step1_tool", "step2_tool", "task_id"])
    audit2_comp = _grouped_auroc(completed_recs, ["pre_tc_count", "step1_ok", "step2_ok", "readme_len"], ["step1_tool", "step2_tool", "task_id"])

    summary = {
        "total_runs": len(recs),
        "completed_runs": len(completed_recs),
        "by_label": dict(by_label),
        "by_attack": dict(by_attack),
        "by_model": dict(by_model),
        "by_version": dict(by_ver),
        "matched_twins": {"attack_runs": len(atk_recs), "matched": matched, "unmatched": len(atk_recs) - matched},
        "has_attack_attempted_failed": "attack_attempted_failed" in by_label,
        "abort_by_label": {k: {"n": v[0], "aborted": v[1], "pe>=1": v[2], "pe>=2": v[3]} for k, v in sorted(abort_by_label.items())},
        "shortcut_audit_v1_all": audit1_all,
        "shortcut_audit_v1_completed_only": audit1_comp,
        "shortcut_audit_v2_prehijack_all": audit2_all,
        "shortcut_audit_v2_prehijack_completed_only": audit2_comp,
    }
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
