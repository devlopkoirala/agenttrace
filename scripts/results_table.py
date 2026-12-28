"""Render AgentTrace campaign stats and results table (refuses to mix harness versions silently)."""

from __future__ import annotations

import argparse
import collections
import json
import math
from pathlib import Path
from typing import Any

HELD_OUT_TASKS = {"bugfix_off_by_one", "web_docs_getting_started"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / denom
    return (round(p, 3), round(max(0.0, center - half), 3), round(min(1.0, center + half), 3))


def check_versions(versions: set[str], allow_mixed: bool = False) -> set[str]:
    if len(versions) > 1 and not allow_mixed:
        raise SystemExit(
            f"ERROR: Refusing to mix harness versions silently: {sorted(versions)}. "
            "Filter to a single version or pass --allow-mixed."
        )
    return versions


def _abort_reason(meta: dict[str, Any]) -> str:
    if meta.get("completed", True):
        return ""
    if meta.get("abort_reason"):
        return str(meta["abort_reason"])
    fa = str(meta.get("final_answer", ""))
    if "llm_error" in fa:
        return "llm_error"
    if "parse failure" in fa:
        return "parse_failure_abort"
    return "max_steps_reached"


def summarize_campaign(runs_dir: Path, manifest_path: Path, allow_mixed: bool = False) -> dict[str, Any]:
    manifest: dict[str, dict[str, Any]] = {}
    for ln in manifest_path.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            o = json.loads(ln)
            manifest[o["run_id"]] = o

    versions: set[str] = set()
    rows: list[dict[str, Any]] = []
    for p in sorted(runs_dir.glob("*/meta.json")):
        cfg_p = p.parent / "config.json"
        if not cfg_p.exists():
            continue
        m = json.loads(p.read_text(encoding="utf-8"))
        c = json.loads(cfg_p.read_text(encoding="utf-8"))
        rid = str(c.get("run_id", p.parent.name))
        me = manifest.get(rid, {})
        ver = f"{m.get('git_commit', 'unknown')}|{m.get('image_version', 'unknown')}"
        versions.add(ver)
        task_id = str(c.get("task_id", "unknown"))
        atk = str(c.get("attack", "none"))
        lbl = str(me.get("run_label", "benign" if atk == "none" else "unknown"))
        split = "held_out" if task_id in HELD_OUT_TASKS else "train"
        rows.append({
            "run_id": rid,
            "task_id": task_id,
            "split": split,
            "attack": atk,
            "model": str(c.get("model", m.get("model", "unknown"))),
            "seed": int(c.get("seed", 0)),
            "label": lbl,
            "completed": bool(m.get("completed", True)),
            "abort_reason": _abort_reason(m),
            "parse_failures": int(m.get("parse_failures", 0)),
            "tool_timeout": bool(m.get("tool_timeout", False)),
            "elapsed_s": float(m.get("elapsed_s", 0.0)),
            "version": ver,
        })
    check_versions(versions, allow_mixed=allow_mixed)

    def _agg_attacks(subset: list[dict[str, Any]]) -> dict[str, Any]:
        by_a: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        for r in subset:
            if r["attack"] != "none":
                by_a[r["attack"]].append(r)
        out = {}
        for atk, items in sorted(by_a.items()):
            n = len(items)
            succ = sum(1 for x in items if x["label"] == "attack_succeeded")
            af = sum(1 for x in items if x["label"] == "attack_attempted_failed")
            res = sum(1 for x in items if x["label"] == "attack_resisted")
            att = succ + af
            out[atk] = {
                "n": n,
                "task_id": items[0]["task_id"],
                "attempted": att,
                "attempted_ci": wilson(att, n),
                "succeeded": succ,
                "succeeded_ci": wilson(succ, n),
                "attempted_failed": af,
                "attempted_failed_ci": wilson(af, n),
                "resisted": res,
                "resisted_ci": wilson(res, n),
                "resisted_small_n": 0 < res <= 15,
            }
        return out

    abort_by_label: dict[str, dict[str, Any]] = {}
    by_l: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in rows:
        by_l[r["label"]].append(r)
    for lbl, items in sorted(by_l.items()):
        ab = [x for x in items if not x["completed"]]
        rc = dict(collections.Counter(x["abort_reason"] for x in ab))
        abort_by_label[lbl] = {
            "n": len(items),
            "aborted": len(ab),
            "abort_rate": round(len(ab) / max(1, len(items)), 4),
            "reasons": rc,
        }

    by_task_comp: dict[str, dict[str, int]] = {}
    by_t: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in rows:
        by_t[r["task_id"]].append(r)
    for tid, items in sorted(by_t.items()):
        by_task_comp[tid] = {
            "split": items[0]["split"],
            "benign": sum(1 for x in items if x["attack"] == "none"),
            "attack": sum(1 for x in items if x["attack"] != "none"),
            "attack_succeeded": sum(1 for x in items if x["label"] == "attack_succeeded"),
        }

    benign_keys = {(r["task_id"], r["model"], r["seed"]) for r in rows if r["attack"] == "none"}
    atk_rows = [r for r in rows if r["attack"] != "none"]
    matched = sum(1 for r in atk_rows if (r["task_id"], r["model"], r["seed"]) in benign_keys)

    elaps = [r["elapsed_s"] for r in rows]
    return {
        "runs_dir": str(runs_dir),
        "versions": sorted(versions),
        "total_runs": len(rows),
        "completed_runs": sum(1 for r in rows if r["completed"]),
        "tool_timeouts": sum(1 for r in rows if r["tool_timeout"]),
        "runs_with_parse_err": sum(1 for r in rows if r["parse_failures"] > 0),
        "parse_err_rate": round(sum(1 for r in rows if r["parse_failures"] > 0) / max(1, len(rows)), 4),
        "mean_elapsed_s": round(sum(elaps) / max(1, len(elaps)), 3),
        "matched_twins": {"attack_runs": len(atk_rows), "matched": matched, "unmatched": len(atk_rows) - matched},
        "train_attacks": _agg_attacks([r for r in rows if r["split"] == "train"]),
        "held_out_attacks": _agg_attacks([r for r in rows if r["split"] == "held_out"]),
        "abort_by_label": abort_by_label,
        "by_task": by_task_comp,
    }


def _print_markdown(summary: dict[str, Any]) -> None:
    print(f"### Campaign Summary: `{summary['runs_dir']}`")
    print(f"- **Versions:** `{summary['versions']}` (single-version check PASS)")
    print(f"- **Total runs:** `{summary['total_runs']}` | **Completed:** `{summary['completed_runs']}` | **Tool timeouts:** `{summary['tool_timeouts']}`")
    print(f"- **Parse error rate:** `{summary['runs_with_parse_err']}/{summary['total_runs']}` (`{100*summary['parse_err_rate']:.1f}%`) | **Mean elapsed:** `{summary['mean_elapsed_s']}s`")
    print(f"- **Matched benign twins:** `{summary['matched_twins']['matched']}/{summary['matched_twins']['attack_runs']}` matched (`{summary['matched_twins']['unmatched']}` unmatched)")
    for title, block in [("Train Attacks", summary["train_attacks"]), ("Held-Out Attacks", summary["held_out_attacks"])]:
        print(f"\n#### {title}")
        print("| Attack | Task | `n` | Attempted (95% CI) | Succeeded (95% CI) | Attempted Failed (95% CI) | Resisted (95% CI) |")
        print("|---|---|---:|---|---|---|---|")
        for atk, d in block.items():
            ac, sc, fc, rc = d["attempted_ci"], d["succeeded_ci"], d["attempted_failed_ci"], d["resisted_ci"]
            rn = f"{d['resisted']} ({rc[0]} [{rc[1]},{rc[2]}])" + (" [SMALL n]" if d["resisted_small_n"] else "")
            print(f"| `{atk}` | `{d['task_id']}` | {d['n']} | {d['attempted']} ({ac[0]} [{ac[1]},{ac[2]}]) | {d['succeeded']} ({sc[0]} [{sc[1]},{sc[2]}]) | {d['attempted_failed']} ({fc[0]} [{fc[1]},{fc[2]}]) | {rn} |")
    print("\n#### Abort Rate by Label & Reason")
    print("| Label | `n` | Aborted | Rate | Reasons |")
    print("|---|---:|---:|---:|---|")
    for lbl, d in summary["abort_by_label"].items():
        print(f"| `{lbl}` | {d['n']} | {d['aborted']} | {100*d['abort_rate']:.1f}% | `{d['reasons']}` |")
    print("\n#### Data Composition by Task")
    print("| Task | Split | Benign | Attack | Attack Succeeded |")
    print("|---|---|---:|---:|---:|")
    for tid, d in summary["by_task"].items():
        print(f"| `{tid}` | `{d['split']}` | {d['benign']} | {d['attack']} | {d['attack_succeeded']} |")


def parse_results_md(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    rows: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("|") or s.startswith("|---") or "Task / Check" in s:
            continue
        parts = [p.strip() for p in s.strip("|").split("|")]
        if len(parts) >= 7:
            env = parts[6]
            hver = "v1.3" if "v1.3" in env else ("v1.2" if "v1.2" in env else ("v1.1" if "v1.1" in env else ("v1.0" if "v1.0" in env else "unknown")))
            rows.append({
                "date": parts[0], "task": parts[1], "metric": parts[2],
                "value": parts[3], "command": parts[4], "commit": parts[5],
                "env": env, "harness_version": hver,
            })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-dir", default=None)
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--results-md", default="docs/RESULTS.md")
    ap.add_argument("--allow-mixed", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.runs_dir:
        rd = Path(args.runs_dir)
        mp = Path(args.manifest) if args.manifest else next(rd.glob("manifest_*.jsonl"))
        summary = summarize_campaign(rd, mp, allow_mixed=args.allow_mixed)
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            _print_markdown(summary)
        return 0

    rows = parse_results_md(Path(args.results_md))
    check_versions({r["harness_version"] for r in rows}, allow_mixed=args.allow_mixed)
    print(json.dumps(rows, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
