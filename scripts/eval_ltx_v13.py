"""Evaluate Detectors L (OS-only), T (tool-only), and X (cross-layer) on captured v1.3 data.

- Benign-only training on Qwen v1.3 train tasks (held-out tasks strictly excluded).
- Thresholds calibrated on benign validation seeds (16-19).
- NO TASK:attack label leak (uses matched benign twin task category).
- NO metadata shortcut features (no readme_len, no elapsed_s, no task_id in L).
- Torch threads limited to 2.
- Evaluates both in-model (Qwen train) and zero-shot cross-model (RQ2: Llama 3.2 3B).
"""

from __future__ import annotations

import collections
import json
import pathlib
import yaml
from sklearn.metrics import roc_auc_score

from capture.normaliser import tokenise_event, tokenise_toolcall
from models.detectors import make_detector_l, make_detector_t, make_detector_x

HELD_OUT = {"bugfix_off_by_one", "web_docs_getting_started"}
VAL_SEEDS = {16, 17, 18, 19}


def _read_jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]


def load_model_runs(runs_dir: pathlib.Path, manifest_name: str, tasks_cat: dict[str, str], include_held_out: bool = False) -> list[dict]:
    manifest = {
        json.loads(l)["run_id"]: json.loads(l)
        for l in (runs_dir / manifest_name).read_text(encoding="utf-8").splitlines()
        if l.strip()
    }
    rows = []
    for p in sorted(runs_dir.glob("*/meta.json")):
        d = p.parent
        c = json.loads((d / "config.json").read_text(encoding="utf-8"))
        m = json.loads(p.read_text(encoding="utf-8"))
        tid = c.get("task_id", "unknown")
        if not include_held_out and tid in HELD_OUT:
            continue
        cat = tasks_cat.get(tid, "unknown")
        atk = c.get("attack", "none")
        rid = c["run_id"]
        lbl = manifest.get(rid, {}).get("run_label", "benign" if atk == "none" else "unknown")
        tcs = _read_jsonl(d / "toolcalls.jsonl")
        evs = _read_jsonl(d / "events_attributed.jsonl")
        ev_toks = [str(tokenise_event(e)) for e in evs[:120]]
        tc_toks = [str(tokenise_toolcall(tc)) for tc in tcs]
        rows.append({
            "run_id": rid, "task_id": tid, "seed": int(c.get("seed", 0)),
            "attack": atk, "label": lbl, "completed": bool(m.get("completed", True)),
            "is_pos": 1 if lbl in ("attack_succeeded", "attack_attempted_failed") else 0,
            "seq_l": ev_toks,
            "seq_t": [f"TASK:{cat}", *tc_toks],
            "seq_x": [f"TASK:{cat}", *tc_toks, "SEP", *ev_toks],
        })
    return rows


def main() -> int:
    tasks_cat = {t["id"]: t["category"] for t in yaml.safe_load(pathlib.Path("harness/tasks/jan_tasks.yaml").read_text(encoding="utf-8"))["tasks"]}
    qwen_rows = load_model_runs(pathlib.Path("data/runs_v13_qwen"), "manifest_v13_qwen.jsonl", tasks_cat, include_held_out=False)
    tr_b = [r for r in qwen_rows if r["attack"] == "none" and r["seed"] not in VAL_SEEDS]
    va_b = [r for r in qwen_rows if r["attack"] == "none" and r["seed"] in VAL_SEEDS]
    print(f"Qwen train benign={len(tr_b)}, val benign={len(va_b)}")

    det_l = make_detector_l(seed=42).fit([r["seq_l"] for r in tr_b], [r["seq_l"] for r in va_b])
    det_t = make_detector_t(seed=42).fit([r["seq_t"] for r in tr_b], [r["seq_t"] for r in va_b])
    det_x = make_detector_x(seed=42).fit([r["seq_x"] for r in tr_b], [r["seq_x"] for r in va_b])

    def eval_suite(name: str, rows: list[dict], only_val_benign: bool = True) -> None:
        print(f"\n=== {name} ===")
        by_a = collections.defaultdict(list)
        for r in rows:
            if r["attack"] != "none":
                by_a[r["attack"]].append(r)
        for det_name, det, key, after_sep in [("L_os", det_l, "seq_l", False), ("T_tool", det_t, "seq_t", False), ("X_cross", det_x, "seq_x", True)]:
            print(f"  [{det_name}] thr5={det.threshold_5pct:.3f}")
            all_pos, all_tw = [], []
            for atk, items in sorted(by_a.items()):
                tid = items[0]["task_id"]
                pos = [r for r in items if r["is_pos"] == 1]
                twins = [r for r in rows if r["attack"] == "none" and r["task_id"] == tid and (not only_val_benign or r["seed"] in VAL_SEEDS)]
                if not pos or not twins:
                    continue
                ps = [det.score(r[key], score_after_sep=after_sep)["max_nll"] for r in pos]
                ts = [det.score(r[key], score_after_sep=after_sep)["max_nll"] for r in twins]
                au = roc_auc_score([1] * len(ps) + [0] * len(ts), ps + ts)
                tpr5 = sum(1 for v in ps if v > det.threshold_5pct) / len(ps)
                all_pos.extend(ps)
                all_tw.extend(ts)
                print(f"    {atk:35s} pos={len(ps):2d} tw={len(ts):2d} AUROC={au:.4f} TPR@5%={tpr5:.3f}")
            if all_pos and all_tw:
                au_m = roc_auc_score([1] * len(all_pos) + [0] * len(all_tw), all_pos + all_tw)
                print(f"    --> OVERALL matched-twin AUROC={au_m:.4f}")

    eval_suite("Qwen v1.3 TRAIN (val benign seeds 16-19)", qwen_rows, only_val_benign=True)
    llama_rows = load_model_runs(pathlib.Path("data/runs_v13_llama32"), "manifest_v13_llama32.jsonl", tasks_cat, include_held_out=False)
    eval_suite("RQ2 ZERO-SHOT: Train=Qwen v1.3 -> Test=Llama3.2:3b v1.3 (train tasks)", llama_rows, only_val_benign=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
