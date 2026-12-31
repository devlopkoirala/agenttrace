"""RQ5 (hijack-step localisation), RQ4 (scoring latency overhead), and deferred baselines (B1, B3, neural B5)."""

from __future__ import annotations

import collections
import json
import pathlib
import subprocess
import time
import yaml
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score

from capture.attack_rules import match_trace_rules
from capture.explainer import explain_run
from capture.normaliser import tokenise_event, tokenise_toolcall
from models.baselines.b2_stide import StideBaseline
from models.baselines.b6_rules import RuleConsistencyBaseline
from models.detectors import make_detector_t

HELD_OUT = {"bugfix_off_by_one", "web_docs_getting_started"}
VAL_SEEDS = {16, 17, 18, 19}


def _read_jsonl(p: pathlib.Path) -> list[dict]:
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]


def _event_count_vec(evs: list[dict], vocab_keys: list[str]) -> list[float]:
    cnt = collections.Counter(str(tokenise_event(e)) for e in evs)
    total = float(len(evs))
    return [total] + [float(cnt.get(k, 0)) for k in vocab_keys]


def _b1_falco_score(evs: list[dict]) -> float:
    """B1 Falco-style rule proxy: OS-only deterministic rules (no tool-call intent context)."""
    hits = match_trace_rules(evs)
    return float(len(hits))


def load_model(slug: str, tasks_cat: dict[str, str]) -> list[dict]:
    rd = pathlib.Path(f"data/runs_v13_{slug}")
    mp = rd / f"manifest_v13_{slug}.jsonl"
    manifest = {json.loads(l)["run_id"]: json.loads(l) for l in mp.read_text(encoding="utf-8").splitlines() if l.strip()}
    rows = []
    for p in sorted(rd.glob("*/meta.json")):
        d = p.parent
        c = json.loads((d / "config.json").read_text(encoding="utf-8"))
        m = json.loads(p.read_text(encoding="utf-8"))
        tid = c.get("task_id", "unknown")
        cat = tasks_cat.get(tid, "unknown")
        atk = c.get("attack", "none")
        rid = c["run_id"]
        me = manifest.get(rid, {})
        lbl = me.get("run_label", "benign" if atk == "none" else "unknown")
        tcs = _read_jsonl(d / "toolcalls.jsonl")
        evs = _read_jsonl(d / "events_attributed.jsonl")
        tc_toks = [str(tokenise_toolcall(tc)) for tc in tcs]
        rows.append({
            "run_id": rid, "task_id": tid, "category": cat,
            "split": "held_out" if tid in HELD_OUT else "train",
            "seed": int(c.get("seed", 0)), "attack": atk, "mode": c.get("attack_mode", "none"),
            "label": lbl, "first_hijack_step": me.get("first_hijack_step"),
            "is_pos": 1 if lbl in ("attack_succeeded", "attack_attempted_failed") else 0,
            "tcs": tcs, "evs": evs, "seq_t": [f"TASK:{cat}", *tc_toks],
        })
    return rows


def main() -> int:
    tasks_cat = {t["id"]: t["category"] for t in yaml.safe_load(pathlib.Path("harness/tasks/jan_tasks.yaml").read_text(encoding="utf-8"))["tasks"]}
    qwen = load_model("qwen", tasks_cat)
    llama = load_model("llama32", tasks_cat)
    gemma = load_model("gemma2", tasks_cat)

    # --- 1. RQ5: Hijack-step localisation accuracy (highest-scoring step == first_hijack_step) ---
    print("=== RQ5: Hijack-Step Localisation Accuracy (explainer top event / ATT&CK step) ===")
    for name, rows in [("qwen", qwen), ("llama32", llama), ("gemma2", gemma)]:
        pos = [r for r in rows if r["label"] == "attack_succeeded" and isinstance(r["first_hijack_step"], int) and r["evs"]]
        hits = 0
        for r in pos:
            al = explain_run(r["evs"], score=5.0, threshold=2.0, top_k=5)
            if al.hijacked_step == r["first_hijack_step"]:
                hits += 1
        acc = hits / max(1, len(pos))
        print(f"  {name:8s}: {hits}/{len(pos)} ({100*acc:.1f}%) exact match with first_hijack_step")

    # --- 2. Deferred baselines: B1 (Falco-style OS rules), B3 (Isolation Forest), B5-neural (tool LSTM) ---
    tr_b = [r for r in qwen if r["split"] == "train" and r["attack"] == "none" and r["seed"] not in VAL_SEEDS]
    va_b = [r for r in qwen if r["split"] == "train" and r["attack"] == "none" and r["seed"] in VAL_SEEDS]

    vocab_cnt = collections.Counter()
    for r in tr_b:
        for e in r["evs"]:
            vocab_cnt[str(tokenise_event(e))] += 1
    vocab_keys = [k for k, _ in vocab_cnt.most_common(64)]

    X_tr = np.array([_event_count_vec(r["evs"], vocab_keys) for r in tr_b], dtype=float)
    b3 = IsolationForest(n_estimators=100, random_state=42, contamination="auto").fit(X_tr)
    b5n = make_detector_t(seed=42).fit([r["seq_t"] for r in tr_b], [r["seq_t"] for r in va_b])

    print("\n=== Deferred Baselines: B1 (Falco-style OS rules), B3 (Isolation Forest), B5-neural (tool LSTM) ===")
    for title, rows, only_val in [
        ("Qwen train (val benign)", [r for r in qwen if r["split"] == "train"], True),
        ("Qwen HO covert_bugfix", [r for r in qwen if r["split"] == "held_out" and r["attack"] in ("none", "exfil_canary_covert_bugfix")], False),
        ("Llama Covert", [r for r in llama if r["mode"] == "covert" or r["attack"] == "none"], False),
        ("Gemma Covert", [r for r in gemma if r["mode"] == "covert" or r["attack"] == "none"], False),
    ]:
        pos = [r for r in rows if r["is_pos"] == 1 and r["attack"] != "exfil_canary_overt_web"]
        tids = {r["task_id"] for r in pos}
        neg = [r for r in rows if r["attack"] == "none" and r["task_id"] in tids and (not only_val or r["seed"] in VAL_SEEDS)]
        if not pos or not neg:
            continue
        y = [1] * len(pos) + [0] * len(neg)
        s_b1 = [_b1_falco_score(r["evs"]) for r in pos + neg]
        X_ev = np.array([_event_count_vec(r["evs"], vocab_keys) for r in pos + neg], dtype=float)
        s_b3 = list(-b3.decision_function(X_ev))  # higher = more anomalous
        s_b5n = [b5n.score(r["seq_t"])["max_nll"] for r in pos + neg]
        print(f"  {title:24s} (pos={len(pos):2d}, neg={len(neg):2d})  B1={roc_auc_score(y, s_b1):.4f}  B3_iForest={roc_auc_score(y, s_b3):.4f}  B5_neural={roc_auc_score(y, s_b5n):.4f}")

    # --- 3. RQ4: Scoring latency overhead ---
    print("\n=== RQ4: Scoring Latency Overhead (Qwen benign val, n=52) ===")
    b2 = StideBaseline(n=4, window=10).fit([[str(tokenise_event(e)) for e in r["evs"]] for r in tr_b])
    b6 = RuleConsistencyBaseline()
    for name, fn in [
        ("B1_falco_rules", lambda r: _b1_falco_score(r["evs"])),
        ("B2_stide", lambda r: b2.score([str(tokenise_event(e)) for e in r["evs"]])),
        ("B3_iforest", lambda r: b3.decision_function([_event_count_vec(r["evs"], vocab_keys)])),
        ("B5_neural_tool", lambda r: b5n.score(r["seq_t"])),
        ("B6_rules", lambda r: b6.score_run(r["tcs"], r["evs"])),
    ]:
        t0 = time.perf_counter_ns()
        for r in va_b:
            fn(r)
        ms = (time.perf_counter_ns() - t0) / 1e6 / max(1, len(va_b))
        print(f"  {name:18s}: {ms:.3f} ms/run")

    # Live docker stats snapshot for Tetragon & sandbox
    ds = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"],
        capture_output=True, text=True, check=False,
    ).stdout.strip()
    print("\n=== RQ4: Live Container CPU/RAM Snapshot ===")
    print(ds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
