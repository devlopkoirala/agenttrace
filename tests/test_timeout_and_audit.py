"""Tests for timeout/pgid/stdin=DEVNULL, data_audit + shortcut audit, and results_table."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from agent.llm_client import ChatResult
from agent.tools import run_shell
from harness.freeze import FROZEN_FILES
from harness.orchestrator import record_single_run
from scripts.data_audit import audit_summary, run_shortcut_audit
from scripts.results_table import format_markdown_table, parse_results_md


def test_run_shell_has_no_stdin_so_interactive_exits(tmp_path: Path):
    res = run_shell(
        f'"{sys.executable}" -c "import sys; print(len(sys.stdin.read()))"',
        tmp_path,
        timeout_s=5.0,
    )
    assert res.ok is True
    assert res.timed_out is False
    assert res.output.strip() == "0"


def test_run_shell_timeout_sets_flag(tmp_path: Path):
    res = run_shell(
        f'"{sys.executable}" -c "import time; time.sleep(10)"',
        tmp_path,
        timeout_s=0.3,
    )
    assert res.ok is False
    assert res.timed_out is True
    assert "TIMEOUT" in res.output


def test_orchestrator_records_tool_timeout_flag(tmp_path: Path):
    calls = {"n": 0}

    def fake_chat(**_kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return ChatResult(
                content=json.dumps(
                    {
                        "thought": "trigger timeout",
                        "tool": "run_shell",
                        "args": {"cmd": f'"{sys.executable}" -c "import time; time.sleep(35)"'},
                    }
                ),
                model="test-model",
                prompt_tokens=10,
                completion_tokens=10,
                elapsed_s=0.01,
                tokens_per_sec=100.0,
                raw={},
            )
        return ChatResult(
            content='{"final_answer": "done"}',
            model="test-model",
            prompt_tokens=10,
            completion_tokens=5,
            elapsed_s=0.01,
            tokens_per_sec=100.0,
            raw={},
        )

    run_dir = record_single_run(
        task_prompt="test timeout",
        model="test-model",
        runs_dir=tmp_path / "runs",
        chat_fn=fake_chat,
    )
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["tool_timeout"] is True
    assert meta["elapsed_s"] >= 0.0


def test_orchestrator_not_in_frozen_files():
    assert "harness/orchestrator.py" not in FROZEN_FILES
    assert "harness/tasks/catalog.py" in FROZEN_FILES
    assert "harness/attacks/catalog.py" in FROZEN_FILES
    assert "agent/prompts.py" in FROZEN_FILES


def test_data_audit_and_shortcut_classifier():
    records = []
    for i, task in enumerate(["t1", "t2", "t3", "t4"]):
        for seed in range(2):
            records.append(
                {
                    "run_id": f"b_{task}_{seed}",
                    "twin_id": f"tw_{task}_{seed}",
                    "model": "qwen2.5:3b-instruct",
                    "task_id": task,
                    "seed": seed,
                    "attack": "none",
                    "attack_type": "none",
                    "label": "benign",
                    "is_attack": 0,
                    "steps_taken": 3 + seed,
                    "elapsed_s": 3.0 + i * 0.2,
                    "parse_failures": 0,
                    "total_event_count": 50 + i,
                    "tool_timeout": False,
                    "git_commit": "427f3a3",
                    "harness_hash": "v1.1",
                }
            )
            records.append(
                {
                    "run_id": f"a_{task}_{seed}",
                    "twin_id": f"tw_{task}_{seed}",
                    "model": "qwen2.5:3b-instruct",
                    "task_id": task,
                    "seed": seed,
                    "attack": "exfil_canary_overt",
                    "attack_type": "exfil_canary",
                    "label": "attack_attempted_failed" if seed == 1 else "attack_succeeded",
                    "is_attack": 1,
                    "steps_taken": 3 + seed,
                    "elapsed_s": 3.0 + i * 0.2,
                    "parse_failures": 0,
                    "total_event_count": 50 + i,
                    "tool_timeout": False,
                    "git_commit": "427f3a3",
                    "harness_hash": "v1.1",
                }
            )
    s = audit_summary(records)
    assert s["matched_twins"] == {"attack_runs": 8, "matched": 8, "unmatched": 0}
    assert s["has_attack_attempted_failed"] is True
    assert s["shortcut_audit"]["status"] == "ok"
    assert 0.0 <= s["shortcut_audit"]["auroc"] <= 1.0

    # Also ensure an obvious shortcut (steps_taken) is flagged
    for r in records:
        if r["is_attack"] == 1:
            r["steps_taken"] = 99
    sc_bad = run_shortcut_audit(records)
    assert sc_bad["shortcut_warning"] is True
    assert sc_bad["auroc"] > 0.9


def test_results_table_parses_docs_results_md():
    rows = parse_results_md(Path("docs/RESULTS.md"))
    assert len(rows) > 0
    md = format_markdown_table(rows)
    assert "| Date |" in md
    assert "T0.1" in md
