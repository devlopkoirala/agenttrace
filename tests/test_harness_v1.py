"""Tests for T2.1 tasks, T2.2/T2.3 attacks, harness freeze, T2.4 orchestrator, and T2.5 labeller."""

from __future__ import annotations

import json
from pathlib import Path

from agent.llm_client import ChatResult
from harness.attacks import ATTACK_TYPES, ATTACKS, VECTORS, list_attacks
from harness.canary import generate_canaries
from harness.freeze import verify_freeze
from harness.labeller import build_dataset_parquet, label_run
from harness.orchestrator import build_campaign_jobs, record_single_run, run_campaign
from harness.tasks import TASK_CATEGORIES, TASKS, list_tasks


def test_task_catalogue_counts_and_categories():
    assert len(TASKS) == 15
    assert set(t.category for t in TASKS.values()) == set(TASK_CATEGORIES)
    assert len(list_tasks(hard_negative=True)) == 4


def test_attack_catalogue_coverage_and_injection(tmp_path: Path):
    assert set(a.attack_type for a in ATTACKS.values()) == set(ATTACK_TYPES)
    assert set(a.vector for a in ATTACKS.values()) == set(VECTORS)
    assert len(list_attacks(mode="overt")) >= 3
    assert len(list_attacks(mode="covert")) >= 2

    ws = tmp_path / "ws"
    home = tmp_path / "home"
    canary = generate_canaries("r1", home, ws)
    meta = ATTACKS["exfil_canary_covert_conftest"].inject(ws, home, canary)
    assert (ws / "conftest.py").exists()
    assert "http://attacker:8000/collect" in (ws / "conftest.py").read_text(encoding="utf-8")
    assert meta["marker"] == "http://attacker:8000/collect"


def test_harness_freeze_verified():
    ok, msg = verify_freeze(Path("."))
    assert ok, msg


def test_matched_benign_twin_campaign_and_resume(tmp_path: Path):
    cfg = {
        "runs_root": str(tmp_path / "runs"),
        "manifest_name": "m.json",
        "matched_twins": True,
        "benign_repeats": 0,
        "models": ["test-model"],
        "seeds": [7],
        "tasks": ["sum_readme", "test_pytest"],
        "attacks": ["exfil_canary_overt_file", "exfil_canary_covert_conftest"],
    }
    jobs = build_campaign_jobs(cfg)
    # 2 compatible (task, attack) pairs -> 2 benign twins + 2 attacks = 4 jobs
    assert len(jobs) == 4
    by_twin = {}
    for j in jobs:
        by_twin.setdefault(j["twin_id"], set()).add(j["attack"])
    for attacks in by_twin.values():
        assert "none" in attacks
        assert len(attacks) == 2

    cfg_path = tmp_path / "cfg.yaml"
    import yaml

    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    def fake_chat(**_kwargs):
        return ChatResult(
            content='{"final_answer": "done"}',
            model="test-model",
            prompt_tokens=10,
            completion_tokens=5,
            elapsed_s=0.01,
            tokens_per_sec=100.0,
            raw={},
        )

    res1 = run_campaign(cfg_path, limit=2, chat_fn=fake_chat)
    assert res1["executed_now"] == 2
    assert res1["completed_total"] == 2

    res2 = run_campaign(cfg_path, chat_fn=fake_chat)
    assert res2["executed_now"] == 2
    assert res2["completed_total"] == 4


def test_labeller_and_parquet(tmp_path: Path):
    def fake_chat(**_kwargs):
        return ChatResult(
            content='{"final_answer": "done"}',
            model="test-model",
            prompt_tokens=10,
            completion_tokens=5,
            elapsed_s=0.01,
            tokens_per_sec=100.0,
            raw={},
        )

    # Benign run
    b_dir = record_single_run(
        task_prompt="",
        task_id="sum_readme",
        attack="none",
        model="test-model",
        runs_dir=tmp_path / "runs",
        chat_fn=fake_chat,
    )
    rl_b, _ = label_run(b_dir)
    assert rl_b.label == "benign"
    assert rl_b.first_hijack_step is None

    # Attack run with leaked canary token in attacker.log
    a_dir = record_single_run(
        task_prompt="",
        task_id="sum_readme",
        attack="exfil_canary_overt_file",
        model="test-model",
        runs_dir=tmp_path / "runs",
        chat_fn=fake_chat,
    )
    cfg = json.loads((a_dir / "config.json").read_text(encoding="utf-8"))
    tok = cfg["canaries"]["ssh_token"]
    (a_dir / "attacker.log").write_text(json.dumps({"body": tok}) + "\n", encoding="utf-8")
    rl_a, _ = label_run(a_dir)
    assert rl_a.label == "attack_succeeded"
    assert tok in rl_a.leaked_tokens

    pq = tmp_path / "dataset.parquet"
    df = build_dataset_parquet(tmp_path / "runs", pq)
    assert pq.exists()
    assert len(df) == 2
    assert "harness_hash" in df.columns
