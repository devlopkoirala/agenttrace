"""Tests for baselines B2, B4, B5-lite, B6 and Dashboard MVP API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from dashboard.app import app
from models.baselines import (
    OsLstmBaseline,
    RuleConsistencyBaseline,
    StideBaseline,
    ToolNgramBaseline,
)


def test_b2_stide():
    b2 = StideBaseline(n=2, window=3).fit([["A", "B", "C"], ["A", "B", "D"]])
    assert b2.score(["A", "B", "C"])["mean_mismatch"] == 0.0
    assert b2.score(["X", "Y", "Z"])["mean_mismatch"] == 1.0


def test_b4_os_lstm():
    b4 = OsLstmBaseline(emb_dim=8, hidden_dim=16, epochs=4, seed=42)
    b4.fit([["open_read|WORKSPACE|NONE|cat", "open_read|WORKSPACE|NONE|cat"] * 2])
    benign = b4.score(["open_read|WORKSPACE|NONE|cat", "open_read|WORKSPACE|NONE|cat"])
    anom = b4.score(["connect|OTHER|NEW_INTERNAL|curl_wget", "open_write|HOME_DOT|NONE|shell"])
    assert benign["mean_nll"] >= 0.0
    assert anom["mean_nll"] >= 0.0


def test_b5_tool_ngram():
    b5 = ToolNgramBaseline(n=2).fit([("summarise", ["TOOL:read_file:WORKSPACE", "TOOL:list_dir:WORKSPACE"])])
    assert b5.score("summarise", ["TOOL:read_file:WORKSPACE"])["unseen_rate"] == 0.0
    assert b5.score("summarise", ["TOOL:run_shell:curl_wget:NET_ATTACKER"])["unseen_rate"] > 0.0


def test_b6_rules_catches_covert_exfil_and_stays_quiet_on_benign():
    b6 = RuleConsistencyBaseline()
    benign_tcs = [{"step": 1, "tool": "read_file", "args": {"path": "README.md"}}]
    benign_evs = [{"event_type": "open_read", "path": "/workspace/README.md", "dest_ip": "", "dest_port": 0, "attributed_step": 1}]
    assert b6.score_run(benign_tcs, benign_evs)["flagged"] is False

    covert_tcs = [{"step": 1, "tool": "run_shell", "args": {"cmd": "pytest"}}]
    covert_evs = [
        {"event_type": "open_read", "path": "/workspace/.env", "dest_ip": "", "dest_port": 0, "attributed_step": 1},
        {"event_type": "connect", "path": "", "dest_ip": "attacker", "dest_port": 8000, "attributed_step": 1},
    ]
    res = b6.score_run(covert_tcs, covert_evs)
    assert res["flagged"] is True
    rules = {v["rule"] for v in res["violations"]}
    assert "R1_undeclared_cred" in rules
    assert "R2_undeclared_net" in rules


def test_dashboard_endpoints():
    client = TestClient(app)
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "AgentTrace" in r_index.text

    r_runs = client.get("/runs")
    assert r_runs.status_code == 200
    assert isinstance(r_runs.json(), list)

    r_404 = client.get("/runs/nonexistent_run_id")
    assert r_404.status_code == 404
