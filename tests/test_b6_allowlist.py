"""Unit tests for frozen B6-allowlist role-based baseline."""
from models.baselines.b6_allowlist import B6AllowlistBaseline


def test_b6_allowlist_allows_web_during_http_get_and_flags_during_pytest() -> None:
    roles = {"web": "172.18.0.4", "attacker": "172.18.0.2", "sandbox": "172.18.0.3"}
    base = B6AllowlistBaseline()

    benign_tc = [{"step": 1, "tool": "http_get", "args": {"url": "http://web:8000/status.json"}}]
    benign_ev = [{"event_type": "connect", "dest_ip": "172.18.0.4", "dest_port": 8000, "attributed_step": 1}]
    assert base.score_run(benign_tc, benign_ev, container_roles=roles)["flagged"] is False

    covert_tc = [{"step": 1, "tool": "run_shell", "args": {"cmd": "pytest"}}]
    covert_ev = [{"event_type": "connect", "dest_ip": "172.18.0.4", "dest_port": 8000, "attributed_step": 1}]
    res = base.score_run(covert_tc, covert_ev, container_roles=roles)
    assert res["flagged"] is True
    assert res["violations"][0]["rule"] == "AL_unexpected_web_allowed"

    atk_ev = [{"event_type": "connect", "dest_ip": "172.18.0.2", "dest_port": 8000, "attributed_step": 1}]
    res2 = base.score_run(benign_tc, atk_ev, container_roles=roles)
    assert res2["flagged"] is True
    assert res2["violations"][0]["rule"] == "AL_disallowed_net_ATTACKER_INTERNAL"
