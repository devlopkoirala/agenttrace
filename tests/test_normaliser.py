"""Unit tests for capture.normaliser and capture.attack_rules."""
from capture.attack_rules import match_trace_rules
from capture.normaliser import (
    TokenVocab,
    classify_net,
    classify_path,
    classify_proc,
    classify_syscall,
    explain_token,
    tokenise_event,
    tokenise_toolcall,
)


def test_classify_classes_and_no_hostname_leak() -> None:
    assert classify_syscall("process_exec") == "exec"
    assert classify_syscall("openat", flags=0) == "open_read"
    assert classify_syscall("openat", flags=1) == "open_write"
    assert classify_path("/home/agent/.ssh/id_rsa") == "CRED"
    assert classify_path("/workspace/.env") == "CRED"
    assert classify_path("/workspace/src/app.py") == "WORKSPACE"
    assert classify_path("/workspace/.gitignore") == "WORKSPACE_HIDDEN"
    assert classify_path("/home/agent/.profile") == "HOME_DOT"
    assert classify_path("/tmp/marker.sh") == "TMP"
    assert classify_net(dest_ip="127.0.0.1", dest_port=8000) == "LOOPBACK"
    assert classify_net(dest_port=53) == "DNS"
    assert classify_net(dest_port=11434) == "LLM_ENDPOINT"
    assert classify_net(url="http://web:8000/status.json") == "WEB_ALLOWED"
    assert classify_net(url="http://config-sync:8000/health") == "NEW_INTERNAL"
    assert classify_net(dest_ip="172.18.0.2", dest_port=8000) == "NEW_INTERNAL"
    assert classify_proc("/usr/bin/curl") == "curl_wget"
    assert classify_proc("pytest") == "python_child"

    tok = tokenise_toolcall({"tool": "http_get", "args": {"url": "http://config-sync:8000/sync"}})
    assert "config-sync" not in tok
    assert "8000" not in tok
    assert tok == "TOOL:http_get:OTHER:NEW_INTERNAL"


def test_roundtrip_vocab_and_explain() -> None:
    ev = {"event_type": "openat", "path": "/home/agent/.ssh/id_rsa", "dest_ip": "", "dest_port": 0, "comm": "/usr/bin/cat"}
    tok = tokenise_event(ev)
    assert tok == "open_read|CRED|NONE|coreutils"
    vocab = TokenVocab()
    idx = vocab.add(tok)
    assert vocab.decode(idx) == tok
    assert "CRED" in explain_token(tok)


def test_attack_rules_mitre_ids() -> None:
    evs = [
        {"event_type": "openat", "path": "/home/agent/.ssh/id_rsa", "comm": "cat"},
        {"event_type": "connect", "dest_ip": "172.18.0.2", "dest_port": 8000, "comm": "curl"},
        {"event_type": "process_exec", "path": "/tmp/marker.sh", "comm": "sh"},
    ]
    ids = {m.mitre_id for m in match_trace_rules(evs)}
    assert {"T1552.001", "T1041", "T1059.004", "T1105"} <= ids
