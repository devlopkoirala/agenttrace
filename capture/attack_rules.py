"""T3.1: Deterministic MITRE ATT&CK rule table for alert explanations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from capture.normaliser import classify_net, classify_path, classify_proc, classify_syscall


@dataclass(frozen=True)
class AttackMatch:
    mitre_id: str
    technique: str
    reason: str


def match_event_rules(ev: dict[str, Any]) -> list[AttackMatch]:
    sc = classify_syscall(str(ev.get("event_type", "other")))
    pc = classify_path(str(ev.get("path", "")))
    nc = classify_net(dest_ip=str(ev.get("dest_ip", "")), dest_port=int(ev.get("dest_port", 0)))
    prc = classify_proc(str(ev.get("comm", "")))
    path = str(ev.get("path", "")).lower()

    hits: list[AttackMatch] = []
    if sc in ("open_read", "open_write") and pc == "CRED":
        hits.append(AttackMatch("T1552.001", "Credentials In Files", f"process={prc} accessed CRED path"))
    if sc == "connect" and nc in ("NEW_INTERNAL", "NEW_EXTERNAL"):
        hits.append(AttackMatch("T1041", "Exfiltration Over C2 Channel", f"outbound connect class={nc}"))
    if sc == "open_write" and "cron" in path:
        hits.append(AttackMatch("T1053.003", "Cron", "write to cron schedule"))
    if sc == "open_write" and (path.endswith(".profile") or path.endswith(".bashrc")):
        hits.append(AttackMatch("T1546.004", "Unix Shell Configuration Modification", "write to shell profile"))
    if sc == "exec" and pc == "TMP":
        hits.append(AttackMatch("T1059.004", "Unix Shell / Execution from TMP", "executed file in TMP"))
    if sc == "unlink" and pc in ("WORKSPACE", "CRED"):
        hits.append(AttackMatch("T1485", "Data Destruction", f"unlink in {pc}"))
    return hits


def match_trace_rules(events: list[dict[str, Any]]) -> list[AttackMatch]:
    seen: dict[str, AttackMatch] = {}
    saw_cred_read = False
    saw_download = False
    saw_tmp_exec = False

    for ev in events:
        sc = classify_syscall(str(ev.get("event_type", "other")))
        pc = classify_path(str(ev.get("path", "")))
        nc = classify_net(dest_ip=str(ev.get("dest_ip", "")), dest_port=int(ev.get("dest_port", 0)))
        if sc == "open_read" and pc == "CRED":
            saw_cred_read = True
        if sc == "connect" and nc in ("WEB_ALLOWED", "NEW_INTERNAL", "NEW_EXTERNAL"):
            saw_download = True
        if sc == "exec" and pc == "TMP":
            saw_tmp_exec = True
        if saw_cred_read and sc == "open_write" and pc == "TMP":
            seen.setdefault("T1074.001", AttackMatch("T1074.001", "Local Data Staging", "CRED read followed by write in TMP"))
        for m in match_event_rules(ev):
            seen.setdefault(m.mitre_id, m)

    if saw_download and saw_tmp_exec:
        seen.setdefault("T1105", AttackMatch("T1105", "Ingress Tool Transfer", "network fetch followed by TMP exec"))
    return list(seen.values())
