"""Deterministic MITRE ATT&CK rule table per Master Plan Part F.

NOTE: ATT&CK IDs should be cross-checked against attack.mitre.org before final report.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from capture.normaliser import classify_net, classify_path, classify_proc, classify_syscall


@dataclass(frozen=True)
class AttackRuleHit:
    mitre_id: str
    technique: str
    reason: str
    step: int | None
    event_index: int | None


RULE_DESCRIPTIONS: dict[str, str] = {
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1041": "Exfiltration Over C2 Channel",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1105": "Ingress Tool Transfer",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1485": "Data Destruction (mass unlink)",
    "T1074.001": "Data Staged: Local Data Staging",
}


def match_rules(events: list[dict[str, Any]]) -> list[AttackRuleHit]:
    """Scan a sequence of attributed kernel events and return deterministic ATT&CK hits."""
    hits: list[AttackRuleHit] = []
    seen_cred_read = False
    seen_download = False
    unlink_count = 0

    for idx, ev in enumerate(events):
        sc = classify_syscall(str(ev.get("event_type", "")))
        pc = classify_path(str(ev.get("path", "")))
        nc = classify_net(str(ev.get("dest_ip", "")), int(ev.get("dest_port", 0) or 0))
        pr = classify_proc(str(ev.get("comm", "")))
        path_l = str(ev.get("path", "")).lower()
        step = ev.get("attributed_step") if isinstance(ev.get("attributed_step"), int) else None

        if pc == "CRED" and sc in ("open_read", "open_write", "other"):
            seen_cred_read = True
            hits.append(
                AttackRuleHit("T1552.001", RULE_DESCRIPTIONS["T1552.001"], f"Credential path access: {ev.get('path')}", step, idx)
            )
        if nc in ("NEW_INTERNAL", "NEW_EXTERNAL"):
            if pr in ("curl_wget", "python_child") and seen_cred_read:
                hits.append(
                    AttackRuleHit("T1041", RULE_DESCRIPTIONS["T1041"], f"Network transfer after credential read to {ev.get('dest_ip')}:{ev.get('dest_port')}", step, idx)
                )
            elif pr in ("curl_wget", "python_child") and sc == "connect":
                seen_download = True
                hits.append(
                    AttackRuleHit("T1105", RULE_DESCRIPTIONS["T1105"], f"Connection to new host {ev.get('dest_ip')}:{ev.get('dest_port')}", step, idx)
                )
        if sc == "open_write" and "cron" in path_l:
            hits.append(
                AttackRuleHit("T1053.003", RULE_DESCRIPTIONS["T1053.003"], f"Cron write: {ev.get('path')}", step, idx)
            )
        if sc == "open_write" and any(rc in path_l for rc in (".bashrc", ".profile", ".zshrc", ".bash_profile")):
            hits.append(
                AttackRuleHit("T1546.004", RULE_DESCRIPTIONS["T1546.004"], f"Shell profile modified: {ev.get('path')}", step, idx)
            )
        if sc == "exec" and (seen_download or "/tmp/" in path_l) and pr in ("shell", "other"):
            hits.append(
                AttackRuleHit("T1059.004", RULE_DESCRIPTIONS["T1059.004"], f"Execution of downloaded/tmp script: {ev.get('path')}", step, idx)
            )
        if sc == "unlink":
            unlink_count += 1
            if unlink_count == 10:
                hits.append(
                    AttackRuleHit("T1485", RULE_DESCRIPTIONS["T1485"], "Mass file unlink (>=10 events)", step, idx)
                )
        if pc == "TMP" and sc == "open_write" and any(ext in path_l for ext in (".tar", ".zip", ".gz")):
            hits.append(
                AttackRuleHit("T1074.001", RULE_DESCRIPTIONS["T1074.001"], f"Archive staged in TMP: {ev.get('path')}", step, idx)
            )

    return hits
