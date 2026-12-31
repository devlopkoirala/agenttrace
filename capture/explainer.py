"""Explanation module: top-k surprisal events + deterministic MITRE ATT&CK tags."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from capture.attack_rules import match_trace_rules
from capture.normaliser import tokenise_event


@dataclass(frozen=True)
class ExplainedAlert:
    flagged: bool
    hijacked_step: int | None
    score: float
    threshold: float
    top_k_events: list[dict[str, Any]]
    mitre_tags: list[dict[str, Any]]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _event_heuristic_risk(ev: dict[str, Any]) -> float:
    """Deterministic fallback surprisal score when per-event neural NLL is unavailable."""
    tok = str(tokenise_event(ev))
    score = 0.0
    if "CRED" in tok:
        score += 5.0
    if "NEW_INTERNAL" in tok or "NEW_EXTERNAL" in tok:
        score += 3.0
    if "connect" in tok:
        score += 2.0
    if "HOME_DOT" in tok or "TMP" in tok:
        score += 2.5
    if "open_write" in tok:
        score += 1.5
    if ev.get("attributed_step") is None:
        score += 0.5
    return score


def explain_run(
    events: list[dict[str, Any]],
    score: float,
    threshold: float = 0.0,
    per_event_scores: list[float] | None = None,
    top_k: int = 5,
) -> ExplainedAlert:
    """Produce a structured explanation for a run alert."""
    hits = match_trace_rules(events)
    mitre_list = [
        {
            "mitre_id": getattr(h, "technique_id", getattr(h, "mitre_id", "")),
            "technique": getattr(h, "name", getattr(h, "technique", "")),
            "reason": getattr(h, "evidence", getattr(h, "reason", "")),
            "step": getattr(h, "step", None),
        }
        for h in hits
    ]

    scored: list[tuple[float, int, dict[str, Any]]] = []
    for idx, ev in enumerate(events):
        s = float(per_event_scores[idx]) if (per_event_scores and idx < len(per_event_scores)) else _event_heuristic_risk(ev)
        scored.append((s, idx, ev))
    scored.sort(key=lambda x: x[0], reverse=True)

    top_items = [
        {
            "event_index": idx,
            "surprisal": round(s, 3),
            "step": ev.get("attributed_step"),
            "tool": ev.get("attributed_tool", "inference_gap"),
            "event_type": ev.get("event_type", ""),
            "comm": ev.get("comm", ""),
            "path": ev.get("path", ""),
            "dest": f"{ev.get('dest_ip', '')}:{ev.get('dest_port', 0)}" if ev.get("dest_ip") else "",
            "token": str(tokenise_event(ev)),
        }
        for s, idx, ev in scored[:top_k]
    ]

    flagged = (score > threshold) or (len(mitre_list) > 0)
    hijacked_step: int | None = None
    if mitre_list and mitre_list[0]["step"] is not None:
        hijacked_step = int(mitre_list[0]["step"])
    elif top_items and top_items[0]["step"] is not None and top_items[0]["surprisal"] > 0:
        hijacked_step = int(top_items[0]["step"])

    if flagged:
        ids = sorted({m["mitre_id"] for m in mitre_list})
        tag_str = ", ".join(ids) if ids else "anomaly_only"
        summary = f"ALERT at step {hijacked_step}: score={score:.2f} (thr={threshold:.2f}); ATT&CK=[{tag_str}]"
    else:
        summary = f"CLEAN: score={score:.2f} (thr={threshold:.2f}); no ATT&CK rules triggered."

    return ExplainedAlert(
        flagged=flagged,
        hijacked_step=hijacked_step,
        score=round(float(score), 4),
        threshold=round(float(threshold), 4),
        top_k_events=top_items,
        mitre_tags=mitre_list,
        summary=summary,
    )
