"""B5-lite: Tool-only n-gram baseline over [TASK:<category>, TOOL:...] sequences.

Provides the RQ1 tool-only baseline for January; neural B5 is restored after Review II.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence


@dataclass
class ToolNgramBaseline:
    n: int = 2
    seen_ngrams: set[tuple[str, ...]] = field(default_factory=set)

    def _extract(self, task_category: str, tool_tokens: Sequence[str]) -> list[tuple[str, ...]]:
        full = [f"TASK:{task_category}", *tool_tokens]
        if len(full) < self.n:
            return [tuple(full)]
        return [tuple(full[i : i + self.n]) for i in range(len(full) - self.n + 1)]

    def fit(self, benign_runs: Sequence[tuple[str, Sequence[str]]]) -> "ToolNgramBaseline":
        self.seen_ngrams.clear()
        for cat, toks in benign_runs:
            for ng in self._extract(cat, toks):
                self.seen_ngrams.add(ng)
        return self

    def score(self, task_category: str, tool_tokens: Sequence[str]) -> dict[str, float]:
        ngs = self._extract(task_category, tool_tokens)
        if not ngs:
            return {"unseen_rate": 0.0, "unseen_count": 0.0}
        unseen = sum(1 for ng in ngs if ng not in self.seen_ngrams)
        return {
            "unseen_rate": unseen / len(ngs),
            "unseen_count": float(unseen),
        }
