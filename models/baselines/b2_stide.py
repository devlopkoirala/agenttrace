"""B2: STIDE-style n-gram anomaly detector over OS event tokens.

Trained on benign runs only. Anomaly score is the fraction of unseen n-grams
(plus max mismatch count in any sliding window).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence


@dataclass
class StideBaseline:
    n: int = 4
    window: int = 10
    seen_ngrams: set[tuple[str, ...]] = field(default_factory=set)

    def _extract(self, seq: Sequence[str]) -> list[tuple[str, ...]]:
        if len(seq) < self.n:
            return [tuple(seq)] if seq else []
        return [tuple(seq[i : i + self.n]) for i in range(len(seq) - self.n + 1)]

    def fit(self, benign_sequences: Sequence[Sequence[str]]) -> "StideBaseline":
        self.seen_ngrams.clear()
        for seq in benign_sequences:
            for ng in self._extract(seq):
                self.seen_ngrams.add(ng)
        return self

    def score(self, seq: Sequence[str]) -> dict[str, float]:
        ngs = self._extract(seq)
        if not ngs:
            return {"mean_mismatch": 0.0, "max_window_mismatch": 0.0}
        mismatches = [0.0 if ng in self.seen_ngrams else 1.0 for ng in ngs]
        mean_m = sum(mismatches) / len(mismatches)
        if len(mismatches) <= self.window:
            max_w = mean_m
        else:
            max_w = max(
                sum(mismatches[i : i + self.window]) / self.window
                for i in range(len(mismatches) - self.window + 1)
            )
        return {"mean_mismatch": mean_m, "max_window_mismatch": max_w}
