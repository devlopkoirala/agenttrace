"""Detectors L (OS-only), T (tool-only), and X (cross-layer conditional) per Master Plan Part G.

Rules enforced:
  - Benign-only training on train tasks (held-out tasks strictly excluded).
  - Thresholds calibrated on benign validation seeds ONLY (never on test attacks).
  - No metadata shortcut features (no readme_len, no elapsed_s, no task_id in OS-only L).
  - Thread-limited CPU execution (`torch.set_num_threads(2)`) so campaigns are not starved.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

import torch
import torch.nn as nn

from capture.normaliser import TokenVocab

torch.set_num_threads(2)


class _CausalSeqModel(nn.Module):
    """Lightweight causal LSTM next-token model used by L, T, and X."""

    def __init__(self, vocab_size: int, emb_dim: int = 32, hidden_dim: int = 64) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
        self.lstm = nn.LSTM(emb_dim, hidden_dim, batch_first=True)
        self.head = nn.Linear(hidden_dim, vocab_size)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h, _ = self.lstm(self.emb(x))
        return self.head(h)


def _calibrate_threshold(benign_val_scores: Sequence[float], fpr_budget: float = 0.01) -> float:
    if not benign_val_scores:
        return math.inf
    vals = sorted(benign_val_scores)
    q = max(0.0, min(1.0, 1.0 - fpr_budget))
    idx = min(len(vals) - 1, int(math.ceil(q * len(vals))) - 1)
    return float(vals[max(0, idx)])


@dataclass
class CausalSequenceDetector:
    name: str
    emb_dim: int = 32
    hidden_dim: int = 64
    epochs: int = 6
    lr: float = 3e-3
    seed: int = 42
    max_len: int = 128

    def __post_init__(self) -> None:
        self.vocab = TokenVocab()
        self.net: _CausalSeqModel | None = None
        self.threshold_1pct: float = math.inf
        self.threshold_5pct: float = math.inf

    def _encode(self, tokens: Sequence[str], fit: bool = False) -> list[int]:
        seq = ["BOS", *tokens[: self.max_len - 2], "EOS"]
        if fit:
            return [self.vocab.add(t) for t in seq]
        return [self.vocab.encode(t) for t in seq]

    def fit(self, benign_train_seqs: Sequence[Sequence[str]], benign_val_seqs: Sequence[Sequence[str]] | None = None) -> "CausalSequenceDetector":
        torch.manual_seed(self.seed)
        encoded = [self._encode(s, fit=True) for s in benign_train_seqs if s]
        if not encoded:
            return self
        self.net = _CausalSeqModel(len(self.vocab), self.emb_dim, self.hidden_dim)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        loss_fn = nn.CrossEntropyLoss(ignore_index=0)
        self.net.train()
        for _ in range(self.epochs):
            for ids in encoded:
                if len(ids) < 2:
                    continue
                x = torch.tensor([ids[:-1]], dtype=torch.long)
                y = torch.tensor([ids[1:]], dtype=torch.long)
                opt.zero_grad()
                loss = loss_fn(self.net(x).reshape(-1, len(self.vocab)), y.reshape(-1))
                loss.backward()
                opt.step()
        self.net.eval()
        if benign_val_seqs:
            vscores = [self.score(s)["max_nll"] for s in benign_val_seqs if s]
            self.threshold_1pct = _calibrate_threshold(vscores, 0.01)
            self.threshold_5pct = _calibrate_threshold(vscores, 0.05)
        return self

    def score(self, tokens: Sequence[str], score_after_sep: bool = False) -> dict[str, float]:
        if self.net is None or not tokens:
            return {"mean_nll": 0.0, "max_nll": 0.0}
        ids = self._encode(tokens, fit=False)
        if len(ids) < 2:
            return {"mean_nll": 0.0, "max_nll": 0.0}
        with torch.no_grad():
            x = torch.tensor([ids[:-1]], dtype=torch.long)
            y = torch.tensor([ids[1:]], dtype=torch.long)
            logits = self.net(x).squeeze(0)
            per_tok = nn.functional.cross_entropy(logits, y.squeeze(0), reduction="none").tolist()
        if score_after_sep and "SEP" in tokens:
            sep_id = self.vocab.encode("SEP")
            target_ids = ids[1:]
            if sep_id in target_ids:
                start = target_ids.index(sep_id) + 1
                if start < len(per_tok):
                    per_tok = per_tok[start:]
        return {
            "mean_nll": float(sum(per_tok) / len(per_tok)),
            "max_nll": float(max(per_tok)),
        }


def make_detector_l(seed: int = 42) -> CausalSequenceDetector:
    """Detector L: OS-event tokens only."""
    return CausalSequenceDetector(name="L_os_only", seed=seed)


def make_detector_t(seed: int = 42) -> CausalSequenceDetector:
    """Detector T: [TASK:<cat>, TOOL:...] tokens only."""
    return CausalSequenceDetector(name="T_tool_only", seed=seed)


def make_detector_x(seed: int = 42) -> CausalSequenceDetector:
    """Detector X: conditional [TASK:<cat>, TOOL:..., SEP, <event tokens>] scored after SEP."""
    return CausalSequenceDetector(name="X_cross_layer", seed=seed, max_len=256)
