"""B4: OS-only causal LSTM next-token detector (PyTorch, CPU-friendly, fixed seed).

Trained on benign OS event token sequences only. Score = mean and max NLL surprisal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import torch
import torch.nn as nn

from capture.normaliser import TokenVocab


class _CausalLstmNet(nn.Module):
    def __init__(self, vocab_size: int, emb_dim: int = 32, hidden_dim: int = 64) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=0)
        self.lstm = nn.LSTM(emb_dim, hidden_dim, batch_first=True)
        self.head = nn.Linear(hidden_dim, vocab_size)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h, _ = self.lstm(self.emb(x))
        return self.head(h)


@dataclass
class OsLstmBaseline:
    emb_dim: int = 32
    hidden_dim: int = 64
    lr: float = 3e-3
    epochs: int = 8
    seed: int = 42
    max_len: int = 256

    def __post_init__(self) -> None:
        self.vocab = TokenVocab()
        self.net: _CausalLstmNet | None = None

    def _encode_seq(self, seq: Sequence[str], fit: bool = False) -> list[int]:
        tokens = ["BOS", *seq[: self.max_len - 2], "EOS"]
        if fit:
            return [self.vocab.add(t) for t in tokens]
        return [self.vocab.encode(t) for t in tokens]

    def fit(self, benign_sequences: Sequence[Sequence[str]]) -> "OsLstmBaseline":
        torch.manual_seed(self.seed)
        encoded = [self._encode_seq(s, fit=True) for s in benign_sequences if s]
        if not encoded:
            return self
        self.net = _CausalLstmNet(len(self.vocab), self.emb_dim, self.hidden_dim)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        loss_fn = nn.CrossEntropyLoss(ignore_index=0)

        self.net.train()
        for _ in range(self.epochs):
            for seq_ids in encoded:
                if len(seq_ids) < 2:
                    continue
                x = torch.tensor([seq_ids[:-1]], dtype=torch.long)
                y = torch.tensor([seq_ids[1:]], dtype=torch.long)
                opt.zero_grad()
                logits = self.net(x)
                loss = loss_fn(logits.reshape(-1, logits.size(-1)), y.reshape(-1))
                loss.backward()
                opt.step()
        self.net.eval()
        return self

    def score(self, seq: Sequence[str]) -> dict[str, float]:
        if self.net is None or not seq:
            return {"mean_nll": 0.0, "max_nll": 0.0}
        ids = self._encode_seq(seq, fit=False)
        if len(ids) < 2:
            return {"mean_nll": 0.0, "max_nll": 0.0}
        with torch.no_grad():
            x = torch.tensor([ids[:-1]], dtype=torch.long)
            y = torch.tensor([ids[1:]], dtype=torch.long)
            logits = self.net(x).squeeze(0)
            per_tok = nn.functional.cross_entropy(logits, y.squeeze(0), reduction="none")
            vals = per_tok.tolist()
        return {
            "mean_nll": float(sum(vals) / len(vals)),
            "max_nll": float(max(vals)),
        }
