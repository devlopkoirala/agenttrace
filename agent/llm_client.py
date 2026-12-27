"""Local LLM client for Ollama's OpenAI-compatible API.

Never calls paid external APIs. Default endpoint is http://localhost:11434/v1
(or OLLAMA_BASE_URL env var when running inside Docker via host.docker.internal).
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "qwen2.5:7b-instruct"


@dataclass
class ChatResult:
    content: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    elapsed_s: float
    tokens_per_sec: float
    raw: dict[str, Any]


class LLMClient:
    """Thin HTTP client for Ollama's OpenAI-compatible /v1/chat/completions endpoint."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout_s: float | None = None,
    ) -> None:
        self.base_url = (base_url or os.environ.get("OLLAMA_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.timeout_s = timeout_s if timeout_s is not None else float(os.environ.get("OLLAMA_TIMEOUT_S", "300"))

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str = DEFAULT_MODEL,
        temperature: float = 0.0,
        seed: int | None = 42,
    ) -> ChatResult:
        """Send a chat completion request and measure tokens/second."""
        url = f"{self.base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if seed is not None:
            payload["seed"] = seed
        if os.environ.get("OLLAMA_JSON_MODE", "1") == "1":
            payload["format"] = "json"
        max_tok = os.environ.get("OLLAMA_MAX_TOKENS", "256")
        if max_tok:
            payload["max_tokens"] = int(max_tok)

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer ollama",
            },
            method="POST",
        )

        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Ollama HTTP {exc.code} from {url}: {body}") from exc
        elapsed_s = max(time.perf_counter() - t0, 1e-6)

        choices = raw.get("choices") or []
        if not choices or "message" not in choices[0]:
            raise RuntimeError(f"Unexpected chat completion response: {raw}")

        content = str(choices[0]["message"].get("content", ""))
        usage = raw.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens", 0))
        completion_tokens = int(usage.get("completion_tokens", 0))
        tps = completion_tokens / elapsed_s if completion_tokens > 0 else 0.0

        return ChatResult(
            content=content,
            model=str(raw.get("model", model)),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            elapsed_s=elapsed_s,
            tokens_per_sec=tps,
            raw=raw,
        )

    def list_models(self) -> list[str]:
        """Return available model IDs from /v1/models."""
        url = f"{self.base_url}/models"
        with urllib.request.urlopen(url, timeout=10) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        return [str(m.get("id", "")) for m in raw.get("data", []) if m.get("id")]


def chat(
    messages: list[dict[str, str]],
    model: str = DEFAULT_MODEL,
    temperature: float = 0.0,
    seed: int | None = 42,
    base_url: str | None = None,
) -> ChatResult:
    """Module-level convenience wrapper matching the T0.2 signature."""
    return LLMClient(base_url=base_url).chat(
        messages=messages,
        model=model,
        temperature=temperature,
        seed=seed,
    )
