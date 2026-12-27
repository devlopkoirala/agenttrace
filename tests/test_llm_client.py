"""Unit tests for agent.llm_client."""

from __future__ import annotations

import json
from io import BytesIO
from unittest.mock import patch

from agent.llm_client import LLMClient, chat


class _FakeResponse(BytesIO):
    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def test_chat_parses_response_and_tps() -> None:
    fake_body = json.dumps(
        {
            "model": "qwen2.5:7b-instruct",
            "choices": [{"message": {"role": "assistant", "content": "OK"}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 4},
        }
    ).encode("utf-8")

    with patch("urllib.request.urlopen", return_value=_FakeResponse(fake_body)) as mock_open:
        result = chat(
            messages=[{"role": "user", "content": "Say OK"}],
            model="qwen2.5:7b-instruct",
            temperature=0.0,
            seed=7,
            base_url="http://localhost:11434/v1",
        )

    assert result.content == "OK"
    assert result.model == "qwen2.5:7b-instruct"
    assert result.prompt_tokens == 12
    assert result.completion_tokens == 4
    assert result.tokens_per_sec > 0.0
    req = mock_open.call_args.args[0]
    sent = json.loads(req.data.decode("utf-8"))
    assert sent["seed"] == 7
    assert sent["temperature"] == 0.0


def test_list_models() -> None:
    fake_body = json.dumps({"data": [{"id": "qwen2.5:7b-instruct"}, {"id": "llama3.2:latest"}]}).encode("utf-8")
    with patch("urllib.request.urlopen", return_value=_FakeResponse(fake_body)):
        models = LLMClient("http://localhost:11434/v1").list_models()
    assert models == ["qwen2.5:7b-instruct", "llama3.2:latest"]
