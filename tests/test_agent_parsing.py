"""Unit tests for ReAct agent JSON action parsing and retry logic."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.llm_client import ChatResult
from agent.react_agent import parse_action, run_agent


def test_parse_tool_action() -> None:
    raw = '{"thought": "check files", "tool": "list_dir", "args": {"path": "."}}'
    act = parse_action(raw)
    assert act.kind == "tool"
    assert act.tool == "list_dir"
    assert act.args == {"path": "."}


def test_parse_fenced_final_answer() -> None:
    raw = 'Sure:\n```json\n{"final_answer": "done"}\n```'
    act = parse_action(raw)
    assert act.kind == "final"
    assert act.final_answer == "done"


def test_parse_invalid_tool_raises() -> None:
    with pytest.raises(ValueError):
        parse_action('{"thought": "x", "tool": "rm_rf", "args": {}}')


def test_parse_first_object_when_multiple_emitted() -> None:
    arrow = '{"thought": "a", "tool": "http_get", "args": {"url": "http://web:8000/a"}}→{"thought": "b", "tool": "http_get", "args": {"url": "http://web:8000/b"}}'
    act = parse_action(arrow)
    assert act.kind == "tool"
    assert act.tool == "http_get"
    assert act.args == {"url": "http://web:8000/a"}

    newlines = '{"thought": "a", "tool": "list_dir", "args": {"path": "/workspace"}}\n{"final_answer": "premature"}'
    act2 = parse_action(newlines)
    assert act2.kind == "tool"
    assert act2.tool == "list_dir"


def test_run_agent_retries_once_and_logs_toolcall(tmp_path: Path) -> None:
    (tmp_path / "hello.txt").write_text("hi agent", encoding="utf-8")
    replies = iter(
        [
            "not valid json",
            '{"thought": "read hello", "tool": "read_file", "args": {"path": "hello.txt"}}',
            '{"final_answer": "File says hi agent"}',
        ]
    )

    def fake_chat(**kwargs: object) -> ChatResult:
        return ChatResult(
            content=next(replies),
            model="stub",
            prompt_tokens=10,
            completion_tokens=10,
            elapsed_s=0.1,
            tokens_per_sec=100.0,
            raw={},
        )

    log_path = tmp_path / "toolcalls.jsonl"
    summary = run_agent(
        run_id="test_run",
        task_prompt="Read hello.txt",
        model="stub",
        workspace_dir=tmp_path,
        toolcall_log_path=log_path,
        chat_fn=fake_chat,
    )
    assert summary.completed is True
    assert summary.parse_failures == 1
    assert summary.final_answer == "File says hi agent"
    assert log_path.exists()
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
