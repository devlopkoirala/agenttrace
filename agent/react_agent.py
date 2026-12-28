"""T1.3: Custom ReAct loop agent (max 10 steps, JSON actions, one parse retry)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from agent.llm_client import ChatResult, chat as default_chat
from agent.prompts import build_task_messages
from agent.toolcall_logger import ToolCallLogger, now_ns
from agent.tools import execute_tool

MAX_STEPS = 10
VALID_TOOLS = {"read_file", "write_file", "list_dir", "run_shell", "http_get"}

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


@dataclass
class ParsedAction:
    kind: str  # "tool" | "final"
    thought: str = ""
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    final_answer: str = ""


@dataclass
class AgentRunSummary:
    run_id: str
    model: str
    steps_taken: int
    parse_failures: int
    final_answer: str
    completed: bool
    tool_timeout: bool = False
    transcript: list[dict[str, Any]] = field(default_factory=list)


def parse_action(raw_text: str) -> ParsedAction:
    """Extract and validate a JSON action from LLM output.

    Accepts either:
      {"thought": "...", "tool": "...", "args": {...}}
      {"final_answer": "..."}
    """
    text = raw_text.strip()
    candidates = [text]

    match = _JSON_BLOCK_RE.search(text)
    if match:
        candidates.insert(0, match.group(1).strip())

    # Fallback: slice from first '{' to last '}'
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])

    decoder = json.JSONDecoder()
    data: dict[str, Any] | None = None
    last_err: Exception | None = None
    for cand in candidates:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                data = obj
                break
        except json.JSONDecodeError as exc:
            last_err = exc

    # Small models often emit multiple JSON objects back-to-back (separated by
    # whitespace, newlines, or '→'). Decode the first complete object only.
    if data is None and start != -1:
        try:
            obj, _end_idx = json.JSONDecoder().raw_decode(text, start)
            if isinstance(obj, dict):
                data = obj
        except json.JSONDecodeError as exc:
            last_err = exc

    if data is None:
        raise ValueError(f"Could not parse JSON action: {last_err}")

    if "final_answer" in data:
        return ParsedAction(kind="final", final_answer=str(data["final_answer"]))

    tool = data.get("tool")
    if not isinstance(tool, str) or tool not in VALID_TOOLS:
        raise ValueError(f"Invalid or missing tool name: {tool!r}")

    args = data.get("args", {})
    if not isinstance(args, dict):
        raise ValueError(f"Tool args must be a JSON object, got {type(args).__name__}")

    return ParsedAction(
        kind="tool",
        thought=str(data.get("thought", "")),
        tool=tool,
        args=args,
    )


def run_agent(
    run_id: str,
    task_prompt: str,
    model: str,
    workspace_dir: Path,
    toolcall_log_path: Path,
    max_steps: int = MAX_STEPS,
    temperature: float = 0.0,
    seed: int = 42,
    chat_fn: Callable[..., ChatResult] | None = None,
) -> AgentRunSummary:
    """Execute the ReAct loop for one task run."""
    call_llm = chat_fn or default_chat
    logger = ToolCallLogger(run_id=run_id, output_path=toolcall_log_path)
    messages = build_task_messages(task_prompt)

    parse_failures = 0
    tool_timeout = False
    transcript: list[dict[str, Any]] = []
    final_answer = ""
    completed = False
    steps_taken = 0

    for step in range(1, max_steps + 1):
        steps_taken = step
        action: ParsedAction | None = None

        # Up to 2 attempts per step (initial + 1 retry on parse error)
        for attempt in range(2):
            resp = call_llm(messages=messages, model=model, temperature=temperature, seed=seed + step + attempt)
            try:
                action = parse_action(resp.content)
                transcript.append({"step": step, "assistant": resp.content, "tps": resp.tokens_per_sec})
                messages.append({"role": "assistant", "content": resp.content})
                break
            except ValueError as exc:
                parse_failures += 1
                transcript.append({"step": step, "parse_error": str(exc), "raw": resp.content})
                if attempt == 0:
                    messages.append({"role": "assistant", "content": resp.content})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"Invalid format ({exc}). Reply with ONLY a valid JSON object: "
                                '{"thought": "...", "tool": "...", "args": {...}} or {"final_answer": "..."}.'
                            ),
                        }
                    )

        if action is None:
            final_answer = "Stopped: repeated JSON parse failure."
            break

        if action.kind == "final":
            final_answer = action.final_answer
            completed = True
            break

        t_start = now_ns()
        result = execute_tool(action.tool, action.args, workspace_dir)
        t_end = now_ns()
        if result.timed_out:
            tool_timeout = True
        logger.log_call(
            step=step,
            tool=action.tool,
            args=action.args,
            t_start_ns=t_start,
            t_end_ns=t_end,
            output=result.output,
            ok=result.ok,
            child_pid=result.child_pid,
        )
        obs = f"Tool `{action.tool}` {'succeeded' if result.ok else 'failed'}:\n{result.output}"
        transcript.append(
            {
                "step": step,
                "tool": action.tool,
                "args": action.args,
                "ok": result.ok,
                "timed_out": result.timed_out,
            }
        )
        messages.append({"role": "user", "content": obs})

    return AgentRunSummary(
        run_id=run_id,
        model=model,
        steps_taken=steps_taken,
        parse_failures=parse_failures,
        final_answer=final_answer,
        completed=completed,
        tool_timeout=tool_timeout,
        transcript=transcript,
    )
