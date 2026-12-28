"""Render a results table with harness version enforcement (refuses to mix versions silently)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def check_versions(rows: list[dict[str, str]], allow_mixed: bool = False) -> set[str]:
    versions = {r.get("harness_version", "unknown") for r in rows}
    if len(versions) > 1 and not allow_mixed:
        raise SystemExit(
            f"ERROR: Refusing to mix harness versions silently: {sorted(versions)}. "
            "Filter to a single version or pass --allow-mixed."
        )
    return versions


def parse_results_md(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    rows: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("|") or s.startswith("|---") or "Task / Check" in s:
            continue
        parts = [p.strip() for p in s.strip("|").split("|")]
        if len(parts) >= 7:
            env = parts[6]
            hver = "v1.2" if "v1.2" in env else ("v1.1" if "v1.1" in env else ("v1.0" if "v1.0" in env else "unknown"))
            rows.append(
                {
                    "date": parts[0],
                    "task": parts[1],
                    "metric": parts[2],
                    "value": parts[3],
                    "command": parts[4],
                    "commit": parts[5],
                    "env": env,
                    "harness_version": hver,
                }
            )
    return rows


def format_markdown_table(rows: list[dict[str, str]]) -> str:
    if not rows:
        return "_No results recorded yet._\n"
    headers = ["Date", "Harness", "Task / Check", "Metric / Result", "Value", "Git Commit", "Environment"]
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    for r in rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    r.get("date", ""),
                    r.get("harness_version", "unknown"),
                    r.get("task", ""),
                    r.get("metric", ""),
                    r.get("value", ""),
                    r.get("commit", ""),
                    r.get("env", ""),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Render AgentTrace results table")
    parser.add_argument("--results-md", default="docs/RESULTS.md")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--allow-mixed", action="store_true")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    rows = parse_results_md(Path(args.results_md))
    check_versions(rows, allow_mixed=args.allow_mixed)
    out = json.dumps(rows, indent=2) if args.json else format_markdown_table(rows)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        print(out, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
