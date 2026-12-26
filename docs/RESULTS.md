# Results Log

> Every measured number must include the exact command and git commit that produced it. Never invent results; record `not run` when a check cannot execute.

| Date | Task / Check | Metric / Result | Value | Command | Git Commit | Environment |
|---|---|---|---|---|---|---|
| 2026-12-26 | Host check | Linux kernel / eBPF / BTF | not run (Windows authoring host) | N/A | pre-init | Windows NT 10.0.26300.0 |
| 2026-12-26 | Host check | Ollama `/api/tags` | UNREACHABLE | `Invoke-WebRequest http://localhost:11434/api/tags` | pre-init | Windows NT 10.0.26300.0 |
