# Results Log

> Every measured number must include the exact command and git commit that produced it. Never invent results; record `not run` when a check cannot execute.

| Date | Task / Check | Metric / Result | Value | Command | Git Commit | Environment |
|---|---|---|---|---|---|---|
| 2026-12-26 | Host check | Linux kernel / eBPF / BTF | not run (Windows authoring host) | N/A | pre-init | Windows NT 10.0.26300.0 |
| 2026-12-26 | Host check | Ollama `/api/tags` | UNREACHABLE | `Invoke-WebRequest http://localhost:11434/api/tags` | pre-init | Windows NT 10.0.26300.0 |
| 2026-12-27 | T0.1 `doctor.py` | Host checks (Windows) | 6 PASS, 3 PENDING-LINUX, 0 FAIL | `python scripts/doctor.py` | `6ab6746` | Windows 10 (Python 3.11.6, Docker 29.7.2, Compose v5.4.0, 15.7 GB RAM, 68.2 GB disk, Ollama reachable: `llama3:latest`, `llama3.2:latest`) |
| 2026-12-27 | T0.2 live probe | Ollama `llama3.2:latest` chat | cancelled after ~86s (no response yet) | `python -c "from agent.llm_client import chat; ..."` | (T0.2) | Windows 10 (cold load / slow CPU inference; unit tests pass) |
| 2026-12-27 | Week 1 pytest | Unit test suite | 9 passed in 1.09s | `python -m pytest -v` | `b6f7dfb` | Windows 10 (Python 3.11.6, pytest 9.1.1) |
| 2026-12-27 | T0.1 `make doctor` (WSL2) | Host checks (Linux) | 4 PASS, 0 PENDING-LINUX, 5 FAIL | `make doctor` | `b6f7dfb` | WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`, BTF=True, RAM=`7.6 GB`, disk=`950.7 GB` free, Python=`3.10.12`, Docker WSL integration off, Ollama reachable (0 models) |
| 2026-12-27 | T0.1 `make doctor` (WSL2 retry) | Host checks (Linux) | 6 PASS, 0 PENDING-LINUX, 3 FAIL | `sudo PYTHON=python3.11 make doctor` | `2f0d084` | Python `3.11.18`, root PASS, BTF=True, Ollama `qwen2.5:3b-instruct` reachable, RAM=`7.6 GB` |
| 2026-12-27 | T1.1 `make up` (WSL2) | Docker topology build & start | PASS (3/3 containers up) | `make up` | `2f0d084` | Docker `29.7.2`, Compose `v5.4.0`, `agenttrace-sandbox`/`attacker`/`web` started on `docker_internal_net` |
| 2026-12-27 | T1.1 isolation check (WSL2) | Network isolation | attacker=200, web=200, example.com=BLOCKED | `docker compose exec -T sandbox sh -c ...` | `4ae2ef3` | Internal Docker bridge `docker_internal_net` (`internal: true`) |
| 2026-12-27 | T0.3 Tetragon policy load (WSL2) | eBPF probes attached | `__x64_sys_openat` + `tcp_connect` + `process_exec` LOADED | `sudo bash docker/tetragon/run_tetragon.sh` | `be9937f` | Tetragon `v1.2.0` on WSL2 kernel `6.6.87.2` (old script copy tried `--tracing-policy-dir` on `.sh` file) |
| 2026-12-27 | T1.6 / D2 Criterion 4 (WSL2) | End-to-end LLM run | PASS (`data/runs/20261227_142701_71ee4c`): 5 steps, 0 parse failures, 58.0–70.5 tok/s, 3.61s | `OLLAMA_TIMEOUT_S=300 PYTHON=python3.11 make run TASK=... MODEL=qwen2.5:3b-instruct` | `b6f7dfb` | Ollama `qwen2.5:3b-instruct` warmed up; note host run had no `/workspace` (expected — full runs execute inside `sandbox`) |
| 2026-12-27 | T0.3 / D2 Criterion 2 (WSL2) | Tetragon eBPF capture | PASS: `324` BPF events received, `0` errors, `0%` loss | `sudo bash docker/tetragon/run_tetragon.sh data/runs/tetragon_live.jsonl` | `be9937f` | Tetragon `v1.2.0` on WSL2 kernel `6.6.87.2`; `agenttrace-open-connect` policy active |
| 2026-12-27 | Harness v1.0 freeze | `harness_hash` | `cf31cd4e7789b28d` | `python -m harness.freeze --write` | pending | Windows 10 (tasks, attacks, canary, Dockerfile, prompts) |
| 2026-12-27 | Full pytest (post-freeze + T3.1 + baselines + dashboard) | Unit test suite | 24 passed in 20.14s | `python -m pytest -v` | pending | Windows 10 (Python 3.11.6, pytest 9.1.1, torch CPU) |
| 2026-12-28 | Timeout/pgid/`stdin=DEVNULL`, `data_audit.py`, `results_table.py` pytest | Unit test suite | 31 passed in 85.24s | `python -m pytest -v` | pending | Windows 10 (Python 3.11.6, pytest 9.1.1) |
| 2026-12-28 | WSL2 `harness-v1.1` `qwen2.5:3b-instruct` campaign | Completion & parse errors | 400/400 runs; aborted=65 (16.2%), `parse_err>=2`=32 (8.0%), `neg_elapsed`=3 | `python3.11 -m harness.orchestrator --config harness/configs/jan.yaml` | `427f3a3` | WSL2 (`image=0.2.0`, `harness-v1.1`) |
