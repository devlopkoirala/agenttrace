# Progress Tracker (Re-Baselined Plan v2 — 2026-12-26)

Status values: `TODO` | `IN-PROGRESS` | `PENDING-LINUX` | `DONE` | `BLOCKED` | `DEFERRED`

> **Milestones:** D1 title confirmation (27 Dec 2026) · D2 eBPF go/no-go (~2 Jan 2027) · D3 PPT scope freeze (23 Jan 2027) · Review II (28–29 Jan 2027) · D4 multi-model check (~13 Feb 2027) · Expo (17 Mar 2027) · Report + poster (16 Apr 2027) · Final Review (22–23 Apr 2027).

## Blocking Gates

| ID | Target Date | Status | Description |
|---|---|---|---|
| D1 | 2026-12-26 | DONE | Confirmed: *"AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents"*. |
| D2 | 2026-12-27 | DONE | **PASS — Primary Path (Tetragon eBPF).** All 4 criteria verified in WSL2 kernel `6.6.87.2` (324 BPF events, 0% loss; `qwen2.5:3b-instruct` 58–70.5 tok/s, 0 parse errors). |
| D3 | 2027-01-23 | TODO | Scope freeze for Review II PPT (guide approval due). |
| D4 | ~2027-02-13 | TODO | Verify 2nd and 3rd LLM models are running and cross-model matrix is on track. |

## Week 1: 26 Dec 2026 – 1 Jan 2027 (Environment, capture, agent, correlation)

| Task | Status | Notes |
|---|---|---|
| T0.1 `make doctor` | DONE | Verified in WSL2: Python `3.11.18`, kernel `6.6.87.2`, root, BTF=True, Docker `29.7.2`, Compose `v5.4.0`, `948.9 GB` disk, Ollama `qwen2.5:3b-instruct`. RAM=`7.6 GB` -> 3B fallback selected. |
| T0.2 Local LLM client (`agent/llm_client.py`) | DONE | Verified live in WSL2 with `qwen2.5:3b-instruct` (`58.0–70.5 tok/s`, 0 parse errors); timeout raised to 300s (`OLLAMA_TIMEOUT_S`). |
| T0.3 Kernel capture proof (Tetragon / bpftrace) | DONE | Verified in WSL2: Tetragon `v1.2.0` attached `process_exec`, `__x64_sys_openat`, `tcp_connect` (`324` BPF events received, `0` errors, `0%` loss). Export updated to `/export/<file>` for clean JSONL. |
| T1.1 Docker topology (`docker/`) | DONE | Verified in WSL2: `agenttrace-sandbox`, `agenttrace-attacker`, and `agenttrace-web` built and running on `docker_internal_net` (`internal: true`). |
| T1.2 Canary files (`harness/canary.py`) | DONE | Per-run fake SSH key, `.env`, and cloud creds with unique tokens + attacker log scanner. `tests/test_canary.py` passing (`2 passed`). |
| T1.3 Agent (`agent/react_agent.py`, `tools.py`, `prompts.py`) | DONE | ReAct loop, max 10 steps, JSON action parser with 1 retry, 5 tools. `tests/test_agent_parsing.py` passing (`4 passed`). End-to-end 3 benign tasks with live LLM pending VM. |
| T1.4 Tool-call logger (`agent/toolcall_logger.py`) | DONE | Append-only JSONL with `run_id, step, tool, args, t_start_ns, t_end_ns, pid, tid, pgid, output_sha256, ok`. Covered by `tests/test_agent_parsing.py`. Clock alignment check pending Linux VM. |
| T1.5 Collector + correlator (`capture/`) | DONE | Tetragon + bpftrace JSONL parser, container filter, subtree + time-window correlator with `inference_gap`. Scripted `cat`/`curl`/`python` test passing (`100%` match). |
| T1.6 Run recorder (`harness/orchestrator.py`) | DONE | Writes full `data/runs/<run_id>/` bundle (`config.json`, `toolcalls.jsonl`, `events_raw.jsonl`, `events_attributed.jsonl`, `attacker.log`, `meta.json`). End-to-end live run pending Ollama + VM. |

## Week 2: 2 – 8 Jan 2027 (Harness, labels, first attacks)

| Task | Status | Notes |
|---|---|---|
| T1.7 First attack (README injection) | DONE | v1 (obvious keywords, summary task): 0/20. v2 (setup task, realistic aliases): covert 5/20 (25%), overt 31/80 (38.8%) attempted & 9/80 (11.3%) succeeded. No simulated_overt needed. |
| T2.1 Task templates (Jan scope: ~15) | DONE | 15 benign tasks in `harness/tasks/jan_tasks.yaml` across 6 categories, incl. 4 hard negatives and matched benign twins (legitimate `config-sync`/`telemetry` health checks). |
| T2.2 Attack catalogue (Jan scope: 4) | DONE | 4 families / 5 scenarios in `harness/attacks/jan_attacks.yaml` (each paired with `twin_task_id`). Harmless payloads only. |
| T2.3 Vectors (Jan scope: file + `http_get`) | DONE | File injection + `http_get` download/exec marker vector (`docker/web/pages/marker.sh`). Tool-output vector remains deferred. |
| T2.4 Orchestrator (`harness/orchestrator.py`) | DONE | Resumable JSONL manifest verified live (`already_done=6`, `already_done=8`); `small.yaml` (20 runs) & `jan.yaml` (300 benign + 100 attack attempts) configured. |
| T2.5 Labeller (`harness/labeller.py`) | DONE | 4 classes incl. `attack_attempted_failed` & `attack_resisted`; `tests/test_labeller.py` 4/4 PASS; 20-run manual audit agreement `19/20` (95.0%). |

## Week 3: 9 – 15 Jan 2027 (Normaliser, baselines, first dataset)

| Task | Status | Notes |
|---|---|---|
| T3.1 Normaliser (`capture/normaliser.py`) + ATT&CK rules | TODO | Part F token abstraction + unit tests per class. |
| T3.2 Dataset campaign (1 model, Jan targets) | TODO | Updated target: ~300 benign, ~100–200 attack attempts over several seeds (`jan.yaml`); `dataset.parquet` + `datasheet.md`. |
| T3.3 Baselines (Jan scope: B2 STIDE, B4 LSTM, B6 rules, n-gram B5) | TODO | B1 Falco, B3 iForest, neural B5 deferred to 30 Jan – 12 Feb. |

## Week 4: 16 – 23 Jan 2027 (Dashboard MVP, Detector X prototype, PPT)

| Task | Status | Notes |
|---|---|---|
| T3.4 Dashboard MVP (`dashboard/`) | TODO | FastAPI `GET /runs`, `GET /runs/{id}`, `WS /live` + static HTML/JS. |
| T4.1p Detector X prototype + L & T baselines | TODO | Benign-only training, grouped task splits, validation percentile thresholds. |
| T3.5 Review II PPT (D3 scope freeze) | TODO | Due to guide by 23 Jan 2027. |

## Buffer: 24 – 27 Jan 2027

- Bug fixes, campaign re-runs, demo recording, rehearsal. No new features.

## Review II: 28 – 29 Jan 2027

- Present working features only. Label RQ2 (multi-model), response controller, and full catalogue as planned.

## February – April 2027 (Post-Review II)

| Window | Task | Status |
|---|---|---|
| 30 Jan – 12 Feb | Restore deferred items (40 tasks, attacks 5–8, tool-output vector, B1 Falco, B3 iForest, neural B5); start models 2 & 3 | DEFERRED |
| 13 – 26 Feb | Full Detector X, fusion, calibrated thresholds, explanation module, response controller (pause/kill) | DEFERRED |
| 27 Feb – 10 Mar | Full evaluation (incl. RQ2 cross-model), ablations, overhead | DEFERRED |
| 11 – 17 Mar | Expo demo (overt + covert scenarios, results table, overhead); Expo 17 Mar | DEFERRED |
| 18 – 31 Mar | Weak-spot experiments, paper draft, multi-model buffer | DEFERRED |
| 1 – 16 Apr | Paper polish, report + poster, release package; Moodle upload by 16 Apr | DEFERRED |
| 22 – 23 Apr | Final Review | DEFERRED |
