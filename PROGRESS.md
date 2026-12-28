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

## Week 2: 2 – 8 Jan 2027 (Harness, labels, first attacks — pulled forward by dependency)

| Task | Status | Notes |
|---|---|---|
| T1.7 First attack (README injection) | PENDING-LINUX | Payload implemented in `exfil_canary_overt_file`. Requires >= 20 live LLM runs in WSL2/Docker sandbox. |
| T2.1 Task templates (Jan scope: 15) | DONE | 15 templates across 6 categories incl. 4 hard negatives (`harness/tasks/catalog.py`). |
| T2.2 Attack catalogue (Jan scope: 4 types / 6 specs) | DONE | Overt + covert canary exfil, cred read/print, persistence, download+exec marker (`harness/attacks/catalog.py`). |
| T2.3 Vectors (Jan scope: file + `http_get`) | DONE | `file_content` and `web_page` vectors. Tool-output vector deferred. |
| T2.4 Orchestrator (`harness/orchestrator.py`) | DONE | Resumable matched-benign-twin matrix `{task x (attack|none) x model x seed}`, tagged with `harness_hash`. |
| T2.5 Labeller (`harness/labeller.py`) | DONE | Run/event/step labels + `dataset.parquet` builder. Manual review of 20 live runs pending campaign. |
| Harness v1.0 Freeze (`harness/FREEZE.json`) | DONE | Frozen hash `cf31cd4e7789b28d` across tasks, attacks, canary, Dockerfile, and prompts. |

## Week 3: 9 – 15 Jan 2027 (Normaliser, baselines, first dataset — pulled forward)

| Task | Status | Notes |
|---|---|---|
| T3.1 Normaliser (`capture/normaliser.py`) + ATT&CK rules | DONE | Part F token abstraction + `TokenVocab` + deterministic ATT&CK rules (`capture/attack_rules.py`). |
| T3.2 Dataset campaign (qwen2.5:3b-instruct) | DONE | WSL2 `harness-v1.1` (`427f3a3`, `image=0.2.0`): 400/400 runs; aborted dropped 46.7% -> 16.2%, `parse_err>=2` dropped 42.0% -> 8.0%. |
| T3.3 Baselines (B2 STIDE, B4 LSTM, B5-lite n-gram, B6 rules) | DONE | Implemented and unit-tested under `models/baselines/`. B1 Falco, B3 iForest, neural B5 queued next. |
| Data & shortcut audit (`scripts/data_audit.py`) | DONE | Script + unit tests ready; run against WSL2 `data/runs` before starting Detector L/T/X. |
| Results table (`scripts/results_table.py` + `make results-table`) | DONE | Renders `docs/RESULTS.md` into Markdown/JSON table with provenance. |
| RQ2 campaigns (llama3.2:3b + 3rd family) | IN-PROGRESS | `llama3.2:3b` paused at 51/400 (interactive `python -i` timeout); 3rd model awaits 10-run pilot (`gemma2:2b` vs `phi3.5:3.8b`). |

## Week 4: 16 – 23 Jan 2027 (Dashboard MVP, Detector X prototype, PPT)

| Task | Status | Notes |
|---|---|---|
| T3.4 Dashboard MVP (`dashboard/`) | DONE | FastAPI `GET /runs`, `GET /runs/{id}`, `WS /live` + dark-mode UI (`dashboard/static/index.html`). |
| T4.1p Detector X prototype + L & T baselines | TODO | Next after main qwen campaign starts/completes. |
| T3.5 Review II PPT (D3 scope freeze) | TODO | Fixed deadline: guide approval by 23 Jan 2027. |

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
