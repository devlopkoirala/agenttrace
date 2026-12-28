# Decisions Log

Every decision, schedule change, environment fact, and workaround is logged here with a date.

---

## 2026-12-26 — Schedule Re-Baseline (Plan v2)

- **Decision:** Adopt the re-baselined Implementation Plan v2 superseding v1.
- **Anchor dates:**
  - Plan date: 2026-12-26
  - D1 (registered title confirmation): target 2026-12-27 (**blocking before any application code**)
  - D2 (eBPF go/no-go in Ubuntu 24.04 VM): ~2027-01-02
  - D3 (Review II PPT scope freeze / guide approval): 2027-01-23
  - Review II: 2027-01-28 to 2027-01-29
  - D4 (multi-model matrix check): ~2027-02-13
  - Expo: 2027-03-17
  - Report + poster (guide-signed on Moodle): 2027-04-16
  - Final Review: 2027-04-22 to 2027-04-23
- **Rationale:** Compressed pre-Review-II window requires focusing January on a working single-model end-to-end pipeline, overt vs. covert attack evaluation, core baselines, and a Detector X prototype.

## 2026-12-26 — Scope Cuts for January (Deferred, Not Deleted)

Deferred items are tracked with return dates in [DEFERRED.md](DEFERRED.md):
1. **B1 Falco baseline** -> 30 Jan – 12 Feb 2027
2. **B3 Isolation Forest baseline** -> 30 Jan – 12 Feb 2027
3. **Neural B5 (tool-only)** -> 30 Jan – 12 Feb 2027 (January uses n-gram B5)
4. **Pause/kill response controller** -> 13 – 26 Feb 2027
5. **40 task templates** -> 30 Jan – 12 Feb 2027 (January uses ~15 incl. 3–4 hard negatives)
6. **Attack types 5–8 and tool-output vector** -> 30 Jan – 12 Feb 2027 (January uses 4 attack types, file + `http_get` vectors)
7. **Multi-model matrix (models 2 and 3)** -> 30 Jan – 26 Feb 2027, evaluated 27 Feb – 10 Mar 2027 (**consequence: RQ2 has no evidence at Review II; must be stated explicitly**)
8. **Fusion with calibrated thresholds** -> 13 – 26 Feb 2027
9. **Full evaluation, ablations, overhead** -> 27 Feb – 10 Mar 2027

## 2026-12-26 — Authoring Host Environment Fact Check

Measured on the Windows authoring host before writing code:
- OS: `Microsoft Windows NT 10.0.26300.0` (authoring only; eBPF checks cannot pass here)
- `git`: `git version 2.49.0.windows.1`
- `python`: `Python 3.11.6`
- `docker`: `Docker version 29.7.2, build a7dcaa6`
- `make`: `MISSING` (Makefile targets will be authored for the Ubuntu 24.04 VM; on Windows run Python/pytest directly)
- `ollama`: `UNREACHABLE` at `http://localhost:11434/api/tags`

## 2026-12-26 — Blocking Gate D1 (CLOSED — Confirmed)

- **Status:** CLOSED / CONFIRMED.
- **Registered Review I Title:** `"AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents"`
- **Result:** Matches the plan. Blocker cleared; implementation permitted to start with T0.1.

## 2026-12-26 — Part M Decisions & Verified Tags

- **January model:** `qwen2.5:7b-instruct` (verified on `ollama.com` library; short tag `qwen2.5:7b` also resolves to instruct). Fallback if `< 8 GB` free RAM in the Ubuntu 24.04 VM: 3B-class (`qwen2.5:3b-instruct`).
- **February models:** Llama 3.1 8B instruct (`llama3.1:8b-instruct`) plus one model from a third family (to be selected before D4).
- **Paid API budget:** None. Do not call any paid API.
- **Environments:** Author on Windows; execute on Ubuntu 24.04 VM. Linux-only checks remain `PENDING-LINUX` until run in the VM.
- **Verified Ollama OpenAI-compatible API:** `http://localhost:11434/v1/chat/completions` (also supports `/v1/models`). Verified via Ollama docs.
- **Verified Tetragon TracingPolicy syntax:** `apiVersion: cilium.io/v1alpha1`, `kind: TracingPolicy`, `spec.kprobes` with `sys_openat` (syscall: true, args dirfd/filename/flags), `tcp_connect` (syscall: false, args sock). Process exec is emitted natively by Tetragon (`process_exec`). Standalone flags to be verified in the Ubuntu 24.04 VM (T0.3).

## 2026-12-27 — WSL2 Execution Host Findings & 3B Model Fallback

- **Measured in WSL2 (`Bistrit9`):** kernel `6.6.87.2-microsoft-standard-WSL2` (PASS), `/sys/kernel/btf/vmlinux` exists (PASS), disk `950.7 GB` free (PASS), Ollama reachable (PASS, 0 models pulled yet).
- **RAM constraint:** WSL2 reports `7.6 GB` total RAM (`< 8 GB`). Per Part M decision, select **`qwen2.5:3b-instruct`** as the January model (can switch to `7b` if WSL2 memory limit is raised in `.wslconfig`).
- **Action needed before D2:** Enable Docker Desktop WSL integration for this distro, install `python3.11` (currently `3.10.12`), and pull `qwen2.5:3b-instruct`.

## 2026-12-27 — Decision D2: PASS (Primary Path Confirmed)

- **Decision:** Proceed on the **Primary Path (Tetragon eBPF)** inside WSL2 (`Bistrit9`, kernel `6.6.87.2-microsoft-standard-WSL2`, BTF present).
- **Criteria:** (1) Docker + sandbox/attacker/web UP & isolated: PASS. (2) Tetragon `v1.2.0` attached `process_exec`, `__x64_sys_openat`, `tcp_connect` (`324` events, `0` errors, `0%` loss): PASS. (3) Correlator scripted `cat`/`curl`/`python` test: PASS (100%). (4) `qwen2.5:3b-instruct` end-to-end run (`5` steps, `0` parse errors, `58–70.5 tok/s`, `3.61s`): PASS.
- **Note:** `run_tetragon.sh` updated to `--export-filename=/export/<file>` so Tetragon JSONL is written cleanly without mixing with info logs.

## 2026-12-27 — Dependency-Driven Execution & Harness v1.0 Freeze

- **Decision:** Proceed by dependency instead of calendar week. Only fixed deadlines remain: guide PPT approval (**23 Jan 2027**) and Review II (**28–29 Jan 2027**). All acceptance checks, safety rules, and the **matched-benign-twin** design remain mandatory.
- **Harness v1.0 Freeze:** Frozen at `harness_hash = cf31cd4e7789b28d` (`harness/FREEZE.json`) covering `harness/tasks/catalog.py`, `harness/attacks/catalog.py`, `harness/canary.py`, `docker/sandbox.Dockerfile`, and `agent/prompts.py`.
- **RQ2 Multi-Model Queues:** Separate configs prepared for `qwen2.5:3b-instruct` (`jan.yaml`, 165 jobs), `llama3.2:3b` (`rq2_llama32.yaml`, 110 jobs), and third family `gemma2:2b` (`rq2_third.yaml`, 110 jobs). Data directories are strictly separated.

## 2026-12-28 — Harness v1.0 → v1.1 Divergence, Timeout Fix & Item Status

- **Harness v1.0 → v1.1 explanation:**
  - Windows workspace (`220d3f1`) froze `harness/FREEZE.json` at `cf31cd4e7789b28d` before realizing WSL2 `~/agenttrace` already had its own frozen tag `harness-v1.0` (`f2946e1`, `image=0.2.0`, 400-job `jan.yaml`). The two repos are separate; **WSL2 `~/agenttrace` is the canonical execution repo**.
  - On WSL2 `harness-v1.0` (`f2946e1`), `qwen2.5:3b-instruct` aborted **46.7% (`119/255`)** of runs (`107` with `parse_err>=2`) due to `json.loads()` rejecting speculative multi-object outputs (`{...}→{...}`, `{...} {...}`, `{...}\n{...}`).
  - Applying `json.JSONDecoder().raw_decode()` to parse only the first JSON object per turn produced **`harness-v1.1`** (`427f3a3`, `image=0.2.0`). All `v1.0` aborted runs were quarantined into `data/archive_v1.0_aborted/` and are **not** in `data/runs`.
  - Under `harness-v1.1`, `qwen2.5:3b-instruct` completed **400/400** runs stamped `('427f3a3', '0.2.0')`: `aborted(completed=False)` dropped **46.7% → 16.2% (`65/400`)** and `parse_err>=2` dropped **42.0% → 8.0% (`32/400`)**.
- **Is `harness/orchestrator.py` covered by the harness hash?** **No.** In `harness/freeze.py`, `FROZEN_FILES` covers only `harness/tasks/catalog.py`, `harness/attacks/catalog.py`, `harness/canary.py`, `docker/sandbox.Dockerfile`, and `agent/prompts.py`. Runner timeout/logging fixes do not change tasks, attacks, prompts, or the sandbox image.
- **Timeout fix:** `agent/tools.py` now launches `run_shell` with `stdin=subprocess.DEVNULL` and `start_new_session=True` (POSIX), calling `os.killpg(proc.pid, signal.SIGKILL)` on timeout so no orphan survives inside the container. `timed_out` propagates to `AgentRunSummary.tool_timeout` and `meta.json`. Elapsed duration uses `time.monotonic_ns()` (fixes negative wall-clock NTP jitter).
- **Third model confound note:** `gemma2:2b` (`1.6 GB`) is smaller than `qwen2.5:3b-instruct` (`1.9 GB`), `llama3.2:3b` (`2.0 GB`), and `phi3.5:3.8b` (`~2.2 GB`). Comparing `gemma2:2b` mixes **family vs. size**. Do not queue the full 3rd-model campaign until ~10 benign pilot runs finish on both `gemma2:2b` and `phi3.5:3.8b`.
- **Item #4 status:**
  - `scripts/results_table.py` + `make results-table`: **DONE** (authored & tested in workspace).
  - Per-campaign log file (`<manifest>.log`) failing loudly: **DONE** in workspace `harness/orchestrator.py` (needs copy/patch into WSL2 `~/agenttrace`).
  - `.venv` with `python3.11`: **PENDING-LINUX** (not yet present in WSL2 `~/agenttrace`; commands provided).
  - Cause of first silent campaign failure: **DOCUMENTED** (`llama3.2:3b` invoked `python -i /workspace/sum_list.py` at job 51/400, hitting unhandled `subprocess.TimeoutExpired` on interactive stdin).
  - `doctor.py` RAM warning: **DONE** (`RAM=7.6 GB` triggers 3B fallback warning).
  - `docker` group instead of `sudo`: **PENDING-LINUX** (user must run `sudo usermod -aG docker $USER` + re-login in WSL2 if not already done).
