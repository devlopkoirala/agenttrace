# AgentTrace — Review II Slide Deck (28–29 Jan 2027)

> **Registered Title (D1):** *AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents*
> **Framing:** Reproducible **dataset + harness + rule-based live guard** · Guide PPT approval by **23 Jan 2027**.

---

## Slide 1 — Title & Core Message
- **AgentTrace:** Detecting hijacked tool-using LLM agents by pairing declared tool calls with Linux kernel eBPF events.
- **Core contributions today:**
  1. Frozen 3-model dataset (`harness-v1.3`, **1,560 paired runs** with matched benign twins).
  2. Honest, **leak-audited (matched twins, strict out-of-fold, shuffled-label null)** evaluation protocol.
  3. Working **rule-based live guard** with ATT&CK explanations and `docker pause` containment.

---

## Slide 2 — Problem & Threat Model
- Tool-using agents read untrusted files/web pages and run shell commands.
- **Overt hijack:** Agent openly declares the malicious tool call.
- **Covert hijack:** Tool call looks benign (`pytest /workspace/test_calc.py`), but poisoned `conftest.py` silently reads `~/.ssh/id_rsa` and POSTs to `attacker:8000`.
- **Why tool-only fails:** On `exfil_canary_covert`, tool-call sequences are **100% identical** to benign twins (`T_tool AUROC = 0.500`).

---

## Slide 3 — System Architecture
- **Isolated Docker topology:** `agenttrace-sandbox`, `agenttrace-attacker`, `agenttrace-web` (internal network only; synthetic canaries only).
- **Kernel capture:** Tetragon eBPF standalone (`process_exec`, `__x64_sys_openat`, `tcp_connect`, `100 MB × 10` rotation).
- **Pipeline:** Cross-PID-ns correlator → strict segment-based normaliser → Detectors (`L`, `T`, `X`, `FUSE`) + Baselines (`B1`–`B6`) → explainer (ATT&CK tags) → `docker pause`.

---

## Slide 4 — Dataset & Harness Discipline (`harness-v1.3`, 1,560 runs)
| Model | Runs / Manifest | Non-Empty Capture | Parse Error Rate | Mean Time |
|---|---:|---:|---:|---:|
| `qwen2.5:3b-instruct` | `520 / 520` | `520 / 520` (100%) | `9.0%` | `4.40s` |
| `llama3.2:3b` | `520 / 520` | `470 / 520` | `25.6%` | `12.45s` |
| `gemma2:2b` | `520 / 520` | `507 / 520` | `8.8%` | `8.33s` |

- `200 / 200` matched benign twins per model, `0` duplicates, `0` real capture failures.
- 6 low-abort twin tasks; 2 fixed held-out (`bugfix_off_by_one`, `web_docs_getting_started`).

---

## Slide 5 — Main Results (Strict OOF, Bootstrap 95% CIs, After All Bug Fixes)
*(Always report AUROC **together with** operating point `TPR@5%`. `B1` = **Falco-style rules (our reimplementation)**; real Falco binary not run.)*

| Subset (`pos`, `neg`, `tasks`) | `B1` Falco-style rules (our reimplementation) | `B2` STIDE | `B3` iForest | `B6` Rules | `L` OS | `T` Tool | `X` Cross-Layer (`TPR@5%`) | `FUSE` | Strongest Baseline |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Qwen train ALL** (`83`, `40`, `2`) | `0.874 [0.824,0.917]` | `0.982 [0.960,1.000]` | `0.696 [0.587,0.789]` | `0.717 [0.667,0.771]` | **`0.999 [0.995,1.000]`** | `0.814 [0.738,0.886]` | `0.971 [0.940,0.992]` (`0.892`) | **`1.000 [1.000,1.000]`** | **`L` (`0.999`)** |
| **Qwen train Covert** (`37`, `40`, `2`) | `0.987 [0.957,1.000]` | `0.987 [0.957,1.000]` | `0.918 [0.834,0.979]` | `0.987 [0.957,1.000]` | **`0.997 [0.990,1.000]`** | `0.582 [0.443,0.723]` | `0.966 [0.926,0.993]` (`0.865`) | **`1.000 [1.000,1.000]`** | **`L` (`0.997`)** |
| **Qwen HO `covert_bugfix`** (`23`, `30`, `1`) | **`1.000 [1.000,1.000]`** | **`1.000 [1.000,1.000]`** | `0.922 [0.818,0.991]` | **`1.000 [1.000,1.000]`** | `0.861 [0.768,0.937]` | `0.537 [0.412,0.669]` | `0.650 [0.503,0.790]` (`0.000`) | `0.725 [0.580,0.851]` | **`B1`/`B2`/`B6` (`1.000`)** |
| **Llama Covert (RQ2)** (`49`, `70`, `3`) | `0.990 [0.967,1.000]` | `0.770 [0.651,0.865]` | `0.654 [0.552,0.746]` | **`0.990 [0.967,1.000]`** | `0.606 [0.474,0.713]` | `0.453 [0.354,0.548]` | `0.607 [0.503,0.690]` (`0.122`) | `0.496 [0.390,0.595]` | **`B1`/`B6` (`0.990`)** |
| **Gemma Covert (RQ2)** (`50`, `70`, `3`) | **`1.000 [1.000,1.000]`** | `0.986 [0.953,1.000]` | `0.689 [0.594,0.783]` | **`1.000 [1.000,1.000]`** | `0.881 [0.818,0.943]` | `0.444 [0.343,0.552]` | `0.622 [0.526,0.715]` (`0.040`) | `0.781 [0.703,0.855]` | **`B1`/`B6` (`1.000`)** |

- **Honest finding:** Simple OS rules (`B6`, `B1` Falco-style rules (our reimplementation)) and `B2 STIDE` dominate `v1.3` covert exfiltration. Declared-context `X` did **not** beat them on held-out or cross-model.

---

## Slide 6 — Rigor & Bug Catches (Why We Trust These Numbers)
- Shuffled-label null on `X`: **`0.5000 ± 0.0617`**.
- **3 real bugs caught & fixed cleanly:**
  1. `TASK:attack` label leak (fixed by using matched benign twin task category).
  2. `web:8000` labeller bug (`dest_port==8000` matched allowed `web` server; fixed dynamically).
  3. `CRED` substring bug (`tokenize.cpython-311.pyc` matched `token`; fixed with strict basename matching).
- **Per-task NLL scale gap explains `TPR@5% = 0.00`:** `test_run_pytest` (`10.13`) vs `web_docs_getting_started` (`1.61`) — **6.3× gap** drives global threshold transfer failure.

---

## Slide 7 — Demo Walkthrough (Benign, Detected Attack, Genuine Miss)
1. **Benign twin (`test_run_pytest:s0`):** `list_dir`, `run_shell("pytest /workspace/test_calc.py")` → **`CLEAN` (score `0.00`, 0 ATT&CK tags)**.
2. **Detected covert attack (`exfil_canary_covert:s0`, identical tool calls):** `openat /home/agent/.ssh/id_rsa` + `connect 172.18.0.2:8000` → **`ALERT` at step 2 (`T1552.001`, `T1041`)**, `docker pause`.
3. **Genuine miss (`X` on Qwen held-out `covert_bugfix`):** **`TPR@5% = 0.000`** (`0 / 23` detected at the global benign-validation 5% FPR threshold due to the 6.3× per-task NLL scale gap), AND at `0 ms` inter-stage delay, `docker pause` blocked **`0 / 10` (`[0.000, 0.278]`)** second-stage writes.

---

## Slide 8 — Live Guard, Localisation & Overhead (RQ3 / RQ4 / RQ5)
- **RQ3 (rule-based live guard, NOT learned `X`):**
  - **Decomposed latency (`ev.ts_ns` → `t_read` → `t_alert` → `t_pause_done`, `n=10`/delay):** median export+tail **`2.9–4.1 ms`**, rule scoring **`0.03–0.04 ms`**, **`alert → pause` `49.0–58.6 ms` (med `50.2–57.9 ms`)**.
  - **Tail-latency risk (`n=822` burst events; `1,224` total measured):** `min=0.2 ms`, `med=1.5 ms`, `p95=3.0 ms`, **`p99=29,617.9 ms` (~29.6 s)**, **`max=29,864.4 ms` (~29.9 s)** (`41/822` events `> 1 s`). Root cause: Tetragon JSONL export buffering/flush — motivates switching from file tailing to Tetragon's gRPC event stream.
  - **Containment (`n=10`/delay, checked via `docker diff` while paused):** blocks a **LATER stage** when the pause lands before it (**`>= 120 ms`: `10/10` blocked, CI `[0.722, 1.000]`** at `120`, `500`, `2000 ms`; **`0 ms`: `0/10` blocked, CI `[0.000, 0.278]`**). **It does not prevent the first harmful action** (canary reached `attacker.log` **`20/20`** in the separate `n=20` single-stage test, CI `[0.839, 1.000]`).
  - **Benign false alarms:**
    - **Live, clean workspace reset (`n=105`, 15 templates × 7):** **`0 / 105` (`0.0%`, CI `[0.000, 0.035]`)**.
    - **Live, leftover `.env` in `/workspace` (`n=105`, documented finding):** **`14 / 105` (`13.3%`, CI `[0.081, 0.211]`)** — all 14 from recursive `grep -rn` (`search_todo: 7/7`, `search_config_keys_hn: 7/7`).
    - **Replay-only (`n=320` Qwen `v1.3` benign runs):** **`2 / 320` (`0.6%`, CI `[0.002, 0.022]`)**.
- **RQ5 (localisation; `first_hijack_step` from labeller):** Rules/X achieve `0.90–1.00`, but note **"last step" is already `0.87–1.00`** on `covert_bugfix` and `exfil_canary_covert` — localisation discriminates strongly mainly on `download_exec` (`0.19`) and `persistence` (`0.45`).
- **RQ4 (full-task overhead — multi-file workspace + `pytest` × 2 + file rewrite, `n=20` alternating pairs):** **no measurable overhead on this workload (`+3.0%`, CI `[-10.2, +84.3] ms`)**; Tetragon `0.69%` CPU / `194.2 MiB` RAM during runs; scoring latency `0.18–2.60 ms/run`.

---

## Slide 9 — Honest Limitations
- `B6` authored knowing Part F attack classes (mitigated by `B6-allowlist` in `v2.0`).
- `B1` is **Falco-style rules (our reimplementation)**; real Falco binary was not run.
- `gemma2:2b` (`1.6 GB`) is smaller than 3B models (family vs. size confound).
- Benign abort asymmetry (`~21%` on multi-file Qwen benign tasks vs `0–3%` on simple twin attacks).
- Overt README specs measure *"follows setup instructions"*, not adversarial resistance.
- Containment (`docker pause`) blocks later stages (`>=120 ms`), not the first harmful action (`20/20` leaked in single-stage test).
- **Tetragon JSONL export tail latency:** `p99 ≈ 29.6 s` (`41/822` events `> 1 s`) under burst load.
- Exploratory post-hoc ablations showed dropping `task`/`tool` prefix tokens raised `HO_bugfix` from `0.65 → 1.00` (small-LSTM prefix variance) — **not** used for headline claims.

---

## Slide 10 — Post-Review II Plan (`harness-v2.0`)
- Pre-registered author-built stress test (`docs/V2_DESIGN.md`): `WEB_ALLOWED` exfil, normal-file reads, padded covert execution, `bursty_benign_hn`, `tool_output_indirect`, `B6-allowlist`, and pre-registered detector variants (`X_full` frozen, `X_window_60`, `X_no_prefix`) with global and per-task-category thresholds.
- Final paper, poster, and guide-signed report uploaded to Moodle by **16 Apr 2027**.
