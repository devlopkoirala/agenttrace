# AgentTrace — Review II Slide Outline (28–29 Jan 2027; Guide PPT Approval 23 Jan)

> **Title (D1):** *AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents*

1. **Title & Framing** — Registered title, team, guide. Core framing: reproducible **dataset + harness + rule-based live guard** for hijacked tool-using LLM agents.
2. **Problem & Threat Model** — Overt vs. covert prompt injection (poisoned `conftest.py` / scripts where declared tool calls look completely benign).
3. **System Architecture** — Isolated Docker topology (`sandbox`, `attacker`, `web`), Tetragon eBPF (`100 MB × 10` rotation), cross-PID-ns correlator, strict segment-based normaliser, Detectors L/T/X + Fusion, explainer (ATT&CK tags), **rule-based live guard** + `docker pause`.
4. **Dataset & Harness Discipline (`harness-v1.3`, 1,560 runs)** — 3 model families (`qwen2.5:3b-instruct`, `llama3.2:3b`, `gemma2:2b`), 520 runs each, 200/200 matched benign twins per model, 6 low-abort twin tasks (2 fixed held-out), zero duplicates, full provenance in `DECISIONS.md`.
5. **Key Research Findings (Honest Framing)**
   - **Tool-only fails on covert attacks:** `exfil_canary_covert` has 100% identical tool calls to its benign twin (`T_tool = 0.50`).
   - **Simple OS rules & n-grams are strong on `v1.3`:** **`B6` rules** (`0.99–1.00`), **`B1` Falco-style rules (our reimplementation)** (`0.99–1.00`), and **`B2 STIDE`** (`0.97–1.00`) dominate covert exfiltration on `v1.3`.
   - **Detector `X` did not beat them on held-out/cross-model:** Global thresholds fail to transfer across tasks (6.3× benign NLL scale gap between `test_run_pytest` and `web_docs_getting_started`).
6. **Evaluation Rigor** — Strict 5-fold OOF benign twins, bootstrap 95% CIs, shuffled-label null (`0.5000 ± 0.0617`), and 3 real bug catches fixed cleanly (`TASK:attack` leak, `web:8000` labeller bug, `CRED` substring `tokenize.pyc` bug). Always report **AUROC + operating point (`TPR@5%`)**.
7. **Live Guard, Localisation & Overhead (RQ3 / RQ4 / RQ5)**
   - **RQ3 (rule-based live guard):** Detects covert exfil on first harmful event (`0%` benign FA across tested twins), **but `docker pause` contains — it does not prevent** an in-process LAN HTTP POST before pause completes (~54 ms async vs <2 ms POST).
   - **RQ5:** Localisation accuracy compared against random, last-step, and first-OS-event baselines (`first_hijack_step` from labeller).
   - **RQ4:** Real Tetragon OFF vs. ON task-time overhead + CPU/RAM + scoring latency.
8. **Demo Walkthrough (3 Runs)** — Matched benign twin (`CLEAN`, score `0.00`), detected covert attack (`ALERT`, step 2, `.ssh/id_rsa` + `connect attacker`, `T1552.001`/`T1041`, `docker pause`), and honest miss/hard case (`exfil_canary_overt_web`).
9. **Honest Limitations** — `B6` provenance (written knowing Part F attack classes), real Falco not run, `gemma2:2b` smaller than 3B models (family vs. size confound), benign abort asymmetry, overt README specs measure instruction-following, `docker pause` is containment not prevention.
10. **Post-Review II Plan (`harness-v2.0`)** — Pre-registered author-built stress test (`WEB_ALLOWED` exfil, normal-file reads, padded covert execution, `B6-allowlist`, per-task calibration option), poster + paper + Moodle upload by **16 Apr 2027**.
