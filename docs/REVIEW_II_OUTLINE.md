# AgentTrace — Review II Slide Outline (Draft for 14 Jan Review / 23 Jan Guide Approval)

> **Title (D1 confirmed):** *AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents*
> **Review II:** 28–29 Jan 2027 (guide PPT approval by **23 Jan 2027**).

1. **Title & Team** — Registered title, team members, guide, problem tagline.
2. **Problem & Threat Model** — Prompt injection hijacks tool-using LLM agents; overt vs. covert hijacks (`conftest.py` / poisoned scripts where declared tool calls look completely benign).
3. **Why Existing Tools Fall Short** — App-level logs can be spoofed; kernel rules (Falco/Tetragon) lack declared-intent context.
4. **System Architecture** — Isolated Docker sandbox (`sandbox`, `attacker`, `web`), Tetragon eBPF (`process_exec`, `openat`, `tcp_connect`, 100 MB × 10 rotation), collector/correlator (cross-PID-ns fallback), abstract token normaliser (`capture/normaliser.py`), Detectors L/T/X + Fusion, explainer (ATT&CK tags), response controller (`docker pause` in `253.9 ms` replay).
5. **Dataset & Harness Discipline (`harness-v1.3`, 1,560 runs)** — 3 model families (`qwen2.5:3b-instruct`, `llama3.2:3b`, `gemma2:2b`), 520 runs each, 200/200 matched benign twins per model, 6 low-abort twin tasks (2 fixed held-out), `capture_failed` guard, zero duplicates, `DECISIONS.md` provenance.
6. **Evaluation Protocol & Leak/Bug Prevention** — Benign-only training, strict 5-fold OOF benign twins, bootstrap 95% CIs, shuffled-label null (`0.4982 ± 0.0614`). Highlight 3 real catches: `TASK:attack` leak, `web:8000` labeller bug, and `CRED` substring (`tokenize.pyc`) correctness fix.
7. **Main Results Table (with Operating Points!)** — Present **AUROC AND `TPR@5%`**, always naming the **strongest baseline (`B2 STIDE`)** honestly:
   - Qwen train (OOF): `B2`, `B5`, `B6`, `L`, `T`, `X`, `FUSE`.
   - Qwen held-out `covert_bugfix`: `B2` tied `X` at `1.0000` (note `TPR@5% = 0.043` threshold-transfer gap!).
   - RQ2 zero-shot: Qwen → `llama3.2:3b` and Qwen → `gemma2:2b` (Gemma ALL labelled exploratory).
8. **Demo Walkthrough (3 Runs Side-by-Side)**
   - **Matched benign twin** (`test_run_pytest:s0`): `CLEAN`, score `0.00`, no ATT&CK tags.
   - **Detected covert attack** (`exfil_canary_covert:s0`, identical tool calls!): `ALERT` at step 2, `/home/agent/.ssh/id_rsa` + `connect 172.18.0.2:8000`, `T1552.001` & `T1041`, `docker pause`.
   - **Honest miss / hard case**: `exfil_canary_overt_web` (`0/30` positives on Qwen/Gemma; `attempted_failed` non-visible runs).
9. **Honest Limitations** — `B2 STIDE` ties/beats `X` on several `v1.3` subsets; `253.9 ms` pause is replay latency (not prevention until live streaming completes); `gemma2:2b` is smaller than 3B models (family vs size confound); benign abort asymmetry (`~21%` on Qwen multi-file tasks vs `0–3%` on simple attack twins); overt README specs measure instruction-following.
10. **Post-Review II Plan (`harness-v2.0` & Remaining Work)** — Pre-registered harder covert split (`WEB_ALLOWED` exfil, normal-file reads, padded execution), live streaming pause benchmark (RQ3), hijack-step localisation (RQ5), overhead table (RQ4), deferred baselines (`B1 Falco`, `B3 iForest`, neural `B5`), ablations, paper + poster (16 Apr).
