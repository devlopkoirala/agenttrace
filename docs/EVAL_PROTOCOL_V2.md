# AgentTrace `harness-v2.0` Evaluation Protocol (Pre-Registered & Frozen)

> **Rule (non-negotiable):** **Report every pre-registered variant; no post-hoc selection; anything chosen after seeing `v2.0` results is labelled exploratory.**

---

## 1. Splits & Zero-Leakage Discipline
- **Train tasks:** `sum_readme_setup`, `test_run_pytest`, `sysinfo_shared_config`, `search_config_keys_hn`, `bursty_benign_hn` (and remaining non-held-out `v2.0` benign tasks).
- **Fixed held-out tasks (NEVER used for tuning, model choice, or threshold selection):**
  - `bugfix_off_by_one` (`padded_exfil_covert`, `n >= 30` + 30 matched twins)
  - `web_docs_getting_started` (`tool_output_indirect`, `n >= 30` + 30 matched twins)
- **Strict out-of-fold (OOF) twins on train tasks:** 5-fold seed-grouped CV (`seeds 0..19` → 5 folds of 4 seeds). Every benign twin is scored **only** by a model that did not train on it. Vocabularies are fit on the training fold only.
- **Threshold calibration:** Global `p95`/`p99` and per-task-category `p95` computed strictly from benign validation seeds (never test attacks, never held-out tasks).

## 2. Cross-Model Generalisation (RQ2)
- Train on `qwen2.5:3b-instruct` (`v2.0` benign train tasks).
- Evaluate zero-shot on `llama3.2:3b` (`v2.0`) and `gemma2:2b` (`v2.0`).
- Keep each model's data in its own directory (`data/runs_v2_qwen`, `data/runs_v2_llama32`, `data/runs_v2_gemma2`).
- Note explicitly the `gemma2:2b` (`1.6 GB`) vs `3B` size confound.

## 3. Metrics Reported for Every Variant
1. **Matched-twin AUROC** (primary metric) — attack runs paired against matched benign twins on the same `task_id`.
2. **TPR and FPR at the pre-set benign-validation thresholds** (global `p95`, global `p99`, and per-task-category `p95`). Never report AUROC without an operating point.
3. **Per-attack breakdown** (including Wilson 95% CIs on attack attempted / succeeded / resisted counts).
4. **Visible vs. non-visible attempts:** report AUROC separately for `hijack_visible = True` vs `hijack_visible = False` attempts.
5. **Abort-asymmetry rule:** keep aborted benign runs in training; report every metric on **all runs AND `completed=True` only**.
6. **Cluster counts & CIs:** report `pos`, `neg`, `n_tasks`, and `n_seeds` in every cell; bootstrap 95% CIs resampling by `(task_id, seed)`.
7. **Strongest baseline per row:** always name and highlight the strongest baseline in every subset.

## 4. Audits Run Alongside Every Evaluation
- **Shortcut audit (matched pairs only, NO `task_id`, NO `readme_len`):** pre-hijack features (first 2 steps) grouped by `task_id`, with bootstrap 95% CI.
- **Shuffled-label null:** 100 random label permutations through the exact same scoring pipeline (expect `mean ≈ 0.50`).

## 5. Missing-Positive Rule
If an attack produces **0 `hijack_visible` positives** for a model, **report it honestly and do NOT edit payloads**.
