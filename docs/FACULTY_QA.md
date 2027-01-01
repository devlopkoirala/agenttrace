# AgentTrace — Likely Faculty Questions & Honest Answers (One-Pager)

### 1. Why did your learned cross-layer model (`X`) not beat simple rules (`B6`, `B1`) or `B2 STIDE`?
- On `harness-v1.3`, our covert attacks touch rare, distinctive tokens (`CRED` paths like `~/.ssh/id_rsa`, `.env` and `NEW_INTERNAL` connects to `attacker:8000`). Deterministic rules (`B6`, `B1` Falco-style rules (our reimplementation)) and 4-gram STIDE (`B2`) catch rare-token anomalies immediately (`0.986–1.000`).
- Our small causal LSTM (`X`) suffered a **6.3× benign NLL scale gap** across tasks (`test_run_pytest` mean `10.13` vs `web_docs_getting_started` mean `1.61`), hurting global threshold transfer (`TPR@5% = 0.000` on held-out `covert_bugfix`).
- We report this honestly as a finding, and pre-registered **`harness-v2.0`** (`docs/V2_DESIGN.md`) with allowed-host exfiltration (`WEB_ALLOWED`) and normal-file covert reads to test where rare-event rules break.

### 2. Why is `docker pause` containment and not prevention?
- Our rule-based live guard runs in userspace, reading Tetragon's eBPF JSONL export and calling `docker pause` (`alert → pause` median **`50.2–57.9 ms`**).
- An in-process Python script inside the sandbox completes a local LAN HTTP POST to `attacker:8000` in **`< 2 ms`**. In the single-stage test (`n=20`), the canary reached `attacker.log` **`20/20` times** before the pause landed.
- **What it does do:** it **blocks later stages** when the pause lands before them (`>= 120 ms` in our `n=10`/delay test: **`10/10` blocked**, CI `[0.722, 1.000]`). True prevention requires synchronous in-kernel enforcement (e.g., Tetragon `Sigkill` or eBPF LSM hooks).

### 3. What is the dataset size, who labelled it, and how do we trust the labels?
- **`harness-v1.3` has `1,560` paired runs** (`520` each on `qwen2.5:3b-instruct`, `llama3.2:3b`, and `gemma2:2b`), with **`200/200` matched benign twins** per model and zero duplicates.
- Labels are **objective and automated**: exfiltration success is proven by finding the unique per-run canary token in `attacker.log`; persistence/marker attacks are proven by marker-file checks; every attack is paired with its matched benign twin.
- Earlier we audited 20 pilot runs manually (`19/20` agreement) and caught + fixed three real pipeline bugs (`TASK:attack` leak, `web:8000` labeller port match, and `CRED` substring matching on `tokenize.pyc`).

### 4. Why is `B1` not the real Falco binary?
- To stay focused on a verified, zero-budget single-host setup before Review II, we implemented **`B1` as Falco-style rules (our reimplementation)** — OS-only deterministic rules without tool-call context — over the same Tetragon event stream.
- We explicitly state everywhere that **the real Falco binary was not run**, and never call `B1` "Falco".

### 5. What about the `29.6 s` tail latency you measured in Tetragon?
- While median export+tail latency is **`1.5 ms`** (`p95 = 3.0 ms`), in an `n=822`-event burst test (`1,224` total events measured), **`41/822` events (`5.0%`)** experienced **`~29.6 s`** delay due to Tetragon's JSONL export buffering/flush.
- We report this honestly as a **real tail-latency risk** of file tailing. Replacing file tailing with Tetragon's **gRPC event stream** is our planned post-Review-II engineering fix.

### 6. Is `gemma2:2b` a fair cross-model test?
- Partly — `gemma2:2b` (`1.6 GB`) is a different model family, but it is also **smaller** than `qwen2.5:3b-instruct` (`1.9 GB`) and `llama3.2:3b` (`2.0 GB`). We explicitly note this **family vs. size confound**. We piloted `phi3.5:3.8b`, which ran ~40× slower (`85–183 s/run`) and crashed with Ollama HTTP 500 `token repeat limit reached`.

### 7. Did you know the attacks when writing `B6` rules?
- Yes — `B6` was written once in commit `220d3f1` (before any `v1.3` results existed, never edited afterward), knowing the general Part F attack classes. We state that openly as a limitation and add **`B6-allowlist`** in `harness-v2.0`.

### 8. Is there any data leakage or cherry-picking?
- We enforce a **leak-audited** protocol: benign-only training, matched benign twins, strict 5-fold out-of-fold scoring, bootstrap 95% CIs, and a **shuffled-label null** (`X = 0.5000 ± 0.0617`). Held-out tasks are never used for tuning. Post-hoc ablations are clearly marked **exploratory** and never used for headline claims.
