# Dataset Datasheet (Stub)

> To be populated in Week 3 (T3.2) after the first dataset campaign (`make campaign CONFIG=harness/configs/jan.yaml`).

- **Name:** AgentTrace paired tool-call + kernel event dataset (working title pending D1)
- **Status:** Not yet generated
- **Counts:** 0 benign runs, 0 attack runs (January planning targets: ~80–150 benign, ~40–60 attack attempts on 1 model)
- **Collection method:** Isolated Docker sandbox + Tetragon (or bpftrace/strace fallback) + ReAct tool-call logger
- **Known biases / limitations:**
  - Single LLM model in January (multi-model runs deferred to February 2027)
  - Canary secrets and synthetic tasks only
  - Limited attack catalogue (4 types in January; grow to 8 in February)
