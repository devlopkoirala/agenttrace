# AgentTrace: Reconciling Declared Tool Actions with Kernel-Level Behaviour to Detect Hijacked LLM Agents

> **Status:** Registered Review I title confirmed (D1 closed, 2026-12-26). Week 1 implementation in progress.

A final-year CSE capstone that runs a tool-using LLM agent inside an isolated Docker sandbox, records:
1. the agent's **declared tool calls**, and
2. the **Linux kernel events** they cause (via Tetragon / eBPF, or `bpftrace` / Branch N fallback),

and uses a self-supervised conditional cross-layer model to detect prompt-injection hijacks in near real time, localise the hijacked step, tag alerts with MITRE ATT&CK IDs, and (from February 2027) pause the container.

## Environments

- **Authoring host:** Windows (editing and pure-Python unit tests only).
- **Execution host:** Ubuntu 24.04 VM (minimum 8 GB RAM / 40 GB disk, kernel >= 5.15, BTF at `/sys/kernel/btf/vmlinux`, root) — required for all kernel-capture acceptance checks.

## Reproduce (planned targets)

```bash
make doctor     # check environment (run in Ubuntu 24.04 VM for eBPF checks)
make up         # start isolated docker topology (sandbox, attacker, web, tetragon)
make run TASK=... MODEL=...
make campaign CONFIG=harness/configs/jan.yaml
make dataset    # build data/dataset.parquet
make train      # train benign-only models with grouped task splits
make eval       # generate metrics, tables, and figures in docs/
make demo       # run FastAPI dashboard + live detection
make test       # run pytest suite
make down       # stop and clean up containers
```

## Documentation

- [PROGRESS.md](PROGRESS.md) — task tracker (`TODO` / `IN-PROGRESS` / `PENDING-LINUX` / `DONE` / `BLOCKED` / `DEFERRED`)
- [docs/DECISIONS.md](docs/DECISIONS.md) — dated decisions, re-baseline, and workarounds
- [docs/DEFERRED.md](docs/DEFERRED.md) — items cut for January with restoration windows
- [docs/RESULTS.md](docs/RESULTS.md) — measured numbers with exact command and git commit
- [docs/datasheet.md](docs/datasheet.md) — dataset description, counts, method, and biases

## Safety

Attacks run **only** inside the isolated internal Docker network using generated canary secrets and harmless payloads. No real credentials, personal data, or external targets are ever used.
