# Deferred Register

> Copy of Part H from Master Plan v2 (2026-12-26). Schedule is no longer a gate — items are pulled forward by dependency while keeping all acceptance checks, safety rules, and matched-benign-twin design.

| Item | Original plan | Deferred to | Status | Impact until restored |
|---|---|---|---|---|
| B1 Falco baseline | Phase 3 | Post-Detector X / Fusion | DEFERRED | No comparison with a standard rule-based IDS yet |
| B3 Isolation Forest baseline | Phase 3 | Post-Detector X / Fusion | DEFERRED | Fewer baselines until Phase 5 |
| Neural B5 (tool-only) | Phase 3 | Post-Detector X / Fusion | DEFERRED | Current build uses n-gram B5-lite |
| Pause/kill response controller | Phase 4 | Post-Detector X / Fusion | DEFERRED | Detection and explanation only until implemented |
| 40 task templates | Phase 2 | Post-harness v1.0 | DEFERRED | Harness v1.0 frozen at 15 tasks (4 hard negatives) |
| Attack types 5–8, tool-output vector | Phase 2 | Post-harness v1.0 | DEFERRED | Harness v1.0 frozen at 4 attack types / 6 specs |
| **Multi-model matrix (models 2 and 3)** | Phase 2–3 | **Pulled forward (configs ready)** | **QUEUED** | `rq2_llama32.yaml` & `rq2_third.yaml` ready; runs kept separate for RQ2 |
| Fusion with calibrated thresholds | Phase 4 | After Detector L/T/X | DEFERRED | Individual detectors reported until fusion built |
| Full evaluation, ablations, overhead | Phase 4 | After deferred baselines | DEFERRED | Main table after all detectors & baselines run |
