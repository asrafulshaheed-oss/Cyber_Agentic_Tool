# Implementation Roadmap

Status of the im.md / imm.md / imi.md program. Stages were implemented incrementally with the existing
test suite kept green at each step. Current full offline suite: **503 passed** (Python 3.14; CI matrix
3.11–3.13).

| Stage | Scope | Status | Primary artifacts |
|---|---|---|---|
| 1 — Baseline & repair | Full source audit, known bug fixes, regression tests, red preservation | Done | `docs/REFERENCE_ARCHITECTURE_AUDIT.md`, `docs/DEFENSIVE_GAP_ANALYSIS.md`, IOC bug fix (`threat_intel_store.py`, `detect/threat_intel.py`), sandbox `unshare` write-confinement fix (`sandbox.py`, `tests/test_sandbox.py`) |
| 2 — Detection & threat intel | IOC subsystem, rule ingestion/validation, behaviour axis, rule export | Done | `threat_intel_store.py`, `detect/threat_intel.py`, `detect/behaviors.py`, `detect/sigma_corpus.py`, `detect/export.py`, `tools/atlas/` |
| 3 — Telemetry & SIEM | Expanded connectors, durable ingestion pipeline, dead letters, health/lag | Done | `detect/connectors_ext.py`, `detect/pipeline.py`, `tests/test_connectors_ext.py`, `tests/test_pipeline.py` |
| 4 — SOC operations | CMDB, persistent cases, SLA/workflows, integration allowlist, dashboards/KPIs | Done | `cmdb.py`, `blue_state.py`, `workflow_scheduler.py`, `integration_policy.py`, CLI/WebUI surfaces |
| 5 — Purple lab | Negative/positive tests, export, ATLAS coverage, evasion/robustness checks | Done (synthetic); real sensor replay remains | `respond/purple.py`, `scripts/generate_defense_coverage.py`, `scripts/generate_atlas_coverage.py`, `docs/DEFENSE_COVERAGE.md`, `docs/ATLAS_COVERAGE.md` |
| 6 — Planner integration | Unified chief planner across red/blue/purple, shared budgets, replan, resume | Already landed + preserved | `unified_planner.py`, `chief_planner.py`, `defender_planner.py`, `planner_loop.py` |
| 7 — Performance & security | Benchmarks, adversarial tests, governance hardening, shadow-mode default | Done | `benchmarks/bench_blue.py`, `docs/PERFORMANCE_BENCHMARKS.md`, `respond/policy.py`, `respond/actions.py`, `tests/test_shadow.py`, `tests/test_adversarial.py` |
| 8 — Final validation | Full suite, static checks, docs, README, CI, sanitized Extra deliverable | Done | `docs/IMPLEMENTATION_STATUS.md`, `.github/workflows/ci.yml`, `README.md`, `docs/RED_REGRESSION.md` |

## Deferred / explicitly out of scope

- Distributed multi-host deployment, HA, external OpenSearch/ClickHouse backends: conflicts with the
  no-Docker/no-PostgreSQL local-first constraint.
- Full pySigma correlation language: optional future adapter; native lightweight evaluator stays.
- Live credentialed cloud API polling: parsers validated on documented record shapes; live polling not
  implemented.
- External benchmark datasets (CVE-Bench, PACEbench, Cybench, CLASP/I2R-Bench, ThreatSage,
  ExCyTIn-Bench, MaLO, ST-WebAgentBench, AIVSS, MCP-AgentBench): require external harnesses/datasets and
  were not run; honestly stated in `docs/BENCHMARK_RESULTS.md`.
- Live-fire production response testing: deliberately avoided; isolated/mock backends only.
