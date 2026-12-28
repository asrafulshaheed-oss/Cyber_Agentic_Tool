# Implementation Plan (staged, effort/risk)

Companion to `docs/IMPLEMENTATION_ROADMAP.md`; records the staged approach, effort/risk and exit
criteria actually used. All stages were implemented in `Cyber_Agentic_Tool/` only; reference repos
read-only; existing tests kept green at each step.

| Stage | Effort | Risk | Main changes | Exit criteria / tests |
|---|---|---|---|---|
| 0 — Audit & baseline | 0.5 d | low | Read four repos, classify capabilities, baseline full suite (392 passed at start; 503 at end) | `REFERENCE_ARCHITECTURE_AUDIT.md`, `DEFENSIVE_GAP_ANALYSIS.md`, green baseline |
| 1 — Fix-first gate | 0.5 d | medium | IOC `.items()` bug fix; `unshare` workspace write-confinement; honest isolation flags; regression tests | `tests/test_threat_intel.py`, `tests/test_sandbox.py`, `tests/test_adversarial.py` |
| 2 — Threat intel | 1 d | medium | `threat_intel_store.py`, `detect/threat_intel.py` O(1) lookup, feed parse, expiry/revocation/allowlist, never-raise enrichment | 11+ focused tests, detect regression green |
| 3 — Telemetry pipeline + connectors | 1.5 d | medium | `detect/pipeline.py` (checkpoints, bounded queue/backpressure, retries, dead letters, health/lag/run ledger); `detect/connectors_ext.py` (Windows/Sysmon/WEF/PowerShell/Defender/Entra/M365/Azure/GCP/K8s/Docker/Splunk/Sentinel) | `test_pipeline.py` (527 lines), `test_connectors_ext.py` (547 lines) |
| 4 — Behaviour axis + export + corpus + decoys | 1.5 d | medium | `detect/behaviors.py` 20 MIT-adapted rules + ATLAS; `detect/export.py` Sigma/YARA/Suricata; `detect/sigma_corpus.py`; `decoys.py`; `tools/atlas/` | purple-gated `test_behaviors.py`, `test_export.py`, `test_sigma_corpus.py`, `test_decoys.py` |
| 5 — SOC ops + governance | 1.5 d | high | `cmdb.py`, persistent cases, `workflow_scheduler.py`, `integration_policy.py`, shadow-mode default + TTL promotion + hourly cap, CLI/WebUI ops routes + Operations card | `test_cmdb.py`, `test_cases.py`, `test_workflow_scheduler.py`, `test_integration_policy.py`, `test_shadow.py`, `test_blue_cli.py`, `test_webui.py` |
| 6 — Purple coverage + ATLAS docs | 0.5 d | low | behaviour simulations in coverage generator; new `scripts/generate_atlas_coverage.py`, generated `docs/ATLAS_COVERAGE.md`; docs set | regenerated docs identical; CI proofs |
| 7 — Benchmarks | 0.5 d | low | `benchmarks/bench_blue.py` (ingest/detection/IOC/alert latency, RSS/CPU/DB growth), `docs/PERFORMANCE_BENCHMARKS.md` | reproducible JSON output |
| 8 — Final QA | 0.5 d | low | compileall, JS check, JSON validate, Python 3.11 AST audit, full pytest (503), sanitized Extra copy, README update, progress log | all checks green; push only after user permission |

## Risks and mitigations

- **Breaking existing red functionality**: additive modules, schema migrations idempotent, full suite
  run after every stage; `docs/RED_REGRESSION.md` documents preservation.
- **False coverage claims**: coverage docs are script-generated from real purple evidence; CI fails
  if a rule does not detect its simulation.
- **Unsafe response automation**: deterministic classifier + policy + shadow default + explicit TTL
  promotion + approval gate + kill switch + append-only audit; destructive always refused.
- **Secret leakage**: secrets masked at write time; Extra copies sanitized (`Test.txt` keys and all
  personal/secret strings replaced with `xxxxxxxxxxxxxxxxxxxxxxx`); no keys committed.
- **Licensing**: ARTEX AGPL-3.0 architectural reference only; Argus/AAD adaptations attributed in
  `NOTICE`, `docs/ARGUS_ADAPTATIONS.md`, `docs/AAD_ADAPTATIONS.md`.

## Deferred items

External benchmark datasets/harness runs; multi-user RBAC; distributed/multi-host scaling; live
cloud API credential pulls; full pySigma correlation language; live-fire production response.
