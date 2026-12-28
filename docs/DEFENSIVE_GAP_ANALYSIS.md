# Defensive Gap Analysis (Agentic SOC / detection engineering)

Scope: gaps found in Cyber_Agentic_Tool's blue-team stack before the im.md / imm.md / imi.md round,
what was closed, and what remains honestly open. Source references are to actual modules and tests.

## 1. Gaps closed

| Gap (before) | Evidence before | Fix / location | Test coverage |
|---|---|---|---|
| IOC matching crashed: list of tuples iterated with `.items()` | `detect/engine.py::_threat_intel_signals` | New `threat_intel_store.py` + `detect/threat_intel.py`; O(1) dict lookup, source/dst IP, domain (parent suffix), URL, hash matching, allowlist, expiry/revocation, malformed feed isolation, never-raise enrichment | `tests/test_threat_intel.py` (11), `tests/test_detect.py` |
| No durable telemetry ingestion pipeline | Connectors parsed lines/files only | `detect/pipeline.py`: `tail_file` checkpoints (inode + prefix fingerprint), `ingest_stream` bounded queue/backpressure, batch retry + per-event fallback, dead-letter queue, source health/disconnect, lag, run ledger | `tests/test_pipeline.py` |
| Narrow telemetry coverage (Linux/Suricata/Zeek/Wazuh/CloudTrail) | `detect/connectors.py` | `detect/connectors_ext.py`: Windows Security/Sysmon/WEF XML, PowerShell, Defender/XDR, Entra sign-in/audit, M365, Azure Activity, GCP Audit, Kubernetes audit, Docker events, Splunk HEC | `tests/test_connectors_ext.py` |
| No behavioural detection axis for AI agents | Sigma rules per technique only | `detect/behaviors.py`: 20 behaviour rules + simulators adapted from MIT AAD; ATT&CK + ATLAS mapping; wired into `DetectionEngine` | `tests/test_behaviors.py` (purple-gated per rule) |
| No rule export | Rules only usable by local engine | `detect/export.py`: Sigma/YARA/Suricata export with provenance + manifest | `tests/test_export.py` |
| No third-party rule ingestion | Starter rules only | `detect/sigma_corpus.py`: idempotent import, provenance, ATLAS tags, imported disabled until reviewed | `tests/test_sigma_corpus.py` |
| No decoys/honeytokens | Missing | `decoys.py`: workspace-confined honey files, honey-user spec, canary keys (0600, randomized), touch scan -> `decoy_touch` tripwire event -> alert | `tests/test_decoys.py` |
| No CMDB / asset criticality | Flat assets | `cmdb.py`: class, criticality 1–5, owner/team, environment, tags; priority boost + response policy selection | `tests/test_cmdb.py` |
| Incidents not persistent across sessions | Per-run incident rows | Persistent cases in `blue_state.py` (comments, merge, SLA, owner) + `tests/test_cases.py` | `tests/test_cases.py` |
| No scheduler / recurring blue tasks | Manual invocations only | `workflow_scheduler.py`: cron/interval parser, durable run ledger, retries, tasks (`detect_sweep`, `decoy_check`, `sla_escalate`, `purge_threat_intel`, `coverage_refresh`) | `tests/test_workflow_scheduler.py` |
| No external-integration policy | Only privilege gate (local command danger) | `integration_policy.py`: default-deny exact-match system allowlist, capability/direction grants, state-changing approval, drift detection, combined with `privilege_gate` | `tests/test_integration_policy.py` |
| Response actions executed live by default | Direct actions | Shadow-mode default: preview/dry-run outcome, explicit time-boxed promotion (`respond shadow --promote --ttl`), auto-expiry, hourly cap; live execution tests explicitly promote | `tests/test_shadow.py` + updated respond/purple/defender tests |
| Sandbox `unshare` tier left host `/` writable | `sandbox.py::_unshare_argv` | Read-only bind root with workspace-only writable mount; honest `isolation_details`/`degraded` reporting; fail-closed rlimit tier | `tests/test_sandbox.py`, `tests/test_adversarial.py` |
| Diagnostics: no measured blue throughput numbers | Only red/local microbenchmarks | New `benchmarks/bench_blue.py` + `docs/PERFORMANCE_BENCHMARKS.md` | reproducible, see doc |

## 2. Gaps still open (honest)

1. **ATT&CK coverage**: 27/46 catalogued techniques have Sigma rules; all 27 are purple-verified.
   Behaviour rules cover 20 AI-agent scenarios mapped to ATT&CK and 6 ATLAS techniques. Remaining gaps are
   listed in the generated `docs/DEFENSE_COVERAGE.md` and `docs/ATLAS_COVERAGE.md`.
2. **Sigma language**: stdlib parser covers modifiers/boolean/`1 of`/aggregation; no full Sigma
   correlation/`near`/`sequence` language and no mandatory pySigma dependency.
3. **Enterprise scale**: single-host SQLite; no distributed sensors, HA, multi-tenant isolation or
   external OpenSearch/ClickHouse adapters.
4. **Live cloud API pulls**: CloudTrail/Azure/GCP parsers exist and are tested offline on documented
   record shapes; credentialed live API polling is not implemented beyond read-only record parsing.
5. **Response execution**: privileged hooks fail closed without a configured backend; live-fire
   production incident testing was intentionally not performed (isolated/mock backends only).
6. **Production sensor validation**: purple simulations are synthetic and clearly labelled; real-sensor
   false-positive measurement requires deployment data.
7. **Windows/macOS hosts**: telemetry *about* Windows/identity/cloud is parsed, but the agent host itself
   runs on Linux only.
8. **Portable tool pins**: manifest entries remain unpinned until an operator supplies verified hashes.
