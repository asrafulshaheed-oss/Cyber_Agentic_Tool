# Blue Team Architecture

Local-first SIEM/SOC stack built on the same SQLite database and asset graph as the red-team
engine. No mandatory external services, Docker or third-party Python packages.

## 1. Data flow

```
telemetry (files / streams / API pulls)
   -> detect/connectors.py + detect/connectors_ext.py  -> canonical OCSF-style events
   -> detect/pipeline.py (checkpoint, bounded queue, retry, dead-letter, source health)
   -> detect/scope.py ScopeResolver (confirmed scope + persistent asset graph; fail closed)
   -> detect/engine.py DetectionEngine
        signature (Sigma subset, starter + operator + corpus + auto-generated)
        behavioural baselines (host/user login window, process/dest sets, DGA, new sudo users)
        correlation chains (SSH brute->success->sudo->outbound, scans, DNS tunnel, C2 beacon,
                            exfil volume, multi-source logins)
        AI-agent behaviour axis (detect/behaviors.py, 20 rules)
        threat-intel enrichment (detect/threat_intel.py, O(1) lookup)
        noisy-OR confidence fusion (single weak signal never alerts)
   -> detections -> alerts (priority boosted by CMDB criticality + verified red findings)
   -> incidents (persistent case model, SLA, timeline, comments, merge)
   -> respond/risk.py -> respond/policy.py -> respond/actions.py (shadow/approval/rollback)
   -> append-only hash-chained audit_log + evidence + incident timeline
```

## 2. Modules

| Module | Responsibility |
|---|---|
| `agentic_kali/blue_state.py` | Schema-v4–v8 mixin: sources, events, detections, alerts, rules, incidents, timeline, cases, response actions, audit chain, policies, flags, defensive denies, campaigns, coverage matrix |
| `agentic_kali/detect/schema.py` | Canonical OCSF-style event fields, severity/timestamp/IP normalization, deterministic event IDs |
| `agentic_kali/detect/connectors.py` | Linux auth/syslog/auditd/journald/osquery, Suricata EVE, Zeek, CEF/LEEF, Wazuh (parser + read-only REST pull), Elastic ECS, CloudTrail, Cyber traffic capture |
| `agentic_kali/detect/connectors_ext.py` | Windows Security/Sysmon/WEF XML, PowerShell, Defender/Defender XDR, Entra sign-in/audit, M365 audit, Azure Activity, GCP Audit, Kubernetes audit, Docker events, Splunk HEC, Sentinel record shape |
| `agentic_kali/detect/pipeline.py` | `tail_file` checkpoints, `ingest_stream` bounded queue/backpressure, `ingest_records`, retry/backoff, dead-letter queue/replay, source health/staleness, ingestion lag, run ledger |
| `agentic_kali/detect/sigma.py` | Stdlib Sigma YAML subset parser + evaluator (modifiers, boolean conditions, `1 of`/`all of`, aggregation) |
| `agentic_kali/detect/engine.py` | `DetectionEngine`: scope check, rules, baselines, correlation, fusion, alerts, incidents, red->blue bridge, health |
| `agentic_kali/detect/behaviors.py` | 20 AI-agent behaviour rules + simulators, ATT&CK/ATLAS mapping, purple status |
| `agentic_kali/detect/export.py` | Sigma / YARA / Suricata export with provenance headers and manifest |
| `agentic_kali/detect/sigma_corpus.py` | Idempotent third-party Sigma pack import with provenance, ATLAS tags, disabled-until-reviewed |
| `agentic_kali/detect/threat_intel.py`, `threat_intel_store.py` | IOC normalization/store, JSON/STIX 2.1 feed parsing, expiry/revocation, allowlist, O(1) matching, enrichment |
| `agentic_kali/detect/scope.py` | Shared Section-0 scope/asset-graph resolver (cached) |
| `agentic_kali/detect/mitre.py` | ATT&CK technique catalog + rule->technique mapping |
| `agentic_kali/respond/risk.py` | Deterministic SAFE/CAUTION/DESTRUCTIVE response classifier + catalog + CMDB/blast-radius rules |
| `agentic_kali/respond/policy.py` | Autonomy policy (observe_only default / approve_each / autonomous_low_risk), shadow + TTL promotion, hourly cap, confidence threshold, kill switch |
| `agentic_kali/respond/actions.py` | `ResponseExecutor` + `SystemEnforcer`: execute, verify, approve, rollback, audit, timeline, evidence snapshot |
| `agentic_kali/respond/incident.py` | `IncidentManager` lifecycle + blue specialist agents + board + compliance |
| `agentic_kali/respond/compliance.py` | NIST CSF 2.0 / NIST SP 800-61 / ISO 27001:2022 / PCI-DSS 4.0 / GDPR mapping (guidance only) |
| `agentic_kali/respond/remediation.py` | Patch/config/dependency suggestions, CVE/CVSS tagging, staging-only apply |
| `agentic_kali/respond/purple.py` | Purple simulation, red-finding scenario, coverage matrix, markdown generator |
| `agentic_kali/cmdb.py` | CMDB asset inventory (class, criticality 1–5, owner/team, environment, tags) |
| `agentic_kali/decoys.py` | Honey files / honey-user spec / canary keys + tripwire touch scanning |
| `agentic_kali/workflow_scheduler.py` | Cron/interval scheduler + run ledger: detect sweep, decoy check, SLA escalate, intel purge, coverage refresh |
| `agentic_kali/integration_policy.py` | External-system allowlist + capability/direction/drift + combined privilege gate (default deny) |
| `agentic_kali/defender_planner.py` | DefenderPlanner (LLM advisory + deterministic validation) + DefenderLoop |
| `agentic_kali/metrics.py` | `collect_blue_kpis` (MTTD, MTTR per tier, rule TP/FP/precision, red->blue feedback) |

## 3. Event model

`events` columns cover timestamp, source, host/asset, user, process/parent/hash,
network 5-tuple, file/hash, auth outcome, cloud resource, category/action/outcome,
severity, technique, confidence, raw_ref/raw_preview, provenance, tenant, in_scope,
message and JSON metadata. Deterministic event IDs (`event_dedupe_id`) make re-ingestion
idempotent.

## 4. Ingestion guarantees

- Malformed record -> dead-letter row (redacted preview) while valid siblings continue.
- Batch ingest failure -> retry with exponential backoff, then per-event fallback.
- Tail checkpoint = device:inode + prefix hash over `min(4096, offset)` bytes (growth is not
  misread as rotation; truncation/rotation resets offset safely).
- Source health states: `unknown` (registered, never ingested), `healthy`, `stale`, `error`,
  `retrying`; lag severity from last event timestamp.
- Durable `ingest_runs` ledger (lines/events/new/deduped/malformed/retries/out-of-order/dropped).
- Bounded `BoundedQueue` with `block` / `drop_oldest` / `reject` backpressure policies.

## 5. Tests

`tests/test_detect.py`, `test_pipeline.py`, `test_connectors_ext.py`, `test_threat_intel.py`,
`test_behaviors.py`, `test_export.py`, `test_sigma_corpus.py`, `test_decoys.py`, `test_cmdb.py`,
`test_cases.py`, `test_workflow_scheduler.py`, `test_integration_policy.py`, `test_shadow.py`,
`test_respond.py`, `test_purple.py`, `test_defender.py`, `test_blue_cli.py`, `test_webui.py`,
`test_unified_planner.py`, `test_metrics.py`.

## 6. Known limits

- Synthetic purple simulations validate detection logic, not production sensor efficacy.
- No distributed/multi-tenant scaling or external SIEM storage backend.
- Full Sigma correlation language is not implemented; native subset only.
- Live privileged response backends are operator-supplied; absent backends fail closed.
- To contact an external SIEM/ticketing/EDR system the operator must register it in the
  integration allowlist first (`integration_policy.py`).
