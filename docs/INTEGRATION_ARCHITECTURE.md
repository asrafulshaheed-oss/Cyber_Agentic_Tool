# Integration Architecture

How the red, blue and purple subsystems fit together without adding mandatory services, Docker,
PostgreSQL or external packages. Everything is stdlib Python + SQLite (schema v8).

## 1. Layered boundaries

```
                       CLI (cli.py) / WebUI (webui.py) / Chat (chat.py) / TUI
                                         |
                     UnifiedPlanner + UnifiedLoop (unified_planner.py)
              /                          |                          \
     RED domain planner          BLUE domain planner          PURPLE coordinator
     chief_planner.py            defender_planner.py          respond/purple.py
     planner_loop.py             detect/ + respond/
              \                          |                          /
               +---------- shared Store (store.py, schema v8) ----+
                          |     |      |       |      |
                    findings  alerts incidents coverage audit/evidence
                          |                                       |
     execution plane: sandbox.py -> tool_resolver.py -> privilege_gate.py -> egress_guard.py
     evidence plane: traffic.py blobs + evidence_links + verify
     ops plane: detect/pipeline.py, workflow_scheduler.py, decoys.py, cmdb.py, integration_policy.py
```

Deterministic code owns authority; LLMs are advisory (`chief_planner.provider_ready`, validation of
typed intents/subplans, bypass-key stripping, deterministic fallback).

## 2. Shared state (single SQLite database)

Red tables: `assessments`, `tasks`, `findings`, `evidence`, `evidence_links`, `graph_nodes/edges`,
`graph_anchors`, `assets`, `asset_edges`, `todolist`, `intents`, `traces`, `traces_fts`, `blobs`,
`exchanges`, `approvals`, `budgets`, `egress_denials`, `auth_sessions`, `memory`.

Blue/SOC tables (added in v4–v8): `telemetry_sources`, `events`, `detections`, `alerts`,
`detection_rules`, `incidents`, `incident_events`, `incident_timeline`, `response_actions`,
`audit_log` (append-only hash chain), `autonomy_policies`, `system_flags`, `defensive_denies`,
`campaigns`, `coverage_matrix`, `decoys`, `cmdb_assets`, `case_comments`, `blue_workflows`,
`blue_workflow_runs`, `integration_allowlist`, `threat_indicators`, `ioc_allowlist`, `ti_feeds`,
`ingest_checkpoints`, `ingest_dead_letters`, `ingest_runs`.

All cross-team flows use these tables — no side databases. `Store` is composed from mixins
(`blue_state.py`, `cmdb.py`, `threat_intel_store.py`, etc.) so every subsystem sees the same connection
and lock.

## 3. Cross-team data flows

| Producer | Data | Consumer |
|---|---|---|
| Red finding verified + evidence | `findings`, `evidence_links`, graph nodes | `detect.engine.rule_from_finding` (auto Sigma rule), `respond.purple.run_red_finding_scenario` (purple validation), alert priority boost |
| Blue alert/detection | `alerts`, `detections`, `incidents` | `unified_planner.replan` (adds/boosts blue triage), `continuity.session_context` for red context |
| Purple simulation | `evidence(kind=purple_test)`, `coverage_matrix` | generated coverage docs, KPI precision (`metrics.collect_blue_kpis`) |
| Telemetry connector | canonical `events` | `DetectionEngine` (scope invariant -> signature/baseline/correlation/threat-intel/behaviour -> fusion -> alerts) |
| Response proposal | `response_actions`, `approvals`, `audit_log`, timeline | incident view, rollback, verification, compliance mapping |
| Integration allowlist | `integration_allowlist` + `integration_policy.authorize` | any external system call (defense-in-depth with `privilege_gate`) |

## 4. External integrations (all optional, default-deny)

- **Read-only peers**: Wazuh REST pull (`detect/connectors.py::fetch_wazuh_alerts`, TLS verification
  never disabled), local file tailing (auth/syslog/auditd/journald/JSON), Suricata EVE/Zeek logs.
- **Adapters**: Splunk HEC JSON parsing, Elastic ECS parsing, CEF/LEEF, CloudTrail/Azure/GCP records,
  Kubernetes audit, Docker events, Entra/M365/Defender XDR JSON.
- **Allowlist**: `integration_policy.py` requires an explicit `register_system` entry with
  capabilities/direction/host to authorize external calls; state-changing capabilities need approval;
  drift in endpoint/host is flagged; all decisions audited. Default-deny.
- **MCP/tools**: existing `extensibility.py` MCP clients stay allowlisted/approval-gated; external
  systems cannot be reached without passing both `integration_policy.authorize` and, for privileged
  commands, `privilege_gate.classify_command`.
- **Offline**: with no network all core subsystems run on already-installed tools, local SQLite state
  and buffered telemetry (`AGENTIC_KALI_OFFLINE=1` test suite).

## 5. Deployment shape

Single local process (GUI/CLI) + optional `workflow_scheduler` runs triggered by CLI/WebUI or cron.
No Docker, no PostgreSQL, no GPU. Optional native sandbox backends: bubblewrap (preferred), firejail,
unshare, rlimit (Landlock+seccomp, fail-closed when unavailable). Layout: `data/` for SQLite, blobs,
runs, proxy CA, decoys (owner-only permissions).
