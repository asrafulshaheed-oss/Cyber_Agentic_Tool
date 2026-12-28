# SOC Operations

Operational layer on top of the same SQLite store: incidents/cases, CMDB, SLA, scheduled
workflows, decoys, dashboards/KPIs and CLI/WebUI surfaces. Local-first; no Django/PostgreSQL.

## 1. Incidents and persistent cases

`respond/incident.py::IncidentManager` + `blue_state.py`:

- Lifecycle: `new -> triaging -> investigating -> contained -> eradicated -> recovered -> closed`
  or `false_positive`; transitions require evidence/notes (`transition_incident`,
  `triage`, `investigate`, `snapshot`, `contain`, `eradicate`, `recover`, `close`,
  `mark_false_positive`).
- Every incident has an attack timeline (`incident_timeline`), linked events
  (`incident_events`), linked alerts, response actions, evidence references, compliance map
  and audit entries.
- Persistent case model survives across sessions: owner assignment (`assign_case`), comments
  (`add_case_comment`), merge duplicate cases (`merge_case`, `close_merged_cases`), SLA due
  timestamps, tags, `case_sla_metrics` (open/breached/at-risk), `board` grouped by status.
- Blue specialist agents (`TriageAgent`, `InvestigationAgent`, `ThreatIntelAgent`,
  `ForensicsAgent`, `ResponseAgent`, `RemediationAgent`, `ComplianceAgent`) operate through the
  deterministic engine and respond layer.

## 2. CMDB and asset context

`cmdb.py`: assets with name, owner/owner_team, criticality 1–5 (`low`..`critical`), asset class
(server/workstation/database/domain-controller/network/cloud/container/ot/identity/default),
environment, tags and description. Used by:

- `repair/prioritization`: `criticality_priority_boost` lowers alert priority for critical assets.
- `respond/risk.py::cmdb_risk_context` and `respond/policy.py`: asset class selects autonomy
  policy; criticality raises urgency.
- `detect/engine.py`: alert priority includes CMDB boost.

CLI: `asset set|get|list|summary|delete`; WebUI `/api/soc/assets`.

## 3. Scheduled blue workflows

`workflow_scheduler.py`: durable `blue_workflows` + `blue_workflow_runs` with cron (5-field,
ranges/lists/steps/names) or interval schedules, retries, enable/disable/delete, statistics.
Built-in tasks (`TASKS`):

| Task | Effect |
|---|---|
| `detect_sweep` | Re-run detection on recent events / trigger engine sweep |
| `decoy_check` | Scan telemetry for decoy/honeytoken touches |
| `sla_escalate` | Flag breached SLA cases, add escalation timeline + audit entry |
| `purge_threat_intel` | Purge expired/old threat indicators |
| `coverage_refresh` | Recompute coverage matrix / refresh coverage status |

CLI: `workflow create|list|run|run-due|runs|enable|disable|delete|stats`;
WebUI `/api/soc/workflows` + Operations card. `scripts`/CI can invoke `workflow run-due` from cron.

## 4. Decoys / honeytokens

`decoys.py`: `deploy(store, data_dir, seed=...)` writes randomized honey files/canary keys only
inside `<data_dir>/decoys/` (0600), records the manifest in `decoys`, and specifies a honey local
user (never creates/modifies a system account). `check_touches` scans ingested telemetry for
decoy paths/users/keys and emits canonical `decoy_touch` events through the real detection
engine, where `beh-decoy-tripwire` raises an alert. CLI `decoy deploy|list|check|remove|summary`.

## 5. Dashboards and KPIs

`metrics.py::collect_blue_kpis` computes only from real rows (no fabricated baselines):

- MTTD (alert/detection/incident timestamps), MTTR per response risk tier (executed actions).
- Per-rule purple TP, triage TP/FP/precision (alerts dispositioned true/false positive).
- Red->blue feedback rate (verified findings with detection rule coverage).
- Alert counts by severity/status, open incidents, untriaged, SLA metrics, telemetry health/lag,
  response action outcomes, integration/threat-intel counts.

Surfaces: SOC overview + KPI strip in WebUI (`/api/soc/kpis`, `/api/soc/overview`), CLI `kpis`,
`detect coverage`, `incident board`, `workflow stats`. Values that cannot be computed because
underlying timestamps/rows are missing are reported as unavailable rather than estimated.

## 6. CLI / API / GUI summary

- CLI groups: `siem`, `detect`, `incident`, `respond`, `purple`, `patch`, `defend`, `campaign`,
  `kpis`, `ingest`, `export`, `decoy`, `asset`, `workflow`, `integration`, `intel`.
- WebUI SOC view: overview cards, autonomy policy + kill switch, telemetry ingestion/health,
  Sigma rules manager, alerts + Defend, incident board/detail (timeline, plan, compliance),
  response actions + approve/deny/rollback, purple coverage + simulate, audit ledger, campaigns,
  KPIs, Operations card (pipeline/dead letters/export/decoys/CMDB/workflows/integrations/intel/
  behaviours/shadow mode).
- Mutating WebUI calls require the `X-Requested-With: agentic-kali` CSRF header.

## 7. Multi-user access control (honest status)

Default installation is single-user local-first. A full multi-user RBAC stack (administrator,
SOC manager, analyst, responder, read-only auditor, service accounts) is **not implemented**;
WebUI access relies on local binding + CSRF header + configurable auth where present. This is
documented as an open gap rather than claimed as complete.

## 8. Tests

`tests/test_cases.py`, `test_incident*.py` (via `test_respond.py`), `test_cmdb.py`,
`test_workflow_scheduler.py`, `test_decoys.py`, `test_blue_cli.py`, `test_webui.py`
(SOC/operations surfaces + CSRF), `test_metrics.py`, `test_unified_planner.py`.
