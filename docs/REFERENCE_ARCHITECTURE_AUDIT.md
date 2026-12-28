# Reference Architecture Audit (Cyber vs ARTEX vs Argus vs agentic-attack-detections)

Status: source-backed audit performed against the four sibling repositories in
`/home/kali/Documents/Project_Security/` while only `Cyber_Agentic_Tool/` was modified.
The reference trees were read-only throughout.

## 1. Repositories reviewed

| Repository | License | Role | Key sources read |
|---|---|---|---|
| `Cyber_Agentic_Tool` (target) | Apache-2.0 | Local-first Python/SQLite platform | `agentic_kali/planner_loop.py`, `unified_planner.py`, `chief_planner.py`, `defender_planner.py`, `sandbox.py`, `egress_guard.py`, `privilege_gate.py`, `tool_resolver.py`, `store.py`, `blue_state.py`, `detect/`, `respond/` |
| `ARTEX` | AGPL-3.0 | Offensive autonomous pentest architecture reference only | `server/engine.go`, `agent/planner.go`, `agent/worker.go`, `agent/budget.go`, `db/schema.sql`, `evidence/store.go`, `traffic/`, `egress/`, `sandbox/`, `docs/ARCHITECTURE.md` |
| `Argus-Agentic-SOC-Platform` | Apache-2.0 | Agentic SOC platform reference (Django/DRF/Next.js/PostgreSQL) | `backend/alerts/`, `backend/tickets/`, `backend/cmdb/`, `backend/correlation/`, `backend/workflows/`, `backend/ai_assistant/external_tool_policy.py`, `internal_tool_permissions.py`, `accounts/permissions.py` |
| `agentic-attack-detections` | MIT | Detection corpus + AI-agent behaviour rules + decoys | `behaviors/sigma/**`, `general/**`, `decoys/decoy.py`, `frameworks/**`, `generated/**`, `tools/atlas-techniques.json`, `iocs/indicators.csv`, `deploy/**` |

## 2. Capability classification

Legend: **1** implemented+verified, **2** implemented but incomplete, **3** insufficiently tested,
**4** missing, **5** technically unsuitable for direct integration, **6** candidate for independent redesign.

| Axis | Cyber before im/immi round | ARTEX | Argus | agentic-attack-detections | Classification / action |
|---|---|---|---|---|---|
| Closed-loop planner + typed intents + durable graph | `planner_loop.py`, `unified_planner.py`, budgets, resume | Event-driven Go planner loop | workflow/Django orchestration | n/a | **1** (Cyber) — preserved and extended with unified red+blue+purple campaigns |
| Native sandbox (no Docker) | `sandbox.py` bwrap → firejail → unshare → rlimit + seccomp/Landlock | Docker runner / sandbox | container stack | n/a | **1** (Cyber); **5** for Argus/ARTEX container model here (no Docker constraint) |
| Scope/egress/privilege governance | `security.py`, `egress_guard.py`, `privilege_gate.py` | egress-guard proxy | permission layer | n/a | **1** (Cyber); `unshare` host-`/` write leak fixed (writes confined to workspace) and regression-tested |
| Threat-intel matching | Broken stub path in `detect/engine.py::_threat_intel_signals` (`.items()` on list) | n/a | enrichment/feed UI | 1,800+ sourced IOCs, STIX feeds | **4→1** — new `threat_intel_store.py` + `detect/threat_intel.py`, O(1) lookup, expiry/revocation/allowlist, regression tests |
| Telemetry ingestion pipeline | File/line parsers only | n/a | ES/SIEM integrations | log schemas/rules | **2→1** — new `detect/pipeline.py` checkpoints/backpressure/dead-letters/health/lag/retry |
| Connector breadth | Linux/auth/Suricata/Zeek/CEF/LEEF/Wazuh/ECS/CloudTrail | n/a | Elastic, Wazuh etc. | KQL/Splunk/Elastic/CloudWatch packs | **2→1** — `detect/connectors_ext.py` adds Windows/Sysmon/WEF/PowerShell/Defender/Entra/M365/Azure/GCP/K8s/Docker/Splunk HEC parsers |
| Sigma evaluation | Stdlib Sigma subset parser/evaluator | n/a | correlation rules | large Sigma corpus | **1** local evaluator retained; **2** no full pySigma/correlation sequence language (documented) |
| Behaviour detection (AI-agent axis) | Missing | n/a | assistant behaviours | `behaviors/` category | **4→1** — 20 adapted rules + simulators in `detect/behaviors.py`, ATLAS-mapped, purple-tested |
| Rule export | Missing | n/a | integrations | `generated/` Sigma/YARA/Suricata | **4→1** — `detect/export.py` Sigma/YARA/Suricata + manifest, provenance headers |
| Corpus import / rule lifecycle | Starter rules only | n/a | rule lifecycle UI | versioned packs | **2→1** — `detect/sigma_corpus.py` idempotent import (provenance, ATLAS tags, disabled until reviewed) |
| Decoys/honeytokens | Missing | n/a | n/a | cloud decoy generator | **6→1** — host-local `decoys.py` (honey files/user spec/canary keys, 0600, random seed, tripwire detection) |
| SOC object model (cases/SLA/CMDB) | Per-run incidents only | n/a | tickets, CMDB, workflows | n/a | **2→1** — `cmdb.py`, persistent cases in `blue_state.py`, `workflow_scheduler.py` |
| External integration policy | Privilege gate only | egress guard | `external_tool_policy.py` | n/a | **4→1** — `integration_policy.py` default-deny allowlist + drift + capability/direction + approval, combined with privilege classifier |
| Shadow-mode response | Missing (direct actions) | n/a | shadow-mode actions | n/a | **4→1** — shadow default, TTL promotion, hourly cap, rollback/verification (`respond/`) |
| Purple validation loop | Synthetic simulator + coverage table | n/a | n/a | validation tests/generated rules | **1→1** — behaviour rules + corpus rules purple-simulated; docs script-generated (`DETECTION_COVERAGE`/`ATLAS_COVERAGE`/`DEFENSE_COVERAGE`) |
| Red team capability | Full web/server/host/code + tool ladder + sandbox + traffic/evidence | Strong offensive reference | n/a | n/a | **1** — preserved; regression suite green |
| Multi-tenant/HA/distributed | Single-host SQLite | PostgreSQL/multi-node | Django/Postgres/Elastic | n/a | **5** for direct port — local-first constraint; documented limitation |

## 3. Reusable vs unsuitable

**Reused / adapted (with attribution in `NOTICE`)**

- MIT `agentic-attack-detections`: `tools/atlas/atlas-techniques.json` (235 techniques, dataset 2026.11,
  verbatim vendored), 20 AI-agent behaviour rules/simulators (`detect/behaviors.py`, upstream source path
  recorded per rule), decoy word pools/concept (`decoys.py`), Sigma-corpus import concept
  (`detect/sigma_corpus.py`). Attribution: `docs/AAD_ADAPTATIONS.md`.
- Apache-2.0 Argus: CMDB asset model (`cmdb.py`), persistent case model (`blue_state.py`), scheduled
  workflow pattern (`workflow_scheduler.py`), external-tool allowlist pattern (`integration_policy.py`).
  All clean-room Python/SQLite adaptations; attribution in `docs/ARGUS_ADAPTATIONS.md`.

**Not integrated directly**

- ARTEX (AGPL-3.0): architecture reference only — no code, schema, prompt or asset copied.
- Argus Django/DRF/Next.js/PostgreSQL/Elasticsearch stack: unsuitable for the no-Docker, no-PostgreSQL,
  stdlib-first local-first target; only object-model/patterns adapted.
- AAD framework-fingerprint folders (`frameworks/**`): detecting *other* agent frameworks is not the
  defensible axis for this tool; `behaviors/`, `general/`, decoy design and export patterns were used instead.

## 4. Resulting integration opportunities (implemented)

1. Shared SQLite schema (v8) keeps red and blue state in one database and one asset graph.
2. Red verified findings feed auto Sigma rules (`detect/engine.py::rule_from_finding`) and purple
   simulations (`respond/purple.py::run_red_finding_scenario`).
3. Blue alerts raise priority for assets with verified red findings and feed unified planner replanning.
4. One CLI/WebUI surface exposes red, blue, purple, SOC operations and evidence.
