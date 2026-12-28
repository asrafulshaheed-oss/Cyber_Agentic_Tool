# BLUE_GAP — Argus / agentic-attack-detections vs Cyber_Agentic_Tool

Reference repos (read-only): `../Argus-Agentic-SOC-Platform` (Apache-2.0, Django/DRF/Next.js/
PostgreSQL/Elasticsearch) and `../agentic-attack-detections` (MIT, detection corpus, behaviour
rules, cloud decoys, ATLAS data, generated exports).

Status legend: closed / partial / deferred (documented limitation).

| Capability in reference | Argus / AAD source | Cyber status | Where / note |
|---|---|---|---|
| SOC object model: alerts, tickets/incidents, timeline, owners, comments, SLA, merge | Argus `backend/tickets/`, `backend/alerts/` | **closed** | `blue_state.py` persistent cases (`add_case_comment`, `assign_case`, `merge_case`, `case_sla_metrics`), `respond/incident.py` |
| CMDB: asset class, criticality, owner/tags feeding prioritisation | Argus `backend/cmdb/` | **closed** | `cmdb.py`; criticality boost in `detect/engine.py`, policy selection in `respond/risk.py` |
| Correlation rules | Argus `backend/correlation/` | **partial** | built-in correlation chains in `detect/engine.py` (`_correlation_signals`); no user-authored correlation-rule DSL |
| Workflows / scheduled automation with history/retries | Argus `backend/workflows/` | **closed** | `workflow_scheduler.py` cron/interval scheduler + durable run ledger + built-in blue tasks |
| External tool policy (allowlist, capability, direction, approval) | Argus `backend/ai_assistant/external_tool_policy.py` | **closed** | `integration_policy.py` default-deny + drift + combined `privilege_gate` |
| Internal tool permissions / RBAC | Argus `backend/ai_assistant/internal_tool_permissions.py`, `accounts/permissions.py` | **partial** | single-user local-first default; no multi-user RBAC stack (documented) |
| Shadow-mode response actions with rollback/caps | Argus response actions | **closed** | `respond/policy.py` shadow default + TTL promotion + hourly cap; `actions.py` rollback/verification; `tests/test_shadow.py` |
| Sigma rules corpus / evaluation | AAD `behaviors/`, `general/`, `generated/`, `deploy/` | **partial→closed** | local Sigma subset engine + 27 starter rules; `sigma_corpus.py` imports third-party packs with provenance disabled-until-reviewed; `export.py` exports Sigma/YARA/Suricata |
| AI-agent behaviour rules (`behaviors/`) | AAD `behaviors/sigma/**` | **closed** | 20 adapted rules + simulators in `detect/behaviors.py`, purple-verified (`tests/test_behaviors.py`) |
| Framework fingerprint folders (`frameworks/**`) | AAD | **deferred (by design)** | detecting other agent frameworks is not the defensible axis for Cyber; skipped per imm.md |
| ATT&CK mapping + coverage | AAD `tools/`, `general/` | **partial** | 27/46 catalogued ATT&CK techniques with rules, all purple-verified; gaps listed in `docs/DEFENSE_COVERAGE.md` |
| ATLAS mapping + catalogue | AAD `tools/atlas-techniques.json` | **closed** | 235 techniques vendored at `tools/atlas/`, 6 mapped/verified (`docs/ATLAS_COVERAGE.md`) |
| Decoys / honey users / canary keys | AAD `decoys/decoy.py` | **closed (local adaptation)** | `decoys.py` host honey files/user spec/canary keys + tripwire detection |
| Threat-intel IOC feeds (1,800+ indicators, STIX) | AAD `iocs/`, `feeds/` | **partial** | `threat_intel_store.py` + `detect/threat_intel.py` JSON/STIX import, O(1) matching, expiry/allowlist; no bundled third-party IOC dump (operator imports feeds) |
| Detection validation / positive+negative tests | AAD `tests/`, `lab/` | **closed (synthetic)** | purple simulations, per-rule tests, confidence/negative tests; synthetic data labelled as such |
| Rule export (Sigma/YARA/Suricata) | AAD `generated/` | **closed** | `detect/export.py` + provenance headers/manifest |
| Cloud decoys | AAD `decoys/` | **partial** | host/on-prem decoys implemented; cloud-specific honey users/Key Vaults not deployed (no cloud credentials) |
| Multi-tenant / Elasticsearch / PostgreSQL scale | Argus stack | **deferred** | conflicts with local-first no-Docker/no-PostgreSQL principle; SQLite scales locally, documented limitation |
| MCP/JSON-RPC AI assistant over tickets/CMDB/observables | Argus `backend/ai_assistant/` | **partial** | CLI/WebUI APIs + `extensibility.py` MCP client; no full Argus-shaped MCP server exposing SOC queries |

## Takeaways

Argus's strongest contribution to Cyber was the **SOC operations object model + governance
patterns** (CMDB, cases, workflows, external allowlist, shadow mode), all adapted clean-room with
attribution. AAD's strongest contribution was the **AI-agent behaviour detection axis, ATLAS
catalogue, decoy design, corpus import/export pattern**, adapted with MIT attribution. Remaining
partials are honest scale/enterprise features incompatible with the local-first constraint, plus
real-world sensor validation.
