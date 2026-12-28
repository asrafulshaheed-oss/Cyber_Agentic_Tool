# PARITY — ARTEX capability → Cyber_Agentic_Tool equivalent

Status legend: ✅ implemented + tested · ◐ partial / different design with documented reason · — intentionally not copied

Reference: ARTEX is read-only (AGPL-3.0); everything here is a clean-room Python stdlib-first
implementation on top of Cyber_Agentic_Tool's existing SQLite/native-Linux architecture.
No Docker, PostgreSQL, Kubernetes, GPU, or mandatory root.

## 1. Agent loop & orchestration

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Event-driven planner loop with wake-ups, pause/cancel/steer | `planner_loop.py` `AutonomousLoop`: repeated wake-ups, snapshot of graph/todolist/traces/findings/budgets/memory/skills, typed intents only, bounded parallel workers, durable checkpoint per wake-up, `resume(assessment_id)` after process kill | ✅ |
| Typed intents (recon/probe/exploit_attempt/verify/retest/escalate_chain/seek_alternative/conclude) | Enforced by `planner_loop._VALID_INTENTS`; unknown kinds rejected; intents stored in `intents` table with active-dedupe unique index | ✅ |
| Planner consults prior attempts before dispatching | Trace index (`Store.search_traces`, FTS5 + LIKE fallback) queried per (target, technique); duplicate suppression | ✅ |
| Budgets (tokens/turns/tool calls/requests/wall clock/rate/host concurrency) | `budgets` table + `budget_exhausted()`; enforced in loop and HTTP noise governor | ✅ |
| Exhaustion detection / no infinite loops | N consecutive no-progress wake-ups → `exhausted` with reason; max wake-ups/turns/tool/request/token/wall caps | ✅ |
| Dynamic specialist workers | Existing agents (`recon`, `web`, `server`, `host`, `code`, validation, reporting, XSS/SQLi/auth/redirect/traversal/API/CSRF swarm) reused as intent workers; dynamic worker plugins via entry points | ✅ |
| Parallel hypothesis decomposition | `planner_loop._plan` fans out each discovered parameter (no finding yet) into independent `exploit_attempt` workers per technique (XSS/SQLi/open-redirect/traversal/API), each with its own typed intent + objective; external-tool workers resolve through the tool ladder and fall back to the capability map's alternative technique | ✅ |
| Immediate shared graph write-back | `planner_loop._run_batch` awaits `FIRST_COMPLETED` and writes each worker's trace/evidence/graph edges immediately; `_persist_findings` publishes endpoint/param/finding nodes + asset edges as soon as a finding is captured, so concurrent siblings read new knowledge from SQLite without waiting for the batch | ✅ |
| Worker failure / dead-end isolation | Failed, timed-out, budget-exhausted or dead-end workers end only their own branch: intent status `exhausted` with the reason, todo `failed`; siblings continue unaffected | ✅ |
| Per-worker budgets + aggregate task ceiling | Per-worker timeout (`worker_timeout`); aggregate tool-call/request units are atomically reserved in SQLite (`try_reserve_budget`) before dispatch; wall-clock deadline cancels remaining siblings; rate/host-concurrency budget knobs applied to the shared `NoiseGovernor` | ✅ |
| Worker leases / crash recovery | Durable `running` intents are requeued on `resume()`; idempotent SQLite writes; resume test kills a subprocess mid-task | ✅ |
| Cluster-only multi-node scheduling | Not copied — single-host local design | — |

## 2. Durable state, knowledge graph, shared memory

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| PostgreSQL schema/migrations | Versioned SQLite schema (v3) with migrations, WAL, busy timeout, FTS5 with LIKE fallback | ✅ (SQLite instead of PostgreSQL) |
| Asset graph | Persistent `assets` + `asset_edges` tables keyed by target; `upsert_asset/list_assets/asset_edges`; planner snapshot includes prior assets | ✅ |
| Exploration graph | Per-assessment `graph_nodes` + `graph_edges` with evidence_id; written back by workers; planner reads before planning | ✅ |
| Durable todolist | `todolist(task_id, step_id, title, status, owner, evidence_id, ord)` maintained by planner, surfaced in CLI/GUI | ✅ |
| Shared trace store searchable across workers | `traces` + `traces_fts`; raw stdout/stderr as content-addressed masked blobs (`blobs`), `search_traces` | ✅ |
| Shared memory with provenance, untrusted framing, compaction | `memory` table; `extensibility.remember/relevant_memory/compact_memory`; every retrieved note wrapped in `UNTRUSTED_MEMORY_DATA` warning | ✅ |
| Heavyweight graph DB | Not added — SQLite indexes proved sufficient in measured benchmarks | — |

## 3. Native execution sandbox (no Docker)

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Container sandbox, uid drop, cap drop, read-only root, pids/mem/cpu limits | `sandbox.py`: auto-select `bwrap` → `firejail` → `unshare -r -m -n -p` → rlimit fallback. Read-only root, hidden home/root, tmpfs /tmp, per-run scratch, `--cap-drop ALL`, no-network default, rlimits (CPU/AS/NOFILE/FSIZE/NPROC), process-group kill, output cap + streaming sha256 | ✅ (native namespaces instead of Docker) |
| Seccomp-bpf default profile | Applied via `seccomp.py` on the rlimit pre-exec path and through an in-workspace helper for bwrap/unshare (syscall deny-list + inet-socket block when `network=False`); firejail `--seccomp` when selected. Full bwrap `--seccomp-fd` injection not implemented | ◐ |
| cgroup v2 CPU/mem/pids limits | Not delegated automatically; rlimits + wall-clock timeout + process-group kill bound runaway tools. Rootless cgroup delegation is not available on every target distro | ◐ |
| Sandbox cannot be disabled for convenience | `AGENTIC_KALI_SANDBOX_BACKEND=off` and invalid values are ignored; `Supervisor` and every shell path route through `SandboxRunner` | ✅ |
| Firejail/Landlock-specific profiles | Firejail backend supported when installed; `landlock.py` applies filesystem write confinement on the rlimit tier (fail-closed if unavailable) | ✅ / ◐ |

## 4. Egress control, noise governance, traffic capture & evidence

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Deny-by-default egress allowlist from scope | `egress_guard.py` `EgressGuard` derived from `ScopeManager`; metadata/link-local/multicast hard-denied; DNS resolve + pin + rebinding check, fail closed | ✅ |
| Per-task network namespace + nftables rules | Sandboxed tools get their own netns by default (`network=False`); network tools explicitly opt in. Per-task nftables rules inside a netns require root — not used; HTTP-layer allowlist + netns isolation instead | ◐ |
| Denials surfaced as signal | `egress_denials` table + audit log + GUI Autonomy panel | ✅ |
| Noise governor (token bucket, jitter, 429/503 backoff, dedupe, host concurrency) | `NoiseGovernor` in `egress_guard.py`, wired into `HttpSession` and recording proxy | ✅ |
| Recording HTTP(S) proxy + local CA MITM | `traffic.py` stdlib asyncio CONNECT/HTTP recording proxy with allowlist, pacing and raw masked logging; with `mitm=True` + `openssl` generates a local CA (`proxy_ca/`, 0700/0600) and per-host leaf certs to record allowlisted HTTPS exchanges; without openssl CONNECT tunnels are allowlist-checked and logged only (never opened). Cyber's own HTTP traffic is captured directly in `HttpSession` | ✅ (requires openssl) |
| Content-addressed masked evidence blobs | `BlobStore` sha256 paths 0600, masking at write time (`Authorization`, `Cookie`, `Set-Cookie`, keys/tokens), `verify_evidence` re-hash | ✅ |
| Evidence bound to findings; fail-closed lifecycle | `evidence_links`, `evidence` rows with `trace_id`/`sha256`/`path`; `transition_finding` refuses `verified` without replayable evidence | ✅ |
| Replay with edits | `traffic.replay_exchange` re-issues captured request through scope+egress client with header/body overrides, re-records exchange | ✅ |
| Retest & finding lifecycle | `retest_finding` replays exact proof, diffs status/body, updates `still_present` / `fixed`; CLI `retest`, GUI Retest button, planner verify/retest intents | ✅ |
| Authenticated sessions / browser takeover | `auth_sessions.py`: Netscape/JSON cookie import (target-filtered, expired dropped) or headless Chromium through the recording proxy with stdlib WebSocket CDP cookie capture; wired into `HttpSession`, planner probes and replay (live capture requires Chromium) | ✅ / ◐ |

## 5. Native + portable tool ecosystem

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Built-in tool catalog / discovery | `tools_registry.py` discovers 15+ Kali tools (`which` + `--version` probe); system tools always preferred | ✅ |
| Portable tool manifest (name/version/url/sha256/size/extract/bin/verify/license/trust) | `tools/manifest.json` with 22 candidate tools; versioned, hashable (`manifest_hash()` recorded in task payloads) | ✅ |
| Verified download & extraction | `tool_manager.py`: HTTPS trusted hosts only, redirect host check, size cap, re-hash on disk before extraction, safe zip/tar extraction (traversal/symlink/device reject), explicit approval gate, install/verify/remove, rollback on failure | ✅ |
| Hardcoded release checksums | Manifest ships entries **unpinned** (`sha256=""`) because checksums were not independently verified in this environment; unpinned entries are refused. Pin a direct release URL + sha256 via `data/tool_manifest_override.json` (or `AGENTIC_KALI_TOOL_MANIFEST_OVERRIDE`) to enable install — never fetches "latest" silently | ◐ |
| GPG signature verification | Optional per manifest entry (`signature_url`, `gpg_key_url`, `gpg_key_fingerprint`): detached signature verified in isolated temporary GNUPGHOME (0700) with fingerprint pin, fail closed, result recorded in `.installed.json` and rechecked by `verify`; requires `gpg`. Entries without signature fields rely on sha256 pin + HTTPS allowlist | ✅ (optional) |
| Per-task PATH assembled from declared tools, sandbox-mapped | `ToolManager.sandbox_env/path_env` maps managed bins into bwrap/unshare view; `Supervisor` applies it per run | ✅ |
| CLI + GUI tool manager | `tools search/install/verify/list/remove`, `tools resolve <name> [--capability] [--arg ...] [--approved-install] [--approved-sudo] [--needs-root]`, `tools package-search <q>`, `tools capabilities`; GUI Tools → Portable tool manager + `/api/tools/capabilities|package-search|resolve` | ✅ |
| 5-rung deterministic tool-resolution ladder (T0-T4) | `tool_resolver.ToolResolver.resolve`: (1) PATH non-root → sandbox; (2) pinned portable → verified download → sandbox (unpinned refused with missing pin fields); (3) installed-but-root → risk classifier → native-TTY `sudo -- <argv>` through sandbox interactive containment; no TTY → skip rung; (4) read-only package-manager search (apt-cache/dnf/pacman/zypper) → show candidates → install only on explicit confirmation through same risk gate; (5) unavailable → report + capability-map alternative. Every rung is logged as audit + `tool_resolution` trace with `meta.rung` | ✅ (Cyber design — exceeds ARTEX's single Docker model) |
| Hard-coded privilege risk classifier + sudo gate | `privilege_gate.py`: SAFE / CAUTION / DESTRUCTIVE deterministic deny-list (system-dir recursive rm/chmod/chown, block-device dd/mkfs/fdisk/parted/wipefs, shutdown/reboot/systemctl poweroff, iptables/nft/ufw flush, `/etc/passwd|shadow|sudoers` edits, core package removal, kill -9 1, userdel, passwd other users, root shells, `curl|sh`, writes outside scratch, out-of-scope targets). DESTRUCTIVE always refused; CAUTION needs explicit approval; `SudoSafetyGate` renders `sudo -- <argv>`, requires a real TTY, and never reads/captures/stores/logs the password (no `-S`, no stdin pipe; only command + exit status logged) | ✅ |
| Capability map + alternative substitution | `tools/capabilities.json` (17 jobs: port scan, service fingerprint, web fuzz, dir brute, subdomain enum, vuln scan, SQLi, XSS, SSRF, auth bypass, password audit, TLS audit, screenshot, content discovery, parameter discovery, host audit, source audit) with primary / portable / package / alternative tool / alternative technique; rung-5 results feed typed `seek_alternative` and requeue an internal-technique worker | ✅ |

## 6. Extensibility

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Skills (markdown/JSON with tools + prompt fragment) | `extensibility.py`: `parse_skill_text`, `load_skills`, relevance scoring by triggers/targets, prompt framed as `UNTRUSTED_SKILL_DATA`; CLI `skills list`, GUI Extensions | ✅ |
| Per-target/project memory | `memory` table + relevance retrieval + compaction; CLI `memory list/search/add/compact`, GUI Extensions | ✅ |
| MCP client | `MCPStdioClient` + `MCPHttpClient` + `MCPManager`; exact-argv approval gate, tool allowlist, redaction, trace records; CLI `mcp servers/tools/call` | ✅ |
| External worker plugins | Python entry points group `agentic_kali.workers`, disabled by default, explicit env allowlist; results still go through normal guard/budget path; CLI `plugins list` | ✅ |
| Hooks | Not implemented | — |

## 7. Governance, UI, observability

| ARTEX capability | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Approval queue with UI | `approvals` table, `create/match/decide_approval`, planner parks/requeues, CLI `approvals list/show/approve/deny`, GUI Autonomy → Approve/Deny | ✅ |
| Scope gate / target confirmation / PrivilegeGuard | Preserved and strengthened; no bypass flag added; new autonomy routes go through the same `PolicyEngine`, scope and approval model | ✅ |
| Secret masking | Masking at write time in traffic blobs, evidence, reports, audit; MCP result redaction | ✅ |
| UI: graph, todolist, traces, traffic, approvals, tools, retest, budgets | Browser GUI views **Autonomy** (graph/todolist/intents/budget/approvals/lifecycle/egress denials), **Traces & Traffic** (search + exchange viewer), **Extensions**, **Tools → Portable tool manager**, **Findings → Evidence replay** (`/findings/<id>/evidence`), plus existing Chat/Tasks/Findings/Sessions/Models/Stats | ✅ |
| Web UI browser automation / CDP | `auth_sessions.py`: headless Chromium launched through the recording proxy, cookies captured over CDP with a stdlib WebSocket client; cookie export import (Netscape/JSON) wired into `HttpSession`, planner probes and replay | ✅ |
| LLM Chief Planner | `chief_planner.py`: optional advisory strategic planner over `ctx.router`; deterministic validation (typed intents, scope, known findings, bypass-key stripping), deterministic lifecycle floor + authoritative conclusions, fallback on timeout/error/invalid JSON/mock-only | ✅ (Cyber design) |
| Outcome metrics | `metrics.py`: time-to-first-discovery, time-to-first-verified, reproduction rate, duplicate investigation rate, requests/tokens per verified finding, RSS/CPU, recoveries; stored in finalize result + `metrics` trace | ✅ (Cyber design) |

## 8. Testing, CI, performance

| Requirement | Status |
|---|---|
| Unit tests for planner loop, graph write-back, sandbox, proxy recording, manifest verification, budgets, approval rules | ✅ (`tests/test_planner_loop.py`, `test_sandbox.py`, `test_egress_guard.py`, `test_traffic.py`, `test_tool_manager.py`, `test_extensibility.py`, `test_webui.py`) |
| Local mock vulnerable app integration (recon → find → prove with recorded traffic → verified → retest → report, no Docker) | ✅ `test_planner_integration_vuln_lab_proved_lifecycle_and_report` |
| Kill process mid-task + resume | ✅ `test_planner_resume_after_process_kill` |
| Offline operation | ✅ full suite runs with `AGENTIC_KALI_OFFLINE=1` |
| Adversarial sandbox escape / egress bypass / unconfirmed target | ✅ `tests/test_adversarial.py`: fs read/write escape, dangerous syscalls, socket egress (strong + degraded rlimit backends), backend-downgrade regression, metadata/DNS-rebinding/proxy denials, LLM + direct-worker scope expansion, classifier chaining (`bash -lc`, `env`, `command`, `timeout`, `xargs`), LLM bypass keys, tool tamper/TOCTOU |
| LLM chief planner / progress / evidence / memory / GPG / metrics tests | ✅ `test_chief_planner.py`, `test_progress.py`, `test_evidence_intel.py`, `test_memory.py`, `test_gpg_tools.py`, `test_metrics.py` |
| CI workflow (lint, unit tests, offline integration) | ✅ `.github/workflows/ci.yml` |
| Measured performance docs | ✅ `docs/BENCHMARK_RESULTS.md`, `docs/PERFORMANCE_ARCHITECTURE.md`, `docs/ALGORITHM_COMPLEXITY.md` |

## Known limitations (honest list)

1. **TLS interception**: local CA + per-host leaf certificates implemented in `RecordingProxy` (`mitm=True`) using the `openssl` CLI; records allowlisted HTTPS CONNECT exchanges. Requires `openssl`; without it the proxy falls back to allowlist-checked tunnel logging (never open). Upstream TLS verification uses system CAs unless an explicit `upstream_ca` is supplied.
2. **Portable manifest pins**: no checksum was fabricated; operator must supply verified pins via override before install is enabled.
3. **cgroup v2 / seccomp / Landlock**: seccomp-bpf (deny-list + inet-socket block for `network=False`) and Landlock (rlimit tier) are applied when the kernel supports them; cgroup v2 limits are applied only when a writable delegated cgroup is available; isolation level (`strong`/`medium`/`degraded`) is reported per run and verified by a startup self-test.
4. **Authenticated sessions / browser takeover**: cookie export import (Netscape/JSON) and headless Chromium CDP capture are wired into `HttpSession`, planner probes and replay; live browser capture requires Chromium installed.
5. **GPG signature verification**: optional per manifest entry (`signature_url`, `gpg_key_url`, `gpg_key_fingerprint`); verified in an isolated temporary keyring via `gpg` before extraction; requires `gpg` installed. Entries without signature fields still rely on the sha256 pin + HTTPS host allowlist.
6. **Multi-node / distributed workers**: intentionally single-host (local-first constraint).
7. **Privileged (sudo) execution containment tier**: unprivileged user-namespace backends cannot execute a setuid `sudo` binary, so the interactive sudo path uses `SandboxRunner.run_interactive` (rlimit tier: scrubbed env, private scratch cwd/HOME/TMPDIR, rlimits, new process group, timeout kill, TTY inherited, output never captured). All non-sudo tools still use the strongest namespace backend.
8. **Password handling**: by design there is no application password-collection dialog and no `sudo -S`; authentication is owned entirely by the OS `sudo` prompt on the operator's terminal. Headless/API runs skip rung 3 (and package installs) and proceed to alternatives.

## 9. Blue team / SIEM / XDR / SOAR — Cyber-only differentiation (ARTEX is pentest-only)

ARTEX has no telemetry ingestion, detection engine, incident lifecycle, governed response or purple-team
loop. The following capabilities are Cyber_Agentic_Tool's own design (local, stdlib-first, shared SQLite
state and asset graph, no Docker / no new SIEM infrastructure).

| Capability (l.md / m.md / n.md) | Cyber_Agentic_Tool implementation | Status |
|---|---|---|
| Detection ingestion: host (auth.log, syslog, auditd, journald, osquery) | `detect/connectors.py` parsers → canonical OCSF-style events (`events` table), deterministic ids, source health | ✅ |
| Detection ingestion: network (Suricata EVE, Zeek, traffic capture) | `parse_suricata_eve`, `parse_zeek_log`, `parse_traffic_exchange` | ✅ |
| SIEM integration (Wazuh REST, generic syslog/CEF/LEEF/webhook, Elastic ECS, CloudTrail read-only) | `fetch_wazuh_alerts` (HTTPS, TLS verification never disabled), `parse_cef_line`, `parse_leef_line`, `parse_elastic_ecs`, `parse_cloudtrail_record`, generic JSON | ✅ (connect, not replace) |
| Canonical event schema + MITRE ATT&CK tagging | `detect/schema.py`, `detect/mitre.py` curated catalog + Sigma-rule→ATT&CK mapping | ✅ |
| Same asset/exploration graph for red + blue | `alerts`/`detections`/`incidents` in `store.py` + persistent asset graph edges (`has_alert`, `blue_alert_raised_on_finding`) | ✅ |
| Sigma-style YAML rules + starter pack | `detect/sigma.py` parser/evaluator (modifiers, conditions, aggregation) + 27 rules in `tools/detection_rules/`, each with a passing purple simulation | ✅ (subset) |
| Behavioral baselines + correlation + confidence fusion | login hours/new process/new destination/DGA/new sudo user; brute→success→sudo→outbound, port scan, DNS tunnel, C2 beacon, exfil volume, multi-source login, file-write burst; noisy-OR fusion (single weak signal never alerts) | ✅ |
| Auto-generate detection rule from red-team finding | `DetectionEngine.rule_from_finding` (called on verify / patch suggest / purple scenario) | ✅ |
| Scope invariant (Section 0) | `detect/scope.py` resolves every event/action against scope + asset graph; out-of-scope logged + "out of scope, no action taken"; no bypass flag; urgency cannot change it | ✅ |
| Incident lifecycle with evidence-required transitions + timeline | `respond/incident.py` `IncidentManager` (new→triaging→investigating→contained→eradicated→recovered→closed/false_positive), `incident_timeline` with tier + reversal | ✅ |
| Blue specialist agents | TriageAgent, InvestigationAgent, ThreatIntelAgent, ForensicsAgent, ResponseAgent, ComplianceAgent (deterministic, evidence-bound) | ✅ |
| Response risk-tier classifier (SAFE/CAUTION/DESTRUCTIVE) | `respond/risk.py` deterministic catalog; urgency/emergency/override never downgrade; PID+hash kill rule; blast-radius guard; DESTRUCTIVE always human-only | ✅ |
| SAFE response actions | egress TTL block (persistent), rate-limit existing hook/WAF/governor, forensic snapshot, notify, raise priority, open incident, increase logging, enrich IOC | ✅ |
| CAUTION response actions (approval-gated, rollback recorded) | isolate_host (reversible nft/iptables), kill_process (PID+sha256), disable_account (lock/unlock), quarantine_file (move/restore), rotate_credential (existing hook), pause_container (hook) | ✅ |
| DESTRUCTIVE actions refused, human-only recommendation | classifier refuses automation; timeline records recommendation | ✅ |
| Autonomy policy (observe-only default → approve-each → autonomous-low-risk), confidence thresholds, blast radius, kill switch | `respond/policy.py`, `autonomy_policies`, `system_flags`, GUI/CLI kill switch | ✅ |
| Append-only audit ledger | hash-chained `audit_log` + SQLite UPDATE/DELETE triggers + `verify_audit_chain` | ✅ |
| Red/blue separation | simulation context never executes real containment; simulation events labelled provenance | ✅ |
| Defender planner (same validated-intent pipeline + scope check + deterministic fallback) | `defender_planner.py` DefenderPlanner + DefenderLoop (durable intents, LLM advisory validation, bypass-key stripping) | ✅ |
| Purple team: simulation, red-finding scenario, coverage matrix, DEFENSE_COVERAGE.md | `respond/purple.py`, `docs/DEFENSE_COVERAGE.md` | ✅ |
| Patch/remediation pipeline (diffs, CVE/CVSS, never auto-apply, staging-only apply+test) | `respond/remediation.py`, `patch` CLI, SOC API | ✅ |
| Compliance mapping (NIST CSF 2.0 / SP 800-61 / ISO 27001 / PCI-DSS / GDPR) | `respond/compliance.py` (guidance only, explicit disclaimer) | ✅ |
| SOC UI (incident board, timeline, rule manager, response queue, telemetry health, coverage matrix, policy + kill switch, audit, compliance) | WebUI **SOC / Blue Team** view + `/api/soc/*` endpoints | ✅ |
| CLI (`siem`, `detect`, `incident`, `respond`, `purple`, `patch`, `defend`) | `cli.py` | ✅ |
| MCP defensive servers (Wazuh MCP, zeek-mcp) | Existing approval-gated MCP client (`extensibility.py`) can attach any MCP server, and `integration_policy.py` enforces an external-system allowlist (default deny); dedicated Wazuh/zeek MCP adapters not bundled | ◐ |
| Cloud connectors (AWS/Azure/GCP live APIs, Kubernetes) | Parsers for CloudTrail, Azure Activity, GCP Audit, M365, Kubernetes audit and Docker events are implemented + tested offline; credentialed live cloud API polling not bundled | ◐ |
| Scheduled assessments / attack-simulation scheduler | `workflow_scheduler.py` cron/interval scheduler with durable run ledger (detect sweep, decoy check, SLA escalate, intel purge, coverage refresh); CLI/WebUI; purple simulations also runnable on demand and from workflow tasks | ✅ |
| Enterprise-scale event storage (PostgreSQL/OpenSearch/ClickHouse) | SQLite indexed event store for local single-host deployment | ◐ (intentional local-first) |
| Multi-tenant / remote agents / distributed workers | Single-host local design | — (intentional) |

Known blue-team limitations are listed in `docs/BLUE_TEAM.md` §10 (Sigma subset, coarse governor fallback
for rate limiting, account lock scope, hook-dependent actions, guidance-only compliance mapping).

## 10. Unified planner, purple coverage and KPIs (this round)

| Capability (next1-3) | Cyber_Agentic_Tool implementation | Status |
|---|---|---|
| One top-level planner owning red + blue sub-planners | `unified_planner.py` `UnifiedPlanner` over `chief_planner.py` + `defender_planner.py` | ✅ |
| Objective classification + decomposition (red / blue / combined / purple) | `classify_objective` + `deterministic_subplans`; tested route matrix | ✅ |
| Cross-informing through shared graph (alert ↔ finding priority) | `session_context` + `informed_by`; blue priority 0 on verified-finding asset; red priority 0 on live-alert target | ✅ |
| LLM advisory + deterministic validation + fallback at top tier | shared `chief_planner.provider_ready`, untrusted snapshot, `validate_subplans` (scope/domain/tasks/bypass-key strip/clamp) | ✅ |
| Durable campaigns | `campaigns` table (current schema v8), audit entries, CLI/WebUI list/show/resume | ✅ |
| Closed-loop replan (new graph info changes plan) | `UnifiedPlanner.replan`: purple rule_from_finding sub-plan for rule-less verified finding; blue triage add/boost/attach on alerts; `replan_changes` + audit; idempotent | ✅ |
| Red+blue siblings under one shared budget, failure isolated | `UnifiedLoop`: `asyncio` siblings, shared campaign budget/deadline, per-sibling exception isolation, exhaustion handling | ✅ |
| Purple-team-gated coverage growth | +13 rules (27 total), every rule has synthetic event + purple test; 27/27 purple-verified; doc generated by `scripts/generate_defense_coverage.py`; CI fails on `tested_not_detected` | ✅ |
| Coverage matrix table (technique × asset) | `coverage_matrix` table updated by purple harness | ✅ |
| Cross-session continuity | `continuity.py` `session_context` + `remember_session`; target-isolated prior observations | ✅ |
| Real blue/purple KPIs | `metrics.collect_blue_kpis`: MTTD, MTTR per risk tier, per-rule purple + triage TP/FP/precision, red→blue feedback rate; CLI `kpis`, WebUI SOC KPI strip | ✅ |
| Campaign board + KPI UI | SOC view campaign panel (Plan/Run/Replan/list) + KPI strip; `/api/campaigns*`, `/api/soc/kpis` | ✅ |
| Sandbox degraded tier fail-closed | rlimit requires Landlock + seccomp (net-deny) else refuses; child layer failure marker | ✅ |
| Remaining gaps | coverage 27/46 ATT&CK (27/27 purple-verified), ATLAS 6 mapped/verified, behaviour axis 20 rules; combined-campaign blue coverage review advises, does not auto-author rules; single-host SQLite; no live cloud API credential polling / distributed sensors; no full Sigma correlation language | ◐ / — |

Tests: `tests/test_unified_planner.py` (11), `tests/test_metrics.py` KPI test, `tests/test_purple.py`
coverage-table test, `tests/test_blue_cli.py` campaign/KPI test, `tests/test_webui.py` SOC extension,
`tests/test_adversarial.py` fail-closed refusal tests. Full suite: **503 passed** (~86 s).

## 11. Full-spectrum upgrade (im.md / imm.md / imi.md round)

| Capability | Implementation | Status |
|---|---|---|
| Threat-intel subsystem (JSON/STIX 2.1, expiry/revocation, allowlist, O(1) matching) | `threat_intel_store.py`, `detect/threat_intel.py`; fixed `.items()`-on-list bug | ✅ |
| Durable ingestion pipeline (checkpoints, bounded backpressure queue, retries, dead letters, health/lag, run ledger) | `detect/pipeline.py` | ✅ |
| Expanded connectors (Windows/Sysmon/WEF/PowerShell/Defender/Entra/M365/Azure/GCP/K8s/Docker/Splunk/Sentinel) | `detect/connectors_ext.py` | ✅ |
| AI-agent behaviour detection axis (20 rules + ATLAS mapping) | `detect/behaviors.py`, `tools/atlas/` (MIT-adapted) | ✅ |
| Rule export (Sigma/YARA/Suricata) + Sigma corpus import | `detect/export.py`, `detect/sigma_corpus.py` | ✅ |
| Host decoys / honeytokens + CMDB + persistent cases + scheduled workflows + integration allowlist | `decoys.py`, `cmdb.py`, `blue_state.py`, `workflow_scheduler.py`, `integration_policy.py` | ✅ (Apache-2.0/MIT attribution) |
| Shadow-mode response default + TTL promotion + hourly cap | `respond/policy.py`, `respond/actions.py`, CLI/WebUI | ✅ |
| Sandbox `unshare` write-confinement fix + fail-closed rlimit tier | `sandbox.py`, `tests/test_sandbox.py`, `tests/test_adversarial.py` | ✅ |
| Script-generated ATLAS coverage + reproducible blue benchmarks | `scripts/generate_atlas_coverage.py`, `docs/ATLAS_COVERAGE.md`, `benchmarks/bench_blue.py`, `docs/PERFORMANCE_BENCHMARKS.md` | ✅ |
| Missing audit/architecture/ops docs from im.md + imi.md | `docs/REFERENCE_ARCHITECTURE_AUDIT.md`, `DEFENSIVE_GAP_ANALYSIS.md`, `INTEGRATION_ARCHITECTURE.md`, `IMPLEMENTATION_ROADMAP.md`, `BLUE_TEAM_ARCHITECTURE.md`, `PURPLE_TEAM_ARCHITECTURE.md`, `DETECTION_ENGINEERING.md`, `THREAT_INTELLIGENCE.md`, `TELEMETRY_INTEGRATIONS.md`, `SOC_OPERATIONS.md`, `RESPONSE_GOVERNANCE.md`, `DETECTION_COVERAGE.md`, `RED_REGRESSION.md`, `BLUE_GAP.md`, `RED_PARITY.md`, `DETECTION_MAP.md`, `CHIEF_PLANNER_DESIGN.md`, `IMPLEMENTATION_PLAN.md` | ✅ |
