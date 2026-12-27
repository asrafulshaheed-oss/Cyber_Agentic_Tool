# Blue Team / SIEM / Incident Response (SOC)

Cyber_Agentic_Tool is a full-spectrum **red + blue + purple** platform. The blue-team side shares the
same SQLite database, persistent asset graph and evidence store as the red-team side — no Docker, no
PostgreSQL, no new background services, stdlib-first.

## 1. Architecture

```
telemetry sources ──▶ detect/connectors.py ──▶ canonical OCSF-style events (events table)
                                                   │
                              Section 0 scope invariant (detect/scope.py)
                              out-of-scope ──▶ logged + alert(in_scope=0) "out of scope, no action taken"
                                                   │
                        detect/engine.py: Sigma rules + behavioral baselines +
                        correlation chains + threat-intel + noisy-OR confidence fusion
                                                   │
                    detections ──▶ alerts (same asset graph as red findings)
                                                   │
                      incidents (new→triaging→investigating→contained→
                                 eradicated→recovered→closed|false_positive)
                                                   │
                    respond/risk.py (SAFE/CAUTION/DESTRUCTIVE) + policy.py
                    (autonomy level, confidence, blast radius, kill switch)
                                                   │
        SAFE autonomous/approved ──▶ actions.py (egress block, rate limit, snapshot,
                                      notify, raise, open incident, increase logging)
        CAUTION approval queue   ──▶ isolate host / kill PID+hash / disable account /
                                      quarantine file / rotate credential
        DESTRUCTIVE              ──▶ refused; human-only recommendation in report
                                                   │
              append-only hash-chained audit_log + incident_timeline + evidence
```

### Modules
| Module | Responsibility |
|---|---|
| `agentic_kali/blue_state.py` | Schema-v4 mixin: telemetry sources, events, detections, alerts, detection rules, incidents, timeline, response actions, append-only audit ledger, autonomy policies, flags, defensive denies |
| `agentic_kali/detect/schema.py` | Canonical OCSF-style event model, severity/timestamp/IP normalization, deterministic event ids |
| `agentic_kali/detect/mitre.py` | Curated MITRE ATT&CK technique catalog + Sigma-rule→ATT&CK keyword/tag mapping |
| `agentic_kali/detect/connectors.py` | Pluggable parsers + file/line/traffic/Wazuh REST ingestion |
| `agentic_kali/detect/sigma.py` | Stdlib Sigma YAML subset parser + evaluator (modifiers, boolean conditions, `1 of`/`all of`, aggregation) |
| `agentic_kali/detect/engine.py` | DetectionEngine: signature, baselines, correlation, fusion, alerts, red-team boost, auto rule from finding, telemetry health |
| `agentic_kali/detect/scope.py` | Section 0 scope/asset-graph resolver (cached) |
| `agentic_kali/respond/risk.py` | Deterministic response-action classifier + catalog |
| `agentic_kali/respond/policy.py` | Autonomy policy, confidence threshold, blast radius, kill switch, simulation separation |
| `agentic_kali/respond/actions.py` | ResponseExecutor + SystemEnforcer: execution, verification, approval queue, rollback |
| `agentic_kali/respond/incident.py` | IncidentManager + blue specialist agents + board |
| `agentic_kali/respond/compliance.py` | NIST CSF 2.0 / NIST SP 800-61 / ISO 27001:2022 / PCI-DSS 4.0 / GDPR mapping |
| `agentic_kali/respond/remediation.py` | Patch/config/dependency suggestions, CVE/CVSS tagging, staging-only apply |
| `agentic_kali/respond/purple.py` | Safe synthetic adversary emulation, red-finding scenario, coverage matrix |
| `agentic_kali/defender_planner.py` | DefenderPlanner (LLM advisory + deterministic validation) + DefenderLoop |
| `agentic_kali/unified_planner.py` | Top-level Chief Security Planner: red/blue/combined/purple classification, decomposition, durable campaigns, replan, `UnifiedLoop` |
| `agentic_kali/continuity.py` | Cross-session context for a target + redacted per-target session memory notes |
| `agentic_kali/metrics.py` | Run metrics + `collect_blue_kpis` (MTTD, MTTR per tier, rule TP/FP, red→blue feedback) |
| `scripts/generate_defense_coverage.py` | Regenerates `docs/DEFENSE_COVERAGE.md` from the real purple harness |
| `tools/detection_rules/` | 27 starter Sigma-style rules (each with a passing purple simulation) |

## 2. Telemetry ingestion

Connectors normalize into one event schema: `ts, source_id, category, action, outcome, severity,
host, asset, user, process, process_hash, src_ip, dst_ip, src_port, dst_port, protocol, technique,
confidence, raw_ref, raw_preview, provenance, tenant, in_scope, message, metadata`.

| Source | Parser | Notes |
|---|---|---|
| Linux auth.log / secure | `parse_auth_line` | sshd failed/invalid/accepted, sudo, su, pam failure, useradd, cron, systemd, sessions |
| syslog | `parse_syslog_line` | priority→severity, delegates auth patterns |
| auditd | `parse_auditd_line` | EXECVE, SYSCALL, USER_AUTH/USER_LOGIN/USER_CMD, CONFIG_CHANGE/SERVICE_* |
| journald | `parse_journald_json` | `__REALTIME_TIMESTAMP`, unit/ident, delegates auth patterns |
| osquery | `parse_osquery_json` | process_events, socket_events, file_events, logged_in_users |
| Suricata EVE | `parse_suricata_eve` | alert (severity 1–3, ATT&CK metadata), flow, dns, http, tls, fileinfo, ssh |
| Zeek | `parse_zeek_log` | `#fields` TSV; log type from `#path`, source id or field inference; conn/dns/http/ssl/files/notice/ssh/weird |
| CEF / LEEF | `parse_cef_line`, `parse_leef_line` | extension key=value parsing, severity scales |
| Wazuh | `parse_wazuh_alert`, `fetch_wazuh_alerts` | JSON alert shape; read-only HTTPS REST pull (TLS verification never disabled) |
| Elastic ECS | `parse_elastic_ecs` | event/host/user/source/destination/threat |
| CloudTrail | `parse_cloudtrail_record` | read-only records; suspicious control-plane actions mapped to ATT&CK |
| Cyber traffic capture | `parse_traffic_exchange` | captured HTTP exchanges → web events |

Ingestion is idempotent: deterministic event ids mean re-ingesting the same log line does not duplicate
events, detections or alerts.

## 3. Detection engine

- **Signature rules** — Sigma-style YAML. Supported: metadata (title/id/level/description/tags/logsource),
  `detection` selections (maps, lists of maps, keyword lists), `condition` (`and/or/not`, parentheses,
  `1 of selection*`, `all of them`), aggregation suffix `| count(selection) by field >= N`, and field
  modifiers `contains, startswith, endswith, re, exists, gt/gte/lt/lte, cidr, base64, all, nocase, windash`.
- **Starter pack** (`tools/detection_rules/`): SSH brute force, SSH accepted, sudo, reverse shell,
  credential access, web exploit, IDS scan, DNS tunneling, C2 beacon, account created, cron persistence,
  log tampering, ransomware extension, cloud control-plane.
- **Behavioral baselines** — login outside the user's baseline hours, new process for host, new external
  destination, DGA-like DNS query, new sudo user on host.
- **Correlation chains** — brute force → success → sudo → outbound; port scan (≥10 ports/120 s);
  DNS tunneling (long labels/TXT burst); C2 beacon regularity (interval CV ≤ 0.25); exfil volume spike;
  multi-source login; file-write burst.
- **Confidence fusion** — noisy-OR over weighted signals (`signature 1.0`, `correlation 0.95`,
  `threat_intel 0.9`, `behavioral 0.6`). A single signal is never inflated; a single weak signal
  (< 0.7) is recorded as `observed` but never raises an alert.
- **Shared graph** — alerts link to the asset (`has_alert`) and to verified red findings on the same asset
  (`blue_alert_raised_on_finding`). A verified finding boosts existing alert priority (−2) and confidence
  (+0.1), and auto-generates a Sigma rule for the exploitation behavior.
- **Out-of-scope telemetry** — stored with `in_scope=0`, surfaced as an alert with status
  `out_of_scope` and message `out of scope, no action taken`, audited; never detected or acted on.

## 4. Response risk tiers (see also `docs/SECURITY_ARCHITECTURE.md`)

| Tier | Catalog actions | Execution rule |
|---|---|---|
| SAFE | `block_ip`, `block_domain`, `rate_limit_source`, `snapshot_evidence`, `notify_user`, `raise_priority`, `open_incident`, `increase_logging`, `enrich_ioc` | Autonomous only under `autonomous_low_risk`, confidence ≥ threshold, blast radius within policy, kill switch off; logged + timeline |
| CAUTION | `isolate_host`, `kill_process`, `disable_account`, `rotate_credential`, `quarantine_file`, `pause_container` | Always requires explicit approval (approval is bound to action + target); rollback recorded before acting; verified outcome |
| DESTRUCTIVE | `wipe_host`, `reimage_host`, `restore_from_backup`, `take_production_offline`, `delete_data`, `cluster_wide_credential_rotation`, `delete_account`, `disable_account_permanent`, `broadcast_kill_processes`, unknown actions, blast radius > 1 asset | Never automated; human-only recommendation |

Hard rules enforced by the classifier (independent of the LLM):
- urgency/emergency/override/skip_approval context never downgrades a tier;
- `kill_process` requires numeric PID + full 64-hex sha256 binary match; name/pattern kills are DESTRUCTIVE;
- `disable_account` on `root`/system is DESTRUCTIVE; missing user is DESTRUCTIVE;
- `quarantine_file` on protected system paths (raw or symlink-resolved realpath) is DESTRUCTIVE;
- `block_ip`/`block_domain`/`rate_limit_source` require an explicit indicator;
- `isolate_host` blast radius must be exactly one confirmed asset;
- unknown action → DESTRUCTIVE (fail closed).

### Autonomy policy
- `observe_only` (default): everything is proposed/recommended, nothing executes.
- `approve_each`: SAFE and CAUTION wait in the approval queue (optional `rapid_containment` allows
  pre-approved SAFE containment above max(threshold, 0.9)).
- `autonomous_low_risk`: SAFE actions execute autonomously within threshold + blast radius; CAUTION still
  requires explicit approval.
- Kill switch: pauses all state-changing actions (observe-only); read-only observability
  (notify/snapshot/enrich/raise/open) remains allowed.

### Execution details
- `block_ip`/`block_domain`: defensive deny-list with TTL at `egress_guard.py`'s existing enforcement point,
  persisted in SQLite (`defensive_denies`) so blocks survive process restart and can be rolled back.
- `rate_limit_source`: uses an operator-configured `ctx.rate_limit_hook(indicator, rate, ttl, restore=False)`
  or an existing WAF config file, falling back to the existing in-process `NoiseGovernor` rate (coarse).
  A new WAF is never created.
- `snapshot_evidence`: captures asset events, incident timeline, `ps`/`ss` state into an append-only evidence row.
- `isolate_host`: exact reversible nftables (table `cyber_isolate`, chain `isolate`, loopback + optional
  `management_ip` accept, drop, jump) or iptables (`CYBER_ISOLATE`) commands; rollback command recorded
  before execution and executed by `rollback()`.
- `kill_process`: hashes `/proc/<pid>/exe`, compares to the supplied sha256, re-checks the executable
  target immediately before SIGTERM (PID-reuse/TOCTOU mitigation), waits for termination.
- `disable_account`: `usermod -L` / rollback `usermod -U` (requires privileged backend).
- `quarantine_file`: moves file into a quarantine directory; rollback moves it back.
- `rotate_credential`: only via `ctx.rotation_hooks` (existing rotation mechanism); fails closed otherwise.
- `pause_container`: requires an operator-configured container runtime hook; fails closed otherwise.
- Privileged operations run through `ctx.sudo_gate` (native-TTY sudo) or an injected runner; without one
  the action fails closed and is reported as failed — never reported as applied.

## 5. Incident lifecycle + blue agents

States: `new → triaging → investigating → contained → eradicated → recovered → closed | false_positive`.
Every transition requires an append-only evidence row (fail closed otherwise). Each timeline entry records
what was observed, ATT&CK technique, action taken/recommended, risk tier, reversal procedure and evidence id.

Blue agents (deterministic, evidence-bound):
- **TriageAgent** — severity/confidence, dedupe against open incidents, affected assets/identities, suggested actions.
- **InvestigationAgent** — event/host/network/identity pivot, attack timeline, root-cause hypothesis,
  facts vs hypotheses, red-finding context.
- **ThreatIntelAgent** — local IOC enrichment with confidence (never auto-trusted).
- **ForensicsAgent** — volatile evidence snapshot before containment.
- **ResponseAgent** — deterministic response plan per technique.
- **ComplianceAgent** — NIST/ISO/PCI/GDPR mapping (guidance only).

## 6. Defender planner loop

`defender_planner.py` implements the same validated-intent pipeline for defensive objectives:
- deterministic intents: `triage, investigate, snapshot, contain, eradicate, recover, close,
  false_positive, notify, patch_suggest, hunt, conclude`;
- durable intents in the shared `intents` table (`task_id = D-...`);
- optional LLM advisory planner (same router pattern as `chief_planner.py`) with deterministic validation:
  typed kinds only, target must resolve in scope/asset graph, known alert/incident/finding ids only,
  bypass keys stripped (`approved`, `skip_approval`, `urgent`, `emergency`, `override`, `sudo`, ...),
  priority clamped, deterministic conclusions authoritative, automatic fallback on timeout/error/invalid
  JSON/mock-only provider.

## 7. Purple team + remediation

- `purple simulate <Txxxx> --asset <in-scope asset>` generates safe synthetic telemetry (no network
  packets), ingests it, verifies whether a detection/alert fired for the technique and records a
  `purple_test` evidence row + asset-graph edges, and updates the latest outcome in `coverage_matrix`.
- `purple scenario <finding-id>` generates a Sigma rule from a red finding, simulates the exploit pattern,
  and verifies the blue detection fired.
- `purple coverage` / `docs/DEFENSE_COVERAGE.md` show technique × asset × detected status backed by
  stored evidence. The doc is generated by `scripts/generate_defense_coverage.py` (temp DB + real
  harness); **27/46 catalogued techniques have a rule and 27/27 are purple-verified**.
- **Unified planner**: combined objectives ("assess and harden this asset") dispatch red assessment +
  blue detection-coverage review (or the governed defender loop when live alerts exist); "triage this
  alert" routes blue-only and cross-informs severity with linked red findings. After each round,
  `replan` adds/boosts blue triage sub-plans on new alerts and adds purple validation sub-plans for
  verified findings without rules.
- **KPIs**: `kpis` CLI / `GET /api/soc/kpis` / SOC KPI strip surface MTTD, MTTR per risk tier, per-rule
  purple + triage TP/FP and the red→blue feedback rate (definitions in `docs/SECURITY_ARCHITECTURE.md` §6.6).
- `patch suggest <finding-id>` produces root cause, affected component, unified diff (source/config/
  dependency), validation steps, rollback, detection rule and retest plan, with CVE and CVSS tagging.
  Nothing is auto-applied. `patch apply-staging <id> --staging-dir DIR` writes the diff + patched files
  into a staging output directory and optionally runs a test command there; production is refused.

## 8. CLI / WebUI / API

See README sections **Blue team / SIEM / incident response (SOC)** and **CLI reference**, and the WebUI
**SOC / Blue Team** view. Mutating WebUI routes require the `X-Requested-With: agentic-kali` header.

## 9. Tests

- `tests/test_detect.py` — schema, every connector, Sigma parser/modifiers/aggregation, scope invariant,
  asset-graph scope, correlation chains, baselines, confidence fusion, red-blue shared graph, auto rule,
  telemetry health.
- `tests/test_respond.py` — must-refuse / must-allow classifier matrix, urgency/emergency cannot downgrade,
  out-of-scope refusal (including tied to in-scope incident), observe-only default, autonomous SAFE
  execute/verify/rollback, kill switch, CAUTION approval gate + deny + approval reuse prevention,
  PID+hash kill, disable account/quarantine/rotate, simulation separation, audit append-only/tamper,
  incident lifecycle + evidence requirement + compliance + approval flow + response plans.
- `tests/test_purple.py` — simulated techniques detected, weak-signal observed-only, out-of-scope refusal,
  no real containment, red-finding scenario, coverage matrix/markdown.
- `tests/test_remediation.py` — patch classes, CVE/CVSS tagging, staging-only apply, production refusal.
- `tests/test_defender.py` — validation/stripping, LLM fallback paths, observe-only vs autonomous loop,
  kill switch, out-of-scope alert refusal, validated LLM intent execution.
- `tests/test_blue_cli.py` — end-to-end CLI flow + patch/purple scenario + unified campaign/kpis.
- `tests/test_unified_planner.py` — classification/decomposition, LLM validation/fallback, cross-informed
  priority, replan plan changes, continuity isolation, parallel siblings, failure isolation, shared
  budget cancellation, closed-loop purple scenario, blue triage end-to-end.
- `tests/test_metrics.py` — run metrics + blue/purple KPI computation (MTTD/MTTR/TP-FP/feedback).
- `tests/test_webui.py::test_gui_soc_blue_team_surfaces` — SOC API/GUI flow, KPI/campaign routes + CSRF guards.

## 10. Honest limitations

- Sigma support is a deliberate subset (no full Sigma correlation/`near`/`sequence` language, no taxonomy
  modifiers beyond those listed).
- Behavioral baselines are lightweight statistical checks over stored events (no long-running ML model).
- `rate_limit_source` without a configured hook/WAF config falls back to the coarse in-process governor rate.
- `disable_account` locks the password (`usermod -L`) and does not revoke SSH keys/tokens by itself.
- `pause_container` and `rotate_credential` require operator-configured hooks; they fail closed otherwise.
- Host isolation requires a privileged firewall backend (native-TTY sudo gate or injected runner).
- Cloud ingestion is local/exported CloudTrail record parsing plus read-only HTTPS WAF pull; no cloud API
  write actions.
- Compliance mapping is guidance for human review, not a certification.
- Event storage is SQLite (indexed, deduplicated); enterprise-scale storage backends are out of scope for
  the local single-host deployment.
- Purple coverage is 27/46 catalogued techniques; remaining gaps are listed honestly in
  `docs/DEFENSE_COVERAGE.md`.
- Combined-campaign blue "coverage review" is advisory (reports covered/gap techniques + recommendations);
  only verified red findings auto-generate Sigma rules (via the purple scenario).
- KPI values are computed only from existing rows (no fabricated baselines); MTTD depends on event
  timestamps and MTTR only includes actions with a recorded execution time.
