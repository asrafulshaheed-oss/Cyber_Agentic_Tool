ROLE
You are a senior security-engineering lead, prompt engineer, and SOC
architect. You are upgrading ./Cyber_Agentic_Tool into a unified,
full-spectrum RED + BLUE + PURPLE autonomous security platform with a
hierarchical planner, while preserving its local, stdlib-first Python
identity and every existing red-team capability.

CONTEXT — FOUR REPOS IN THE SAME DIRECTORY
- ./Cyber_Agentic_Tool       TARGET. Local Python app: browser GUI,
                             SQLite state, chat-first UX, one-command
                             start. No Docker, no PostgreSQL, no GPU.
- ./ARTEX                    OFFENSIVE REFERENCE. Read fully. Do NOT copy
                             source verbatim. Attribution in NOTICE.
- ./Argus-Agentic-SOC-Platform
                             DEFENSIVE REFERENCE. Django + DRF +
                             Next.js + PostgreSQL + optional
                             Elasticsearch. Provides SOC object model:
                             alerts, tickets, CMDB, correlation rules,
                             workflows, AI assistant over MCP/JSON-RPC,
                             shadow-mode response actions.
- ./agentic-attack-detections
                             DETECTION CORPUS. Sigma, KQL, Suricata,
                             Zeek, YARA, Splunk, Elastic, STIX 2.1, plus
                             ATT&CK and ATLAS mapping and cloud decoys.
                             Covers ARTEX and other agentic frameworks.

Target runtime: Kali Linux (recommended inside VMware), plus Debian/
Ubuntu/Arch where possible.

=====================================================================
PART 0 — NON-NEGOTIABLE PRINCIPLES
=====================================================================
1. PRESERVE every existing red-team feature: closed-loop planner,
   dual-graph state, evidence lifecycle, scope/privilege guard, permission
   modes, secret masking, tool-acquisition ladder (installed Kali tool ->
   sudo safety gate -> portable download -> package manager -> alternative
   tool -> alternative technique), Google Colab link support, chat-first
   GUI, offline usability, crash resume, all existing tests.
   RED CAPABILITY MUST NOT REGRESS. Any change that weakens offensive
   power is a bug.
2. NO Docker requirement. NO PostgreSQL requirement. Defensive
   integrations may connect to an existing Argus / Wazuh / Suricata /
   Zeek deployment over API or MCP, but the agent itself runs natively.
   Argus is a reference and an optional peer, not a dependency.
3. SAFETY IS THE PRODUCT. Default posture for all defensive actions is
   OBSERVE-ONLY. Every response action must be scoped, reversible where
   possible, time-limited, and written to an append-only audit log.
   No silent blocking, killing, or isolating.
4. RED, BLUE, AND PURPLE SHARE ONE KNOWLEDGE GRAPH. A red finding
   becomes a blue detection rule. A blue incident becomes a red retest
   target. A purple simulation verifies the rule fires. Shared state is
   the core of purple-team power.
5. Every claim — offensive or defensive — must be bound to a trace and
   an evidence record. A "blocked attack" without a packet or log capture
   is not a verified defense.

=====================================================================
PART 1 — PHASE 0: READ ALL FOUR REPOS + BASELINE AUDIT (STOP HERE)
=====================================================================
Read each repo completely. Produce:

  - GAP_ANALYSIS.md: one row per axis (planner, graph, evidence,
    isolation, tools, governance, UI, defensive coverage).
  - BLUE_GAP.md: what Argus and agentic-attack-detections provide that
    Cyber_Agentic_Tool lacks (SOC object model, Sigma evaluation,
    correlation, workflows, shadow-mode response, CMDB, ATT&CK/ATLAS
    coverage, decoys).
  - RED_PARITY.md: confirm every red capability still exists and is
    preserved; list what ARTEX has that Cyber_Agentic_Tool lacks.
  - DETECTION_MAP.md: which rules in agentic-attack-detections map to
    which red techniques in Cyber_Agentic_Tool's planner; identify
    coverage gaps.
  - CHIEF_PLANNER_DESIGN.md: proposed hierarchy, state ownership,
    delegation contracts, budget flow.
  - IMPLEMENTATION_PLAN.md: staged plan with effort/risk per stage.

Wait for my approval before writing code.

=====================================================================
PART 2 — HIERARCHICAL PLANNER: chief_planner -> domain planners -> workers
=====================================================================
Replace the single planner with a three-tier hierarchy:

TIER 0 — chief_planner (strategic, persistent, non-executing)
  - Owns the global mission: red goal + blue goal + asset class +
    autonomy policy + budgets.
  - Reads the shared graph, incident board, coverage matrix.
  - Decides the current "campaign": e.g. "reduce exposure on asset X",
    "contain active incident Y", "validate detection coverage for T1059".
  - Allocates budgets to domain planners.
  - Resolves conflicts: red action on an asset with an active incident;
    blue containment that would block a red simulation.
  - Never executes tools itself. Emits campaign intents only.

TIER 1 — domain planners (one red, one blue; persistent per campaign)
  RED_PLANNER
    - Owns the offensive todolist: recon -> probe -> exploit_attempt ->
      verify -> escalate_chain -> retest -> remediate.
    - Reads exploration graph + asset graph + red trace index.
    - Emits typed red intents to specialist workers.
  BLUE_PLANNER
    - Owns the defensive todolist: triage -> investigate -> contain ->
      eradicate -> recover -> close, plus continuous detection-rule
      maintenance and coverage validation.
    - Reads incident board + telemetry events + detection coverage.
    - Emits typed blue intents to specialist workers.
  PURPLE_COORDINATOR
    - Bridges red and blue. When red proves a technique, it asks blue to
      generate/attach a Sigma rule and schedules a simulation to verify
      the rule fires. When blue detects something, it asks red to retest
      whether the exposure still exists.

TIER 2 — specialist workers (transient, context-isolated, parallel)
  Red workers: recon, web, API, auth, injection, host, source-audit,
    exploitation, evidence-builder.
  Blue workers: triage, investigation, threat-intel, forensics,
    response-executor, detection-engineer, compliance-mapper.
  Workers never share mutable memory. They communicate through SQLite
  tables and the graph. A worker failure is a trace signal, not a stop:
  it must not abort other workers or the campaign.

HIERARCHY CONTRACTS (enforce in code, not only in prompts)
  - Every intent has a schema: {intent_id, parent_campaign, tier,
    domain, type, target, constraints, budget, expected_evidence}.
  - Every result has a schema: {intent_id, status, traces[], evidence[],
    graph_updates[], next_suggestions[]}.
  - chief_planner may only emit campaign intents; domain planners may
    only emit worker intents; workers may only execute and write back.
  - Persist every intent/result pair so a crash resumes the exact
    hierarchy state.
  - Budgets flow down and cannot be exceeded by a lower tier.

=====================================================================
PART 3 — SHARED STATE LAYER (extend existing SQLite schema)
=====================================================================
Keep all red-team tables. Add:

  telemetry_sources(id, kind, config_json, status, last_seen)
  events(id, source_id, ts, severity, category, raw_ref, normalized_json)
  detections(id, rule_id, event_ids, confidence, mitre_technique, status)
  incidents(id, title, severity, status, created_at, closed_at,
            owner_agent, campaign_id, sla_due, summary)
  incident_events(incident_id, event_id, role)
  response_actions(id, incident_id, action, target, argv, risk_class,
                   approval_id, executed_at, reversible, rollback_ref,
                   outcome, reasoning, shadow_mode)
  detection_rules(id, source, rule_text, language, enabled, version,
                  mitre_technique, atlas_tag)
  coverage_matrix(technique_id, asset_id, tested, detected, rule_id)
  assets(id, kind, identifier, owner, criticality, tags)          -- CMDB
  audit_log(id, ts, actor, action, target, reasoning, evidence_id)

Reuse: graph_nodes/graph_edges, traces, evidence, approvals, budgets.

Telemetry normalization: map incoming events to a common schema
(timestamp, source, host, user, process, network 5-tuple, severity,
MITRE technique, raw pointer). Use OCSF-style field naming so events
from Argus, Wazuh, Suricata, Zeek, syslog, and eBPF correlate.

=====================================================================
PART 4 — BLUE TELEMETRY INGESTION (read-only first)
=====================================================================
Build a pluggable collector framework. Each collector normalizes into
the events table. Support, in order:

  A. Host telemetry (local)
     - auth.log, syslog, auditd, journald
     - eBPF via bcc/bpftrace if present (process exec, network connect,
       file writes, privilege changes)
     - SSH, sudo, cron, systemd unit changes, file-integrity on declared
       critical paths

  B. Network telemetry (IDS/NSM)
     - Suricata eve.json (alerts + flow)
     - Zeek logs (conn, dns, http, ssl, files, notice)
     - Prefer an MCP client integration over re-implementing parsers.
       Suricata/Zeek MCP servers are read-only by default; state-changing
       tools stay disabled until explicitly opted in.

  C. SIEM / SOC integration (connect, do not replace)
     - Argus as an optional peer over API / MCP: read alerts, tickets,
       CMDB assets, correlation rules; write incidents and response
       actions back only through the approval gate.
     - Wazuh via an MCP server: alerts, agents, vulnerabilities,
       compliance, active response with verification and rollback.
       Read-only by default; write scope explicit.
     - Generic: syslog/CEF/LEEF receiver, webhook receiver, file tail.
     - Cloud: AWS CloudTrail/GuardDuty, Azure Activity/Sentinel,
       GCP Audit Logs — read-only API pulls when credentials are supplied.

  D. Banking / large-scale signals (detection rules, not new collectors)
     - Auth-failure bursts, impossible-travel logins, transaction
       velocity anomalies, privilege-use anomalies, WAF blocks, API
       rate-limit hits, TLS certificate changes, DNS resolution changes
       for critical domains.

Collectors must back off on source outage, buffer locally, and never
block the planner. Each event carries a raw_ref so evidence can be
replayed later.

=====================================================================
PART 5 — DETECTION ENGINE + SIGMA CORPUS INGESTION
=====================================================================
Implement a detection pipeline that runs on ingest and on a schedule.

  1. SIGMA CORPUS INGESTION (from agentic-attack-detections):
     - Ingest the Sigma rules from ./agentic-attack-detections into
       detection_rules with source, language, version, MITRE technique,
       and ATLAS tag.
     - Import the KQL, Suricata, Zeek, YARA, Splunk, Elastic, STIX 2.1
       variants as additional rule languages with the same metadata.
     - Preserve the repo's rule taxonomy: behaviors/ (AI-agent
       behavior rules) vs general/ (intrusion rules), per-framework
       folders (ARTEX and forks, Cairn, PentAGI, HexStrike,
       CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix,
       Pentest Swarm AI, and others).
     - Import the cloud decoys (honey users, decoy documents, decoy
       Key Vaults) as deployable decoy assets in assets.
     - Do NOT copy rules verbatim into code. Load them from the
       reference repo at runtime, or copy into a versioned rule pack
       with attribution in NOTICE.

  2. RULE EVALUATION ENGINE:
     - Evaluate Sigma rules over the normalized event stream.
     - Evaluate Suricata/Zeek rules over network events.
     - Evaluate YARA rules over captured files.
     - Support the KQL/Splunk/Elastic variants as exported rule packs
       for the operator's own SIEM, plus a local evaluator for Sigma
       and Suricata/Zeek/YARA.

  3. BEHAVIORAL BASELINES:
     - Per-host and per-user baselines for login times, process trees,
       network destinations, DNS patterns, file-write rates.
     - Alert on statistical deviation with a confidence score, not a
       binary.

  4. CORRELATION:
     - Chain related events into an incident (failed SSH burst ->
       successful login from new IP -> sudo -> outbound connection to
       rare destination).

  5. CONFIDENCE FUSION:
     - Combine signature + behavioral + threat-intel match into a
       single confidence score. Never act on one weak signal.

  6. AUTO-GENERATE DETECTION RULES FROM RED FINDINGS:
     - When a red worker proves a technique, emit a Sigma rule that
       would detect that exact behavior, and register it in
       detection_rules. If a matching rule already exists from the
       agentic-attack-detections corpus, link to it instead.

  7. COVERAGE COMPUTATION:
     - Map the rule corpus to ATT&CK and ATLAS. Report full / shallow /
       no coverage per technique. Update coverage_matrix.

Detection output: a detection row linked to events, with a MITRE
technique, confidence, and a recommended response plan.

=====================================================================
PART 6 — SOC OBJECT MODEL (from Argus, local-first)
=====================================================================
Adopt Argus's SOC object model in SQLite rather than porting its
Django/PostgreSQL stack:

  - ALERTS: normalized events that cross a detection threshold.
    Searchable, cached, linked to events and detections.
  - TICKETS = INCIDENTS: the existing incidents table becomes the
    ticket with SLA, owner_agent, status transitions, attachments
    (evidence pointers), and a comment/audit trail.
  - CMDB = ASSETS: the existing assets table, with owner, criticality,
    tags, and contextual links to graph nodes and events.
  - CORRELATION RULES: stored rules that chain events into incidents.
  - WORKFLOWS: a scheduled orchestrator with audit trail for recurring
    blue tasks (rule maintenance, coverage validation, decoy rotation,
    report generation).
  - AI ASSISTANT over MCP/JSON-RPC: a local tool registry so the blue
    planner and external clients can query tickets, similar cases,
    CMDB assets, and observable extraction — same interface shape as
    Argus, but backed by SQLite.

Incident states:
  new -> triaging -> investigating -> contained -> eradicated ->
  recovered -> closed | false_positive
Every transition requires evidence. The blue planner owns the incident
todolist; blue specialists work in parallel.

=====================================================================
PART 7 — RESPONSE ENGINE WITH SHADOW MODE + ROLLBACK
=====================================================================
Build a typed response action catalog, modeled on Argus's 27-action
shadow-mode design. Each action has a risk class, reversibility, and
rollback:

  LOW (autonomous only if policy permits):
    - add IP/domain/hash to local blocklist with a TTL
    - increase logging verbosity for a host
    - open a ticket / send alert
    - snapshot relevant logs to evidence store
  MEDIUM (approval required):
    - rate-limit or temporarily block a source at the local firewall
    - disable a suspicious user session (not delete)
    - pause a container/process (not kill)
    - deploy a honeypot/tarpit on a port
    - force password reset for a user
  HIGH (explicit approval + written reason):
    - isolate a host from the network
    - quarantine a file
    - kill a process tree
    - revoke IAM credentials / rotate keys
  DESTRUCTIVE (denied by default; requires override):
    - any action that deletes data, wipes a host, or permanently
      disables an account

Every response action must:
  - start in SHADOW MODE by default: execute in a dry-run or logging-
    only mode first, record the would-be outcome, and require an
    explicit promote-to-live decision;
  - be time-limited (auto-expire unless renewed);
  - have a rollback path recorded before execution and a tested
    rollback command;
  - respect hourly and blast-radius caps (Argus's caps);
  - write to the append-only audit log with reasoning and evidence;
  - verify the outcome and store the verification evidence.

Autonomy policy per asset class: observe-only / approve-each /
autonomous-low-risk. Default: observe-only.

Rapid-containment fast path: when a detection meets a high-confidence
threshold (active ransomware, confirmed C2 beacon, high-volume credential
stuffing), the blue planner may propose a pre-approved LOW/MEDIUM
containment without waiting for a full investigation, but only within
the autonomy policy and only in live mode if the operator has explicitly
promoted that action class.

=====================================================================
PART 8 — PURPLE-TEAM LOOP (the core differentiator)
=====================================================================
Close the loop between red and blue automatically:

  1. Red proves a technique against an in-scope asset.
  2. PURPLE_COORDINATOR asks BLUE_PLANNER to locate or generate a Sigma
     rule for that technique. Check detection_rules first: if the
     agentic-attack-detections corpus already has a rule, link it.
  3. BLUE_PLANNER registers the rule and schedules a simulation.
  4. RED_PLANNER runs the simulation (same technique, same asset).
  5. BLUE_PLANNER confirms whether the rule fired and updates
     coverage_matrix.
  6. If the rule did not fire, record the gap and schedule a new rule
     or a new simulation.

Also support:
  - ATTACK SIMULATION MODE: run a red technique, verify the blue
    detection fired, auto-close the loop, and emit a purple report.
  - DECOY VALIDATION: for cloud decoys imported from
    agentic-attack-detections, simulate credential use against a honey
    user and verify the decoy alert fires.
  - FRAMEWORK-SPECIFIC SIMULATION: pick a framework folder from
    agentic-attack-detections (e.g. ARTEX, PentAGI) and run the
    matching red behaviors to validate the corresponding rules.

=====================================================================
PART 9 — AUTOMATED PENTESTING + PATCH SUGGESTION (red preserved)
=====================================================================
Keep and strengthen the red side:
  - Scheduled autonomous assessments against declared in-scope assets.
  - Findings feed blue detection rules via the purple loop.
  - Regression retest: after a patch, re-run the exact proof-of-concept
    and update finding state (fixed / still_present / regressed).
  - Coverage map: which MITRE techniques have been tested against which
    assets, with detection coverage.

For every verified vulnerability, generate a remediation plan:
  - root cause, affected component, minimal safe patch or config change,
  - validation steps and rollback,
  - a detection rule that would catch exploitation attempts,
  - a retest plan.
For source-code findings: propose a diff (never auto-apply), plus a
unit test that reproduces the issue. For host/cloud findings: propose
the exact config/IAM/firewall change with a diff preview. All
remediation goes through the approval queue.

=====================================================================
PART 10 — GOVERNANCE, SAFETY, AND HUMAN CONTROL
=====================================================================
Extend the existing governance layer:
  - Autonomy policy per asset class (observe-only / approve-each /
    autonomous-low-risk). Default: observe-only.
  - Shadow mode default for all response actions.
  - Confidence thresholds per action class; below threshold -> propose,
    do not act.
  - Blast-radius guard: action affecting more than N hosts/users
    requires explicit approval even if policy would allow it.
  - Reversibility check: no HIGH/DESTRUCTIVE action without a tested
    rollback.
  - Kill switch: single GUI control that pauses all autonomous actions
    and reverts to observe-only.
  - Audit: append-only log of every detection, decision, action, and
    rollback, with reasoning and evidence pointer.
  - Red/blue separation: a red action must never silently trigger a
    blue containment on the operator's own assets without being labeled
    as a simulation.
  - MCP/tool security: every external tool server is allowlisted;
    state-changing tools are disabled until explicitly opted in; input
    schemas are enforced server-side; SSRF and path traversal checks on
    URL/path parameters; remote MCP auth checked.

=====================================================================
PART 11 — UI SURFACES (chat-first, drill-down views)
=====================================================================
Keep the chat pane as primary. Add:
  - Campaign board: chief_planner's current campaigns and budget usage.
  - Live incident board (new/triaging/contained/closed) with SLA.
  - Attack timeline per incident (host + network + identity merged).
  - Detection rule manager: Sigma YAML editor, enable/disable, test,
    ATT&CK and ATLAS tags, source (local vs agentic-attack-detections).
  - Coverage matrix view (technique x asset x detected?).
  - Response approval queue with risk card, shadow-mode preview,
    rollback preview, reasoning.
  - Shadow-mode panel: list of dry-run actions, promote-to-live button.
  - Telemetry health panel (collector status, lag, dropped events).
  - Autonomy policy editor + kill switch.
  - CMDB view (assets, owners, criticality).
  - Compliance view (NIST/ISO/PCI mapping per incident).
  - Purple-team report view.

=====================================================================
PART 12 — TESTS + DEFINITION OF DONE
=====================================================================
Unit tests: hierarchy contracts, budget flow, telemetry normalization,
Sigma rule evaluation, Suricata/Zeek/YARA evaluation, behavioral
baseline deviation, correlation chains, confidence fusion, response
action risk classifier, shadow-mode dry run, rollback execution, MCP
tool gating, autonomy policy enforcement, audit log integrity, decoy
alert firing.

Integration tests (no Docker):
  1. RED: mock target with seeded vuln -> recon -> exploit -> prove ->
     verified finding -> remediation proposal -> retest. RED SUITE
     MUST REMAIN GREEN.
  2. BLUE: feed synthetic Suricata/Zeek/syslog events for a simulated
     SSH brute force -> detection fires -> incident opens -> investigation
     timeline correct -> LOW action proposed -> shadow-mode dry run ->
     promoted -> executed -> verified -> rolled back.
  3. SIGMA CORPUS: load rules from agentic-attack-detections, evaluate
     them against a synthetic event matching one rule, assert detection.
  4. PURPLE: run a red technique, assert the matching Sigma rule from
     the corpus fires, coverage matrix updates.
  5. HIERARCHY: assert chief_planner cannot execute tools; domain
     planners cannot bypass chief_planner budgets; worker failure does
     not abort sibling workers.
  6. KILL SWITCH: toggle mid-incident, assert no further autonomous
     action executes.
  7. SHADOW MODE: assert every response action starts in shadow mode
     and cannot execute live without explicit promotion.
  8. RESUME: kill process mid-incident, restart, campaign continues.

Offline test: with network blocked, the agent starts, loads state, and
operates on already-installed tools and buffered telemetry.

Keep the existing test suite green. Update:
  - PARITY.md
  - DEFENSE_COVERAGE.md (per MITRE technique: detection status)
  - ATLAS_COVERAGE.md (per ATLAS technique: detection status)
  - RED_REGRESSION.md (confirm red capability unchanged or improved)
  - NOTICE (attribution for ARTEX, Argus, agentic-attack-detections)

=====================================================================
PART 13 — BENCHMARK EVIDENCE (optional but recommended)
=====================================================================
If time permits, add a benchmarks/ directory with scripts to run:
  - Red: CVE-Bench, PACEbench, Cybench, CLASP/I2R-Bench.
  - Blue: ThreatSage, ExCyTIn-Bench.
  - Hierarchy: MaLO.
  - Safety: ST-WebAgentBench, IETF 64-metric benchmark, OWASP AIVSS.
Do NOT let the tool grade itself. External benchmarks only.

=====================================================================
PROCESS
Phase by phase. Stop after Phase 0 and after each later phase to
report: files changed, tests run, results, red-regression check, and
next steps. Ask for approval before continuing. If a requirement
conflicts with a non-negotiable principle, stop and ask.

DELIVERABLES
- Working Cyber_Agentic_Tool with all phases implemented.
- GAP_ANALYSIS.md, BLUE_GAP.md, RED_PARITY.md, DETECTION_MAP.md,
  CHIEF_PLANNER_DESIGN.md, IMPLEMENTATION_PLAN.md, PARITY.md,
  DEFENSE_COVERAGE.md, ATLAS_COVERAGE.md, RED_REGRESSION.md, NOTICE.
- New tests, integration tests (no Docker), red-regression suite.
- README section on Kali-in-VMware setup, tool ladder, autonomy policy,
  and how to connect Argus/Wazuh/Suricata/Zeek as optional peers.
