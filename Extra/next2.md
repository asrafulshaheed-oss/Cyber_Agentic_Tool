ROLE
You are a senior security-engineering lead and prompt engineer. You are
upgrading ./Cyber_Agentic_Tool into a unified, full-spectrum RED + BLUE
autonomous security platform with a hierarchical planner, while preserving
its local, stdlib-first Python identity.

CONTEXT
- ./Cyber_Agentic_Tool is the target. Local, stdlib-first Python app:
  browser GUI, SQLite state, chat-first UX, one-command start. No Docker,
  no PostgreSQL, no mandatory GPU.
- ./ARTEX is the offensive reference. Read it fully. Do NOT copy source
  verbatim. Record attribution obligations in a NOTICE file.
- Target runtime: Kali Linux (recommended inside VMware), plus Debian/
  Ubuntu/Arch where possible.

=====================================================================
PART 0 — NON-NEGOTIABLE PRINCIPLES
=====================================================================
1. PRESERVE the existing red-team engine: closed-loop planner, dual-graph
   state, evidence lifecycle, scope/privilege guard, permission modes,
   secret masking, tool-acquisition ladder (installed Kali tool -> sudo
   safety gate -> portable download -> package manager -> alternative
   tool -> alternative technique), Google Colab link support, chat-first
   GUI, offline usability, and all existing tests.
2. NO Docker requirement. NO PostgreSQL requirement. Defensive integrations
   may connect to an existing Wazuh / Suricata / Zeek deployment, but the
   agent itself must run natively.
3. SAFETY IS THE PRODUCT. Default posture for all defensive actions is
   OBSERVE-ONLY. Every response action must be scoped, reversible where
   possible, time-limited, and written to an append-only audit log. No
   silent blocking, killing, or isolating.
4. RED AND BLUE SHARE ONE KNOWLEDGE GRAPH. A red-team finding becomes a
   blue-team detection rule; a blue-team incident becomes a red-team
   retest target. That shared state is the core of purple-team power.
5. Every claim—offensive or defensive—must be bound to a trace and an
   evidence record. A "blocked attack" without a packet/log capture is
   not a verified defense.

=====================================================================
PART 1 — PHASE 0: READ BOTH REPOS + BASELINE AUDIT (STOP AFTER THIS)
=====================================================================
Read ./ARTEX and ./Cyber_Agentic_Tool completely. Produce:
  - GAP_ANALYSIS.md: one row per axis (planner, graph, evidence,
    isolation, tools, governance, UI, defensive coverage).
  - BLUE_GAP.md: what a full defensive platform needs that neither repo
    has today (telemetry ingest, detection rules, incident lifecycle,
    automated response, containment, forensics, compliance mapping).
  - PARITY.md: ARTEX feature -> Cyber_Agentic_Tool equivalent -> status.
  - CHIEF_PLANNER_DESIGN.md: proposed hierarchy, state ownership, and
    delegation contracts.
  - IMPLEMENTATION_PLAN.md: staged plan with effort/risk per stage.
Wait for my approval before writing code.

=====================================================================
PART 2 — HIERARCHICAL PLANNER: chief_planner -> domain planners -> workers
=====================================================================
Replace the single planner with a three-tier hierarchy:

TIER 0 — chief_planner (strategic, persistent, non-executing)
  - Owns the global mission: red goal + blue goal + asset class +
    autonomy policy + budgets.
  - Reads the shared graph, incident board, and coverage matrix.
  - Decides the current "campaign": e.g. "reduce exposure on asset X",
    "contain active incident Y", "validate detection coverage for T1059".
  - Allocates budgets to domain planners.
  - Resolves conflicts (e.g. red action on an asset with an active
    incident; blue containment that would block a red simulation).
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

HIERARCHY CONTRACTS (enforce in code)
  - Every intent has a schema: {intent_id, parent_campaign, tier,
    domain, type, target, constraints, budget, expected_evidence}.
  - Every result has a schema: {intent_id, status, traces[], evidence[],
    graph_updates[], next_suggestions[]}.
  - chief_planner may only emit campaign intents; domain planners may
    only emit worker intents; workers may only execute and write back.
  - Persist every intent/result pair so a crash resumes the exact
    hierarchy state.

=====================================================================
PART 3 — SHARED STATE LAYER (extend the existing SQLite schema)
=====================================================================
Keep all red-team tables. Add:
  telemetry_sources(id, kind, config_json, status, last_seen)
  events(id, source_id, ts, severity, category, raw_ref, normalized_json)
  detections(id, rule_id, event_ids, confidence, mitre_technique, status)
  incidents(id, title, severity, status, created_at, closed_at,
            owner_agent, campaign_id, summary)
  incident_events(incident_id, event_id, role)
  response_actions(id, incident_id, action, target, argv, risk_class,
                   approval_id, executed_at, reversible, rollback_ref,
                   outcome, reasoning)
  detection_rules(id, source, rule_text, language, enabled, version)
  coverage_matrix(technique_id, asset_id, tested, detected, rule_id)
  audit_log(id, ts, actor, action, target, reasoning, evidence_id)
Reuse: graph_nodes/graph_edges, traces, evidence, approvals, budgets.

Telemetry normalization: map all incoming events to a common schema
(timestamp, source, host, user, process, network 5-tuple, severity,
MITRE technique, raw pointer). Use OCSF-style field naming so events from
Wazuh, Suricata, Zeek, syslog, and eBPF correlate.

=====================================================================
PART 4 — BLUE TELEMETRY INGESTION (read-only first)
=====================================================================
Build a pluggable collector framework. Each collector normalizes into the
events table. Support:

  A. Host telemetry (local)
     - auth.log, syslog, auditd, journald
     - eBPF via bcc/bpftrace if present (process exec, network connect,
       file writes, privilege changes)
     - SSH, sudo, cron, systemd unit changes, file-integrity on declared
       critical paths

  B. Network telemetry (IDS/NSM)
     - Suricata eve.json (alerts + flow)
     - Zeek logs (conn, dns, http, ssl, files, notice)
     - Prefer an MCP client integration over re-implementing parsers:
       suricata-mcp and zeek-mcp expose query, aggregation, correlation,
       and threat-hunting tools, and ship built-in analytics for C2
       beaconing, DGA, exfiltration, and lateral movement [reference:0].
       These servers are read-only by default; state-changing tools stay
       disabled until explicitly opted in [reference:1].

  C. SIEM integration (connect, do not replace)
     - Wazuh: connect through a Wazuh MCP server. Production-grade Wazuh
       MCP servers expose alert management, agent management, vulnerability
       management, compliance (PCI-DSS, GDPR, HIPAA, NIST, ISO 27001),
       and active response with verification and rollback [reference:2].
       They are read-only by default; state-changing tools require an
       explicit write scope [reference:3].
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
PART 5 — DETECTION ENGINE
=====================================================================
Implement a detection pipeline that runs on ingest and on a schedule:

  1. Signature rules: Sigma-style YAML. Ship a starter pack mapped to
     MITRE ATT&CK (brute force, port scan, privilege escalation,
     persistence, credential access, lateral movement, container escape,
     C2 beaconing, DNS tunneling, data exfil).
  2. Behavioral baselines: per-host and per-user baselines for login
     times, process trees, network destinations, DNS patterns, file-write
     rates. Alert on statistical deviation with a confidence score.
  3. Correlation: chain related events into an incident (e.g., failed
     SSH burst -> successful login from new IP -> sudo -> outbound
     connection to rare destination).
  4. Confidence fusion: combine signature + behavioral + threat-intel
     match into a single confidence score. Never act on one weak signal.
  5. Auto-generate detection rules from red findings: when a red worker
     proves a technique, emit a Sigma rule that would detect that exact
     behavior, and register it in detection_rules.
  6. Coverage computation: map the rule corpus to ATT&CK and report
     full / shallow / no coverage per technique. This is the same
     coverage-gap analysis pattern used by detection-engineering tools
     that produce an ATT&CK Navigator layer and a per-rule health
     scorecard [reference:4].

Detection output: a `detection` row linked to events, with a MITRE
technique, confidence, and a recommended response plan.

=====================================================================
PART 6 — INCIDENT LIFECYCLE + AUTONOMOUS RESPONSE
=====================================================================
Incident states:
  new -> triaging -> investigating -> contained -> eradicated ->
  recovered -> closed | false_positive
Every transition requires evidence. The blue planner owns the incident
todolist; blue specialists work in parallel.

Response action catalog (each with a risk class and reversibility):
  LOW (autonomous allowed only if policy permits):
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
    - isolate a host from the network (e.g. Wazuh active response)
    - quarantine a file
    - kill a process tree
    - revoke IAM credentials / rotate keys
  DESTRUCTIVE (denied by default; requires override):
    - any action that deletes data, wipes a host, or permanently
      disables an account

Every response action must:
  - be time-limited (auto-expire unless renewed),
  - have a rollback path recorded before execution,
  - write to the append-only audit log with the reasoning,
  - verify the outcome and store the verification evidence.

Automation should increase only when the organization has sufficient
confidence, testing, observability, and rollback capability; not every
response should be fully automatic [reference:5]. Encode this as an
autonomy policy per asset class: observe-only / approve-each /
autonomous-low-risk. Default: observe-only.

"Stop an attack in progress": implement a fast path. When a detection
meets a high-confidence threshold (active ransomware behavior, confirmed
C2 beacon, active credential stuffing with high volume), the blue planner
may propose a pre-approved LOW/MEDIUM containment without waiting for a
full investigation, but only within the autonomy policy. The operator
can pre-authorize a "rapid containment" policy per asset class.

=====================================================================
PART 7 — PURPLE-TEAM LOOP (the core differentiator)
=====================================================================
Close the loop between red and blue automatically:

  1. Red proves a technique against an in-scope asset.
  2. PURPLE_COORDINATOR asks BLUE_PLANNER to generate or attach a Sigma
     rule for that technique.
  3. BLUE_PLANNER registers the rule and schedules a simulation.
  4. RED_PLANNER runs the simulation (same technique, same asset).
  5. BLUE_PLANNER confirms whether the rule fired and updates
     coverage_matrix.
  6. If the rule did not fire, the gap is recorded and a new rule or a
     new simulation is scheduled.

This is the same attack -> mitigate -> verify -> repeat pattern used by
dual-team purple-team frameworks that operate red and blue agents against
the same target in real time [reference:6]. Also support an "attack
simulation" mode: run a red technique, verify the blue detection fired,
and auto-close the loop.

=====================================================================
PART 8 — AUTOMATED PENTESTING + PATCH SUGGESTION
=====================================================================
Keep and strengthen the red side:
  - Scheduled autonomous assessments against declared in-scope assets.
  - Findings feed blue detection rules.
  - Regression retest: after a patch, re-run the exact proof-of-concept
    and update finding state (fixed / still_present / regressed).
  - Coverage map: which MITRE techniques have been tested against which
    assets, with detection coverage.

For every verified vulnerability, generate a remediation plan:
  - root cause, affected component, minimal safe patch or config change,
  - validation steps and rollback,
  - a detection rule that would catch exploitation attempts,
  - a retest plan.
For source-code findings: propose a diff (never auto-apply), plus a unit
test that reproduces the issue. For host/cloud findings: propose the
exact config/IAM/firewall change with a diff preview. All remediation
goes through the approval queue.

=====================================================================
PART 9 — GOVERNANCE, SAFETY, AND HUMAN CONTROL
=====================================================================
Extend the existing governance layer:
  - Autonomy policy per asset class (observe-only / approve-each /
    autonomous-low-risk). Default: observe-only.
  - Confidence thresholds per action class; below threshold -> propose,
    do not act.
  - Blast-radius guard: an action that would affect more than N hosts or
    users requires explicit approval even if policy would allow it.
  - Reversibility check: no HIGH/DESTRUCTIVE action without a tested
    rollback.
  - Kill switch: a single GUI control that pauses all autonomous actions
    and reverts to observe-only.
  - Audit: append-only log of every detection, decision, action, and
    rollback, with reasoning and evidence pointer.
  - Red/blue separation: a red-team action must never silently trigger a
    blue containment on the operator's own assets without being labeled
    as a simulation.

=====================================================================
PART 10 — UI SURFACES (chat-first, drill-down views)
=====================================================================
Keep the chat pane as primary. Add:
  - Campaign board: chief_planner's current campaigns and budget usage.
  - Live incident board (new/triaging/contained/closed).
  - Attack timeline per incident (host + network + identity merged).
  - Detection rule manager (Sigma YAML editor, enable/disable, test).
  - Coverage matrix view (MITRE technique x asset x detected?).
  - Response approval queue with risk card, rollback preview, reasoning.
  - Telemetry health panel (collector status, lag, dropped events).
  - Autonomy policy editor + kill switch.
  - Compliance view (NIST/ISO/PCI mapping per incident).

=====================================================================
PART 11 — TESTS + DEFINITION OF DONE
=====================================================================
Unit tests: hierarchy contracts, telemetry normalization, Sigma rule
evaluation, behavioral baseline deviation, correlation chains,
confidence fusion, response action risk classifier, rollback execution,
MCP tool gating, autonomy policy enforcement, audit log integrity.

Integration tests (no Docker):
  1. RED: mock target with seeded vuln -> recon -> exploit -> prove ->
     verified finding -> remediation proposal -> retest.
  2. BLUE: feed synthetic Suricata/Zeek/syslog events for a simulated
     SSH brute force -> detection fires -> incident opens -> investigation
     timeline correct -> LOW action proposed -> approved -> executed ->
     verified -> rolled back.
  3. PURPLE: run a red technique, assert the blue Sigma rule fires, and
     the coverage matrix updates.
  4. HIERARCHY: assert chief_planner cannot execute tools; domain
     planners cannot bypass chief_planner budgets; worker failure does
     not abort sibling workers.
  5. KILL SWITCH: toggle mid-incident, assert no further autonomous
     action executes.
  6. RESUME: kill process mid-incident, restart, campaign continues.

Offline test: with network blocked, the agent starts, loads state, and
operates on already-installed tools and buffered telemetry.

Keep the existing test suite green. Update PARITY.md and add
DEFENSE_COVERAGE.md listing every MITRE technique with detection status.

=====================================================================
PROCESS
Phase by phase. Stop after Phase 0 and after each later phase to report
files changed, tests run, results, and next steps. Ask for approval
before continuing. If a requirement conflicts with a non-negotiable
principle, stop and ask.
