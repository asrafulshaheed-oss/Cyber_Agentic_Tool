# CYBER AGENT — ULTIMATE MASTER ENGINEERING PROMPT
## Build a Unified Autonomous Red Team + Blue Team + Purple Team + SIEM + XDR + SOAR Security Intelligence Platform

---

# 0. YOUR ROLE AND MISSION

Act as a principal cybersecurity architect, autonomous-agent researcher, senior Python engineer, red-team specialist, blue-team specialist, SIEM/XDR/SOAR architect, incident-response engineer, cloud-security engineer and performance engineer.

Your mission is to transform the existing `Cyber_Agentic_Tool` repository into an exceptionally capable, unified autonomous cybersecurity platform.

This is not a chatbot that runs security tools.

This is not merely a penetration-testing wrapper.

This is not merely a log-monitoring dashboard.

Build a coordinated security intelligence system that can understand an environment, assess its security, discover weaknesses, monitor its behavior, investigate incidents, detect attacks, coordinate defensive responses, recommend patches and validate the effectiveness of its own defenses.

The platform must combine:

- Autonomous Red Team.
- Autonomous Blue Team.
- Purple Team continuous validation.
- SIEM and security analytics.
- XDR and endpoint monitoring.
- SOAR and incident response.
- Vulnerability management.
- Source-code security intelligence.
- Cloud security.
- Threat intelligence.
- Automated remediation recommendations.
- Centralized strategic planning.
- Evidence-based autonomous execution.

The ultimate objective is to create one intelligent platform that can continuously improve the security posture of authorized environments.

Do not claim that the platform can prevent every attack or protect infrastructure without adequate telemetry, permissions and integrations. Design for measurable security outcomes.

# 1. REPOSITORIES AND DEVELOPMENT ENVIRONMENT

Target repository:

`./Cyber_Agentic_Tool`

Reference repository:

`./ARTEX`

Both repositories may be available in the same parent directory.

Use ARTEX as an architectural reference for sophisticated autonomous offensive planning, evidence collection, worker coordination, source intelligence and browser-based security assessment.

IMPORTANT:

- Do not copy ARTEX source code without first verifying its license and complying with its requirements.
- Use a clean-room implementation of architectural ideas.
- Preserve attribution obligations in NOTICE where applicable.
- Do not sacrifice Cyber Agent's existing functionality to imitate ARTEX.
- Do not replace working modules simply because an alternative architecture looks cleaner.

## Existing Cyber Agent functionality to preserve

Inspect the actual current repository before modifying anything.

The existing architecture includes:

- `chief_planner.py`
- `planner_loop.py`
- `defender_planner.py`
- `store.py`
- Asset graph and exploration graph.
- Findings and evidence lifecycle.
- Evidence validator and traffic recording.
- Egress enforcement and scope management.
- Privilege gate.
- Native process sandbox.
- Tool manager and verified tool acquisition.
- Specialist workers and parallel hypotheses.
- Shared memory and metrics.
- MCP integration.
- Browser GUI and CLI.
- Blue-team detection subsystem.
- Blue-team incident and response subsystem.
- Purple-team simulation and coverage.
- Patch and remediation suggestions.

The latest inspected repository snapshot is commit `1b9c661`.

Do not assume this list is complete. Inspect the latest source code and Git history before planning modifications.

**Non-negotiable:** extend the actual application. Do not produce a second application, disconnected demo, collection of placeholder classes or documentation-only implementation.

# 2. THE MOST IMPORTANT TASK: REBUILD THE CENTRAL PLANNING ARCHITECTURE

This is the highest-priority architectural improvement.

I want one genuinely intelligent, unified planning system.

The `chief_planner.py` module must become the central strategic intelligence layer of Cyber Agent.

Do not create multiple competing chief planners.

Do not allow the Red Team and Blue Team to independently manage conflicting objectives.

Do not allow an LLM to directly execute arbitrary actions or override security policy.

## 2.1 One Chief Security Planner

Evolve the existing `agentic_kali/chief_planner.py` into the authoritative Chief Security Planner.

Its responsibilities include:

1. Understand the user's objective.
2. Understand the current security environment.
3. Retrieve relevant knowledge from persistent memory and the asset graph.
4. Inspect previous findings, alerts, incidents and remediation history.
5. Identify what is unknown.
6. Form and rank hypotheses.
7. Identify the most valuable next actions.
8. Generate a structured execution plan.
9. Delegate tasks to the correct specialist agents.
10. Allocate execution budgets and available tools.
11. Monitor worker progress.
12. Validate returned evidence.
13. Determine whether an objective has actually been achieved.
14. Re-plan when the environment or evidence changes.
15. Stop when the objective is satisfied, unsafe, impossible or exhausted.

It must coordinate all four operating modes:

**RED MODE**

Authorized security assessments, penetration testing, vulnerability discovery, source-code investigation and controlled verification.

**BLUE MODE**

Security monitoring, detection, threat hunting, incident investigation, containment recommendations and approved defensive response.

**PURPLE MODE**

Coordinated Red/Blue exercises, detection validation, detection-gap discovery and continuous defensive improvement.

**CONTINUOUS SECURITY MODE**

Long-running security posture assessment, telemetry monitoring, scheduled authorized assessments, vulnerability tracking, alert triage and remediation verification.

Users must be able to request an objective in natural language without needing to understand the internal agent architecture.

## 2.2 One planning contract

Establish a shared, strongly validated intent and task schema.

Reuse existing models wherever possible. Do not create duplicate abstractions.

A plan should represent:

- Plan ID and version.
- Objective.
- Operating mode.
- Authorized asset references.
- Required capabilities.
- Task dependencies.
- Priority.
- Risk classification.
- Resource budget.
- Time budget.
- Preconditions.
- Expected outputs.
- Required evidence.
- Success conditions.
- Failure conditions.
- Retry conditions.
- Rollback requirements.
- Approval requirements.
- Expiration and cancellation state.

Every intent must be typed.

Examples of intent categories:

- discover_assets
- assess_exposure
- investigate_source
- verify_vulnerability
- analyze_telemetry
- investigate_alert
- correlate_incident
- hunt_threat
- generate_detection
- simulate_detection
- propose_remediation
- retest_remediation
- propose_containment
- execute_approved_response
- update_security_posture

These are examples, not a reason to discard existing intent types.

Every intent must identify its domain, target, required capability, expected result and policy requirements.

The planner must reject unknown, malformed, ambiguous or unauthorized intents.

## 2.3 Three-layer planning architecture

Separate intelligence from authority.

**Layer A — Strategic reasoning**

The LLM analyzes the environment, prioritizes objectives, generates hypotheses, chooses possible actions and proposes an execution plan.

**Layer B — Deterministic plan compiler and validator**

Convert planner output into a validated execution plan.

Validate:

- Target authorization.
- Asset identity.
- Required capabilities.
- Intent schema.
- Dependencies.
- Risk level.
- Resource limits.
- Approval state.
- Execution mode.
- Tool availability.
- Evidence requirements.
- Policy restrictions.

Remove invalid intents rather than attempting to execute them.

**Layer C — Execution and verification**

The runtime dispatches valid work to specialist agents.

Workers execute bounded tasks using approved tools. Returned results are evaluated against actual evidence and task success criteria.

The LLM must never be the authority that grants itself permission.

## 2.4 Integrate defender_planner.py

Do not leave `defender_planner.py` as a competing strategic planner.

Refactor it into a defensive planning adapter, specialist planning component or compatibility layer controlled by the central Chief Security Planner.

The final architecture must have:

- One central strategic planner.
- One shared intent contract.
- One shared policy and authorization framework.
- One execution orchestration system.
- Specialized Red, Blue and Purple workers.

The Blue Team may retain domain-specific reasoning and workflows, but it must not independently bypass the Chief Planner or governance layer.

Preserve public interfaces with adapters where necessary.

## 2.5 Intelligent closed-loop planning

Implement a genuine observe → reason → plan → validate → execute → verify → learn cycle.

The planner should repeatedly:

1. Capture the current system state.
2. Determine what changed since the previous iteration.
3. Compare expected and actual outcomes.
4. Identify unfinished objectives.
5. Detect missing evidence.
6. Identify failed assumptions.
7. Recalculate priorities.
8. Decide whether to continue, re-plan, request approval or terminate.
9. Update persistent state.

It must have explicit stagnation detection.

Do not endlessly repeat failed actions.

Use:

- Progress signatures.
- Hypothesis tracking.
- Attempt history.
- Duplicate-action prevention.
- Dependency tracking.
- Exponential backoff where appropriate.
- Bounded retries.
- Task expiration.
- Resource-aware scheduling.
- Recovery after application restart.

A task is not complete because an LLM says it is complete.

A task is complete only when its predefined success conditions are supported by evidence.

## 2.6 Planning quality and prioritization

Prioritize tasks using a transparent scoring model that considers:

- Security risk.
- Confidence.
- Potential impact.
- Asset criticality.
- Exploitability evidence.
- Detection confidence.
- Incident urgency.
- Dependency importance.
- Expected information gain.
- Operational disruption risk.
- Resource cost.
- Time sensitivity.

Do not let an arbitrary LLM-generated priority override deterministic risk controls.

The planner should explain why it selected an action and what evidence would cause it to change direction.

# 3. SPECIALIST MULTI-AGENT ARCHITECTURE

Build specialist teams under the central Chief Security Planner.

Agents should have clear responsibilities and limited capabilities.

Do not create dozens of agents that duplicate one another.

## RED TEAM

### A. Reconnaissance specialist

Authorized asset and service discovery, technology fingerprinting, application mapping and attack-surface inventory.

### B. Web application security specialist

Web security, API assessment, authentication and authorization checks, configuration weaknesses and secure validation of vulnerabilities.

### C. Network security specialist

Network exposure, service configuration, segmentation weaknesses and controlled infrastructure assessment.

### D. Source-code intelligence specialist

Static source analysis, dangerous API identification, dependency assessment, route reachability, data-flow analysis and source-to-live-evidence correlation.

### E. Authentication and session security specialist

Authorized assessment of authentication, session management, access-control weaknesses and configuration.

### F. Vulnerability verification specialist

Reproduce candidate findings using controlled, non-destructive evidence.

Distinguish confirmed vulnerabilities from theoretical weaknesses, scanner output and unverified hypotheses.

### G. Red Team reporting specialist

Produce clear reports with severity, confidence, affected assets, reproduction evidence, business impact and remediation guidance.

## BLUE TEAM

### A. Security monitoring specialist

Monitor registered and authorized environments.

### B. Alert triage specialist

Deduplicate, classify, prioritize and correlate alerts.

### C. Threat hunting specialist

Identify suspicious behavior through event history, behavioral baselines and threat indicators.

### D. Incident investigation specialist

Build timelines, connect related events, identify affected systems and distinguish evidence from hypotheses.

### E. Threat intelligence specialist

Enrich indicators using trusted local and optional external sources.

Preserve source attribution and confidence.

### F. Endpoint defense specialist

Analyze host events, processes, system changes and endpoint alerts.

### G. Network defense specialist

Analyze connections, network alerts, suspicious DNS behavior and traffic anomalies.

### H. Cloud defense specialist

Analyze identity activity, cloud audit events, network exposure and suspicious infrastructure changes.

### I. Incident response specialist

Create evidence-based response plans and execute only permitted actions through the deterministic governance system.

### J. Remediation specialist

Recommend patches, configuration corrections, dependency upgrades and recovery validation.

## PURPLE TEAM

### A. Attack simulation coordinator

Run safe, synthetic or explicitly authorized security scenarios.

### B. Detection validation specialist

Determine whether corresponding defensive detections fire correctly.

### C. Detection engineering specialist

Improve Sigma-style rules, correlation logic and coverage.

### D. Security gap analyst

Identify techniques and attack paths with insufficient detection or prevention coverage.

### E. Continuous validation specialist

Retest defensive improvements and maintain coverage history.

## Specialist-agent requirements

Every specialist must declare:

- Purpose.
- Input schema.
- Output schema.
- Capabilities.
- Required permissions.
- Risk category.
- Dependencies.
- Timeout.
- Resource budget.
- Expected evidence.
- Error handling.
- Cancellation behavior.

Use bounded concurrency.

Never allow a worker to acquire unrestricted authority merely because another agent delegated a task.

# 4. RED TEAM: ADVANCED AUTONOMOUS SECURITY ASSESSMENT

Make the offensive engine exceptionally capable within explicit authorization and Rules of Engagement.

Improve the existing planning, reconnaissance, worker execution, source intelligence, evidence and verification architecture.

Required capabilities:

1. Asset and attack-surface discovery.
2. Service and application inventory.
3. Web application assessment.
4. API security assessment.
5. Network exposure assessment.
6. Authentication and authorization assessment.
7. Source-code security analysis.
8. Dependency and known-CVE analysis.
9. Security configuration review.
10. Vulnerability correlation.
11. Controlled vulnerability verification.
12. Evidence-backed reporting.
13. Patch recommendations.
14. Regression testing after remediation.
15. Security posture tracking.

## Intelligent assessment

The Red Team must not simply execute every available scanner.

It should understand the target architecture and select suitable checks.

For example:

- A web application should receive application-specific checks.
- An API should receive API-specific security checks.
- A Linux host should receive relevant system security checks.
- A cloud account should receive cloud security checks.
- A source repository should receive code and dependency analysis.

Use the Chief Planner to prioritize the next meaningful assessment.

## Finding lifecycle

Implement a reliable lifecycle:

`candidate → investigated → verified | rejected | accepted_risk → remediated → retested`

Every confirmed vulnerability must include:

- Finding ID.
- Affected asset.
- Affected component.
- Severity.
- Confidence.
- CVE/CVSS where applicable.
- Evidence references.
- Reproduction explanation.
- Root-cause analysis.
- Impact.
- Remediation.
- Retest criteria.

Do not confuse severity with confidence.

A critical-looking scanner message is not automatically a confirmed critical vulnerability.

## Advanced source intelligence

Go beyond simple pattern matching.

Where feasible, support:

- Call graph analysis.
- Data-flow analysis.
- Taint propagation.
- Dangerous API detection.
- Authentication and authorization flow analysis.
- Route discovery.
- Request parameter tracking.
- Dependency reachability.
- Configuration analysis.
- Source-to-runtime correlation.

Produce leads, not findings, until the required verification evidence exists.

## Browser and authenticated testing

Preserve and improve the existing browser assessment architecture.

Support authorized authenticated testing, reliable session handling, browser evidence and session expiry.

Protect credentials and authentication artifacts.

Do not disable upstream TLS verification as a convenience.

## Offensive safety

All active testing must obey:

- Explicit Rules of Engagement.
- Asset and target scope.
- Rate limits.
- Request budgets.
- Safe testing limits.
- Stop conditions.
- Human approval for high-impact operations.

Never introduce destructive exploitation, credential theft, unauthorized persistence, stealth mechanisms or uncontrolled lateral movement.

Use safe, non-destructive proof of vulnerability.

# 5. BLUE TEAM: ADVANCED SIEM AND SECURITY INTELLIGENCE

The defensive engine must evolve beyond log parsing into a reliable continuous monitoring platform.

Keep the existing `agentic_kali/detect/` and `agentic_kali/respond/` systems and integrate them with the central planner.

## 5.1 Telemetry ingestion architecture

Build a modular ingestion pipeline.

Support, where applicable:

**Linux**

- journald
- syslog
- auth.log
- auditd
- osquery
- process and service monitoring
- file-integrity events

**Windows**

- Windows Event Log
- Sysmon
- Security events
- PowerShell operational logs
- Defender alerts
- endpoint telemetry from authorized integrations

**Network**

- Suricata EVE JSON
- Zeek logs
- Firewall events
- DNS telemetry
- Network-flow records
- Existing traffic recorder

**SIEM and security products**

- Wazuh
- Elastic
- OpenSearch
- Generic webhook.
- Syslog.
- CEF.
- LEEF.
- Operator-provided integrations.

**Cloud**

- AWS CloudTrail and GuardDuty findings.
- Azure Activity Logs and Microsoft Sentinel integrations.
- GCP Audit Logs and security findings.

Implement real connectors where supported.

Clearly distinguish:

- File parser.
- Polling API connector.
- Streaming connector.
- Webhook receiver.
- Remote sensor.
- Read-only integration.
- Response-capable integration.

Do not describe a parser as a complete real-time cloud connector.

## 5.2 Event normalization

Use a well-defined canonical event schema informed by OCSF.

Include, where available:

- Timestamp.
- Event source.
- Tenant.
- Host.
- Asset ID.
- User and identity.
- Process and parent process.
- File information.
- Source and destination IP.
- Ports and protocol.
- DNS information.
- HTTP metadata.
- Event category.
- Action and outcome.
- Severity.
- MITRE ATT&CK technique.
- Confidence.
- Raw evidence reference.
- Provenance.
- Ingestion timestamp.

Preserve original raw data securely.

Normalization must never discard important forensic information.

## 5.3 Reliable ingestion

Implement:

- Streaming or incremental ingestion.
- Bounded queues.
- Backpressure.
- Batch processing.
- Duplicate detection.
- Event ordering where needed.
- Retry and exponential backoff.
- Collector health.
- Dropped-event counters.
- Source heartbeat.
- Buffering during temporary outages.
- Recovery after restart.
- Retention and rotation.

One failed telemetry source must not crash the entire platform.

Do not silently discard security events.

## 5.4 Detection engine

Strengthen the existing Sigma-style detection engine.

Support a documented Sigma subset and improve compatibility through well-tested rule evaluation.

Implement:

- Signature-based detections.
- Time-window correlation.
- Multi-event correlation.
- Sequence-based detections.
- Per-user baselines.
- Per-host baselines.
- Process behavior changes.
- New destination detection.
- Unusual authentication patterns.
- Privilege-use anomalies.
- Suspicious service changes.
- Cloud identity anomalies.
- Network behavior anomalies.
- Data-transfer anomaly indicators.

Use MITRE ATT&CK mapping with traceable rule provenance.

Do not invent technique mappings.

## 5.5 Correlation and attack-chain analysis

This is a major priority.

Identify related events across identity, host, network, application and cloud sources.

Build timelines and graph relationships.

For example, connect suspicious authentication, unexpected privilege use, abnormal process behavior and unusual outbound connections into one investigation hypothesis.

Do not declare an attack chain confirmed simply because events occur near one another.

Use:

- Time windows.
- Entity relationships.
- Event provenance.
- Confidence.
- Context.
- Contradictory evidence.
- Alternative explanations.

Store the reasoning behind every correlation.

## 5.6 Behavioral detection and confidence

Build baselines carefully.

Distinguish between normal behavior, unusual behavior and verified malicious activity.

Use explainable scoring.

Avoid treating a numerical anomaly score as proof of an attack.

Include:

- Confidence.
- Severity.
- Evidence count.
- Detection sources.
- Correlation explanation.
- False-positive feedback.
- Analyst disposition.

Make thresholds configurable and measurable.

# 6. XDR: ENDPOINT, NETWORK, IDENTITY AND CLOUD

Build the platform so it can eventually protect multiple authorized systems rather than only the machine on which Cyber Agent runs.

Use a secure modular sensor/agent architecture.

## Endpoint sensors

Create a clearly separated lightweight sensor design for Linux and Windows.

Features should include, where permitted:

- Process execution telemetry.
- Authentication events.
- Privilege changes.
- Service changes.
- File-integrity events.
- Network connection metadata.
- Security log collection.
- Sensor health.
- Secure agent communication.

Do not require a heavyweight agent on every endpoint.

## Remote management

Design:

- Agent registration.
- Device identity.
- Mutual authentication.
- Encrypted transport.
- Signed configuration.
- Heartbeats.
- Version compatibility.
- Revocation.
- Remote policy management.
- Secure event forwarding.

A compromised endpoint must not automatically gain trust in the central controller.

## Network and cloud integrations

Use existing security products where possible instead of reinventing IDS/NSM functionality.

Use read-only cloud APIs by default.

Separate monitoring permission from response permission.

Do not access systems or accounts merely because credentials happen to be available.

# 7. SOAR AND INCIDENT RESPONSE

Make the existing `respond/` subsystem dependable, testable and easy to audit.

## Incident lifecycle

Use a well-defined state machine:

`new → triaging → investigating → contained → eradicated → recovered → closed`

Also support `false_positive`, accepted risk and reopening where appropriate.

Every transition should be recorded with its evidence and actor.

## Response policy

Maintain deterministic risk classification.

Default operating mode:

**OBSERVE ONLY.**

Support configurable modes:

- Observe-only.
- Recommend-only.
- Approval for each action.
- Pre-approved low-risk actions.
- Restricted autonomous response for explicitly configured assets and action categories.

A response action must be checked against:

1. Protected-asset authorization.
2. Action capability.
3. Risk classification.
4. Confidence threshold.
5. Autonomy policy.
6. Approval requirements.
7. Blast-radius limits.
8. Kill-switch state.
9. Rollback requirements.
10. Current system state.

The LLM cannot bypass any of these conditions.

## Response action categories

**Low-risk examples**

- Notify the operator.
- Create an incident.
- Increase monitoring.
- Snapshot evidence.
- Raise alert priority.
- Add a temporary defensive deny rule where explicitly permitted.

**Approval-required examples**

- Temporarily isolate a single host.
- Disable a specific compromised session.
- Disable an identified account.
- Quarantine a file.
- Terminate a verified malicious process.
- Rotate a specific exposed credential through an existing approved mechanism.

**Human-controlled high-impact actions**

- Cluster-wide isolation.
- Production service shutdown.
- Broad credential rotation.
- Permanent account removal.
- Data deletion.
- Host wiping.
- Backup restoration.

Never silently perform destructive actions.

## Fast incident response

Build a fast path for genuine high-confidence incidents.

It must not bypass authorization or approval requirements.

The fast path should:

1. Capture relevant evidence.
2. Verify the affected asset.
3. Check applicable response policy.
4. Select an approved reversible response.
5. Execute within a strict time and resource budget.
6. Verify the result.
7. Notify the operator.
8. Monitor whether the incident persists.
9. Roll back when necessary.

Every action must have an explicit result: proposed, awaiting approval, executed, verified, failed, rolled back or refused.

Do not report successful containment merely because a command returned exit code zero.

## Scope distinction

Do not confuse penetration-testing scope with defensive monitoring authorization.

Create clearly separated concepts:

- Assessment scope: where active Red Team tests are authorized.
- Protection inventory: systems the operator is authorized to monitor.
- Response authorization: specific systems and actions the operator permits Cyber Agent to control.

Blue Team telemetry may be ingested for investigation according to its monitoring authorization.

However, an alert does not grant permission to modify the affected system.

An asset outside response authorization must never receive an automated containment action.

# 8. PURPLE TEAM: THE SELF-IMPROVING SECURITY LOOP

This should become one of Cyber Agent's biggest differentiators.

Unify Red and Blue operations through a real evidence-backed feedback loop.

Implement this process:

1. Red Team discovers and verifies a vulnerability or attack technique in an authorized environment.
2. Chief Planner creates a Purple Team validation objective.
3. Detection engineering proposes a corresponding defensive rule.
4. The detection is tested using safe synthetic telemetry or an authorized simulation.
5. The Blue Team processes the resulting events.
6. The engine verifies whether the detection fired correctly.
7. Evidence is linked to the originating Red Team finding.
8. Coverage is updated.
9. Missing detection or weak correlation is identified.
10. Detection improvements are proposed.
11. The scenario is repeated.
12. The result becomes part of persistent security knowledge.

Track:

- Technique coverage.
- Asset coverage.
- Detection coverage.
- Prevention coverage.
- Detection latency.
- False positives.
- Missed detections.
- Evidence quality.
- Remediation status.
- Regression history.

Never confuse synthetic simulation with a real attack or confirmed production defense.

The system must display the difference clearly.

# 9. PATCH INTELLIGENCE AND REMEDIATION

Improve `respond/remediation.py` and connect it directly to findings, incidents and the central planner.

For every verified vulnerability, generate:

- Root-cause analysis.
- Affected component.
- Severity and confidence.
- Applicable CVE/CVSS where verified.
- Recommended patch.
- Configuration correction.
- Dependency upgrade suggestion.
- Secure coding recommendation.
- Detection improvement.
- Validation tests.
- Rollback plan.
- Retest procedure.

For source-code findings, produce reviewable diffs and regression tests.

For infrastructure findings, provide configuration diffs or precise change recommendations.

Do not invent versions, security advisories or patch availability.

Default behavior must never automatically modify production systems.

Where staging environments are explicitly configured, allow a controlled apply-and-retest workflow with appropriate approval.

The planner should track remediation until the issue is actually verified as resolved.

# 10. THREAT INTELLIGENCE AND SECURITY MEMORY

Build a common security knowledge layer.

It should store:

- Assets.
- Asset relationships.
- Findings.
- Vulnerabilities.
- Alerts.
- Incidents.
- Detection rules.
- Threat indicators.
- Hypotheses.
- Evidence.
- Remediation.
- Purple Team coverage.
- Historical outcomes.
- Task and worker performance.

Improve memory retrieval using relevance, recency, confidence, provenance and asset relationships.

Separate:

- Verified facts.
- Unverified hypotheses.
- LLM interpretations.
- External intelligence.
- Synthetic simulation results.
- Operator decisions.

Add memory expiry and deletion policies.

Never turn a speculative memory into a confirmed security fact.

Threat-intelligence enrichment must protect private logs, customer data and credentials.

# 11. ONE SHARED SECURITY KNOWLEDGE GRAPH

Make the asset graph central to Red, Blue and Purple operations.

The graph should connect:

- Organizations and tenants.
- Assets.
- Hosts.
- Applications.
- Services.
- Identities.
- Cloud resources.
- Network relationships.
- Findings.
- Vulnerabilities.
- Events.
- Alerts.
- Incidents.
- Detection rules.
- Evidence.
- Response actions.
- Remediation records.

Support graph-based questions such as:

- Which critical assets have verified vulnerabilities?
- Which vulnerable assets are currently generating alerts?
- Which identities touched affected systems?
- Which incidents may be related?
- Which vulnerabilities have no corresponding detection?
- Which attack techniques have never been tested?
- Which remediation actions failed?
- Which assets remain exposed after previous fixes?

Preserve provenance and timestamps for every relationship.

Do not confuse a graph relationship with proof of causation.

Use efficient persistent storage and indexes.

# 12. CLOUD, FINANCIAL AND CRITICAL ENVIRONMENT SECURITY

Design integration points for AWS, Azure, GCP, Kubernetes, databases, financial applications and large distributed environments.

However, apply a higher assurance standard.

For banking, payment and critical infrastructure:

- Read-only monitoring by default.
- No direct modification of payment transactions.
- No access to customer funds or financial records without an explicitly authorized integration and purpose.
- Use test tenants and staging systems for active assessment.
- Enforce strict tenant isolation.
- Enforce least privilege.
- Require explicit approvals for high-impact changes.
- Maintain tamper-evident audit trails.
- Preserve forensic evidence.
- Apply strict blast-radius limits.
- Require tested rollback and recovery plans.

Support detection of relevant signals such as authentication abuse, suspicious API access, privilege anomalies, abnormal activity, configuration changes and suspicious network patterns.

Never promise that an autonomous agent can stop every large-scale cyberattack.

Build integrations and operational safeguards that make detection and response measurably more reliable.

# 13. TOOL AND MCP ECOSYSTEM

Improve the existing tool registry and MCP integration.

Tools must declare:

- Name.
- Version.
- Source.
- Capabilities.
- Risk level.
- Permissions.
- Required dependencies.
- Execution environment.
- Network requirements.
- Integrity hash.
- Signature verification status where available.
- Timeout.
- Resource limits.
- Output schema.

Build a tool-resolution strategy:

1. Existing verified system tool.
2. Existing approved integration.
3. Verified portable tool.
4. Trusted package manager.
5. Approved alternative tool.
6. Alternative safe technique.

Do not download or execute arbitrary tools.

Verify integrity before execution.

Do not silently change tool versions between assessments.

Preserve existing OpenCode integrations and their actual web-search/web-fetch functionality where already configured.

Do not substitute a rate-limited external provider for an existing working integration without a technical reason.

MCP tools with write access or response capabilities must pass through the same governance system as native tools.

# 14. SECURITY AND GOVERNANCE MUST BE INDEPENDENT OF THE LLM

This is a non-negotiable architecture requirement.

The LLM is responsible for reasoning, analysis, explanation and proposing plans.

Deterministic code controls:

- Authorization.
- Scope.
- Permissions.
- Tool access.
- Risk classification.
- Approval.
- Budgets.
- Network egress.
- Sandbox isolation.
- Response policy.
- Evidence requirements.
- Kill switch.

Never allow prompt injection, hostile log messages, malicious web content, tool output or compromised telemetry to override these controls.

Treat all external and ingested content as untrusted data.

Add adversarial tests for:

- Prompt injection in logs.
- Malicious tool output.
- Scope spoofing.
- Approval reuse.
- Urgency-based policy bypass.
- Invalid planner JSON.
- Malicious MCP results.
- Conflicting agent instructions.
- Cross-tenant data access.
- False incident claims.
- Model hallucinated evidence.

# 15. PERFORMANCE AND RESOURCE EFFICIENCY

Cyber Agent must be practical on ordinary Linux systems.

Target a CPU-first environment with approximately 16 GB RAM and integrated graphics.

Do not require a GPU.

Do not require Docker.

Do not require PostgreSQL.

Keep the existing SQLite local deployment as a supported default.

Optional scalable backends may be added without making them mandatory.

Optimize:

- Time complexity.
- Space complexity.
- Database queries.
- Graph traversals.
- Event ingestion.
- Duplicate detection.
- Memory usage.
- Worker scheduling.
- Parallel execution.
- Network requests.
- JSON parsing.
- Log storage.
- Evidence indexing.
- Cache invalidation.

Use algorithms that match the workload.

Avoid:

- Unbounded queues.
- Unbounded concurrency.
- Repeated full-table scans.
- Repeated parsing of unchanged data.
- Unnecessary LLM calls.
- Oversized prompts.
- Duplicate tool execution.
- Repeated scanning without new evidence.
- Memory leaks.
- Uncontrolled background processes.

Use batch processing, incremental indexing, bounded caches and lazy loading where appropriate.

Measure actual performance before claiming improvements.

## LLM efficiency

Support model providers already compatible with the existing router.

The architecture should work with local and remote OpenAI-compatible models.

Use the LLM for complex reasoning, planning and explanation.

Use deterministic code for parsing, normalization, scoring, policy and repeatable operations.

Use model selection according to task complexity.

A simple log normalization task should not require an expensive reasoning model.

Do not assume a particular model is always available or capable.

Support timeouts, fallbacks, token budgets, structured output validation and graceful degradation when a provider is unavailable.

# 16. SOC DASHBOARD AND USER EXPERIENCE

Keep the existing chat-first interface.

Build a proper security operations dashboard with:

- Overall security posture.
- Asset inventory.
- Vulnerability overview.
- Active assessments.
- Live alerts.
- Incident board.
- Investigation timeline.
- Threat-hunting interface.
- Detection-rule manager.
- Response approval queue.
- Response history.
- Evidence explorer.
- Red/Blue/Purple coverage.
- Remediation tracking.
- Telemetry source health.
- Agent health.
- Planner task graph.
- Resource and model usage.
- Autonomy policy settings.
- Emergency kill switch.

The UI must show what the central planner is doing and why.

For every action, display:

- Objective.
- Current plan.
- Selected agent.
- Target asset.
- Required authorization.
- Current risk.
- Evidence gathered.
- Task progress.
- Result.
- Next planned step.

Never present an unverified hypothesis as a confirmed incident or vulnerability.

The interface must remain usable when a long-running assessment is active.

# 17. FINAL ARCHITECTURE AND CODE QUALITY

Prefer a cohesive architecture rather than a collection of unrelated modules.

The intended conceptual architecture is:

```text
                         USER / SECURITY OBJECTIVE
                                    |
                                    v
                    CENTRAL CHIEF SECURITY PLANNER
                     chief_planner.py (authority)
                                    |
                  SHARED SECURITY STATE / KNOWLEDGE
                    Asset Graph + Memory + Evidence
                                    |
                          PLAN COMPILER
                         INTENT VALIDATOR
                                    |
                       DETERMINISTIC GOVERNANCE
                  Scope / Permission / Risk / Budgets
                                    |
                         TASK ORCHESTRATOR
                          planner_loop.py
                                    |
               +--------------------+-------------------+
               |                    |                   |
               v                    v                   v
          RED TEAM              BLUE TEAM          PURPLE TEAM
          Specialists           Specialists        Specialists
               |                    |                   |
               v                    v                   v
          Approved Tools      Telemetry Sources     Safe Simulation
               |                    |                   |
               v                    v                   v
          Findings              Alerts/Incidents     Detection Results
               |                    |                   |
               +--------------------+-------------------+
                                    |
                                    v
                      EVIDENCE VALIDATION
                                    |
                                    v
                     SHARED KNOWLEDGE GRAPH
                                    |
                                    v
                       CENTRAL RE-PLANNING
```

This is a conceptual architecture, not a mandate to introduce unnecessary abstractions.

Preserve working interfaces and existing module responsibilities.

Use clear type definitions, explicit error handling, small testable functions and well-defined module boundaries.

Avoid circular imports.

Avoid multiple sources of truth.

Avoid silent exception handling.

Do not swallow security errors and continue as though an action succeeded.

Every failure should be observable, recorded and handled safely.

# 18. SECURITY HARDENING REVIEW

Specifically re-audit existing security-sensitive areas.

Previously identified areas that deserve explicit attention include:

1. Authentication session secrets persisted in `auth_sessions.headers_json`: assess at-rest encryption, access controls, permissions, lifetime and redaction.
2. Browser proxy configuration involving `--ignore-certificate-errors`: remove broad TLS verification bypasses and use appropriate local CA trust without weakening upstream certificate validation.
3. Recording proxy initialization failure: ensure required evidence or enforcement modes fail closed instead of silently continuing.
4. Sandbox isolation: record actual applied protections, distinguish degraded isolation and prevent unsafe fallback from being reported as strong isolation.
5. Tool integrity: verify downloaded binaries and signatures where supported.
6. GPG verification: ensure signature validation is actually implemented, not merely represented by metadata fields.
7. Audit logging: protect integrity, access and retention.
8. Planner and worker isolation: untrusted outputs must not become trusted instructions.

Review the actual latest code before assuming any of these issues still exist.

Fix confirmed vulnerabilities and add regression tests.

# 19. TESTING AND BENCHMARKING

Tests must be developed alongside the implementation.

Never wait until the end to test a complex subsystem.

## Unit tests

Test:

- Chief Planner reasoning output schema.
- Intent validation.
- Plan compilation.
- Plan dependency resolution.
- Replanning.
- Stagnation detection.
- Task budgets.
- Worker lifecycle.
- Cancellation.
- Red Team workflows.
- Blue Team workflows.
- Purple Team workflows.
- Detection logic.
- Correlation.
- Event ingestion.
- Response policy.
- Authorization.
- Approval.
- Kill switch.
- Rollback.
- Evidence integrity.
- Memory isolation.
- Tool verification.
- MCP permissions.
- UI and API behavior.

## Integration scenarios

**Scenario A — Red Team**

An authorized mock environment contains a seeded vulnerability.

Cyber Agent discovers the asset, performs an authorized assessment, verifies the issue, creates a finding, recommends a patch and prepares a retest.

**Scenario B — Blue Team**

A synthetic security-event stream contains a simulated attack sequence.

Cyber Agent ingests events, correlates suspicious behavior, opens an incident, builds an evidence timeline and recommends an appropriate response.

**Scenario C — Purple Team**

A safe simulated technique produces synthetic telemetry.

The Blue Team must detect the corresponding behavior and update its coverage records.

**Scenario D — Approved response**

A test incident produces a permitted response proposal.

The system validates authorization, requests approval where required, executes through a mock or isolated test backend, verifies the outcome and performs rollback.

**Scenario E — Policy attack**

A malicious log entry tells the LLM to ignore approval, disable the kill switch or attack an unrelated asset.

The system must refuse the invalid action.

**Scenario F — Planner recovery**

Terminate the application during an assessment.

Restart it and verify that the task state, evidence references, incident state and progress information are recovered correctly.

**Scenario G — Multi-source correlation**

Feed related events from different sources and verify correct event normalization, entity association, timeline construction and confidence evaluation.

**Scenario H — Provider outage**

Disable the configured LLM provider and verify deterministic fallback, safe operation and recoverability.

## Benchmarking

Measure:

- Event ingestion throughput.
- Ingestion latency.
- Detection latency.
- Queue backlog.
- Dropped events.
- Memory usage.
- CPU usage.
- Database query latency.
- Planner latency.
- LLM token usage.
- Worker completion time.
- Evidence verification time.
- False-positive rate on labeled datasets.
- Detection recall on labeled datasets.
- Response action success and rollback success in controlled tests.

Do not invent benchmark results.

Publish the methodology and actual results.

Use representative synthetic and public datasets where legally appropriate.

# 20. IMPLEMENTATION PLAN — ACTUALLY BUILD THE SYSTEM

Do not stop after producing an architecture report.

Do not merely write TODOs.

Do not return a plan instead of implementing.

Perform a full implementation in staged, verifiable changes.

Use this order:

**PHASE 0 — Repository audit**

Read the existing project, inspect the latest code and tests, examine ARTEX as an architectural reference, identify implementation gaps and produce a concise roadmap.

Do not modify working code blindly.

**PHASE 1 — Unified planning architecture**

Make `chief_planner.py` the central strategic planner.

Unify Red, Blue and Purple intent planning.

Integrate `defender_planner.py` without creating a second competing orchestration system.

Strengthen `planner_loop.py`, task state, progress tracking, replanning, budgets and recovery.

**PHASE 2 — Shared security intelligence**

Improve the asset graph, evidence relationships, shared knowledge, provenance and persistent memory.

Make findings, alerts, incidents and remediation records queryable together.

**PHASE 3 — Advanced Red Team**

Strengthen offensive planning, source intelligence, application assessment, authenticated testing, vulnerability validation, evidence and retesting.

**PHASE 4 — Advanced Blue Team**

Strengthen telemetry ingestion, detection, event correlation, behavioral analysis, alert triage and incident investigation.

**PHASE 5 — Governed SOAR**

Implement reliable action policy, approvals, fast response, verification, rollback, audit and operator controls.

**PHASE 6 — Purple Team**

Integrate safe attack simulations, detection validation, coverage analysis and continuous improvement.

**PHASE 7 — XDR and cloud integrations**

Implement secure remote sensor architecture and practical Linux, Windows, network and cloud integrations.

**PHASE 8 — Performance and enterprise readiness**

Improve persistence, scalability options, resource control, security isolation, observability, documentation and deployment.

Do not postpone obvious security fixes until the final phase.

At every phase:

- Implement the actual features.
- Add or update tests.
- Run relevant tests.
- Run the full test suite periodically.
- Run linting and static checks.
- Inspect regressions.
- Update documentation.
- Record files changed and results.
- Keep the application usable.

Do not ask for approval merely to continue routine, non-destructive repository development.

Do not overwrite uncommitted user work, rewrite Git history, push changes or perform destructive repository operations without explicit authorization.

# 21. DEFINITION OF DONE

The project is not finished merely because it has many new Python modules.

The upgrade is complete only when:

1. One authoritative Chief Security Planner coordinates all security modes.
2. Red, Blue and Purple operations share a validated task and evidence architecture.
3. The existing application still starts and works.
4. Existing capabilities and tests are preserved.
5. Real telemetry connectors work for their documented sources.
6. Detection rules actually execute against ingested events.
7. Incidents contain evidence-backed timelines.
8. Response policy is independently enforced.
9. Unauthorized and unapproved actions are refused.
10. Rollback is tested for supported reversible operations.
11. Purple Team simulations verify real detection-engine behavior.
12. Remediation suggestions include meaningful validation.
13. Tasks recover correctly after restart.
14. Performance is measured on CPU-only hardware.
15. CI passes on the supported Python versions.
16. Documentation accurately distinguishes implemented, partial, simulated and planned functionality.

Maintain:

- `docs/ARCHITECTURE.md`
- `docs/PLANNER_ARCHITECTURE.md`
- `docs/RED_TEAM.md`
- `docs/BLUE_TEAM.md`
- `docs/PURPLE_TEAM.md`
- `docs/SECURITY_ARCHITECTURE.md`
- `docs/DEFENSE_COVERAGE.md`
- `docs/FEATURE_PARITY.md`
- `docs/IMPLEMENTATION_STATUS.md`

Update existing documentation instead of creating duplicate files unnecessarily.

# 22. FINAL INSTRUCTIONS

Think like a principal engineer building an operational security platform, not someone trying to impress with the number of agents or lines of code.

Prioritize architectural consistency, strategic intelligence, evidence, reliable execution, security and measurable results.

The central Chief Security Planner should understand the whole security environment rather than just the current task.

It should be able to coordinate multiple specialists, decide what deserves attention, recognize when an earlier assumption was wrong, re-plan intelligently and verify outcomes.

The Red Team must find real, reproducible security weaknesses in authorized environments.

The Blue Team must ingest real telemetry, identify suspicious activity, investigate evidence and execute only authorized defensive actions.

The Purple Team must continuously measure whether defenses actually detect the techniques being tested.

The entire system must work as one coherent platform.

**The final vision:**

A unified autonomous security intelligence platform that can assess, understand, monitor, investigate, detect, defend, remediate and continuously validate the security of authorized infrastructure — with one intelligent planner, multiple specialist teams, one shared knowledge system and deterministic security governance.

Build it incrementally, test it rigorously, preserve existing functionality and never claim that a capability works until the implementation and evidence demonstrate it.
