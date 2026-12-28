# MASTER ENGINEERING DIRECTIVE
## Transform Cyber_Agentic_Tool into an Elite Full-Spectrum Autonomous Cybersecurity Platform
### Red Team + Blue Team + Purple Team + Autonomous SOC + Detection Engineering

---

# 1. YOUR ROLE

Act as a principal cybersecurity architect, senior security software engineer, autonomous-agent researcher, detection-engineering specialist, SIEM/SOC architect, Linux systems engineer, and performance engineer.

You are responsible for conducting a deep architectural and source-code investigation of four local repositories, learning from their strongest implementations, and upgrading **Cyber_Agentic_Tool** into a substantially more capable, reliable, intelligent, secure, and efficient full-spectrum cybersecurity platform.

This is not a superficial refactoring task.

You must understand the existing implementations, identify concrete architectural and operational weaknesses, design improvements, implement them, integrate them, test them, and document the results.

Think like a team of specialists working under one Chief Security Architect.

Your final system must preserve and improve all three security disciplines:

- Red Team: offensive security assessment, penetration testing, vulnerability discovery, verification, and exploitation validation within explicitly authorized scope.
- Blue Team: telemetry collection, detection engineering, threat intelligence, SOC operations, incident investigation, containment, remediation, and recovery.
- Purple Team: continuous adversary simulation, detection validation, coverage analysis, evasion-resilience testing, and automatic feedback between Red and Blue Teams.

**The central requirement: improve defensive capabilities massively without sacrificing Red Team capabilities, existing functionality, performance, safety, or Linux-native operation.**

# 2. LOCAL REPOSITORY ENVIRONMENT

All repositories are located in sibling directories under one parent directory.

Expected layout:

```text
WORKSPACE/
│
├── ARTEX/
│   └── Existing ARTEX source code
│
├── Argus-Agentic-SOC-Platform/
│   └── Existing Argus SOC platform source code
│
├── agentic-attack-detections/
│   └── Detection rules, threat intelligence,
│       hunting queries, deployment packages,
│       validation tests and related resources
│
└── Cyber_Agentic_Tool/
    └── THE ONLY PROJECT YOU ARE ALLOWED TO MODIFY
```

First, discover the actual directory names, paths, branches, Git status, and repository structures. Do not assume that the folder names are exactly as shown.

## Reference repository responsibilities

### ARTEX

Study ARTEX for:

- Autonomous penetration-testing architecture.
- Chief Planner and worker orchestration.
- Agent planning and task decomposition.
- Persistent task graphs and execution state.
- Autonomous exploration and replanning.
- Evidence collection and validation.
- HTTP traffic capture and browser-based testing.
- Authentication/session handling.
- Worker isolation, sandboxing and resource governance.
- Failure recovery and execution continuity.
- Advanced tool orchestration.

Use this as a reference for improving Cyber's existing Red Team architecture and general autonomous engineering.

### Argus-Agentic-SOC-Platform

Study Argus for:

- SOC architecture and analyst workflows.
- Alert and incident lifecycle management.
- Ticketing, assignments, worklogs and SLAs.
- Asset and configuration management.
- Detection rule lifecycle.
- SIEM integrations.
- Dashboards and reporting.
- Role-based access control.
- Workflow automation and integrations.
- AI-assisted investigations.
- MCP integrations and operational governance.

Use this as a reference for making Cyber a more complete operational SOC platform.

### agentic-attack-detections

Study this repository deeply for:

- Sigma detection rules.
- MITRE ATT&CK mappings.
- Threat intelligence and IOC feeds.
- Network detection.
- Suricata signatures.
- Zeek detection scripts.
- YARA rules.
- Splunk detection packages.
- Elastic detection rules.
- Microsoft Sentinel and KQL hunting.
- CloudWatch detection.
- WAF rules.
- Decoy-based detection.
- Detection testing and validation.
- Positive and negative test datasets.
- Cross-engine rule conversion.
- Detection deployment and release engineering.

This repository should be the primary reference for significantly expanding Cyber's Blue Team detection capabilities.

# 3. STRICT PROJECT BOUNDARIES

These rules are mandatory.

**A. Modify only Cyber_Agentic_Tool.**

- ARTEX is read-only.
- Argus is read-only.
- agentic-attack-detections is read-only.
- Do not modify their source files, branches, configurations, Git history, dependencies or documentation.
- Keep all new Cyber code, tests, documentation, adapters and generated resources inside Cyber_Agentic_Tool.

**B. Perform original implementations.**

Study reference architecture and functionality. Do not blindly copy entire modules or transplant incompatible dependencies.

Respect each repository's LICENSE, copyright notices, NOTICE files, dependencies and attribution requirements.

In particular, ARTEX has an AGPL-3.0 licensing boundary. Treat it as a separate implementation and do not copy or create derivative source-code modules from it without an explicit license-compatibility decision. Learn its architectural concepts and independently implement compatible functionality.

For MIT-licensed or Apache-licensed detection resources, preserve required notices and provenance whenever importing or adapting content.

Never assume that placing repositories in the same folder makes their licenses interchangeable.

**C. Preserve existing Cyber capabilities.**

Do not remove or weaken:

- Red Team agents.
- Chief Planner and unified planner.
- Existing autonomous planning and replanning.
- Parallel worker execution.
- Kali/Linux tool discovery and execution.
- Tool-resolution hierarchy.
- Portable verified tool manager.
- Native sudo authorization gate.
- Scope and egress enforcement.
- Sandbox and privilege restrictions.
- Vulnerability discovery.
- Penetration-testing workflows.
- Exploit verification.
- Traffic recording and evidence replay.
- Finding lifecycle.
- Session memory and continuity.
- OpenCode websearch and webfetch integration.
- Existing GUI, CLI, APIs and LLM providers.
- Performance optimizations.

If a reference architecture is unsuitable for Cyber, do not force it into Cyber.

Preserve the existing local-first architecture and improve it incrementally.

# 4. PHASE ZERO — DEEP SOURCE-CODE AND ARCHITECTURE AUDIT

Before implementation, inspect all four repositories.

Do not rely solely on README files.

Read the actual source code, implementation details, tests, interfaces, dependencies, configuration files, architecture documentation and CI workflows.

For Cyber, inspect at minimum:

- `agentic_kali/chief_planner.py`
- `agentic_kali/unified_planner.py`
- `agentic_kali/defender_planner.py`
- `agentic_kali/planner_loop.py`
- `agentic_kali/detect/`
- `agentic_kali/respond/`
- `agentic_kali/blue_state.py`
- `agentic_kali/evidence_validator.py`
- `agentic_kali/metrics.py`
- `agentic_kali/tool_resolver.py`
- `agentic_kali/privilege_gate.py`
- `agentic_kali/sandbox.py`
- `agentic_kali/store.py`
- GUI, API, CLI and integration modules.
- `tools/detection_rules/`
- Existing test modules and GitHub Actions workflows.

Then inspect the corresponding systems in all reference repositories.

Create:

```text
docs/REFERENCE_ARCHITECTURE_AUDIT.md
docs/DEFENSIVE_GAP_ANALYSIS.md
docs/INTEGRATION_ARCHITECTURE.md
docs/IMPLEMENTATION_ROADMAP.md
```

These must contain source-backed findings, not generic recommendations.

For every important capability, classify it as:

1. Already implemented and verified.
2. Implemented but incomplete.
3. Implemented but insufficiently tested.
4. Missing.
5. Technically unsuitable for direct integration.
6. Candidate for independent redesign.

Create a capability matrix comparing Cyber, ARTEX, Argus and agentic-attack-detections.

Identify overlapping functionality and opportunities for integration without introducing duplication.

**Do not stop after writing the audit. Continue with implementation.**

# 5. PHASE ONE — FIX EXISTING DEFENSIVE CORRECTNESS ISSUES

Before adding features, verify the current implementation for bugs and reliability problems.

A known issue deserves immediate attention:

In `agentic_kali/detect/engine.py`, inspect `_threat_intel_signals()`.

The previously observed implementation constructs `indicators` as a list of tuples, but iterates over it using `.items()`.

That is invalid for a Python list and can break IOC matching when the function executes.

Verify whether this remains present on the current checkout. Correct it if necessary.

Then add focused regression tests for:

- IP matching.
- Domain matching.
- URL matching.
- File-hash matching.
- Source and destination indicators.
- Empty and malformed IOC feeds.
- Expired indicators.
- Duplicate indicators.
- Confidence and provenance.
- Trusted-infrastructure allowlists.
- Failures during enrichment.
- Detection pipeline continuity when enrichment fails.

Audit the entire Blue Team pipeline for similar errors.

Do not assume that successful module imports or existing tests prove that all execution paths are correct.

# 6. PHASE TWO — BUILD A MUCH MORE ADVANCED BLUE TEAM

This is a major priority.

The current Cyber Blue Team architecture must be preserved and expanded rather than replaced.

## 6.1. Advanced telemetry ingestion

Create a robust, pluggable telemetry ingestion architecture.

Improve existing support for:

- Linux auth.log and secure.
- Syslog.
- Auditd.
- Journald.
- Osquery.
- Suricata EVE.
- Zeek.
- CEF and LEEF.
- Wazuh.
- Elastic ECS.
- AWS CloudTrail.
- Cyber traffic capture.

Expand support for:

**Windows:**
- Windows Security Events.
- Sysmon.
- PowerShell operational logs.
- Windows Defender.
- Windows Event Forwarding.
- Microsoft Defender XDR where available.

**Identity:**
- Microsoft Entra ID sign-in logs.
- Directory audit events.
- Suspicious authentication.
- Privilege changes.
- Session and token misuse indicators.

**Cloud:**
- AWS CloudTrail and additional AWS security telemetry.
- Azure Activity Logs.
- Microsoft 365 Unified Audit Logs.
- GCP Cloud Audit Logs.

**Containers and infrastructure:**
- Docker/container runtime events.
- Kubernetes audit logs.
- Suspicious container activity.
- Runtime and workload security events.

**Security tools and platforms:**
- Wazuh.
- Elastic.
- Splunk.
- Microsoft Sentinel.
- Suricata.
- Zeek.
- Security Onion.
- Other useful open-source and enterprise security platforms.

Use official APIs, documented event schemas, safe authentication and reliable parsers.

Do not claim an integration works merely because its configuration screen exists.

## 6.2. Production-quality ingestion pipeline

Implement or improve:

- Persistent log-tail checkpoints.
- Streaming ingestion.
- Incremental processing.
- Backpressure.
- Bounded queues.
- Retry and exponential backoff.
- Duplicate-event prevention.
- Timestamp normalization.
- Event-order tolerance.
- Malformed-event isolation.
- Dead-letter queues.
- Source-health monitoring.
- Ingestion-lag monitoring.
- Source disconnect detection.
- Reconnection and recovery.

Ensure that one malformed event or unavailable connector cannot crash the entire detection service.

## 6.3. Canonical event normalization

Improve Cyber's OCSF-style event model.

Normalize:

- Timestamp.
- Event source.
- Host and asset.
- Identity.
- Process and parent process.
- Network endpoints.
- File and hash information.
- Authentication information.
- Cloud resource.
- Event category and action.
- Severity.
- ATT&CK technique.
- Indicator information.
- Provenance.
- Confidence.
- Tenant.
- Raw evidence references.

Implement reliable field mapping between incoming telemetry and detection-rule requirements.

Preserve original source information so analysts can trace every alert to its originating evidence.

## 6.4. Advanced Sigma and detection engineering

Improve Cyber's current lightweight Sigma evaluator.

The native lightweight parser should remain available.

However, introduce optional full Sigma compatibility using pySigma and suitable backends where appropriate.

Support a proper rule lifecycle:

- Rule creation.
- Import and export.
- Rule versioning.
- Rule metadata.
- ATT&CK mapping.
- Field mappings.
- Rule validation.
- Positive test events.
- Negative test events.
- Regression tests.
- Rule scheduling.
- Enable/disable.
- Deployment state.
- Rule provenance.
- Change audit.
- Rollback.

Build adapters for:

- Elastic/Kibana.
- Splunk.
- Microsoft Sentinel.
- Wazuh.
- Suricata.
- Zeek.
- CloudWatch where suitable.

Retain the local native detection engine as an independent execution backend.

Avoid introducing mandatory external services.

## 6.5. Detection coverage expansion

Study the actual detection library inside `agentic-attack-detections`.

Do not blindly import thousands of rules.

Instead:

1. Identify the highest-value detection rules.
2. Determine the telemetry requirements.
3. Check field compatibility.
4. Preserve original licenses and source attribution.
5. Convert or adapt rules into Cyber-compatible formats.
6. Validate the converted rules.
7. Add positive and negative test datasets.
8. Run them through Cyber's real detection engine.
9. Record their actual validation status.
10. Only then offer them for activation.

Target coverage across:

- Initial Access.
- Execution.
- Persistence.
- Privilege Escalation.
- Defense Evasion.
- Credential Access.
- Discovery.
- Lateral Movement.
- Collection.
- Command and Control.
- Exfiltration.
- Impact.

Pay particular attention to Windows, Linux, identity, cloud, containers, endpoint telemetry and network behavior.

Use MITRE ATT&CK Enterprise as a structured coverage framework.

Build a gap-aware coverage system that identifies which techniques are:

- Covered by a rule.
- Covered by multiple independent rules.
- Supported by available telemetry.
- Missing required telemetry.
- Positively tested.
- Negatively tested.
- Validated with real event datasets.
- Unvalidated or known to have limitations.

Do not artificially inflate coverage statistics.

A technique is not genuinely covered simply because a rule contains its ATT&CK identifier.

## 6.6. Advanced behavioral detection and correlation

Upgrade the existing detection engine to support stronger temporal and contextual correlation.

Build detection chains for:

- Failed authentication → successful login → privilege escalation.
- Initial access → persistence → command execution.
- Suspicious process → network communication.
- Suspicious DNS → outbound connection → beaconing.
- Credential access → lateral movement.
- Privilege change → unusual resource access.
- Suspicious file activity → ransomware behavior.
- Cloud identity abuse → sensitive resource access.
- Security control impairment → suspicious activity.
- Unusual session or token activity.

Implement:

- Time-window correlation.
- Stateful event sequences.
- Entity resolution.
- Asset and identity relationships.
- User and host baselines.
- Process ancestry.
- Network behavior analysis.
- Anomaly detection.
- Confidence fusion.
- Detection deduplication.
- Alert suppression.
- Tuning and allowlists.

Use efficient data structures and indexed lookups. Avoid scanning the entire event database for every new event.

Where appropriate, maintain bounded sliding windows and incremental correlation state.

## 6.7. Threat intelligence system

Develop a proper threat-intelligence subsystem.

Support standard data formats and integrations where practical:

- STIX 2.1.
- TAXII.
- MISP.
- OpenCTI.
- IOC JSON feeds.
- Hash and certificate intelligence.
- IP/domain/URL indicators.
- Malware indicators.
- Threat actor and campaign context.

Track:

- Source.
- Confidence.
- First seen.
- Last seen.
- Expiry.
- Revocation.
- Indicator type.
- Related malware or campaign.
- ATT&CK techniques.
- False-positive history.
- Provenance.

Implement:

- Feed scheduling.
- Feed validation.
- Deduplication.
- Expiry management.
- Source reliability.
- IOC enrichment.
- Indicator correlation.
- Allowlist management.
- Cache management.
- Threat-intelligence audit history.

Never automatically trust an IOC merely because a feed supplied it.

Never allow one unavailable feed to block all detection processing.

# 7. PHASE THREE — IMPROVE SOC AND INCIDENT RESPONSE CAPABILITIES

Use Argus as an architectural reference.

Cyber already contains incident-management functionality. Improve it into a proper SOC operations system.

Implement or enhance:

## Incident management

- Incident assignment.
- Ownership.
- Investigation status.
- Severity and priority.
- Incident deduplication.
- Related alerts.
- Asset relationships.
- Evidence attachments.
- Comments.
- Analyst worklogs.
- Incident timeline.
- Escalation.
- Closure reasons.
- False-positive handling.
- Post-incident review.

## SLA and workflow management

- Response-time targets.
- Escalation policies.
- Incident timers.
- Scheduled security workflows.
- Automated investigation workflows.
- Alert-to-incident rules.
- Notification workflows.
- Approval workflows.
- Workflow history.
- Retry and recovery.
- Workflow execution monitoring.

## SOC dashboards

Create dashboards showing:

- Alerts by severity.
- Open incidents.
- Incident trends.
- MTTD.
- MTTR.
- Untriaged alerts.
- False-positive rates.
- Detection coverage.
- Telemetry health.
- Ingestion delays.
- Top affected assets.
- Threat-intelligence matches.
- Response-action outcomes.
- Red-to-Blue feedback.

Clearly distinguish measured values from estimated or unavailable values.

## Identity and access control

Introduce scalable, secure access control:

- Administrator.
- SOC manager.
- Security analyst.
- Incident responder.
- Read-only auditor.
- Specialized service accounts.

Preserve the existing single-user local-first installation as the default.

Multi-user functionality should be optional.

# 8. PHASE FOUR — ADVANCED GOVERNED RESPONSE

Improve Cyber's existing `respond/` architecture.

Do not replace its deterministic security classifier with LLM decisions.

The LLM may recommend actions. Deterministic code must decide which actions are allowed.

Support controlled defensive integrations for:

- Wazuh.
- Elastic.
- Firewall platforms.
- Reverse proxies and WAFs.
- Endpoint security tools.
- Identity providers.
- Cloud security services.
- Network security systems.

Improve response actions such as:

- Block malicious IP/domain.
- Rate-limit suspicious sources.
- Increase logging.
- Capture forensic evidence.
- Notify analysts.
- Create incidents.
- Isolate a host.
- Quarantine a malicious file.
- Terminate a verified malicious process.
- Disable a compromised account.
- Revoke a compromised session.
- Rotate credentials through configured integrations.
- Restore normal operation.

Mandatory safeguards:

- Scope verification.
- Exact target binding.
- SAFE/CAUTION/DESTRUCTIVE classification.
- Human approval when required.
- Action-specific authorization.
- Blast-radius calculation.
- Preflight checks.
- Idempotency.
- Evidence preservation.
- Execution verification.
- Rollback where possible.
- Append-only audit history.
- Kill switch.

Never allow an LLM prompt, urgent wording, fabricated approval field or tool output to bypass authorization.

Do not automatically perform irreversible or destructive production actions.

Do not report an action as successful when only a command was submitted. Verify the resulting state.

# 9. PHASE FIVE — ADVANCED PURPLE TEAM

This should become one of Cyber's strongest differentiators.

The Purple Team must connect:

Red Team findings → detection opportunities → Blue Team rules → validation → measured coverage improvement.

Build on the existing `respond/purple.py` and detection coverage harness.

## 9.1. Real detection validation laboratory

Expand the current synthetic test framework.

Every detection rule should support:

- Positive detection events.
- Benign negative events.
- Multi-event sequences.
- Time-window tests.
- Missing-field tests.
- Malformed-event tests.
- Regression datasets.
- Field-mapping validation.
- Sensor-availability checks.
- Performance measurement.

Add sanitized real-world logs, PCAPs and public security datasets where licensing permits.

Synthetic data must remain clearly labeled as synthetic.

Do not treat synthetic detection success as proof of production detection effectiveness.

## 9.2. Evasion-resilience testing

Within explicitly authorized isolated labs, test whether minor changes to event representations, event ordering, encoding, process context, and sequence timing cause a detection to fail.

Determine whether rules are excessively dependent on one exact string or payload.

Evaluate detection robustness rather than simply adding more signatures.

Keep these experiments inside controlled environments.

Do not conduct unapproved live attacks.

## 9.3. Coverage matrix

Develop a multidimensional detection-coverage matrix:

```text
ATT&CK technique
    × Platform
    × Asset type
    × Telemetry source
    × Detection rule
    × Positive test
    × Negative test
    × Production validation
```

Coverage should expose:

- Missing rules.
- Missing telemetry.
- Unsupported platforms.
- Untested rules.
- Failed rules.
- Excessive false positives.
- Detection latency.
- Detection blind spots.

Generate the documentation from actual test evidence and stored results, not manually maintained numbers.

## 9.4. Automatic detection improvement

When Red Team discovers a verified vulnerability or technique:

1. Identify its relevant ATT&CK technique.
2. Determine which telemetry would expose the activity.
3. Check existing detection coverage.
4. Identify whether an existing rule can be improved.
5. Otherwise propose a new rule.
6. Generate positive and negative tests.
7. Run the rule through the real detection engine.
8. Run Purple validation.
9. Measure false positives and detection latency.
10. Save the rule as a candidate.
11. Require appropriate review before production activation.

The system must not automatically enable unvalidated detection rules.

## 9.5. Purple Team feedback loop

After every relevant Red or Blue Team operation, evaluate whether there is a new defensive learning opportunity.

For example:

```text
Verified Red Team finding
          |
          v
ATT&CK technique mapping
          |
          v
Blue Team coverage analysis
          |
          v
Detection rule creation / improvement
          |
          v
Positive + negative test generation
          |
          v
Purple Team simulation and replay
          |
          v
Validation and coverage update
          |
          v
Human approval where needed
          |
          v
Persisted detection improvement
```

Store evidence, results and the reason for every coverage change.

# 10. PHASE SIX — PRESERVE AND STRENGTHEN RED TEAM

This is a non-negotiable requirement.

Cyber must remain an excellent penetration-testing and offensive assessment platform.

Do not allow defensive development to consume, disable or degrade the existing Red Team engine.

Preserve and improve:

- Chief Planner.
- AutonomousLoop.
- UnifiedLoop.
- Red/Blue/Purple plan classification.
- Agent decomposition.
- Parallel hypothesis workers.
- Native Kali tool integration.
- Tool resolver.
- Verified portable tools.
- Sudo risk gate.
- Native sandbox.
- Egress policy.
- Traffic capture.
- Browser and HTTP testing.
- Authentication/session handling.
- Exploit verification.
- Independent evidence validation.
- Finding lifecycle.
- Cross-assessment memory.
- Persistent campaign resume.

Improve Red-to-Blue communication through shared asset and evidence relationships, not separate disconnected copies of state.

The same finding should not be independently rediscovered because the Red and Blue systems cannot see one another's records.

Do not remove existing penetration-testing tools merely because they can be dual-use.

Keep offensive execution restricted to confirmed authorized scope, the existing policy engine, approval gates and sandbox controls.

No unapproved attacks against public systems.

# 11. PHASE SEVEN — CHIEF SECURITY PLANNER AND MULTI-AGENT ARCHITECTURE

Improve the existing Chief Planner rather than replacing it.

The architecture should have one authoritative planner coordinating specialist agents.

Suggested structure:

```text
CHIEF_SECURITY_PLANNER
│
├── RESEARCH_AND_INTELLIGENCE
│   ├── WebResearchAgent
│   ├── ThreatIntelAgent
│   └── KnowledgeAgent
│
├── RED_TEAM_COORDINATOR
│   ├── ReconAgent
│   ├── VulnerabilityAgent
│   ├── ExploitVerificationAgent
│   └── EvidenceAgent
│
├── BLUE_TEAM_COORDINATOR
│   ├── TelemetryAgent
│   ├── DetectionEngineeringAgent
│   ├── ThreatHuntingAgent
│   ├── AlertTriageAgent
│   ├── InvestigationAgent
│   ├── ThreatIntelAgent
│   ├── ForensicsAgent
│   ├── ResponseAgent
│   └── RemediationAgent
│
├── PURPLE_TEAM_COORDINATOR
│   ├── ScenarioAgent
│   ├── DetectionValidationAgent
│   ├── CoverageAnalysisAgent
│   └── EvasionTestingAgent
│
├── SOC_OPERATIONS
│   ├── IncidentManagementAgent
│   ├── WorkflowAgent
│   └── ReportingAgent
│
└── INDEPENDENT_VALIDATORS
    ├── EvidenceValidator
    ├── PolicyValidator
    ├── ScopeValidator
    └── ResultValidator
```

These are logical responsibilities, not a requirement to spawn a separate expensive LLM for every function.

Use deterministic components wherever they are more reliable and efficient.

The Chief Planner must:

1. Understand the user's actual objective.
2. Classify Red, Blue, Purple or combined work.
3. Retrieve relevant evidence and memory.
4. Inspect current system capabilities.
5. Decompose work into typed intents.
6. Allocate tasks to appropriate specialists.
7. Execute independent tasks concurrently.
8. Maintain budgets and resource ceilings.
9. Validate agent outputs.
10. Recover failed work.
11. Replan when results change.
12. Persist decisions and results.
13. Produce a final evidence-backed report.

Agent failures must not unnecessarily terminate unrelated specialist tasks.

The planner must never treat an LLM-generated claim as verified security evidence.

# 12. PHASE EIGHT — PERFORMANCE AND SCALABILITY

Do not sacrifice efficiency while adding capabilities.

Cyber should remain usable on ordinary Linux machines, including CPU-only environments.

Preserve the no-mandatory-GPU and no-mandatory-Docker design.

Improve:

- Algorithmic complexity.
- Database indexing.
- SQLite query performance.
- Event ingestion throughput.
- Detection evaluation efficiency.
- Parallel task scheduling.
- Worker memory usage.
- Cache efficiency.
- Memory compaction.
- Context management.
- LLM token consumption.
- Network request management.
- Evidence-storage efficiency.
- Background task isolation.

Use efficient algorithms and data structures.

Examples:

- O(1) hash lookups for indicator matching.
- Indexed event queries.
- Incremental correlation state.
- Bounded sliding windows.
- Batch database writes.
- Reusable parsed rules.
- Deduplicated intelligence feeds.
- Bounded asynchronous queues.
- Backpressure instead of unlimited task creation.

Avoid:

- Repeated full-database scans.
- Repeated YAML parsing for every event.
- Unbounded asyncio task creation.
- Unbounded memory caches.
- Duplicate LLM calls.
- Repeated identical API requests.
- Excessive agent spawning.

Introduce reproducible benchmarks for:

- Events processed per second.
- Detection latency.
- IOC lookup latency.
- Rule evaluation latency.
- Alert creation latency.
- Memory consumption.
- CPU consumption.
- Database growth.
- Concurrent workload behavior.

Measure before and after optimization.

Do not claim a performance improvement without a benchmark.

# 13. PHASE NINE — ARCHITECTURAL AND DATA INTEGRATION

Keep Cyber's existing SQLite-first, shared-asset-graph and evidence-driven architecture.

Improve it instead of creating disconnected databases for every new subsystem.

Use the existing stores and interfaces wherever appropriate.

Establish clear boundaries between:

- Telemetry ingestion.
- Detection evaluation.
- Threat intelligence.
- Alert generation.
- Incident management.
- Defensive response.
- Purple testing.
- Red Team findings.
- Evidence validation.
- Reporting.
- Planner orchestration.

Introduce stable interfaces for SIEM and security-platform adapters.

Make external integrations optional.

A local Cyber installation must continue to function when external SIEMs, APIs, cloud providers or optional packages are unavailable.

For larger installations, consider optional storage backends and scalable event-processing components. Do not make PostgreSQL, Docker or cloud infrastructure mandatory.

Avoid duplicating existing functionality.

# 14. PHASE TEN — SECURITY AND TRUST BOUNDARIES

Security improvements must be applied to the entire platform.

Treat telemetry, logs, indicators, attack payloads, files, tool output, SIEM responses, web pages, MCP responses and imported rule descriptions as untrusted data.

Protect against:

- Prompt injection.
- Malicious imported rules.
- Unsafe YAML or configuration.
- Command injection.
- Path traversal.
- SSRF.
- Credential exposure.
- Secret leakage.
- Unauthorized tool invocation.
- Cross-scope access.
- Tenant data leakage.
- Forged approval.
- Replay and duplicate actions.
- Database tampering.
- Evidence tampering.
- Malicious package downloads.
- Supply-chain compromise.

Validate external input.

Use content hashes and signature verification where appropriate.

Maintain provenance.

Never trust an LLM to authorize privileged actions.

Never capture or store the user's sudo password.

All state-changing actions must go through deterministic authorization and auditable execution paths.

# 15. PHASE ELEVEN — TESTING AND QUALITY ASSURANCE

Every significant change must include tests.

Expand the existing testing architecture without deleting useful tests.

Required testing categories:

### A. Existing functionality regression

Run existing Red Team tests and verify that offensive assessment features remain intact.

### B. Blue Team tests

- Every telemetry parser.
- Event normalization.
- IOC matching.
- Rule parsing.
- Rule evaluation.
- Behavioral detection.
- Correlation chains.
- Alert deduplication.
- Incident transitions.
- Threat-intelligence expiry.
- Source health.
- Response classification.
- Response execution and verification.

### C. Purple Team tests

- Positive detections.
- Negative detections.
- Scenario simulations.
- Event replay.
- Rule regression.
- Detection coverage.
- Evasion resilience.
- False-positive measurement.

### D. Security tests

- Prompt injection.
- Malicious telemetry.
- Unauthorized scope.
- Privilege bypass.
- Forged approvals.
- Evidence tampering.
- Unsafe imported rules.
- Malicious tool output.
- SSRF.
- Command injection.
- Sandbox escape attempts within a controlled test harness.

### E. Integration tests

Exercise complete workflows:

```text
Telemetry ingestion
    → Detection
    → Alert
    → Investigation
    → Incident
    → Response proposal
    → Authorization
    → Execution
    → Verification
    → Evidence and audit
```

Also exercise:

```text
Red Team finding
    → Blue Team coverage analysis
    → Rule proposal
    → Purple Team validation
    → Coverage update
```

### F. Cross-platform testing

Preserve and test Linux distribution support.

Do not introduce Ubuntu-specific assumptions into the native tool architecture.

Where practical, test Kali, Debian/Ubuntu, Arch, Fedora and Alpine compatibility.

### G. Continuous integration

Maintain robust CI on supported Python versions.

Use offline tests whenever possible.

Optional integrations should be tested using mocks and controlled integration services.

Network tests must never unexpectedly target public systems.

CI must fail when generated artifacts are stale, rules are malformed, evidence requirements are violated or regression tests fail.

# 16. PHASE TWELVE — DOCUMENTATION AND OPERABILITY

Update Cyber's existing documentation.

Create or improve:

```text
docs/
├── REFERENCE_ARCHITECTURE_AUDIT.md
├── DEFENSIVE_GAP_ANALYSIS.md
├── INTEGRATION_ARCHITECTURE.md
├── IMPLEMENTATION_ROADMAP.md
├── BLUE_TEAM_ARCHITECTURE.md
├── PURPLE_TEAM_ARCHITECTURE.md
├── DETECTION_ENGINEERING.md
├── THREAT_INTELLIGENCE.md
├── TELEMETRY_INTEGRATIONS.md
├── SOC_OPERATIONS.md
├── RESPONSE_GOVERNANCE.md
├── DETECTION_COVERAGE.md
├── PERFORMANCE_BENCHMARKS.md
└── SECURITY_ARCHITECTURE.md
```

Do not create duplicate documents when suitable existing documentation already exists; update and extend it.

Provide practical setup instructions, integration configuration examples, offline workflows, test commands and troubleshooting information.

Update the GUI and CLI to expose newly implemented capabilities.

An implemented feature that cannot be discovered, configured, monitored or operated is incomplete.

# 17. IMPLEMENTATION STRATEGY

Work in controlled implementation stages.

Do not attempt a huge rewrite in one operation.

Use this sequence:

**Stage 1 — Baseline and repair**
- Full source audit.
- Record current tests and functionality.
- Fix existing bugs.
- Add missing regression tests.
- Preserve the working Red Team.

**Stage 2 — Detection and threat intelligence**
- Improve the detection engine.
- Fix and expand IOC handling.
- Build rule ingestion and validation.
- Import selected high-quality detection rules.
- Improve ATT&CK coverage.

**Stage 3 — Telemetry and SIEM**
- Expand connectors.
- Build reliable ingestion.
- Improve field mappings.
- Add deployment adapters.
- Monitor source health.

**Stage 4 — SOC operations**
- Improve tickets and incidents.
- Add assignments, SLA and analyst workflows.
- Improve dashboards and remote integrations.

**Stage 5 — Purple Team laboratory**
- Add real-data replay.
- Expand positive/negative testing.
- Improve coverage reporting.
- Build automatic detection improvement proposals.

**Stage 6 — Planner integration**
- Integrate Blue and Purple objectives into the existing Chief Planner.
- Improve parallel execution and recovery.
- Add cross-team evidence and memory.

**Stage 7 — Performance and security**
- Benchmark.
- Optimize.
- Conduct adversarial testing.
- Fix regressions.

**Stage 8 — Final validation**
- Run all tests.
- Verify all integration paths.
- Produce before/after measurements.
- Document actual outcomes and remaining limitations.

You may reorganize the sequence when dependencies require it, but correctness and Red Team preservation always come first.

Do not stop after a roadmap or proof of concept.

Implement the actual capabilities.

# 18. NON-NEGOTIABLE ACCEPTANCE CRITERIA

The project is not complete until the following are satisfied.

1. Cyber's existing Red Team capabilities are preserved.
2. Red Team regression tests pass.
3. The IOC matching issue is fixed if still present, with regression tests.
4. Blue Team telemetry and detection paths are substantially expanded.
5. Detection-rule ingestion has validation and provenance.
6. False-positive and negative-event testing exists.
7. Threat-intelligence processing is robust.
8. SOC incident management is more operationally complete.
9. Purple Team validates actual detection behavior rather than simply counting rules.
10. The Chief Planner can coordinate all three security disciplines.
11. Defensive response remains governed by deterministic policy.
12. No mandatory Docker or GPU dependency is introduced.
13. Native Kali/Linux tool integration remains intact.
14. Existing GUI, CLI and APIs remain functional.
15. Performance is measured and regressions are identified.
16. All important new functionality has automated tests.
17. CI passes on supported Python versions.
18. Documentation matches the actual implementation.
19. No sibling reference repository has been modified.
20. No unsupported feature claims or fabricated coverage statistics are added.

Do not mark a feature complete simply because a class, configuration option, API endpoint or GUI button exists.

It must work and have meaningful validation.

# 19. ENGINEERING RULES

- Study before changing.
- Reuse before reinventing.
- Refactor only when justified.
- Keep interfaces modular.
- Prefer deterministic logic for security-critical decisions.
- Use LLMs for reasoning and planning, not authority.
- Preserve evidence and provenance.
- Keep tests reproducible.
- Use type hints and meaningful error handling.
- Avoid unnecessary dependencies.
- Avoid duplicated functionality.
- Avoid broad rewrites without measurable benefit.
- Preserve backward compatibility where practical.
- Use migrations for database changes.
- Include rollback plans for risky changes.
- Never overwrite user configuration or secrets.
- Never destroy existing databases, logs, findings or evidence.
- Never modify the reference repositories.
- Do not commit or push changes unless explicitly instructed.

When multiple specialist agents are available, delegate source audits, detection research, telemetry work, testing and performance analysis in parallel. However, retain one coordinating planner responsible for code consistency and final integration.

Specialist agents must communicate findings through concrete source paths, function names, test results and implementation recommendations.

Do not let agents independently modify the same critical files without coordination.

When a task is too large, divide it into independently testable implementation milestones. Continue executing the highest-priority work rather than stopping to request permission for ordinary engineering decisions.

# 20. FINAL OBJECTIVE

Build Cyber_Agentic_Tool into a unified, intelligent, evidence-driven cybersecurity platform with:

**RED TEAM**
- Advanced autonomous penetration testing.
- Strong Kali/Linux tool integration.
- Efficient parallel security agents.
- Verified findings and exploit evidence.
- Reliable autonomous planning and recovery.

**BLUE TEAM**
- Broad telemetry collection.
- Strong SIEM and detection-engine capabilities.
- Advanced threat intelligence.
- Deep ATT&CK coverage.
- Behavioral detection and event correlation.
- SOC operations and incident investigation.
- Governed response and remediation.

**PURPLE TEAM**
- Continuous attack simulation.
- Real detection validation.
- Positive and negative testing.
- Detection-evasion resilience.
- Coverage-gap identification.
- Automatic detection improvement proposals.
- Evidence-backed Red-to-Blue learning.

**AUTONOMOUS SECURITY INTELLIGENCE**
- A unified Chief Security Planner.
- Persistent cross-session intelligence.
- Shared asset and evidence graph.
- Parallel specialist agents.
- Deterministic security governance.
- Continuous planning, execution, evaluation and improvement.

The final system should not be a Red Team tool with a few defensive features bolted onto it, nor a conventional SOC application with a superficial AI chat interface.

It should be a unified platform where offensive assessment, defensive monitoring and detection engineering continuously improve one another.

**Most important principle: improve everything without sacrificing what already works.**

Begin with repository discovery and the source-level audit. Establish a working baseline, fix existing correctness issues, then implement the roadmap in tested, incremental changes. Do not finish by merely presenting recommendations. Deliver real, integrated, validated improvements to Cyber_Agentic_Tool.
