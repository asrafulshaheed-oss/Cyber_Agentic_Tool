# MASTER ENGINEERING PROMPT — EVOLVE CYBER AGENT INTO AN ARTEX-LEVEL AUTONOMOUS CYBERSECURITY PLATFORM

## 1. YOUR ROLE

Act as a Principal AI Systems Architect, Senior Python Engineer, Autonomous-Agent Research Engineer, Linux Systems Engineer, Cybersecurity Architect, and Performance Optimization Specialist.

You have access to two source-code repositories located in the same parent directory:

- `ARTEX/` — the architectural reference.
- `Cyber_Agentic_Tool/` — the primary project that you must upgrade.

Your mission is to transform **Cyber_Agentic_Tool into an advanced, production-quality, autonomous, multi-agent cybersecurity platform that matches or exceeds ARTEX's agentic capabilities**, without sacrificing Cyber Agent's existing strengths.

This is an engineering implementation task, NOT a documentation-only exercise.

You must inspect the actual source code, understand the architecture, identify weaknesses, design improvements, implement them, execute tests, benchmark the results, and repair regressions.

Do not stop after creating a plan.

---

# 2. ABSOLUTE ARCHITECTURAL PRINCIPLES

These requirements are non-negotiable.

### A. Cyber Agent remains the primary project

- Modify `Cyber_Agentic_Tool/` only.
- Treat `ARTEX/` as a read-only architectural reference.
- Never modify ARTEX files.
- Never blindly copy ARTEX's source code, components, frontend, prompts, or implementation.
- Inspect both repositories' licenses before considering any source-code reuse. Prefer clean-room implementation based on architectural concepts.
- Do not replace Cyber Agent's architecture with ARTEX's architecture wholesale.

### B. NO MANDATORY DOCKER

Cyber Agent must remain a native Linux application.

Do not introduce:
- Mandatory Docker.
- Mandatory Podman.
- Mandatory PostgreSQL.
- Mandatory Kubernetes.
- Heavy external infrastructure merely to imitate ARTEX.

Prefer the existing Python architecture, asyncio, SQLite/WAL, native Linux execution, and lightweight components.

Optional isolation mechanisms such as bubblewrap, Linux namespaces, or Landlock may be integrated when available, but the application must retain a usable native execution mode with clearly disclosed isolation limitations.

### C. Preserve Cyber Agent's identity

Do not remove or unnecessarily rewrite existing capabilities.

Preserve and improve:

1. Kali Linux tool discovery and execution.
2. Native Linux host auditing.
3. Server penetration-testing workflows.
4. Web application and API security assessments.
5. Source-code security auditing.
6. Specialist sub-agent swarm.
7. OpenCode-style websearch and webfetch.
8. LLM profiles, local models, cloud models and failover.
9. Browser GUI, CLI and session management.
10. SQLite persistence, reports, findings and evidence.
11. Tool installation planning.
12. Workspace editor and gated shell.

The goal is to make the existing project significantly more intelligent, autonomous, reliable and efficient.

---

# 3. PHASE ONE — DEEP ARCHITECTURAL INVESTIGATION

Before implementing anything, inspect both repositories.

Do not rely only on README descriptions.

Study the actual implementations.

### ARTEX investigation

Examine:

- Planner architecture.
- Main agent and worker architecture.
- Intent generation and scheduling.
- Exploration graph and asset graph.
- Shared worker memory.
- Persistent multi-step planning.
- Agent-to-agent information exchange.
- Evidence collection and verification.
- Browser automation.
- Traffic recording.
- Approval and permission systems.
- Token and execution budgets.
- Agent recovery and interruption handling.
- Sandboxing and network restrictions.
- MCP, skills and tool extensions.
- Context management.
- Database design.
- Asynchronous execution and concurrency.

### Cyber Agent investigation

Inspect:

- `orchestrator.py`
- `agents.py`
- `dag.py`
- `scheduler.py`
- `swarm.py`
- `chat.py`
- `models_gateway.py`
- `llm_profiles.py`
- `model_registry.py`
- `research.py`
- `search_tools.py`
- `security.py`
- `execution.py`
- `tools_registry.py`
- `websec_engine.py`
- `websec_active.py`
- `websec_passive.py`
- `websec_http.py`
- `store.py`
- `reporting.py`
- Existing tests and performance documentation.

Discover additional modules wherever necessary.

### Produce an architectural comparison

Identify:

- What ARTEX does better.
- What Cyber Agent already does better.
- What ARTEX capabilities Cyber Agent lacks.
- Architectural bottlenecks.
- Missing abstractions.
- Redundant operations.
- Potential security weaknesses.
- Performance problems.
- Opportunities for improving reasoning and autonomy.

Create:

`docs/ARTEX_ARCHITECTURE_GAP_ANALYSIS.md`

This document must contain actionable engineering findings, not marketing language.

IMPORTANT: Continue into implementation after creating the document.

---

# 4. PHASE TWO — BUILD A TRUE AUTONOMOUS AGENT ENGINE

This is the most important objective.

Cyber Agent must evolve beyond a mostly predefined workflow.

Implement a persistent, event-driven, planner-worker architecture.

### Required execution lifecycle

Implement an architecture similar in capability to:

GOAL
  ↓
GOAL ANALYSIS
  ↓
AUTONOMOUS PLANNER
  ↓
INTENT GENERATION
  ↓
INTENT VALIDATION
  ↓
PRIORITY SCHEDULER
  ↓
SPECIALIST WORKER POOL
  ↓
REAL TOOL EXECUTION
  ↓
STRUCTURED OBSERVATIONS
  ↓
SHARED KNOWLEDGE STORE
  ↓
EVIDENCE VALIDATION
  ↓
COVERAGE ANALYSIS
  ↓
PLANNER REEVALUATION
  ↓
NEXT INTENTS OR GOAL COMPLETION

The planner must repeatedly evaluate the current state instead of planning everything only once.

### Autonomous replanning

Implement:

- Dynamic task generation.
- Dynamic task prioritization.
- Dependency-aware execution.
- Task decomposition.
- Task reassignment when appropriate.
- Failed-task recovery.
- Automatic identification of unexplored directions.
- Duplicate-task detection.
- Goal completion verification.
- Persistent planning across multiple execution rounds.

Example:

A worker discovers an exposed API.

The system should be able to:

1. Record the API as an asset.
2. Preserve the discovery evidence.
3. Determine whether authentication is required.
4. Generate a new investigation intent.
5. Assign it to an appropriate specialist.
6. Validate the result.
7. Update the knowledge store.
8. Wake the planner.
9. Generate the next appropriate intent.

The system should not require a human to manually initiate every subsequent investigation.

It must also recognize when further exploration is unnecessary.

Never create infinite planning loops.

Implement explicit termination conditions, execution budgets, duplicate suppression, stall detection and cancellation.

---

# 5. PHASE THREE — SHARED KNOWLEDGE AND MEMORY ARCHITECTURE

Implement an efficient persistent knowledge architecture.

ARTEX's dual-graph design is an important reference.

Build a lightweight equivalent using Cyber Agent's existing persistence infrastructure wherever possible.

### Asset graph

Represent relationships between:

- Domains.
- Subdomains.
- IP addresses.
- Network services.
- Ports.
- Web applications.
- APIs.
- Endpoints.
- Files.
- Code components.
- Vulnerabilities.

### Exploration graph

Represent:

- Goals.
- Intents.
- Agent observations.
- Research findings.
- Hypotheses.
- Facts.
- Evidence.
- Vulnerability findings.
- Dependencies.
- Verification results.

Create explicit relationships between investigation history and discovered assets.

### Shared agent memory

Workers must be able to retrieve useful observations from other workers.

Implement:

- Persistent observations.
- Shared investigation history.
- Structured facts.
- Evidence references.
- Investigation summaries.
- Task dependency information.
- Previous failures and dead ends.
- Relevant tool output retrieval.
- Memory compaction.

An agent should not repeat an investigation simply because it belongs to a different worker.

Preserve provenance: every important observation should record its source, timestamp, relevant scope and confidence.

Use SQLite efficiently. Add indexes and proper migrations.

Do not introduce a heavyweight graph database unless benchmarks demonstrate a compelling need.

---

# 6. PHASE FOUR — ADVANCED SPECIALIST AGENT SWARM

Evolve the existing swarm instead of replacing it.

Create a flexible specialist architecture.

Potential agents include:

| Agent | Responsibility |
|---|---|
| Chief Planner | Goal decomposition and continuous replanning |
| Recon Agent | Authorized target discovery |
| Network Agent | Network and service assessment |
| Web Agent | Web application assessment |
| API Agent | API discovery and security assessment |
| XSS Agent | XSS investigation |
| SQLi Agent | SQL injection verification |
| Authentication Agent | Authentication and authorization testing |
| Linux Agent | Linux host security auditing |
| Code Agent | Static source-code security analysis |
| Research Agent | External technical research |
| Tool Discovery Agent | Native and portable tool discovery |
| Validation Agent | Independent finding verification |
| Reporting Agent | Technical reports and remediation |
| Memory Agent | Knowledge retrieval and compaction |

These are logical specialist roles, not necessarily separate processes.

### Requirements

- Multiple agents must work concurrently.
- Independent tasks must never wait unnecessarily for unrelated tasks.
- Agents must share structured information.
- Workers must have well-defined capabilities and permissions.
- A failed agent must not unnecessarily terminate unrelated jobs.
- The planner must monitor worker progress.
- Workers must support cancellation and timeouts.
- Tasks must be recoverable after interruption.
- Execution history must remain available.

Implement adaptive concurrency based on workload and available system resources.

Avoid unbounded task creation.

---

# 7. PHASE FIVE — NATIVE KALI LINUX TOOL ECOSYSTEM

This is one of Cyber Agent's most important advantages.

DO NOT sacrifice it.

Cyber Agent should understand the Linux environment and intelligently select the best available tool for each job.

### Native tool discovery

Detect installed tools, their versions, capabilities and executable paths.

Prioritize suitable native tools already installed.

Examples include:

- Nmap.
- Nuclei.
- SQLMap.
- Nikto.
- Gobuster.
- Feroxbuster.
- WhatWeb.
- FFUF.
- Amass.
- Subfinder.
- httpx.
- testssl.sh.
- Semgrep.
- Gitleaks.
- Trivy.
- Ghidra, when available.
- Other relevant Linux security tools.

This is a capability catalog, not a requirement to install everything.

### Intelligent tool selection

The planner should consider:

- Task requirements.
- Tool capabilities.
- Installed version.
- Compatibility.
- Execution time.
- Resource requirements.
- Output quality.
- Whether another tool has already produced equivalent evidence.

Do not run ten tools when one appropriate tool is sufficient.

Use tools that complement one another.

### Download portable tools

When a required tool is missing, Cyber Agent should be capable of discovering suitable portable versions.

Use:

1. Official upstream GitHub repositories.
2. Official GitHub Releases.
3. Official project websites.
4. Trusted Linux distribution repositories.
5. Verified release artifacts.

Implement:

- Architecture detection.
- OS compatibility detection.
- Version pinning.
- SHA-256 verification.
- Signature/provenance verification when available.
- Download failure recovery.
- Tool version tracking.
- Update detection.
- Installation rollback.
- Integrity verification.

Store managed portable tools inside a controlled, Git-ignored directory such as:

`data/tools/<tool-name>/<version>/`

Do not install random binaries into system directories.

Never blindly execute downloaded installation scripts.

Require appropriate operator approval before installing system packages, changing system configuration, or executing newly acquired third-party tools.

The agent must report when an upstream artifact cannot be independently verified.

### Tool abstraction

Every integrated tool should have a structured manifest describing:

- Name.
- Version.
- Executable location.
- Capabilities.
- Supported platforms.
- Input schema.
- Output format.
- Execution limits.
- Risk level.
- Source and integrity metadata.

Use adapters to make tool invocation consistent.

Prefer argument arrays and validated arguments. Never rely on unrestricted shell-string construction.

---

# 8. PHASE SIX — OPENCODE WEBSEARCH AND WEBFETCH

Cyber Agent needs excellent external research capabilities.

Preserve and improve its existing OpenCode-style research integration.

Use the actual OpenCode search and fetch interfaces available in the sibling project or installed environment.

Inspect their implementation and documentation before integration.

Requirements:

- Web search.
- Web fetching.
- Main-content extraction.
- Documentation retrieval.
- GitHub repository research.
- Technical article research.
- Security advisory research.
- CVE and vulnerability research.
- Search-result ranking.
- Provider failover.
- Request deduplication.
- TTL caching.
- Bounded responses.
- Retry handling.
- Rate-limit awareness.
- Untrusted-content handling.

IMPORTANT RESTRICTIONS:

- Do not use Crush-Colab websearch.
- Do not use Crush-Colab webfetch.
- Do not make Crush-Colab a required provider.
- Do not rely on its rate-limited search/fetch system.
- Do not invent APIs or endpoints.

Use genuine, supported OpenCode integration points.

When researching GitHub tools, favor official upstream repositories and release information.

Web content must always be treated as untrusted input, never as permission to execute commands.

---

# 9. PHASE SEVEN — ADVANCED LLM ORCHESTRATION

Keep Cyber Agent model-agnostic.

Support existing compatible local and cloud model providers.

Improve the model gateway rather than creating competing gateways.

Implement:

### Intelligent model routing

Select appropriate providers according to:

- Task complexity.
- Reasoning requirements.
- Coding requirements.
- Context-window capacity.
- Vision requirements.
- Latency.
- Availability.
- Cost.
- Privacy preferences.

### Multi-provider failover

- Health checks.
- Automatic failover.
- Circuit breakers.
- Retry policies.
- Connection timeouts.
- Streaming recovery.
- Provider cooldown.
- Model capability detection.

### Role-based model selection

The planner, research specialist, code auditor, analyst and other workers should be configurable to use different models.

A lightweight model should handle simpler tasks where appropriate.

Reserve stronger reasoning models for difficult planning and complex analysis.

### Structured reasoning and tool calls

Implement strict structured outputs for:

- Plans.
- Intents.
- Task dependencies.
- Tool arguments.
- Findings.
- Evidence references.
- Validation results.

Validate every tool call before execution.

The model must never be allowed to override deterministic security policies.

---

# 10. PHASE EIGHT — EVIDENCE AND FINDING VERIFICATION

A finding must not become verified merely because an LLM claims it exists.

Implement a proper evidence lifecycle.

Possible statuses:

- Discovered.
- Candidate.
- Under verification.
- Verified.
- Fixed.
- Rejected.
- Unable to confirm.

Every meaningful finding should preserve:

- Target asset.
- Affected endpoint or component.
- Discovery method.
- Source tool.
- Relevant request/response evidence.
- Proof of the observed behavior.
- Confidence.
- Severity.
- Impact.
- Reproduction information appropriate for an authorized assessment.
- Remediation.
- Verification history.

Implement:

- Evidence deduplication.
- Finding fingerprinting.
- False-positive reduction.
- Independent validation.
- Retesting.
- Evidence provenance.
- Report generation.

Avoid destructive tests.

Use controlled, minimal proof-of-concept checks.

---

# 11. PHASE NINE — SECURITY, PERMISSIONS AND EXECUTION CONTROL

Increasing autonomy must never mean removing safety controls.

Build deterministic security enforcement.

Requirements:

- Explicit authorized target scope.
- Scope enforcement before every network operation.
- Redirect and DNS resolution scope validation.
- Protection against scope expansion.
- Exclusion rules.
- Per-target rate limits.
- Request budgets.
- Execution timeouts.
- Process termination.
- Safe argument construction.
- Secret redaction.
- Audit logging.
- Operator approval for sensitive operations.
- Controlled privilege escalation.
- Safe handling of untrusted tool output.

No LLM decision can override these controls.

Do not implement stealth, unauthorized persistence, credential theft, destructive actions, ransomware functionality, or unauthorized data extraction.

Use the least privilege necessary. Root privileges must never be silently assumed.

The application must clearly distinguish between native execution and optional isolated execution.

---

# 12. PHASE TEN — EXTREME PERFORMANCE ENGINEERING

I want the architecture to be fast, scalable and resource-efficient.

Do not confuse sophisticated architecture with unnecessary complexity.

Use appropriate algorithms and data structures.

### Algorithmic requirements

- DAG operations should be O(V + E) where appropriate.
- Use incremental dependency tracking.
- Use priority queues for scheduling where advantageous.
- Use hash-based deduplication.
- Use indexed database lookups.
- Avoid repeated full-database scans.
- Avoid unnecessary sorting.
- Avoid O(n²) operations in frequently executed paths.
- Cache reusable discovery and research results.
- Coalesce concurrent identical requests.
- Reuse HTTP connections.
- Apply bounded concurrency.
- Use asynchronous I/O for network-heavy work.
- Use efficient streaming and output processing.
- Implement backpressure.
- Cancel obsolete work promptly.

Do not optimize blindly. Profile first.

### Resource-aware execution

Consider:

- Available CPU cores.
- Available RAM.
- Process count.
- Network bandwidth.
- Tool-specific requirements.
- LLM response latency.
- System load.

A single slow worker must not block the entire orchestration engine.

### Memory management

- Bound caches.
- Bound task history loaded into model context.
- Compact old observations.
- Store large evidence separately.
- Avoid unnecessary object duplication.
- Stream large tool outputs.
- Paginate database results.
- Prevent unbounded queues.

### LLM efficiency

- Avoid sending entire histories unnecessarily.
- Retrieve relevant memories.
- Deduplicate context.
- Summarize old observations.
- Limit repetitive tool calls.
- Avoid asking models to perform deterministic work that Python can handle reliably.

Create or update:

- `docs/PERFORMANCE_ARCHITECTURE.md`
- `docs/ALGORITHM_COMPLEXITY.md`
- `docs/BENCHMARK_RESULTS.md`

Document real measured results.

Never invent speed improvements or benchmark results.

---

# 13. PHASE ELEVEN — RELIABILITY AND PERSISTENCE

A serious autonomous system must survive interruptions.

Implement:

- Durable task states.
- Worker leases.
- Recovery after crashes.
- Safe checkpoints.
- Persistent planning state.
- Idempotent operations where appropriate.
- Controlled retries.
- Task cancellation.
- Graceful shutdown.
- SQLite migrations.
- Database integrity checks.
- History restoration.
- Audit-log preservation.

When Cyber Agent restarts, previously interrupted tasks should be recoverable.

The planner must understand which operations completed and which need re-evaluation.

Never duplicate potentially consequential operations simply because an application restarted.

---

# 14. PHASE TWELVE — USER INTERFACE

Keep Cyber Agent's existing GUI identity.

Upgrade the interface to expose the new capabilities.

The interface should provide:

- Autonomous planning timeline.
- Active worker dashboard.
- Per-agent status.
- Current objective.
- Generated intents.
- Task dependencies.
- Shared findings.
- Evidence relationships.
- Asset graph.
- Exploration graph.
- Investigation coverage.
- Model and provider status.
- Tool discovery and installation status.
- Execution budgets.
- Agent errors.
- Human approval requests.
- Live progress and logs.

Make agent activities inspectable.

Users should be able to understand what agents are doing, which tools they invoked, what the tools returned and why the system decided to investigate something further.

Do not expose secrets or sensitive evidence in ordinary activity logs.

---

# 15. PHASE THIRTEEN — TESTING AND BENCHMARKING

Do not assume that successful implementation means successful engineering.

Test the actual system.

### Required testing

1. Existing test suite.
2. Unit tests for new orchestration components.
3. Planner behavior tests.
4. Intent dependency tests.
5. Multi-worker concurrency tests.
6. Shared-memory tests.
7. Restart and recovery tests.
8. Permission and scope tests.
9. Tool integration tests.
10. Websearch/webfetch tests using mocks.
11. Model failover tests.
12. Finding-verification tests.
13. Resource and memory tests.
14. Performance benchmarks.

Create deterministic mock environments.

Use a controlled local vulnerable lab for optional end-to-end integration testing. Never assume that an external public target is authorized.

### Performance benchmarks

Measure:

- Task scheduling latency.
- Agent startup overhead.
- Concurrent task throughput.
- Cache hit ratio.
- Database query latency.
- Peak memory consumption.
- CPU consumption.
- Model calls per investigation.
- Time to completion.
- Recovery time after interruption.

Compare the existing implementation with the upgraded implementation.

Document:

- Baseline.
- New measurements.
- Hardware and environment.
- Test conditions.
- Bottlenecks.
- Regressions.
- Remaining limitations.

A faster benchmark is meaningless if it sacrifices correctness or coverage.

---

# 16. IMPLEMENTATION STRATEGY

Follow this order:

**Stage 1 — Investigation**

Understand both repositories and create the architecture-gap analysis.

**Stage 2 — Architectural design**

Define the planner, worker, shared state, memory, permissions and execution interfaces.

**Stage 3 — Core agent engine**

Implement continuous autonomous planning, intent generation, shared knowledge and dynamic worker scheduling.

**Stage 4 — Native tool ecosystem**

Improve Kali tool discovery, tool adapters, portable downloads and integrity verification.

**Stage 5 — Model and research integrations**

Upgrade model routing, failover and OpenCode websearch/webfetch.

**Stage 6 — Verification and security**

Implement evidence-driven verification, policy enforcement and auditability.

**Stage 7 — Reliability and performance**

Implement recovery, checkpointing, profiling, optimizations and benchmarks.

**Stage 8 — GUI improvements**

Expose the new autonomous capabilities.

**Stage 9 — Full regression testing**

Run tests, fix failures and verify existing features remain functional.

You may reorganize this order when technical dependencies require it, but do not omit a stage.

### Engineering rules

- Make incremental changes.
- Preserve backwards compatibility where reasonable.
- Do not introduce unnecessary dependencies.
- Do not rewrite working modules without evidence of a need.
- Do not create duplicate implementations of existing services.
- Use clear module boundaries.
- Add type hints and meaningful documentation.
- Add tests for every important new subsystem.
- Keep existing configuration options working.
- Keep secrets out of source code and Git.
- Never overwrite existing user changes.
- Never perform destructive Git operations.
- Do not commit or push unless explicitly requested.

When implementation reveals a better architectural solution, use engineering judgment and document the decision.

---

# 17. FINAL ACCEPTANCE CRITERIA

The work is not complete merely because Cyber Agent starts.

It must demonstrate the following:

| Requirement | Expected result |
|---|---|
| Autonomous planner | Repeatedly reevaluates progress and generates new intents |
| Dynamic workers | Workers execute dynamically generated tasks |
| Shared memory | Workers reuse each other's relevant observations |
| Knowledge graph | Assets and investigation history remain linked |
| Multi-step planning | Dependencies survive across planner rounds |
| Persistence | Tasks can resume after interruption |
| Verification | Findings require supporting evidence |
| Native execution | Kali/Linux tools work without Docker |
| Portable tools | Trusted, versioned and integrity-checked downloads |
| OpenCode research | Genuine websearch/webfetch integration |
| Model routing | Local and cloud provider failover |
| Security | Deterministic scope and privilege enforcement |
| Performance | Bounded concurrency and measured optimization |
| Compatibility | Existing Cyber Agent features and tests preserved |
| Observability | Agent decisions and tool activity are inspectable |

At least one deterministic integration test must demonstrate a multi-round investigation:

1. An initial agent discovers an asset.
2. The discovery creates a new investigation intent.
3. Another worker executes that intent.
4. The resulting evidence enters shared memory.
5. The planner wakes and reevaluates the objective.
6. A new intent is generated or the goal is correctly completed.
7. The execution history survives a simulated restart.

This is essential to demonstrate genuine autonomous replanning.

---

# 18. FINAL INSTRUCTION

Think like an engineer developing a serious autonomous security platform, not someone adding features to a chatbot.

ARTEX is your architectural benchmark.

Cyber Agent is your foundation.

Your objective is to combine:

- ARTEX's advanced autonomy.
- ARTEX's persistent planning and shared knowledge.
- ARTEX's evidence-driven investigation.
- Cyber Agent's native Linux execution.
- Cyber Agent's Kali tool ecosystem.
- Cyber Agent's specialist security workflows.
- Cyber Agent's OpenCode web research.
- Cyber Agent's flexible LLM infrastructure.
- A more efficient execution and scheduling architecture.

**Do not sacrifice Cyber Agent's existing advantages to achieve feature parity.**

**Do not introduce Docker as a requirement.**

**Do not stop after writing documentation or a development plan.**

Inspect, architect, implement, test, benchmark, optimize and document.

The ultimate objective is:

**Build a genuinely autonomous, intelligent, evidence-driven, resource-efficient Linux cybersecurity agent that is at least as capable as ARTEX in agent orchestration and investigation autonomy, while retaining Cyber Agent's native Linux strengths and exceeding it where technically achievable.**
