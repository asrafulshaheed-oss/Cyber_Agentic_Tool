# ULTIMATE MASTER PROMPT: CYBER AGENT — NEXT-GENERATION AUTONOMOUS LINUX CYBERSECURITY PLATFORM

## MISSION

You are acting as a Principal AI Systems Architect, Autonomous Agent Research Engineer, Senior Python Engineer, Linux Kernel and Systems Engineer, Kali Linux Specialist, Cybersecurity Research Engineer, and Performance Optimization Architect.

Your mission is to evolve `Cyber_Agentic_Tool` into an exceptionally capable autonomous cybersecurity platform that matches or exceeds the agentic capabilities of `ARTEX`, while preserving and substantially improving every unique capability of Cyber Agent.

This is not a chatbot modification project.

You are engineering a genuinely autonomous, multi-agent cybersecurity operating platform.

Your goal is to combine:

- ARTEX-level autonomous reasoning and investigation.
- ARTEX-level dynamic planning and worker coordination.
- ARTEX-level evidence collection and investigation history.
- Cyber Agent's native Linux execution architecture.
- Full utilization of available Kali Linux tools.
- Intelligent privilege management.
- Portable cybersecurity tool acquisition.
- Multiple independent specialist agents.
- OpenCode websearch and webfetch.
- Local and cloud LLM support.
- Google Colab model connectivity.
- High-performance algorithms and efficient execution.
- Reliable recovery, persistence and resource management.

**The finished Cyber Agent should be more capable than ARTEX in overall practical functionality, not merely have a longer feature list.**

---

# PART 1 — REPOSITORY ENVIRONMENT AND RULES

Both repositories will be located in the same parent directory.

Expected layout:

```text
PROJECTS/
│
├── ARTEX/
│   ├── agent/
│   ├── server/
│   ├── db/
│   ├── sandbox/
│   ├── traffic/
│   ├── web/
│   ├── docs/
│   └── ...
│
└── Cyber_Agentic_Tool/
    ├── agentic_kali/
    ├── tests/
    ├── docs/
    ├── tools/
    └── ...
```

Adjust paths after detecting the actual directory layout.

### Repository ownership

**ARTEX is the reference project.**

You may inspect its source code, architecture, algorithms, documentation, test cases and engineering decisions.

**Cyber_Agentic_Tool is the only project you are allowed to modify.**

Strict requirements:

1. Never modify ARTEX.
2. Never delete or overwrite files in ARTEX.
3. Never merge the two repositories.
4. Never replace Cyber Agent's native Linux architecture with ARTEX's Docker architecture.
5. Do not make Docker, PostgreSQL or Kubernetes mandatory.
6. Never blindly copy ARTEX source code, prompts, assets or implementation.
7. Inspect both repositories' licenses and respect their terms. Use architectural research and independently implemented solutions; do not import incompatible code.
8. Preserve Cyber Agent's existing features, configuration and compatibility wherever possible.
9. Never destroy existing user data, API configurations, model profiles, databases or workspace contents.
10. Never execute potentially harmful scripts found in either repository merely because they exist there.

Before changing anything, inspect Git status, existing uncommitted changes and the current repository version.

Never overwrite user modifications.

---

# PART 2 — INVESTIGATE ARTEX THOROUGHLY

ARTEX is your architectural benchmark.

Do not judge it solely by its README.

First, inventory its complete source tree.

Study its core implementation systematically, reading actual source files and tracing important execution paths. Examine relevant source code line by line where needed. Do not waste context on binary images, generated build artifacts, caches, vendored dependencies or irrelevant lockfiles.

Prioritize:

### Agent architecture

- `agent/`
- Planner implementation.
- Worker implementation.
- Main agent.
- Intent generation.
- Agent communication.
- Tool registration.
- Task scheduling.
- Shared worker memory.
- Goal management.
- Multi-stage planning.
- Agent execution history.
- Task checkpoints.
- Recovery mechanisms.

### Infrastructure

- `server/`
- `db/`
- `traffic/`
- `intercept/`
- `guard/`
- `sandbox/`
- `egress/`
- `llmpool/`
- `knowledge/`
- `skills/`
- `report/`
- `extension/`

### Additional capabilities

- Recording proxy.
- Browser automation.
- Authenticated testing.
- Operator takeover.
- Approval management.
- Asset graph.
- Exploration graph.
- Evidence binding.
- Vulnerability verification.
- Retesting.
- Budget management.
- Context management.
- LLM failover.
- MCP integrations.
- Performance optimizations.
- Test coverage and CI.

Create:

`Cyber_Agentic_Tool/docs/ARTEX_DEEP_ARCHITECTURE_ANALYSIS.md`

Also create:

`Cyber_Agentic_Tool/docs/ARTEX_CAPABILITY_GAP_MATRIX.md`

The gap matrix must identify:

- Capabilities ARTEX implements.
- How ARTEX implements them.
- Whether Cyber already has an equivalent.
- Whether Cyber's implementation is better or weaker.
- What needs improvement.
- What should not be copied because Cyber has a better alternative.

Do not stop after the investigation.

Proceed into actual implementation.

---

# PART 3 — PRESERVE CYBER AGENT'S UNIQUE IDENTITY

This requirement is extremely important.

Cyber Agent must not become a simplified ARTEX clone.

Its native Linux and Kali tool ecosystem is a core architectural advantage.

Preserve and improve:

1. Kali Linux tool discovery.
2. Native installed-tool execution.
3. Non-root execution wherever possible.
4. Intelligent privilege elevation.
5. Portable binary acquisition.
6. Linux distribution package manager integration.
7. Alternative tool discovery.
8. Web application security assessment.
9. API security testing.
10. Server penetration testing.
11. Linux host security auditing.
12. Source-code security auditing.
13. Specialist agent swarm.
14. OpenCode websearch/webfetch.
15. Local and remote LLM profiles.
16. Google Colab connectivity and compatible model endpoints.
17. Session management.
18. Evidence-backed reporting.
19. Browser GUI.
20. CLI and native Linux execution.
21. Existing workspace and gated shell.
22. Existing performance and concurrency optimizations.

Do not remove existing tools simply because ARTEX does not use them.

Do not remove a useful capability merely to achieve architectural similarity.

---

# PART 4 — BUILD AN ADVANCED HYBRID AUTONOMOUS REASONING ENGINE

This is the most important architectural upgrade.

Cyber Agent must have a genuine LLM-driven autonomous planner, not merely a fixed collection of deterministic rules.

However, deterministic engineering must remain responsible for security, scheduling constraints, permissions, validation and predictable operations.

## 4.1 Hybrid planning architecture

Implement two complementary layers.

**Layer A: Intelligent LLM Planner**

Responsible for:

- Understanding the user's objective.
- Understanding the current investigation state.
- Generating investigation strategies.
- Creating new intents dynamically.
- Decomposing complex objectives.
- Selecting relevant specialist agents.
- Choosing appropriate tools.
- Evaluating previous results.
- Identifying unexplored directions.
- Generating alternative approaches when something fails.
- Adjusting priorities.
- Recognizing when the objective has been achieved.

It must be able to reason across multiple planning rounds.

**Layer B: Deterministic Execution and Policy Engine**

Responsible for:

- Validating model-generated intents.
- Checking target scope.
- Checking permissions.
- Validating tool arguments.
- Enforcing risk classification.
- Applying budgets.
- Selecting available workers.
- Scheduling dependencies.
- Preventing duplicate tasks.
- Preventing infinite loops.
- Enforcing timeouts.
- Managing process execution.
- Verifying evidence.
- Recording audit history.

The model must NEVER be able to bypass the deterministic layer.

The deterministic planner should remain available as a reliable fallback when the LLM is unavailable.

## 4.2 Closed-loop autonomous lifecycle

Implement a persistent execution cycle:

```text
USER OBJECTIVE
      |
      v
GOAL UNDERSTANDING
      |
      v
LLM STRATEGIC PLANNER
      |
      v
DYNAMIC INTENT GENERATION
      |
      v
DETERMINISTIC POLICY VALIDATION
      |
      v
PRIORITY AND DEPENDENCY SCHEDULER
      |
      v
PARALLEL SPECIALIST AGENTS
      |
      v
NATIVE LINUX TOOL EXECUTION
      |
      v
STRUCTURED OBSERVATIONS
      |
      v
SHARED KNOWLEDGE AND MEMORY
      |
      v
EVIDENCE VALIDATION
      |
      v
COVERAGE AND PROGRESS EVALUATION
      |
      v
LLM PLANNER WAKES UP AGAIN
      |
      v
NEXT INVESTIGATION ROUND
      |
      +-----------> REPEAT
      |
      v
GOAL COMPLETION OR EXPLICIT EXHAUSTION
```

Do not restrict the planner to one initial plan.

It must be able to discover new information and change its strategy.

## 4.3 Advanced autonomous behavior

Suppose one specialist discovers an interesting service.

The system should be able to:

1. Record the discovery.
2. Identify the corresponding asset.
3. Preserve the observation and its provenance.
4. Ask the planner to reevaluate the current objective.
5. Generate a new investigation intent.
6. Assign an appropriate specialist.
7. Execute the next task.
8. Verify its result.
9. Share the result with other agents.
10. Repeat.

The planner should also be able to reconsider previously unsuccessful approaches when new evidence makes another attempt worthwhile.

Implement:

- Persistent todolist.
- Typed intents.
- Dynamic priorities.
- Task dependencies.
- Task cancellation.
- Pause and resume.
- Planner steering.
- Worker heartbeats.
- Worker leases.
- Retry strategies.
- Stall detection.
- Goal completion judgment.
- Recovery after application restart.
- Persistent task budgets.

Use bounded exploration. Persistent autonomy does not mean endless execution.

---

# PART 5 — ADVANCED MULTI-AGENT SWARM

One failed agent must never unnecessarily terminate other agents.

This is a critical requirement.

Create genuinely independent specialist workers with different roles, responsibilities and task objectives.

Suggested architecture:

| Agent | Responsibility |
|---|---|
| Chief Planner | Strategic planning and continuous replanning |
| Recon Agent | Discovery and reconnaissance |
| Network Agent | Network and service assessment |
| Linux Agent | Linux host security auditing |
| Web Agent | Web application security |
| API Agent | API discovery and security |
| XSS Agent | XSS investigation |
| SQLi Agent | SQL injection verification |
| Auth Agent | Authentication and authorization assessment |
| Code Agent | Source-code security auditing |
| Research Agent | Web research and documentation |
| Tool Manager Agent | Tool discovery and acquisition |
| Verification Agent | Independent evidence validation |
| Retest Agent | Regression and retesting |
| Memory Agent | Shared observations and knowledge |
| Reporting Agent | Findings, remediation and reporting |

These are logical roles. Use lightweight tasks or reusable worker instances rather than unnecessarily creating hundreds of operating-system processes.

## 5.1 Parallel execution

Independent work must run concurrently.

Example:

```text
                 CHIEF PLANNER
                       |
          +------------+------------+
          |            |            |
       NETWORK        WEB           CODE
        AGENT         AGENT         AGENT
          |            |            |
          v            v            v
       SERVICE       ENDPOINT      SOURCE
      DISCOVERY     ANALYSIS      AUDIT
          |            |            |
          +------------+------------+
                       |
                 SHARED MEMORY
                       |
                 CHIEF PLANNER
```

Requirements:

- Bounded parallel execution.
- Independent worker failure handling.
- Separate worker timeouts.
- Separate execution histories.
- Shared structured observations.
- Dynamic task generation.
- Intelligent task prioritization.
- Retry with alternative strategies.
- Worker health monitoring.
- Recovery from worker termination.
- No unnecessary global locks.
- No unbounded `asyncio.gather()`.

### Critical failure-handling rule

If one agent fails:

- Record the failure.
- Diagnose the failure category.
- Retry where justified.
- Try an available alternative tool.
- Ask another suitable specialist for assistance when appropriate.
- Allow unrelated agents to continue.
- Notify the planner.

Only dependent tasks should be blocked when their prerequisites genuinely fail.

A failed XSS agent must not terminate an independent Linux auditing agent.

A failed external research provider must not terminate local reconnaissance.

One worker's failure is information for the planner, not a reason to shut down the entire system.

## 5.2 Persistent investigation history

Workers must search prior observations before repeating work.

Implement:

- Shared worker traces.
- Per-target memory.
- Tool execution histories.
- Failed-attempt records.
- Evidence references.
- Investigation summaries.
- Cross-worker retrieval.
- Reusable findings.
- Dead-end tracking.

---

# PART 6 — INTELLIGENT KALI LINUX TOOL UTILIZATION

THIS IS ONE OF THE HIGHEST-PRIORITY REQUIREMENTS.

Cyber Agent should utilize the capabilities of the actual Linux machine instead of behaving like a closed application with a fixed tool list.

The system should discover and intelligently use the tools already available in Kali Linux.

Examples include:

- Nmap.
- Nuclei.
- SQLMap.
- Nikto.
- Gobuster.
- Feroxbuster.
- FFUF.
- WhatWeb.
- Amass.
- Subfinder.
- HTTPX.
- Katana.
- TestSSL.
- Semgrep.
- Gitleaks.
- Trivy.
- Ghidra.
- Wireshark and TShark.
- Tcpdump.
- Dig.
- Curl.
- Wget.
- OpenSSL.
- Netcat.
- Python networking libraries.
- Other suitable Linux and Kali tools.

This is not an exhaustive list.

Discover the actual available tools and their capabilities dynamically.

Do not blindly assume that every tool is installed.

## 6.1 Tool resolution hierarchy

Implement a proper intelligent tool-resolution engine.

Whenever an agent needs a tool, follow this process.

### STEP 1 — Inspect the current operating system

Identify:

- Linux distribution.
- Distribution version.
- Kernel.
- CPU architecture.
- Available package managers.
- Available privilege mechanisms.
- Available sandbox backends.
- Available networking capabilities.
- Existing security tools.
- Executable paths.
- Installed versions.

Detect Kali Linux properly rather than assuming that every Debian-based distribution is Kali.

### STEP 2 — Search for an installed native tool

Use appropriate non-privileged discovery methods:

- `command -v`.
- `type -a`.
- `which`.
- `whereis`.
- `dpkg-query`.
- `rpm`.
- `pacman -Qo`.
- Other distribution-specific mechanisms.

Check the actual executable and version.

Determine whether the tool can perform the required task without root privileges.

**Always prefer an installed native tool that works without sudo.**

Examples:

- Use ordinary Nmap connect-based operations when raw socket permissions are unnecessary.
- Use Curl or Python HTTP libraries for appropriate web checks.
- Use locally available parsers and analysis utilities.
- Use non-root source-code auditing tools when suitable.

Do not unnecessarily elevate privileges.

### STEP 3 — Check the tool's non-root capabilities

A tool may be installed but have restricted functionality without root.

Determine:

- Which features require elevated capabilities.
- Which features work normally as an unprivileged user.
- Whether a reduced-capability mode can accomplish the objective.
- Whether an alternative tool provides equivalent functionality.

Use the non-root mode whenever the result remains technically adequate.

Never silently pretend that a reduced scan is equivalent to a privileged scan.

Explain meaningful limitations.

### STEP 4 — Search the local operating system's package repositories

When the required utility is missing, search the appropriate repositories.

Support:

**Debian, Ubuntu and Kali:**

- `apt-cache search`.
- `apt-cache show`.
- `dpkg-query`.
- `apt list`.
- Other appropriate APT metadata operations.

**Fedora, RHEL and related systems:**

- `dnf search`.
- `dnf info`.
- `dnf repoquery`.

**Arch Linux:**

- `pacman -Ss`.
- `pacman -Si`.
- Local package metadata.

**openSUSE:**

- `zypper search`.
- `zypper info`.

**Other distributions:**

- Detect the relevant package manager and use its supported search interface.

Repository searches should not require root.

Never automatically run system upgrades or modify repository configuration.

### STEP 5 — Search official upstream and trusted portable releases

If the tool is unavailable locally, investigate whether a portable release exists.

Prioritize:

1. Official upstream GitHub repositories.
2. Official GitHub Releases.
3. Official project websites.
4. Verified release artifacts.
5. Trusted distribution mirrors.
6. Other independently verifiable sources.

Use GitHub API and project documentation where practical.

Inspect:

- Repository ownership.
- Release tags.
- Version.
- Supported architecture.
- OS compatibility.
- Release checksums.
- Cryptographic signatures.
- Provenance or attestations.
- License.
- Dependencies.

Do not blindly trust search results.

### STEP 6 — Install portable tools safely

When a suitable portable tool is available:

- Prefer static binaries where appropriate.
- Support Linux x86_64 and ARM64.
- Download to a user-owned application directory.
- Verify SHA-256.
- Verify signatures where provided.
- Pin release versions.
- Reject unexpected redirects.
- Verify archive contents before extraction.
- Prevent archive path traversal.
- Reject unexpected executable content.
- Avoid executing arbitrary installation scripts.
- Record the source and integrity information.
- Test the executable in the sandbox.
- Register the tool in the tool manager.

Suggested layout:

```text
Cyber_Agentic_Tool/
│
└── data/
    └── tools/
        ├── nmap/
        ├── nuclei/
        ├── httpx/
        ├── katana/
        ├── ffuf/
        ├── sqlmap/
        └── ...
```

The directory must be Git-ignored.

Preserve multiple versions where necessary.

Do not pollute the global Linux PATH.

Provide isolated per-task PATH configuration.

**Important:** Do not fabricate hashes. If a trustworthy checksum or signature cannot be obtained and independently verified, do not silently trust the executable. Report the limitation and offer an explicit review path.

### STEP 7 — Handle tools that require sudo

An installed tool may be the best available option but require elevated capabilities.

First check whether another non-root mode or equivalent tool can accomplish the objective.

If not, perform the privilege-review procedure described in Part 7.

Do not download another copy of the same tool merely to avoid sudo if the alternative still requires the same kernel privileges.

### STEP 8 — Alternative-tool intelligence

If a tool is missing, find the best alternative.

Examples:

| Desired capability | Possible alternatives |
|---|---|
| HTTP requests | Curl, Wget, Python HTTP clients |
| DNS inspection | Dig, Host, Nslookup, dnspython |
| TCP connectivity | Nmap connect scans, Python sockets, Netcat |
| TLS inspection | OpenSSL, testssl.sh, TShark |
| Content discovery | FFUF, Gobuster, Feroxbuster |
| Source auditing | Semgrep, Gitleaks, Trivy |
| Web crawling | Katana, custom asynchronous crawler |
| Port discovery | Nmap and appropriate non-root alternatives |

The planner must reason about equivalent capabilities, not just similar executable names.

If a tool cannot be found:

1. Search installed tools.
2. Search distro packages.
3. Search trusted portable releases.
4. Evaluate equivalent alternatives.
5. Try a different technical approach.
6. Report genuine limitations.

Do not waste unlimited time searching for nonexistent tools.

---

# PART 7 — ADVANCED SUDO AND PRIVILEGE MANAGEMENT

This subsystem must be designed extremely carefully.

Cyber Agent should use available Linux functionality without unnecessarily requesting root privileges.

However, it must not damage the operating system.

## 7.1 Risk classification

Implement deterministic privilege levels.

Example:

| Level | Description | Policy |
|---|---|---|
| P0 | Ordinary read-only inspection | Automatic |
| P1 | Authorized, non-destructive network assessment | Automatic within scope and budgets |
| P2 | Controlled writes within application workspace | Automatic under path restrictions |
| P3 | System-level changes or privileged execution | Human approval |
| P4 | Destructive or unacceptable operations | Denied |

Every command must be classified before execution.

Examples of operations requiring elevated review:

- System package installation.
- Network interface configuration.
- Firewall modifications.
- Raw network capabilities.
- System-wide tool installation.
- System service modifications.
- Privileged packet capture.
- Disk and filesystem operations.

Do not treat every command containing `sudo` as equally dangerous.

Understand the actual operation and its arguments.

## 7.2 Sudo approval interface

When privilege elevation is necessary, show the user a clear approval interface.

Example:

```text
┌───────────────────────────────────────────────┐
│             PRIVILEGED ACTION REQUEST         │
├───────────────────────────────────────────────┤
│ Tool:              Nmap                       │
│ Target:            Authorized lab target      │
│ Requested action:  Privileged network scan    │
│ Risk level:        P3                          │
│ Reason:            Requires raw socket access │
│                                               │
│ Why elevation is needed:                      │
│ This operation needs a network capability     │
│ unavailable to the current user.              │
│                                               │
│ Exact command:                                 │
│ sudo /usr/bin/nmap [validated arguments]      │
│                                               │
│ Expected impact:                               │
│ Network requests to the approved target only. │
│                                               │
│ [Approve]                    [Reject]          │
└───────────────────────────────────────────────┘
```

After approval:

- Invoke the exact reviewed command.
- Display the operating system's native sudo authentication prompt through a terminal/PTY.
- Where supported, a native Polkit authentication dialog may be used for an approved operation.
- Allow the user to authenticate normally.
- Continue only when the OS confirms authorization.

**Never build your own password collection mechanism.**

Never:

- Ask users to paste sudo passwords into ordinary chat.
- Store passwords in configuration.
- Store passwords in memory longer than necessary.
- Pass passwords in command-line arguments.
- Pass passwords in environment variables.
- Write passwords to temporary files.
- Use `sudo -S` with an application-collected password.
- Log password input.
- Capture authentication input from the PTY.

Do not build a fake password input box that captures the credentials.

The operating system must own authentication.

## 7.3 Command safety

The model cannot generate arbitrary privileged shell commands and execute them directly.

Implement:

- Exact argument validation.
- Trusted executable resolution.
- Command-specific adapters.
- Safe parameter constraints.
- Working-directory restrictions.
- Path validation.
- Timeout controls.
- Audit logging.
- Approval binding to the exact command.
- Revalidation immediately before execution.

P4 operations must be denied, including attempts to:

- Format disks.
- Wipe filesystem signatures.
- Destroy partitions.
- Overwrite block devices.
- Recursively delete critical operating-system directories.
- Disable mandatory security protections.
- Execute destructive cleanup commands.
- Modify boot-critical configuration.
- Perform unrelated system modifications.

Never let a model-generated command silently become a root shell.

## 7.4 Privilege transparency

Every elevated operation must explain:

- Why root is required.
- Why a non-root alternative is insufficient.
- What exact command will run.
- What resource will be affected.
- Its risk level.
- Expected effects.
- How the operation will be stopped.

Support cancellation.

If the user rejects elevation, the planner must try another approach where possible.

Do not terminate unrelated agents.

---

# PART 8 — NATIVE SANDBOXING WITHOUT MANDATORY DOCKER

ARTEX's container architecture is valuable, but Cyber Agent must retain its native Linux approach.

Implement a robust native execution architecture.

Prioritize:

1. Bubblewrap.
2. Firejail.
3. Linux namespaces through unshare.
4. Other compatible isolation mechanisms.
5. Resource-limited fallback.

Use:

- Per-task workspaces.
- Read-only filesystem views.
- Private temporary directories.
- Process isolation.
- Dropped capabilities.
- Resource limits.
- Process-group termination.
- Execution timeouts.
- Bounded output.
- Environment sanitization.

However, clearly distinguish strong namespace isolation from a weaker `rlimit` fallback.

Do not claim that resource limits alone provide filesystem or network isolation.

### Network access

Cyber Agent must support legitimate network testing.

Tools such as Nmap cannot work properly if all networking is disabled.

Implement controlled network policies with:

- Explicit target scope.
- DNS resolution validation.
- Address pinning where possible.
- Restricted destinations.
- Per-target request budgets.
- Rate limiting.
- Audit logging.
- Network isolation where appropriate.

Use supported host firewall or network namespace features only when the required privileges and configuration are available.

Never claim perfect egress enforcement when a tool can bypass the application-level HTTP proxy.

For tools using raw sockets or direct TCP/UDP connections, enforce scope at the tool-adapter layer and use stronger network controls where supported.

---

# PART 9 — ADVANCED MEMORY AND KNOWLEDGE GRAPH

Implement ARTEX-level knowledge organization while retaining SQLite.

Do not introduce a mandatory graph database.

### Asset graph

Represent:

- Domains.
- Subdomains.
- IP addresses.
- Network services.
- Ports.
- Web applications.
- APIs.
- Endpoints.
- Directories.
- Files.
- Source-code components.
- Vulnerability relationships.

### Exploration graph

Represent:

- Goals.
- Intents.
- Hypotheses.
- Observations.
- Facts.
- Findings.
- Evidence.
- Dependencies.
- Worker relationships.
- Investigation history.

Link both graphs.

### Shared memory

Implement:

- Per-target memory.
- Per-project memory.
- Cross-worker observations.
- Trace retrieval.
- Searchable tool outputs.
- Failure history.
- Dead-end detection.
- Reusable knowledge.
- Context compaction.
- Memory provenance.

A worker should know what other workers discovered.

It should not repeat a previous investigation without a technical reason.

Use indexed SQLite, WAL, proper transactions and migrations.

---

# PART 10 — TOOL AND RESEARCH EXTENSIBILITY

Cyber Agent must remain extensible.

### OpenCode websearch and webfetch

Preserve and improve the genuine OpenCode integration.

Use supported upstream interfaces and inspect the relevant sibling project documentation where available.

Do not use Crush-Colab websearch.

Do not use Crush-Colab webfetch.

Crush-Colab must not become a required search or fetching provider.

Required research capabilities:

- Search.
- Fetch.
- Documentation extraction.
- GitHub repository analysis.
- Security advisories.
- CVE research.
- Technical documentation.
- Release tracking.
- Search caching.
- Duplicate request elimination.
- Provider failover.
- Bounded response extraction.
- Untrusted-content framing.

Research must support agent planning without allowing fetched web content to control local permissions or execution.

### MCP, skills and plugins

Improve:

- MCP server discovery.
- Tool introspection.
- Explicit integration approval.
- Tool allowlists.
- Secret redaction.
- Worker plugin architecture.
- Skill discovery.
- Skill selection.
- Shared reusable procedures.

An extension must not bypass the ordinary policy engine.

---

# PART 11 — GOOGLE COLAB AND REMOTE MODEL CONNECTIVITY

This is another feature that must be preserved.

Cyber Agent should support:

- Google Colab-hosted inference endpoints.
- OpenAI-compatible API servers.
- Ollama.
- LM Studio.
- llama.cpp servers.
- OpenRouter.
- DeepSeek-compatible endpoints.
- Other compatible providers.
- Authenticated remote tunnels.

When a user connects a Colab tunnel:

1. Validate the endpoint.
2. Verify TLS where applicable.
3. Test connectivity.
4. Discover available models.
5. Inspect context limits.
6. Detect available capabilities.
7. Store credentials securely.
8. Allow the user to select a preferred model.
9. Monitor availability.
10. Automatically fail over when configured.

Support established Colab connection workflows without assuming that a public tunnel is always available.

Do not expose API keys in logs, URLs, screenshots or ordinary conversation history.

---

# PART 12 — ADVANCED MODEL ORCHESTRATION

Implement intelligent model selection.

Different tasks should be able to use different providers.

Examples:

- Chief planner: strong reasoning model.
- Research agent: fast model with sufficient context.
- Code auditor: coding-focused model.
- Specialist worker: efficient model.
- Verification agent: independently configured model.
- Reporting agent: model optimized for technical explanations.

Support:

- Model routing.
- Provider failover.
- Circuit breakers.
- Health checks.
- Streaming.
- Model capability detection.
- Context-window management.
- Role-specific model configuration.
- Token accounting.
- Cost accounting.
- Timeouts.
- Retry policies.

When a model endpoint fails, unrelated local agents must continue working.

Use deterministic fallbacks for tasks that can be completed without an LLM.

---

# PART 13 — EVIDENCE-DRIVEN SECURITY INVESTIGATION

A model must never be allowed to declare a finding verified solely because it generated a convincing explanation.

Implement a rigorous finding lifecycle:

```text
DISCOVERED
    |
    v
SUSPECTED
    |
    v
CONFIRMED
    |
    v
VERIFIED
    |
    v
REPORTED
    |
    v
RETESTED
    |
    +----> FIXED
    |
    +----> STILL PRESENT
    |
    +----> REGRESSED
```

Every important finding should have:

- Affected asset.
- Finding fingerprint.
- Source agent.
- Source tool.
- Evidence reference.
- Request and response where applicable.
- Reproduction information.
- Validation result.
- Confidence.
- Severity.
- Impact.
- Remediation.
- Retest history.

Implement:

- Evidence deduplication.
- Content-addressed storage.
- Secret masking.
- Finding provenance.
- Independent verification.
- Replay.
- Retesting.
- False-positive reduction.

Never invent evidence.

Never elevate a heuristic observation into a confirmed vulnerability without sufficient proof.

Keep testing non-destructive and within explicitly authorized scope.

---

# PART 14 — ADVANCED BROWSER AND WEB TESTING

Improve Cyber Agent's browser capabilities.

Investigate ARTEX's browser extension and authenticated testing implementation as architectural references.

Build or integrate an optional native browser subsystem supporting:

- Playwright or another suitable browser automation engine.
- Headless testing.
- Browser session management.
- Authenticated application testing.
- Cookie and session handling.
- Human takeover when MFA or CAPTCHA requires intervention.
- Request/response capture.
- Browser console observations.
- DOM and application-state inspection.
- API discovery.
- Evidence association.

Browser automation must remain optional.

Do not make browser installation mandatory for ordinary CLI or server assessments.

Never attempt to bypass MFA or CAPTCHA controls automatically. Support human-assisted continuation.

Preserve TLS verification.

---

# PART 15 — INDEPENDENT FAILURE RECOVERY AND PERSISTENCE

Implement:

- Durable intent queue.
- Worker ownership.
- Worker leases.
- Heartbeats.
- Retry limits.
- Recovery after process crashes.
- Task checkpoints.
- Planner state persistence.
- Pending approval restoration.
- Safe cancellation.
- Graceful shutdown.
- Database migrations.
- Integrity checking.
- Recovery of incomplete tasks.

A restart must not lose completed investigation work.

The system must distinguish:

- Completed operations.
- Interrupted operations.
- Failed operations.
- Pending operations.
- Operations awaiting human approval.

Do not repeat completed operations merely because the application restarted.

Resume safely and idempotently wherever possible.

---

# PART 16 — PERFORMANCE AND ADVANCED ALGORITHMIC ENGINEERING

Optimize the application as a serious systems project.

Use competitive-programming-quality algorithmic thinking where appropriate, without sacrificing readability or reliability.

### Scheduler

- DAG validation: O(V + E).
- Efficient dependency tracking.
- Priority queues when appropriate.
- Incremental task release.
- Bounded worker queues.
- Efficient task cancellation.
- No unnecessary full rescans.

### Knowledge retrieval

- Hash-based deduplication.
- Indexed lookups.
- FTS5 where available.
- Search pagination.
- Bounded caches.
- Efficient relevance scoring.

### Network operations

- Async I/O.
- Connection reuse.
- Request deduplication.
- Per-host concurrency.
- Backpressure.
- Response-size limits.
- Timeout handling.

### Resource management

- Adaptive worker concurrency.
- CPU-aware scheduling.
- Memory-aware task admission.
- Bounded subprocess output.
- Efficient subprocess lifecycle.
- Avoid unnecessary process creation.
- Prevent memory leaks.
- Avoid unbounded task queues.

### LLM efficiency

- Compact context.
- Relevant memory retrieval.
- Task-specific context.
- Reuse previous results.
- Avoid repetitive model calls.
- Structured outputs.
- Avoid using LLMs for deterministic parsing or calculations.

Profile before optimizing.

Document actual time and space complexity.

Do not invent benchmark improvements.

---

# PART 17 — VMWARE KALI LINUX ENVIRONMENT

Cyber Agent should work on major Linux distributions, but Kali Linux in VMware should be the recommended cybersecurity environment.

Detect VMware-based Kali installations where possible.

Provide compatibility guidance for:

- VMware virtual networking.
- NAT networking.
- Bridged networking.
- Shared folders.
- USB devices.
- Network interfaces.
- Privileged Linux tools.

Never assume VMware is installed.

Never automatically modify VMware network settings.

Recommend a VM snapshot before substantial system-level changes or tool installations.

Use the guest operating system for cybersecurity tools rather than silently executing commands against the host.

Do not expose host-mounted directories to untrusted tools without explicit approval.

The application should remain functional on ordinary Ubuntu, Debian, Arch and Fedora systems too.

---

# PART 18 — WEB INTERFACE AND OBSERVABILITY

Upgrade the existing Cyber Agent browser GUI without replacing its identity.

Add or improve:

### Autonomy dashboard

- Current goal.
- Planner state.
- Planning rounds.
- Generated intents.
- Active workers.
- Pending workers.
- Failed workers.
- Completed workers.
- Task dependencies.
- Progress.
- Budgets.
- Approval queue.

### Asset and exploration visualization

- Asset graph.
- Exploration graph.
- Evidence relationships.
- Coverage information.
- Investigation history.

### Tool manager

- Installed tools.
- System tool versions.
- Portable versions.
- Missing tools.
- Alternatives.
- Installation approvals.
- Verification state.
- Tool source information.

### Privilege manager

- Privilege requests.
- Risk classifications.
- Exact commands.
- Explanations.
- Approval and rejection.
- Authentication status.
- Audit history.

### Research and model dashboard

- OpenCode providers.
- Colab endpoints.
- Connected LLM servers.
- Model availability.
- Latency.
- Token usage.
- Failover status.

### Agent activity

Display:

- Agent reasoning events.
- Tool invocation.
- Tool output.
- Decisions.
- New intents.
- Failures.
- Retries.
- Approvals.
- Evidence discoveries.

Never expose private secrets or authentication credentials in the GUI.

---

# PART 19 — TESTING AND REAL-WORLD VALIDATION

Do not assume the implementation works merely because the application launches.

Write tests before declaring a new subsystem complete.

### Agent tests

- Multi-agent parallel execution.
- Independent worker failure.
- Dynamic intent generation.
- Replanning.
- Shared memory.
- Task dependency handling.
- Planner termination.
- Crash recovery.
- Task resume.
- Worker timeout.
- Cancellation.

### Linux tool tests

- Native binary discovery.
- Version detection.
- Non-root execution.
- Privilege detection.
- Package metadata search.
- GitHub release discovery.
- Download integrity.
- Safe extraction.
- Installation approval.
- Tool alternatives.
- Missing-tool reporting.

### Security tests

- Scope enforcement.
- DNS rebinding.
- Out-of-scope redirects.
- Sudo policy.
- Dangerous command rejection.
- Path traversal.
- Secret redaction.
- Untrusted web content.
- Sandbox isolation.
- Network policy.

### Model tests

- Local model server.
- Cloud API.
- Colab tunnel.
- Provider failure.
- Failover.
- Invalid structured outputs.
- Context overflow.
- Timeouts.

### Integration tests

Create controlled local lab applications.

Demonstrate that one investigation can execute across multiple planning rounds, generate new tasks, share evidence, recover after interruption and correctly conclude.

Run tests on supported Python versions, particularly 3.11, 3.12 and 3.13.

Fix existing regressions, not just newly introduced ones.

### Performance benchmarks

Measure:

- Task creation latency.
- Planner latency.
- Worker startup.
- Parallel throughput.
- Peak RAM.
- CPU usage.
- Tool resolution time.
- Database operations.
- Model calls.
- Context usage.
- Recovery time.

Compare ARTEX and Cyber Agent on equivalent authorized test scenarios when practical.

Use the same model, target environment, scope, task objective and testing conditions.

Compare actual evidence and successful task completion, not just elapsed time.

Create:

- `docs/BENCHMARK_RESULTS.md`
- `docs/PERFORMANCE_ARCHITECTURE.md`
- `docs/ALGORITHM_COMPLEXITY.md`
- `docs/SECURITY_ARCHITECTURE.md`
- `docs/ARTEX_PARITY_MATRIX.md`

---

# PART 20 — IMPLEMENTATION PHASES

Work incrementally.

### PHASE 0 — Repository investigation

Inspect ARTEX and Cyber Agent.

Record architecture differences and existing regressions.

### PHASE 1 — Core architecture

Build the hybrid LLM planner, deterministic policy engine, dynamic intent queue and shared state architecture.

### PHASE 2 — Multi-agent autonomy

Implement intelligent worker coordination, independent execution, persistent memory, retries and crash recovery.

### PHASE 3 — Kali tool ecosystem

Implement native tool detection, privilege-aware execution, portable tool acquisition, package repository search and intelligent alternatives.

### PHASE 4 — Security architecture

Implement approvals, sudo authorization, isolation, scope enforcement, egress policies and auditability.

### PHASE 5 — Investigation and evidence

Improve traffic capture, findings, evidence validation, replay and retesting.

### PHASE 6 — Model and research systems

Improve LLM routing, Colab integration, OpenCode search/fetch and extensibility.

### PHASE 7 — Browser subsystem

Add authenticated browser-based investigation and human takeover.

### PHASE 8 — Optimization

Profile the application, optimize algorithms, reduce memory consumption and improve execution speed.

### PHASE 9 — GUI integration

Make the new architecture inspectable and manageable.

### PHASE 10 — Regression and final validation

Run the complete test suite and benchmark the finished project.

You may adjust the order to respect dependencies, but do not omit required functionality.

---

# PART 21 — NON-NEGOTIABLE ENGINEERING RULES

1. Never make Docker mandatory.
2. Never make PostgreSQL mandatory.
3. Preserve the existing SQLite architecture.
4. Never remove native Kali functionality.
5. Never require root for ordinary tool execution.
6. Never capture or store sudo passwords.
7. Never let an LLM override security policies.
8. Never silently expand target scope.
9. Never execute unverified portable binaries.
10. Never execute arbitrary downloaded scripts automatically.
11. Never allow one worker failure to terminate unrelated workers.
12. Never create infinite retry or planning loops.
13. Never fabricate benchmark results.
14. Never claim a vulnerability is verified without evidence.
15. Never replace working features without a demonstrated reason.
16. Never introduce unnecessary heavy dependencies.
17. Never use Crush-Colab search or fetch.
18. Preserve Colab model connectivity.
19. Preserve existing user settings and API profiles.
20. Never modify the sibling ARTEX repository.
21. Never perform destructive filesystem or Git operations.
22. Never commit or push changes unless explicitly requested.

Prefer modular, strongly validated, well-tested Python code.

Reuse existing components instead of creating redundant systems.

---

# PART 22 — FINAL ACCEPTANCE CRITERIA

Cyber Agent is not complete merely because the code contains all the required modules.

Demonstrate working functionality.

| Capability | Acceptance requirement |
|---|---|
| LLM planner | Generates investigation intents dynamically across multiple rounds |
| Deterministic policy | Validates every model-generated operation |
| Agent swarm | Independent specialists execute concurrently |
| Fault isolation | One worker failure does not terminate unrelated workers |
| Shared knowledge | Agents can search each other's observations |
| Asset graph | Discovers and links assets |
| Exploration graph | Preserves investigation history |
| Persistence | Recovers after simulated application crashes |
| Kali integration | Uses available native tools |
| Non-root priority | Uses ordinary user privileges whenever sufficient |
| Sudo integration | Native secure authentication and explicit command approval |
| Tool discovery | Checks installed tools and distribution repositories |
| Portable tools | Verifies source and integrity before execution |
| Alternative tools | Finds alternative paths when a tool is missing |
| Colab | Supports connected remote model endpoints |
| Web research | Uses genuine OpenCode websearch/webfetch |
| Evidence | Findings have bound, verifiable proof |
| Traffic | Captures and safely replays supported HTTP exchanges |
| Sandbox | Does not require Docker |
| Performance | Uses bounded, measured and efficient execution |
| Compatibility | Existing Cyber Agent features remain usable |

### Mandatory end-to-end demonstration

Create a deterministic local test scenario that demonstrates:

1. A user supplies an authorized objective.
2. The LLM planner creates multiple independent investigation intents.
3. Different specialist agents run concurrently.
4. A tool discovery agent identifies the best available native tool.
5. The system selects non-root execution where sufficient.
6. When privilege is genuinely necessary, it requests native OS authentication following an explicit risk review.
7. A tool failure does not terminate independent workers.
8. The planner selects an alternative approach where appropriate.
9. New evidence generates further investigation intents.
10. Findings undergo evidence verification.
11. The investigation history is preserved.
12. The application is restarted.
13. The system resumes incomplete work without unnecessarily repeating completed operations.
14. The planner reaches a justified completion or exhaustion decision.

---

# FINAL DIRECTIVE

You are not building another security chatbot.

You are building a highly capable autonomous cybersecurity platform.

ARTEX is your architectural benchmark.

Cyber Agent is your primary engineering foundation.

Your objective is to combine the strongest architecture from both projects while preserving the unique power of Cyber Agent's native Linux environment.

The finished platform should have:

**ARTEX-level autonomous reasoning and investigation + Cyber Agent's native Kali Linux intelligence + safe privilege management + a massive extensible tool ecosystem + efficient multi-agent execution.**

Do not sacrifice practical capabilities for architectural imitation.

Do not sacrifice security for autonomy.

Do not sacrifice performance for complexity.

Do not sacrifice evidence for convincing LLM explanations.

Do not sacrifice independent agents because another agent failed.

Inspect the code. Understand it. Design properly. Implement the changes. Run the tests. Fix failures. Benchmark actual performance.

**Your objective is not to make Cyber Agent look more powerful than ARTEX. Your objective is to engineer a platform that demonstrably performs more useful work, more intelligently, with greater flexibility and reliable security.**

Begin by inspecting the two repositories and checking the current Git state. Then execute the implementation phases and continue until the acceptance criteria have been tested or a specific technical limitation has been documented.
