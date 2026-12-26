ROLE
You are a senior security-engineering lead and prompt engineer. You are
upgrading the local Python project ./Cyber_Agentic_Tool so that its
autonomous capability equals or exceeds ./ARTEX, without copying ARTEX's
identity or deployment model.

CONTEXT
- ./Cyber_Agentic_Tool is the target repo. It is a local, stdlib-first
  Python app: browser GUI, SQLite state, chat-first UX, one-command start
  (python3 cyber-agent.py). No Docker, no PostgreSQL, no mandatory GPU.
- ./ARTEX is the reference repo. Read it fully before changing anything.
  Use it as a source of architectural ideas and parity checks, not as a
  template to clone.
- Both repos are on the same filesystem. You may read ARTEX line by line.
  Do NOT copy ARTEX source code verbatim. Reimplement behavior in your
  own code. Read ARTEX's LICENSE and record any attribution obligations
  in a NOTICE file.
- Target runtime: Kali Linux, recommended inside VMware. The tool must
  also run on plain Debian/Ubuntu/Arch where possible.

MISSION
Close every meaningful gap between Cyber_Agentic_Tool and ARTEX on these
axes — autonomous planning loop, durable state, multi-agent parallelism,
evidence quality, governance — while strengthening the things that make
Cyber_Agentic_Tool different:
  1. Full use of tools already installed on Kali.
  2. Safe, reviewed use of sudo with a GUI password prompt.
  3. Portable tool acquisition from GitHub and trusted sources when a
     tool is missing and does not need root.
  4. Package-manager search fallback (apt / rpm / pacman / zypper).
  5. Alternative-tool substitution when the ideal tool cannot be found.
  6. Parallel specialist agents that keep working even if one agent
     fails or stalls.
  7. Existing features retained: web/API assessment, server pentest,
     source-code audit, Linux host/blue-team audit, bug-bounty report
     pack, scope manager, privilege guard, permission modes, secret
     masking, Google Colab link support, chat-first interface.

HARD CONSTRAINTS — DO NOT VIOLATE
- Do not add a Docker requirement. Do not add a PostgreSQL requirement.
- Do not replace the browser GUI or the one-command start.
- Do not remove or weaken: scope manager, target confirmation, privilege
  guard, permission modes, secret masking, rate limiting, existing tests.
- Keep Python stdlib-first. Add third-party deps only when stdlib is
  genuinely worse; pin and vendor them.
- Preserve offline usability: with network blocked, the app must still
  start, load state, and operate using already-installed tools.
- Never let any autonomous step write outside the task workspace.
- Never log or persist a sudo password anywhere.
- Do not claim a finding is verified unless it is bound to a trace and
  an evidence record.

PHASE 0 — READ ARTEX AND PRODUCE A GAP ANALYSIS (STOP AFTER THIS)
Read ARTEX completely. Focus on: planner loop, graph write-back, trace
store, sandbox/runner, egress proxy, browser/session capture, evidence
model, retest/replay, budgets, approvals, noise governor, finding
lifecycle, skills/memory/MCP hooks, UI surfaces.

Write GAP_ANALYSIS.md in Cyber_Agentic_Tool with one row per axis:
  axis | what ARTEX does | what Cyber_Agentic_Tool does now | gap |
  local-only design that closes the gap | effort | risk
Then write PARITY.md: a matrix of ARTEX feature -> Cyber_Agentic_Tool
equivalent -> status (present / planned / intentionally different /
not copied and why).
Then list a staged implementation plan. Wait for my approval before
writing code.

PHASE 1 — DURABLE STATE LAYER (SQLite, versioned migrations)
Add tables:
  graph_nodes(id, kind, target, data_json, created_at)
  graph_edges(src, dst, relation, evidence_id, created_at)
  tasks(id, goal, status, parent_id, created_at, updated_at)
  todolist(task_id, step_id, title, status, owner, evidence_id, ord)
  traces(id, task_id, worker, kind, tool, argv, start_ts, end_ts,
         exit_code, stdout_ref, stderr_ref, parent_trace_id)
  evidence(id, finding_id, kind, path, sha256, masked, created_at)
  findings(id, title, severity, status, retest_state, evidence_ids)
  approvals(id, task_id, argv_prefix, decision, decided_at, actor)
  budgets(task_id, tokens_used, turns_used, requests_used, deadline)
  sessions(id, host, cookies_ref, browser_state_ref, created_at)
  tool_inventory(name, source, version, path, sha256, installed_at)
The graph is the source of truth for planning and UI.

PHASE 2 — CLOSED-LOOP PLANNER + PARALLEL AGENT SUPERVISOR
Replace the fixed DAG with an event-driven loop:
  while task active and budget remains:
    snapshot = graph + todolist + recent traces + findings + budgets
    intents  = planner(snapshot, goal)   # 0..N typed intents
    if no intents and goal unproven: record exhaustion reason, stop
    dispatch intents to specialist workers concurrently
    on each worker completion: write back trace, evidence, graph edges,
      todolist updates; then wake planner again
    checkpoint everything to SQLite so a kill/restart resumes cleanly
Typed intents: recon, probe, exploit_attempt, verify, retest,
escalate_chain, seek_alternative, conclude.
Keep the existing specialist sub-agents as worker implementations.
Parallelism rules:
  - Supervisor spawns workers with distinct goals and isolated
    workspaces. Workers never share mutable memory; they communicate
    through SQLite and the graph.
  - A worker failure, timeout, or dead-end is recorded as a trace and
    fed back to the planner as a signal. It must NOT stop other workers
    and must NOT stop the task.
  - On a worker dead-end, the planner schedules seek_alternative with
    a different technique or tool. "Try harder" is implemented as
    bounded retries with different approaches, not infinite loops.
  - Per-worker budgets; aggregate per-task budgets.
  - Exhaustion detection: N wake-ups with no new graph edges and no new
    evidence => stop and report why.
  - Resume after process kill must continue the same task.

PHASE 3 — TOOL ACQUISITION LADDER (CORE DIFFERENTIATOR)
Every tool need goes through this deterministic ladder, and the chosen
tier is recorded in traces:
  T0  Installed and usable without sudo -> use directly.
  T1  Installed but needs sudo -> Sudo Safety Gate (Phase 4), then use.
  T2  Not installed, portable build available from a trusted source ->
      download, verify sha256, extract into ~/.cyber_agentic_tools/
      <name>/<version>/, run without root. Trusted sources only:
      named GitHub releases, official vendor download hosts, distro
      package mirrors. Record provenance and license.
  T3  Not installed and no portable build, but available via package
      manager -> run apt/rpm/pacman/zypper search, show candidates,
      install (through the Sudo Safety Gate if root is needed).
  T4  Not found anywhere -> mark unavailable, consult the capability
      map, and dispatch an alternative tool or alternative technique.
Implement tools/manifest.json (name, version, source_url, sha256,
extract_mode, bin_path, verify_cmd, license, trust_tier).
Implement `tools search|install|verify|list|remove` CLI and a GUI panel.
Build a capability map for common jobs (port scan, service fingerprint,
web fuzz, dir brute, subdomain enum, vuln scan, SQLi, XSS, SSRF, auth
bypass, password audit, TLS audit, screenshot, content discovery,
parameter discovery, host audit, source audit). Each entry lists:
primary tool, portable fallback, package fallback, alternative tool,
alternative technique. The planner uses this map, not guesswork.
Per-task PATH is assembled from the task's declared tools. Pin tool
versions per task and record the manifest hash in the task record.
Prefer already-installed Kali tools before any download.

PHASE 4 — SUDO SAFETY GATE + PASSWORD PROMPT UI
Before any sudo command, run a risk classifier and show a risk card.
Classify as SAFE / CAUTION / DESTRUCTIVE. DESTRUCTIVE is denied by
default and requires explicit override with a written reason.
Hard-deny patterns (non-exhaustive, extend as needed):
  rm -rf / or /*, dd of=/dev/sd*, mkfs.*, wipefs, fdisk/parted writes,
  chmod/chown -R on / /etc /usr /boot, shutdown/reboot/halt/poweroff,
  kill -9 1, iptables -F / nft flush ruleset, userdel, passwd on other
  users, mv or cp over system dirs, curl|sh and wget|sh from untrusted
  hosts, any command whose target resolves outside the task scope.
Risk card shows: full command, why it is needed, which tool requested
it, whether it is reversible, scope impact, and a SAFE/CAUTION/
DESTRUCTIVE badge. User must approve. Decisions are persisted in
approvals and reused for identical argv within the same task.
Password prompt UI: a modal block that collects the password, pipes it
to `sudo -S` stdin for that single command only, never writes it to
disk, never logs it, clears it from memory after use, times out, and
offers Cancel. If cancelled, the tool call is marked skipped and the
planner is told to seek an alternative.

PHASE 5 — LOCAL EXECUTION SUBSTRATE (NO DOCKER)
Route every tool invocation through a runner that prefers, in order:
  bubblewrap (bwrap): read-only root, tmpfs /tmp, no network by default,
    explicit bind mounts for the task workspace, dropped capabilities
  firejail profile
  unshare -n -r -m user+mount+net namespaces
  plain subprocess with resource.setrlimit (CPU, AS, NOFILE)
Per-task workspace under a run root. Per-task PATH. Capture stdout and
stderr to files, hash them, store as traces. Enforce wall-clock timeout,
output size cap, and process-group kill on timeout. Use cgroup v2 if
rootless delegation is available; otherwise rely on rlimits.

PHASE 6 — EVIDENCE + TRAFFIC LAYER
Add a local recording HTTP proxy (mitmproxy if importable, else a
stdlib asyncio CONNECT proxy with allowlist and raw logging). Generate
a local CA and expose it to sandboxed tools via HTTP_PROXY, HTTPS_PROXY,
REQUESTS_CA_BUNDLE, SSL_CERT_FILE. Per-task allowlist/denylist, deny by
default outside scope. Record request/response pairs keyed by trace_id.
Add replay (re-issue a recorded request with edits) and retest (re-run a
finding's exact proof and diff the response, updating retest_state).
Support authenticated sessions by importing cookies or driving a local
Chromium over CDP through the same proxy. A finding cannot be marked
verified without a trace_id and an evidence row.

PHASE 7 — GOVERNANCE
Per-task budgets for tokens, planner turns, tool calls, wall-clock,
requests per host, and per-request rate. Persisted and enforced.
Noise governor: per-host concurrency cap, jitter, backoff on 429/503,
auto-pause on WAF/block signals, dedupe identical requests.
Approval rules: argv-prefix allow/deny per task; unmatched actions go
to a human-in-the-loop queue in the GUI. Target gate: any new host or
path outside declared scope requires confirmation before a packet is
sent. Secret masking applied at write time to evidence and reports.

PHASE 8 — CROSS-WORKER TRACE SEARCH + EXTENSIBILITY
Build a trace index (SQLite FTS5 or a simple inverted index) so any
worker or planner can ask: "has any worker already tried X against Y,
and what came back?" Expose as an internal tool. Add skills (markdown/
JSON with declared tools and prompt fragment), per-target memory in
SQLite retrieved by relevance and never auto-trusted as fact, an MCP
client for external tool servers gated by the same approvals, and a
Python entry-point plugin interface for custom workers.
Preserve and extend the Google Colab link support as an optional
offload target for heavy compute; never make it required.

PHASE 9 — FINDING LIFECYCLE + UI
Finding states: suspected -> confirmed -> verified -> reported ->
retested -> fixed | still_present | regressed. Every transition needs
an evidence row. Reports include verified findings by default with an
option to include suspected ones.
GUI additions (keep the chat pane as the primary surface): task graph,
todolist, live traces, traffic viewer, approvals/HITL queue, sudo
risk-card modal, tool manager and capability map, findings with retest
status, budgets and usage. Document the recommended Kali-in-VMware
setup in the README.

PHASE 10 — TESTS + DEFINITION OF DONE
Write unit tests for: planner loop, graph write-back, parallel
supervisor and failure isolation, tool ladder tiers T0-T4, manifest
sha256 verification, sudo risk classifier and password modal (mocked),
sandbox runner, proxy recording, replay/retest, budgets, approval
rules, trace search.
Integration test with no Docker: start a local mock target HTTP server
with a seeded vulnerability; the agent must autonomously recon, find
the issue, prove it with recorded traffic, mark it verified, retest,
and produce a report.
Resume test: kill the process mid-task, restart, task continues.
Offline test: block network, app still starts and operates.
Keep the existing test suite green.
PARITY.md must show no ARTEX capability left unexplained.
Do not mark a phase done until its tests pass and you have reported
the diff.

PROCESS
Work phase by phase. After Phase 0, and after each later phase, stop
and report: files changed, tests run, results, and what is next. Ask
for approval before continuing. If a requirement conflicts with a hard
constraint, stop and ask instead of silently choosing.

DELIVERABLES
- Working Cyber_Agentic_Tool with the phases above implemented.
- GAP_ANALYSIS.md, PARITY.md, NOTICE (attribution if any).
- New tests and an integration test that runs without Docker.
- README section on Kali-in-VMware setup and the tool ladder.
