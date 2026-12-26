You are upgrading a local Python security agent called Cyber_Agentic_Tool
(repo root: ./Cyber_Agentic_Tool) so its autonomous capability matches or
exceeds ARTEX (./ARTEX), which is a Docker-based autonomous pentest platform.

You have both repos side by side. Read both. Do not assume; verify.

=====================================================================
HARD CONSTRAINTS — do not violate
=====================================================================
- Keep Cyber_Agentic_Tool's existing identity and UX: a local, stdlib-first
  Python app with a browser GUI, SQLite state, chat-first interaction,
  one-command start (python3 cyber-agent.py). No Docker. No PostgreSQL.
  No mandatory GPU. No mandatory root.
- Preserve ALL existing features: web/API assessment, server pentest,
  source-code audit, Linux host/blue-team audit, bug-bounty report pack,
  scope manager, privilege guard, permission modes, secret masking.
- Prefer Python stdlib. Add third-party deps only when stdlib is genuinely
  worse, and vendor/pin them.
- Tool execution stays local. It may use installed Kali tools and may
  download portable tools from trusted sources, but must never require
  a container runtime.
- Safety is not negotiable: scope gate, target confirmation, approval
  rules, rate limits, and evidence masking must remain and be strengthened.
- Do not regress startup time, offline usability, or test coverage.

=====================================================================
PHASE 0 — GAP ANALYSIS (do this first, produce a doc, then stop)
=====================================================================
Compare the two codebases on these axes and write GAP_ANALYSIS.md:

  1. Agent loop model: one-shot DAG vs persistent planner with wake-ups
  2. Durable task state: todolist / plan persistence across turns
  3. Shared execution trace store, searchable across workers
  4. Local execution sandbox and isolation primitives
  5. Egress control and outbound traffic capture
  6. Authenticated-session handling (cookies, browser takeover)
  7. Evidence model and binding of proof to findings
  8. Replay / retest loop and finding lifecycle
  9. Portable tool acquisition, versioning, integrity verification
 10. Budgets, noise governor, approval rules, human-in-the-loop queue
 11. Extensibility: skills, memory, MCP, external tool plugins
 12. UI surfaces that expose graph, traces, traffic, approvals, retests

For each axis: what ARTEX does, what Cyber_Agentic_Tool does, the gap,
and a local-only (no-Docker) design that closes it. Flag anything ARTEX
does that should NOT be copied (e.g. cluster-only assumptions, heavy deps).

Then list a staged implementation plan. Wait for approval before coding.

=====================================================================
PHASE 1 — DURABLE STATE LAYER (SQLite)
=====================================================================
Add SQLite tables (migrations, versioned):

- graph_nodes(id, type, target, data_json, created_at)
- graph_edges(src, dst, relation, evidence_id, created_at)
- tasks(id, goal, status, parent_id, created_at, updated_at)
- todolist(task_id, step_id, title, status, owner, evidence_id, order)
- traces(id, task_id, worker, kind, tool, argv, start_ts, end_ts,
         exit_code, stdout_ref, stderr_ref, parent_trace_id)
- evidence(id, finding_id, kind, path, sha256, masked, created_at)
- findings(id, title, severity, status, retest_state, evidence_ids)
- approvals(id, task_id, argv_prefix, decision, decided_at, actor)
- budgets(task_id, tokens_used, turns_used, requests_used, deadline)
- sessions(id, host, cookies_ref, browser_state_ref, created_at)

Everything the agent plans, executes, or concludes must be persisted here.
The graph is the source of truth; the UI and planner both read it.

=====================================================================
PHASE 2 — CLOSED-LOOP PLANNER (the core upgrade)
=====================================================================
Replace the fixed DAG orchestrator with an event-driven loop:

  while task active and budget remains:
      snapshot = read graph + todolist + recent traces + findings
      intents  = planner(snapshot, goal)   # returns 0..N typed intents
      if no intents and goal not proved: mark exhausted, stop
      dispatch intents to specialist workers concurrently
      on each worker completion: write_back(trace, evidence, graph edges,
                                            todolist updates)
      wake planner again
      checkpoint to SQLite so the task survives process restart

Requirements:
- Planner is called repeatedly, not once. Each wake-up sees new evidence.
- Intents are typed: recon, probe, exploit_attempt, verify, retest,
  escalate_chain, seek_alternative, conclude.
- Worker results must be able to create new graph nodes and re-queue work.
- Persist and resume: killing the process mid-task must not lose progress.
- Keep the existing specialist sub-agents (recon, planner, XSS, SQLi,
  auth-bypass, redirect, traversal, API-exposure, analyst, reporter) as
  worker implementations, not as a fixed pipeline.
- Add a per-task todolist the planner maintains and the UI shows.
- Add exhaustion detection: no new graph edges + no new evidence across
  N wake-ups => stop and report.

=====================================================================
PHASE 3 — LOCAL EXECUTION SUBSTRATE (no Docker)
=====================================================================
Build a sandbox runner that shells out to whatever is available, in order
of preference, and degrades gracefully:

  1. bubblewrap (bwrap): read-only root, tmpfs /tmp, no network by default,
     explicit bind mounts for the task workspace, drop capabilities
  2. firejail profile
  3. unshare -n -r -m user+mount+net namespaces
  4. plain subprocess with resource.setrlimit (CPU, AS, NOFILE) as last resort

Every tool call goes through this runner. Per-task workspace directory
under a run root; never write outside it. Per-task PATH so the portable
tool manager controls resolution. Capture stdout/stderr to files, hash
them, store as traces. Enforce: wall-clock timeout, output size cap,
process group kill on timeout.

Add a cgroup v2 helper if rootless cgroup delegation is available;
otherwise rely on rlimits.

=====================================================================
PHASE 4 — EGRESS CONTROL + TRAFFIC/ EVIDENCE LAYER
=====================================================================
This is where most of ARTEX's evidence quality comes from. Implement:

- A local MITM/recording HTTP proxy (mitmproxy if importable, else a
  stdlib asyncio CONNECT proxy with allowlist + raw logging).
- Generate a local CA; expose it to the sandboxed tools via env vars
  (HTTP_PROXY, HTTPS_PROXY, REQUESTS_CA_BUNDLE, SSL_CERT_FILE).
- Allowlist + denylist per task; deny by default outside scope.
- Record every request/response to a traffic store, keyed by trace_id.
- Replay: re-issue a recorded request with edits (headers, body, auth).
- Retest: re-issue the exact proof-of-concept for a finding and diff
  the response against stored evidence; update finding.retest_state.
- Authenticated sessions: import cookies from a browser profile or
  a user-supplied cookie jar; optionally drive a local Chromium via CDP
  for browser takeover, routed through the same proxy.

Bind evidence to findings: a finding without a trace_id + evidence row
cannot be marked verified.

=====================================================================
PHASE 5 — PORTABLE TOOL MANAGER (the "download and use" path)
=====================================================================
Implement a manifest-driven tool installer:

- tools/manifest.json: name, version, source_url, sha256, size,
  extract_mode, bin_path, verify_cmd, license, trust_tier
- Trusted sources only: GitHub releases from the named repo, official
  vendor download hosts, distro packages. Record provenance.
- Verify sha256 before extraction; refuse mismatches.
- Install into ~/.cyber_agentic_tools/<name>/<version>/ (no root).
- Per-task PATH is assembled from the task's declared tool set.
- Pin versions per task; record the manifest hash in the task record
  so a run is reproducible.
- Provide a `tools search/install/verify/list/remove` CLI and a GUI panel.
- Prefer already-installed Kali tools when present; only fetch when
  missing. Detect tool by `which` + `--version` probe.
- Candidate tools to support out of the box: nmap, nuclei, httpx,
  katana, ffuf, dalfox, sqlmap, subfinder, amass, feroxbuster, nikto,
  whatweb, gobuster, dirsearch, masscan, tlsx, gau, waybackurls,
  assetfinder, gowitness, plus Python libs via pipx/uv into the same
  tool root.
- Every tool invocation still goes through the Phase 3 sandbox and
  Phase 4 egress proxy.

=====================================================================
PHASE 6 — GOVERNANCE
=====================================================================
- Budgets per task: max LLM tokens, max planner turns, max tool calls,
  max wall-clock, max requests per host, per-request rate limit.
  Persisted in budgets table; enforced in the loop.
- Noise governor: per-host concurrency cap, jitter, backoff on 429/503,
  automatic pause on WAF/block signals, dedupe identical requests.
- Approval rules: argv-prefix allowlist/denylist per task; anything not
  matched goes to an HITL queue with a UI to approve/deny. Decisions are
  persisted and reused for identical argv within the task.
- Target gate: new host or new path outside declared scope requires
  explicit confirmation before any packet is sent.
- Secret masking applied at write time to evidence and reports.

=====================================================================
PHASE 7 — CROSS-WORKER TRACE SEARCH
=====================================================================
Build a trace index (SQLite FTS5 or a simple inverted index) so any
worker can query: "has any worker already tried X against Y, and what
came back?" Expose as an internal tool the planner and workers can call.
This is what prevents duplicated effort and lets the planner reason over
the whole task's history.

=====================================================================
PHASE 8 — EXTENSIBILITY
=====================================================================
- Skills: markdown/JSON skill files with a declared tool set and prompt
  fragment; loaded into the planner context when relevant.
- Memory: per-target and per-project notes in SQLite, retrieved by
  relevance, never auto-trusted as fact.
- MCP: an MCP client so external MCP servers can be attached as tool
  providers, gated by the same approval rules.
- Plugins: a Python entry-point interface for custom workers.

=====================================================================
PHASE 9 — FINDING LIFECYCLE
=====================================================================
States: suspected -> confirmed -> verified -> reported -> retested ->
fixed | still_present | regressed. Every transition requires an evidence
row. Retest uses Phase 4 replay. Reports pull only verified findings by
default, with an option to include suspected ones.

=====================================================================
PHASE 10 — UI SURFACES (browser GUI)
=====================================================================
Add views: task graph, todolist, live traces, traffic viewer, approvals
queue, tool manager, findings + retest status, budgets/usage. Keep the
existing chat pane as the primary interface; the new views are drill-downs.

=====================================================================
TESTING / DEFINITION OF DONE
=====================================================================
- Unit tests for planner loop, graph write-back, sandbox runner, proxy
  recording, manifest verification, budgets, approval rules.
- Integration test: a mock target in a local HTTP server; the agent must
  autonomously recon -> find a seeded vuln -> prove it with recorded
  traffic -> mark verified -> retest -> produce a report, with no Docker.
- Resume test: kill the process mid-task, restart, task continues.
- Offline test: with network blocked, the agent still starts, loads
  state, and can operate on already-installed tools.
- Keep the existing 78 offline tests green.
- A PARITY.md matrix: ARTEX feature -> Cyber_Agentic_Tool equivalent ->
  status. Anything not implemented must be listed with a reason.

Do it in stages. After Phase 0, and after each phase, report diffs and
test results before continuing.
