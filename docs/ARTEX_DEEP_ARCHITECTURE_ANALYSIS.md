# ARTEX Deep Architecture Analysis (Read-Only Reference)

Status: 2026-12-26. Reference tree: `../Artex` (Go 1.26, AGPL-3.0, ~264k lines across
`agent/` + `server/`, 49 SQL migrations, 23 bundled skills, Next.js UI embedded in the
server binary). Target tree: `Cyber_Agentic_Tool` (Python stdlib-first, SQLite, vanilla-JS
SPA, Apache-2.0).

> License boundary: ARTEX is AGPL-3.0. This document records *concepts and design
> decisions* learned by reading ARTEX source. No ARTEX code, prompts, schemas or assets
> were copied. See `NOTICE` and `docs/ARTEX_ARCHITECTURE_GAP_ANALYSIS.md`.

---

## 1. Agent architecture (`agent/`)

| Area | What ARTEX does | Cyber_Agentic_Tool equivalent (own design) |
|---|---|---|
| Planner | `agent/planner.go`: LLM planner round that receives goal + constraints + situational envelope (graph/todos/recent traces/budgets) and emits typed intents; supports steering, pause/cancel, run timeout, context compaction (`compaction.go`). | `planner_loop.py`: `AutonomousLoop` wake-up loop with deterministic planner (and optional LLM reasoning hook), typed intents (`recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`), durable planner task row, steering via store, budget caps, exhaustion after N no-progress wake-ups. |
| Worker execution | `agent/worker.go`: workers claim intents, run tool loops, write results back to the exploration/asset graphs and traces; `capability_chain.go` models multi-step capability/approval hops. | Intent workers reuse `agents.py` handlers; `_run_batch` executes claimed intents concurrently with bounded width, `FIRST_COMPLETED` write-back, per-worker timeout, atomic budget reservation, failure isolation (`exhausted` branch only). |
| Budgets | `agent/budget.go`: hierarchical task/intent/planner budgets (tokens, turns, cost, cadence) with wrap-up reserve. | `store.budgets` + `budget_exhausted()` + `try_reserve_budget()` atomic reservation across all parallel workers; turns/tool calls/requests/tokens/wall-clock ceilings; rate and host-concurrency knobs applied to `NoiseGovernor`. |
| Memory / context | Transcript store, compaction, per-target facts, lessons/blackboard inheritance, anti-polling guard (`antipoll.go`). | `store.memory` (project/target scope, FTS-searchable, never auto-trusted), `traces` FTS5 + LIKE fallback, `extensibility.py` skills/memory/MCP/plugins, context bounded per wake-up snapshot. |
| Coverage / progress | `coverage.go`, `coverage_frontier.go`, `causal_lead_coverage.go`, `frontier_gate.go`: track explored surface and steer the planner toward the frontier. | Planner snapshot includes exploration graph, todolist, findings, recent traces; `seek:<target>` and `escalate:<fid>` todo items; hypothesis fan-out over discovered parameters without findings; no-progress exhaustion counter. |
| Specialists | Multiple workers/tool loops (`tools.go`, `wiretools.go`, probe tools, source intel, browser capture). | Existing specialist agents (`recon, web, server, host, code`, validation/reporting, swarm: XSS/SQLi/auth/redirect/traversal/API/CSRF) reused as intent workers; external-tool path resolves via the tool ladder and falls back to capability-map alternatives. |

## 2. Infrastructure

| Module | ARTEX | Cyber_Agentic_Tool |
|---|---|---|
| Server / engine | `server/engine.go`: event-driven engine, planner wake-ups on ticks/signals, worker pool, REST/SSE/WebSocket API, embedded UI. | `webui.py` stdlib `ThreadingHTTPServer` SPA + polling jobs, REST endpoints, `X-Requested-With` CSRF guard; `orchestrator.py` delegates `run_assessment` to `AutonomousLoop` (legacy DAG retained). |
| Database | PostgreSQL + 49 versioned migrations; tables for tasks, intents, todolist, traces, evidence, findings, budgets, approvals, assets, exploration, auth sessions, archives. | SQLite WAL, schema v3 migrations in `store.py`: `graph_nodes/edges`, `assets/asset_edges`, `todolist`, `intents` (active-dedupe partial index), `traces` + FTS5, `blobs`, `exchanges`, `evidence_links`, `approvals`, `budgets`, `egress_denials`, `auth_sessions`, `memory`; idempotent writes so resume is safe. |
| Evidence | `evidence/store.go`: content-addressed blobs keyed by SHA-256, PoE levels, `artex-evidence-verify` CLI re-hashes. | `traffic.py`: `BlobStore` (sha256 content-addressed, 0600), `TrafficStore` masks headers/bodies at write time, creates replayable evidence rows, verifies hashes; finding transitions fail closed without bound replayable evidence. |
| Traffic / intercept | Recording MITM proxy with generated CA (`traffic/`, `intercept/`), request/response capture, rewrite rules, retest. | `traffic.py`: stdlib asyncio recording HTTP CONNECT proxy with allowlist + raw logging, `RecordingProxy`; Cyber's own `HttpSession` captures every HTTP hop directly; `replay_exchange`, `retest_finding` diff status/body; no third-party TLS MITM CA (documented limitation). |
| Egress | `egress/` + `egress-guard/` binaries: allow/deny lists, backoff, pacing, host keys, checkpointing. | `egress_guard.py`: scope allowlist, metadata/link-local hard denials, DNS resolve + pinning (fail closed), `NoiseGovernor` token bucket/jitter/backoff/dedupe/host slots, persisted denial log. |
| Sandbox | Docker sandbox workers (`Dockerfile.runner`, `sandbox/`), uid 10001, cap-drop, Landlock, resource limits; optional gVisor-style isolation. | `sandbox.py`: bubblewrap → firejail → unshare → rlimit fallback (no off switch), RO root, hidden home, tmpfs /tmp, per-run scratch, cap-drop, no-net default, rlimits, pgroup kill, output cap + sha256. Native, no Docker. |
| LLM pool | `llmpool/`, `llmrec/`, provider failover, local Ollama/llama.cpp, model routing. | `llm_profiles.py`, `models_gateway.py`, `model_registry.py`, `provider_overrides.py`: local/cloud/Colab profiles, failover pool, connectivity tests, token accounting; preserved untouched by this pass. |
| Extensibility | `skills/` (23 skills), MCP server/client (`mcphttp/`), plugins, side questions, notifications. | `extensibility.py`: markdown/JSON skills, memory, MCP stdio/HTTP client gated by approvals, entry-point worker plugins (disabled by default); CLI `skills/memory/mcp/plugins`, GUI Extensions view. |
| Reporting | `report/` finding lifecycle, evidence export, retest status. | `reporting.py`: verified-by-default reports (markdown/HTML/bounty) with lifecycle, retest state, evidence/trace IDs; `include_suspected` / `include_all` opt-ins. |

## 3. Capabilities studied and deliberately diverged

1. **Tool acquisition**: ARTEX ships tools inside Docker images. Cyber resolves natively
   through a 5-rung ladder (`tool_resolver.py`): PATH non-root → pinned portable release →
   risk-reviewed native-TTY sudo → read-only package-manager search → capability-map
   alternative. This is Cyber's own design and exceeds ARTEX's fixed image catalog.
2. **Privilege handling**: ARTEX isolates privileged work in runner containers. Cyber uses a
   deterministic hard-coded risk classifier (`privilege_gate.py`, SAFE/CAUTION/DESTRUCTIVE)
   and lets the OS `sudo` prompt directly on the operator's TTY; the application never
   collects or stores passwords.
3. **State store**: PostgreSQL + external services vs. single-file SQLite WAL with no daemon.
4. **UI**: Next.js build chain vs. embedded vanilla-JS SPA served by the stdlib server.
5. **Deployment**: Docker Compose/Helm vs. `python3 cyber-agent.py` on any Linux distro,
   recommended Kali in VMware.

## 4. ARTEX source areas read (for provenance)

- `agent/`: `planner.go`, `worker.go`, `budget.go`, `capability_chain.go`, `assembly.go`,
  `toolcatalog.go`, `compaction.go`, `coverage*.go`, `antipoll.go`, `tools.go`.
- `server/`: `engine.go`, REST handlers, workspace/sandbox handlers, task archive.
- `db/schema.sql`, `db/migrations/`.
- `evidence/store.go`, `traffic/`, `intercept/`, `egress/`, `egress-guard/`, `sandbox/`,
  `llmpool/`, `llmrec/`, `knowledge/`, `skills/`, `report/`, `extension/`, `mcphttp/`.
- `README.md`, `SECURITY.md`, `LICENSE`, `docs/ARCHITECTURE.md`, `docs/SANDBOX.md`,
  `docs/vulnerability-traffic-evidence.md`.

No ARTEX file was modified, executed or copied into this repository.
