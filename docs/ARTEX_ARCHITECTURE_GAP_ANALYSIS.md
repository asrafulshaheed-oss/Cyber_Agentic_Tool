# ARTEX vs Cyber_Agentic_Tool — Gap Analysis (Phase 0)

Status: baseline at commit `ac0b4df`, 81 offline tests passing.
Reference read-only: `/home/kali/Documents/Project_Security/Artex` (Go 1.26, AGPL-3.0).
Target: `/home/kali/Documents/Project_Security/Cyber_Agentic_Tool` (Python stdlib-first, SQLite).

Hard constraints for every item below: no Docker/PostgreSQL/Kubernetes/GPU/root required;
preserve every existing feature and safety gate; stdlib-first; ARTEX is a **clean-room
concept reference only** (no code copied, AGPL-3.0).

---

## 1. Agent loop model

| | |
|---|---|
| **ARTEX** | `server/engine.go` runs an event-driven engine: `plannerLoop` wakes on ticks/signals, reads the persistent graph + todolist + recent traces + budgets, emits typed intents into a queue, and bounded worker goroutines claim and execute them. Planner can be steered/paused/cancelled, checkpoints continuously in PostgreSQL. |
| **Cyber** | `orchestrator.py` builds one fixed DAG (`environment → tool_discovery → research → per-target web/server → validation → reporting`) and runs it once with `scheduler.py`. There is no second planning turn, no wake-up after new evidence, no persistent intent queue. |
| **Gap** | One-shot pipeline vs persistent closed-loop planner. |
| **Local-only design** | New `planner_loop.py`: `AutonomousLoop` with a durable intent queue in SQLite, wake-up loop driven by completed workers/evidence changes, typed intents (`recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`), bounded concurrency, checkpoint/resume after process death, exhaustion detector (N wake-ups with no new graph edge/evidence → exhausted), pause/steer/stop. Existing `agents.py` handlers become worker implementations. Keep `Orchestrator.run_assessment` API compatible. |

## 2. Durable task state (todolist / plan persistence)

| | |
|---|---|
| **ARTEX** | PostgreSQL: `tasks`, `intents`, `todolist`, per-task context, task archives, pause/cancel/steer, heartbeat/recovery. UI lists tasks/steps live. |
| **Cyber** | SQLite `assessments`, `tasks` (single snapshot per DAG node; final overwrite), sessions/messages, `/todo` stored as opaque JSON in `session_meta`. No step-level todolist, no intents, no resumable checkpoints. |
| **Gap** | No durable plan, no resumability, no live step tracking. |
| **Local-only design** | Versioned SQLite migrations (schema v3): `graph_nodes`, `graph_edges`, `todolist`, `intents`, `traces`, `traffic_blobs`, `approvals`, `task_budgets`, `assets`, `exploration_nodes`, `exploration_edges`, `finding_evidence`, `auth_sessions`, plus lifecycle columns on `findings` and `evidence_blobs` (path + sha256). WAL + busy timeout; every write is idempotent so resume is safe. |

## 3. Shared execution trace store, searchable across workers

| | |
|---|---|
| **ARTEX** | `traces` table + full tool-call/LLM transcripts visible in UI (`/api/tasks/.../traces`); planner consults prior attempts to avoid duplicate work. |
| **Cyber** | `tasks.result_json` snapshot + short `audit` log line. Full stdout bodies are pushed into `evidence.body` as text, not addressable, not searchable. |
| **Gap** | No trace rows, no content-addressed raw output, no cross-worker search. |
| **Local-only design** | `traces` row per tool/HTTP/LLM action: task_id, worker, kind, tool, argv_json, start/end, exit_code, stdout/stderr blob refs (sha256, path under `data/blobs/`) and preview, parent_trace_id. `traces_fts` FTS5 virtual table (trigram-like `unicode61` tokenizer) searched by `Store.search_traces()`; planner calls it before dispatching an intent with same (target, technique). Degrades to `LIKE` if FTS5 is unavailable. |

## 4. Local execution sandbox and isolation primitives

| | |
|---|---|
| **ARTEX** | Docker sandbox workers: uid 10001, dropped capabilities, read-only rootfs, pids/mem/cpu limits, Landlock. |
| **Cyber** | `Supervisor.run(argv, timeout)` runs the binary directly as the user; no filesystem view restriction, no resource limits (besides timeout), no process-group kill guarantee. Chat/TUI/GUI shell run `bash -lc` directly. |
| **Gap** | None of the containment layers exist. |
| **Local-only design** | `agentic_kali/sandbox.py`: auto-detect `bwrap` → `firejail` → `unshare -r -m -n` → rlimit-only fallback; every invocation is a pure argv list; read-only system view, per-task writable scratch under `data/runs/<task>/`, tmpfs `/tmp` (or workspace tmp), home hidden, `--unshare-pid`, `--die-with-parent`, `--new-session`; optional `--share-net` for network tools; seccomp via firejail when available; rlimits (CPU/AS/NOFILE/FSIZE/NPROC) via `preexec_fn`; process-group kill on timeout; output cap + streaming hash; optional cgroup v2 delegation when writable. Result: `SandboxResult` with backend, argv, exit code, stdout/stderr, duration, timed_out, truncated, scratch dir, hash. Route `Supervisor`, chat/TUI/GUI shell tools through it. |

## 5. Egress control and outbound traffic capture

| | |
|---|---|
| **ARTEX** | `egress_guard` proxy (HTTP CONNECT + SOCKS5 allowlist, deny-by-default, DNS pinning, metadata/RFC1918 blocks), `egress` noise governor (per-host token bucket, jitter, 429/503 backoff), recording MITM proxy on :8788 with generated CA; traffic stored as blobs and bound to traces. |
| **Cyber** | ScopeManager checks URL host before requests (websec) and target before tool argv (agents), rate limiter in `websec_http`, no outbound proxy, no per-host governance beyond the web crawler, no denial log. |
| **Gap** | No egress layer, no recording proxy, no noise governor, no denial signal. |
| **Local-only design** | `agentic_kali/egress_guard.py`: `EgressPolicy` derived from `Scope` (plus always-deny list: link-local/metadata 169.254.169.254, multicast, unspecified; private ranges only when explicitly scoped); DNS resolve + IP check + pin; `EgressGuard.authorize_host/url`; `NoiseGovernor` per-host token bucket + concurrency cap + jitter + backoff on 429/503; structured denial log persisted as audit + egress_denials. `agentic_kali/traffic.py`: stdlib asyncio recording HTTP proxy (absolute-URI HTTP forwarding; CONNECT logged/denied by policy; optional upstream TLS MITM only when `openssl` is available and explicitly enabled) + `TrafficStore` content-addressed blobs. HTTPS traffic from Cyber's own `HttpSession` is captured via an exchange hook (no MITM needed). |

## 6. Authenticated-session handling

| | |
|---|---|
| **ARTEX** | Auth profiles, cookie jars, browser takeover via embedded Chromium/CDP through the recording proxy. |
| **Cyber** | None (HttpSession sends no cookies; `Set-Cookie` only parsed for passive analysis). |
| **Gap** | Authenticated testing is not supported. |
| **Local-only design** | `auth_sessions` table + `agentic_kali/session_jar.py`: import Netscape `cookies.txt` or JSON cookie jar, per-target jar with domain/path/secure/expiry rules (RFC 6265 subset), scope-gated cookie attachment in `HttpSession`; optional browser CDP takeover when a local Chromium with remote debugging is explicitly provided (never required). Secrets stored 0600 and redacted in logs. |

## 7. Evidence model and binding of proof to findings

| | |
|---|---|
| **ARTEX** | Anchored findings + versioned evidence bindings; raw request/response blobs in `<data>/evidence/blobs` keyed by SHA-256; PoE verification levels; `artex-evidence-verify` CLI re-hashes and proves. |
| **Cyber** | `findings.evidence_json` + free-text `evidence` rows (truncated 200 kB); proof is text inside JSON (`poc`), no raw request/response bytes, no hash chain, validation is "has evidence_reference + source_tool". |
| **Gap** | Proof is narrative, not replayable bytes; no integrity verification. |
| **Local-only design** | `evidence_blobs` + `finding_evidence(finding_id, evidence_id, role)`; `TrafficStore` writes request/response raw bytes (headers+body, masked secrets) to `data/blobs/<sha256>` with size caps; `evidence` rows get `sha256`, `path`, `trace_id`. A finding can be `verified` only when linked to at least one `request_response` evidence blob. CLI `agentic-kali evidence verify <assessment>` re-hashes every blob and reports integrity. |

## 8. Replay / retest loop and finding lifecycle

| | |
|---|---|
| **ARTEX** | Clean-room retest, retester agent, traffic replay/rewrite, impact check, `finding.retest_state`. |
| **Cyber** | No lifecycle states, no replay, no retest; findings are upserted by hash. |
| **Gap** | Findings are immutable snapshots without verification state. |
| **Local-only design** | Finding lifecycle `suspected → confirmed → verified → reported → retested → fixed | still_present | regressed`, every transition requiring evidence. `TrafficStore.replay(exchange_id, overrides)` re-issues the recorded request through the same scope/rate policy and diffs status/body-hash against the stored response. `retest_finding(finding_id)` replays all bound exchanges, updates `retest_state` + lifecycle, records evidence. Reports default to verified findings, with opt-in to include suspected ones. |

## 9. Portable tool acquisition, versioning, integrity verification

| | |
|---|---|
| **ARTEX** | Tools are shipped in Docker images; tool catalog overridable in DB; no runtime download. |
| **Cyber** | `tools_registry.py` catalog (15 tools) + `installer.py` apt plan only. No portable download, no pin file, no managed tool root. |
| **Gap** | todo1's portable path is unimplemented. |
| **Local-only design** | `agentic_kali/tool_manager.py` + versioned `config/portable_tools.json` manifest (`name, version, url, sha256, size, extract_mode, bin_path, verify_args, license, trust_tier, repo`). Downloader accepts `https` only from allowlisted trusted hosts, enforces `max_bytes`, streams to temp file computing SHA-256, **refuses unpinned or mismatched digests**, refuses redirects to non-allowlisted hosts, safe-extracts (no absolute/`..`/symlink escapes), installs under `data/tools/<name>/<version>/` (or `~/.cyber_agentic_tools`), records provenance + manifest hash in DB. CLI `tools search/pin/install/verify/list/remove`; every installed tool still runs through `sandbox.py`. Already-installed PATH/Kali tools are always preferred. |

## 10. Budgets, noise governor, approval rules, human-in-the-loop queue

| | |
|---|---|
| **ARTEX** | Hierarchical task→intent→planner budgets (tokens/turns/cost) with wrap-up reserve; capability chain with approval hops; intercept approval gate with argv-prefix grammar + target gate + dial-time pinning; noise governor. |
| **Cyber** | Timeouts, web request budget / wall budget inside WebSecEngine, rate limiter; PrivilegeGuard P0–P4 + chat permission modes + confirmation prompt; no durable budgets, no approval queue, no per-task argv grammar. |
| **Gap** | Governance is conversational or per-engine, not a persistent enforced chain. |
| **Local-only design** | `task_budgets` (tokens, turns, tool_calls, requests, wall_deadline, per-host rate, host concurrency) enforced by the loop and workers; `approvals` table + `ApprovalManager` (argv-prefix allow/deny rules, decision reuse for identical argv within a task, pending queue surfaced in UI, deny by default when no rule); target gate re-checks scope before every dispatch and before each packet; noise governor integrated in egress_guard. |

## 11. Extensibility: skills, memory, MCP, external tool plugins

| | |
|---|---|
| **ARTEX** | 23 `SKILL.md` skills, MCP client, custom tools, background dreamer, side questions, notifications. |
| **Cyber** | Static system prompt, provider overrides, LLM profiles, workspace file tools. No skills/MCP/plugins. |
| **Gap** | Users cannot teach reusable methodology or attach external tool servers. |
| **Local-only design** | `agentic_kali/extensibility.py`: (a) `skills/` loader — markdown with YAML-lite front matter (`name`, `description`, `tools`, `when`), relevance-ranked top-k injection into planner prompt (no execution privileges); (b) per-target/project memory table `memory` with relevance retrieval, always framed as untrusted notes; (c) MCP stdio client (JSON-RPC over newline-delimited stdio) exposing `tools/list` + `tools/call` as worker tools gated through `ApprovalManager`/PrivilegeGuard; (d) Python plugin entries via `importlib.metadata` entry point `agentic_kali.workers`, disabled by default, explicitly enabled by name in config. |

## 12. UI surfaces (graph, traces, traffic, approvals, retests, tools)

| | |
|---|---|
| **ARTEX** | Next.js UI: chat, dashboard, assets, browser, commands, findings, llm-records, sync, tasks, traffic, workspace, system agents/intercept/llm/logs/mcp/notify/settings/skills/tools. |
| **Cyber** | Single-page vanilla JS GUI: chat + sessions, assessments, findings, models/LLM profiles, skills, workspace, shell, tools list, stats/logs. |
| **Gap** | No graph/todolist, traces, traffic viewer, approvals queue, retest status, budgets, tool manager panel. |
| **Local-only design** | Extend the existing SPA with drill-down tabs and JSON endpoints: `/api/autonomy/tasks`, `/api/autonomy/tasks/<id>` (graph, todolist, traces, budgets), `/api/autonomy/traces?q=`, `/api/traffic`, `/api/traffic/<id>`, `/api/traffic/<id>/replay`, `/api/approvals` (+ decide), `/api/findings/<id>/retest`, `/api/findings/<id>/evidence`, `/api/tools/manage` (+ install/verify/remove), `/api/egress-denials`. All mutating routes keep the `X-Requested-With` CSRF guard and permission checks. |

---

## Staged implementation plan (mapped to todo1 / todo2 / todo3)

1. **S1 — Local execution substrate**: `sandbox.py` + `Supervisor`/shell integration; tests first.
2. **S2 — Egress control + noise governor**: `egress_guard.py`, denial log, `HttpSession`/proxy hookup; tests.
3. **S3 — Durable state v3**: migrations, graph/assets/exploration, todolist, intents, traces (+FTS), budgets, approvals, sessions, finding lifecycle, blobs; tests.
4. **S4 — Traffic capture + evidence binding + replay/retest**: `traffic.py` recording proxy, `TrafficStore`, `HttpSession` capture, evidence verify, retest; tests.
5. **S5 — Portable tool manager**: manifest, verified downloader, CLI + API + tests (fixture servers, no real network in tests).
6. **S6 — Closed-loop planner**: `planner_loop.py`, typed intents, budgets, approvals, exhaustion, resume; integrate orchestrator/chat; tests.
7. **S7 — Cross-worker trace search, memory, skills, MCP client**: tests.
8. **S8 — UI surfaces + CLI commands**: endpoints, SPA tabs, CLI `tools`/`traces`/`approvals`/`retest`/`evidence`; tests.
9. **S9 — CI + adversarial tests + docs**: `.github/workflows/ci.yml`, escape/egress/scope-adversarial tests, FEATURE_PARITY/COMPONENT_COMPARISON updates, final bug pass.

### Things ARTEX does that should NOT be copied

- PostgreSQL + migrations run by a server process; Docker sandbox workers; K8s/deploy manifests; S3 task archives.
- Mandatory root/daemon or privileged helper processes; network MITM via a privileged transparent proxy.
- Heavy frontend framework/build chain (Next.js) for a local single-binary tool.
- Cost-based cloud LLM budgeting; ARTEX's agent/tool semantics tied to its `norma` framework.
- Any AGPL-3.0 code (clean-room reimplementation only).

---

## Implementation status (2026-12-26)

Every axis above was implemented natively (no Docker/PostgreSQL) in subsequent steps:

| Axis | Implementation | Tests |
|---|---|---|
| 1. Planner loop | `planner_loop.py` (`AutonomousLoop`, typed intents, wake-ups, resume) | `tests/test_planner_loop.py` |
| 2. Durable state | `store.py` schema v3 (graphs, assets, todolist, intents, traces, blobs, exchanges, evidence_links, approvals, budgets, auth_sessions, memory) | `tests/test_planner_loop.py`, `test_traffic.py`, `test_webui.py` |
| 3. Trace store | `traces` + FTS5/LIKE `search_traces`, content-addressed blobs | `tests/test_planner_loop.py`, `test_traffic.py` |
| 4. Sandbox | `sandbox.py` (bwrap → firejail → unshare → rlimit; no off switch) | `tests/test_sandbox.py` |
| 5. Egress + traffic | `egress_guard.py`, `traffic.py` (allowlist, DNS pin, noise governor, recording proxy, masking, replay/retest) | `tests/test_egress_guard.py`, `test_traffic.py` |
| 6. Auth sessions | `auth_sessions` schema/store only (cookie import + CDP not wired — see `docs/PARITY.md`) | — |
| 7. Evidence binding | `evidence_links` + fail-closed lifecycle; GUI `/findings/<id>/evidence` | `tests/test_planner_loop.py`, `test_webui.py` |
| 8. Replay/retest | `traffic.replay_exchange`, `retest_finding`, planner verify/retest intents, CLI/GUI retest | `tests/test_traffic.py`, `test_planner_loop.py` |
| 9. Portable tools | `tools/manifest.json`, `tool_manager.py` (approval + pin + safe extract); pins intentionally unset until verified | `tests/test_tool_manager.py` |
| 10. Governance | budgets, noise governor, approval queue, scope gate preserved | `tests/test_planner_loop.py`, `test_egress_guard.py`, `test_webui.py` |
| 11. Extensibility | `extensibility.py` skills/memory/MCP/plugins + CLI/GUI | `tests/test_extensibility.py`, `test_webui.py` |
| 12. UI surfaces | GUI Autonomy, Traces & Traffic, Extensions, portable tools, evidence replay | `tests/test_webui.py` |

See `docs/PARITY.md` for the full ARTEX→Cyber matrix and honest limitation list.
