# ARTEX Capability Gap Matrix

Legend: **Better** = Cyber has an equivalent or stronger native implementation ·
**Parity** = comparable capability, different implementation · **Weaker/Partial** = implemented
with a documented limitation · **Not copied** = deliberately omitted (reason given).

| Capability | How ARTEX implements it | Cyber equivalent | Verdict | Notes / remaining work |
|---|---|---|---|---|
| Closed-loop LLM planner | `agent/planner.go` rounds over graph/todos/traces/budgets | `planner_loop.py` `AutonomousLoop` with durable intents + wake-ups | Parity | Deterministic planner is primary; LLM hook optional |
| Typed intents | Planner emits typed intents to worker pool | 8 typed intents (`recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`) | Parity | Same lifecycle semantics |
| Persistent todolist | PostgreSQL todolist + UI | `store.todolist` synced by planner, shown in GUI Autonomy | Parity | `seek:`, `verify:`, `escalate:` rows |
| Durable resume | Checkpoints + recovery | Durable SQLite rows; `resume(aid)` requeues crashed `running` intents | Parity | Kill/resume test in `test_planner_loop.py` |
| Parallel workers | Bounded worker goroutines | Bounded `asyncio` batch, `FIRST_COMPLETED` write-back | Parity | Hypothesis fan-out per parameter/technique |
| Failure isolation | Worker failure recorded, siblings continue | Failed/timed-out/exhausted worker ends only its branch (`exhausted` + reason) | Parity | `test_parallel_planner.py` |
| Shared asset + exploration graphs | Two linked PostgreSQL graphs | `graph_nodes/edges`, `assets/asset_edges`, immediate write-back in SQLite | Parity | GUI Autonomy graph view |
| Trace store + search | Traces table + UI | `traces` + FTS5 (LIKE fallback), content-addressed blobs, `search_traces` | Parity | Consulted before re-dispatch |
| Evidence binding | SHA-256 blobs, PoE levels, verify CLI | `BlobStore` + `TrafficStore` + `evidence_links`; fail-closed lifecycle | Parity | Raw proof is replayable bytes |
| Recording proxy / traffic | MITM proxy with local CA | Stdlib asyncio CONNECT proxy (allowlist, logging); Cyber's own HTTP client captures TLS directly | Weaker/Partial | No third-party TLS MITM CA (documented) |
| Replay + retest | Traffic replay/rewrite, retester | `replay_exchange`, `retest_finding`, planner verify/retest intents, GUI retest | Parity | Diffs status + body hash |
| Finding lifecycle | Suspected→…→fixed/still_present | Same state machine, every transition evidence-gated | Parity | Reports verified-by-default |
| Budgets | Hierarchical token/turn/cost budgets | SQLite budgets, atomic reservation across workers, wall-clock deadline | Parity | No cost accounting (local-first) |
| Noise governor | Token bucket, backoff, pacing | `NoiseGovernor` + egress denials table | Parity | Per-host slots/jitter/429-503 backoff |
| Approval queue | HITL approval hops, argv prefix rules | `approvals` table + GUI queue + reuse per argv in task | Parity | Pending/approved/denied persisted |
| Scope / egress control | Deny lists + DNS pinning | Scope manager + `EgressGuard` metadata/link-local hard deny, DNS pin | Parity | Fail-closed |
| Native sandbox | Docker runner + Landlock | bwrap → firejail → unshare → rlimit, no Docker | Better for native Linux | rlimit tier explicitly labeled weaker |
| **Tool resolution ladder** | Tools baked into Docker images; no auto-discovery/escalation | 5 rungs: PATH non-root → pinned portable → risk-reviewed sudo → package search → capability alternative | **Better (Cyber design)** | Exceeds ARTEX; capability map 17 jobs |
| **Sudo safety gate** | No host sudo path (container isolation) | Hard-coded SAFE/CAUTION/DESTRUCTIVE classifier; native-TTY sudo; never captures password | **Better (Cyber design)** | `privilege_gate.py` + `test_tool_resolver.py` |
| **Package manager search** | Not applicable (images) | apt-cache/dnf/pacman/zypper read-only search, confirmed install via gate | **Better (Cyber design)** | No auto-install |
| **Alternative tool intelligence** | Tool catalog fixed in image | `tools/capabilities.json` maps primary/portable/package/alternative tool + technique | **Better (Cyber design)** | Planner emits `seek_alternative` |
| Portable tool acquisition | Not needed (image build) | Pinned manifest + override, HTTPS trusted hosts, re-hash, safe extraction | Parity | Ships unpinned until verified pin supplied |
| Auth sessions / browser CDP | Cookie import + embedded Chromium CDP | `auth_sessions` table only; no cookie import/CDP wiring | Weaker/Partial | Documented in `docs/PARITY.md` |
| LLM profiles / failover / Colab | `llmpool`, local models | `llm_profiles.py`, `models_gateway.py`, Colab tunnel support | Parity | Preserved unchanged |
| Web research (OpenCode) | Web search/fetch tools | OpenCode websearch/webfetch integration | Parity | Preserved; no Crush-Colab dependency |
| Skills / MCP / plugins | 23 skills, MCP, extension hooks | `extensibility.py` skills/memory/MCP/plugins | Parity | Plugin entry points disabled by default |
| GUI surfaces | Next.js app with many views | Vanilla-JS SPA: Chat, Tasks, Findings, Sessions, Models, Tools, Autonomy, Traces & Traffic, Extensions, Stats | Parity | No build chain; stdlib server |
| PostgreSQL / Docker / K8s | Required deployment stack | Not copied — SQLite + native Linux | Not copied | Hard constraint: no Docker/PostgreSQL |
| Multi-node distribution | Cluster workers | Not copied — single-host local design | Not copied | Local-first constraint |
| GPG signature verification | Release signing | Not implemented; sha256 pin + HTTPS allowlist only | Weaker/Partial | Documented limitation |
| Cost-based LLM budgeting | Cost ceilings per task | Not implemented | Not copied | Token/turn/request/wall budgets instead |

## Conclusion

No ARTEX capability is left unexplained. The remaining gaps are documented limitations
(third-party TLS MITM CA, cookie/CDP browser automation, GPG verification, cgroup v2
delegation) and deliberate divergences (SQLite, no Docker/PostgreSQL, native tool ladder
and sudo gate that ARTEX does not have). See `docs/ARTEX_PARITY_MATRIX.md` and
`docs/PARITY.md` for the per-feature matrix and limitation list.
