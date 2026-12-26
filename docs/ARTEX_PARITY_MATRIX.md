# ARTEX Parity Matrix (Feature → Equivalent → Status)

Companion documents: `docs/PARITY.md` (detailed per-feature matrix + limitations),
`docs/ARTEX_ARCHITECTURE_GAP_ANALYSIS.md` (Phase 0 analysis), `docs/ARTEX_DEEP_ARCHITECTURE_ANALYSIS.md`
(read-only architecture study), `docs/ARTEX_CAPABILITY_GAP_MATRIX.md` (gap verdicts),
`docs/FEATURE_PARITY.md` (user-facing feature table), `NOTICE` (license boundary).

Status legend: **present** = implemented + tested · **partial** = implemented with a
documented limitation · **intentionally different** = Cyber's own stronger/different design ·
**not copied** = deliberately omitted.

| ARTEX feature | Cyber_Agentic_Tool equivalent | Status |
|---|---|---|
| Event-driven planner loop | `planner_loop.py` `AutonomousLoop` (durable wake-up loop) | present |
| Typed intents + dispatch | 8 typed intents, bounded parallel batch | present |
| Persistent todolist | `store.todolist`, GUI Autonomy view | present |
| Durable task state + resume | SQLite schema v3, `resume(aid)` requeues crashed intents | present |
| Shared asset graph | `graph_nodes/edges`, `assets/asset_edges`, immediate write-back | present |
| Exploration graph | `graph_nodes/edges` + intent/trace links | present |
| Cross-worker trace search | `traces` + FTS5 (LIKE fallback), `search_traces` | present |
| Parallel specialist workers | Bounded `asyncio` workers, existing specialists + swarm | present |
| Worker failure isolation | Branch `exhausted` with reason; siblings unaffected | present |
| Per-task budgets | turns/tool calls/requests/tokens/wall clock, atomic reservation | present |
| Noise governor | `NoiseGovernor` + `egress_denials` | present |
| HITL approval queue | `approvals` table + GUI queue + reuse per argv | present |
| Scope / target gate | `ScopeManager` + `EgressGuard` + DNS pinning | present |
| Native sandbox (no Docker) | `sandbox.py` bwrap/firejail/unshare/rlimit | intentionally different |
| Recording proxy / traffic store | `traffic.py` stdlib proxy + content-addressed blobs | partial (no third-party TLS MITM CA) |
| Evidence binding + integrity | `BlobStore`, `evidence_links`, replayable-evidence gate | present |
| Replay + retest | `replay_exchange`, `retest_finding`, verify/retest intents | present |
| Finding lifecycle | suspected→confirmed→verified→reported→retested→fixed/still_present/regressed | present |
| Portable tool acquisition | `tool_manager.py` + pinned manifest/override | partial (entries ship unpinned) |
| **Tool-resolution ladder T0–T4** | `tool_resolver.py` + `tools/capabilities.json` | **intentionally different (Cyber design, exceeds ARTEX)** |
| **Sudo risk classifier + native-TTY gate** | `privilege_gate.py` SAFE/CAUTION/DESTRUCTIVE, never captures passwords | **intentionally different (Cyber design)** |
| **Package-manager search fallback** | apt-cache/dnf/pacman/zypper read-only search + confirmed install | **intentionally different (Cyber design)** |
| **Alternative tool/technique substitution** | capability map + `seek_alternative` intent requeue | **intentionally different (Cyber design)** |
| Skills | `extensibility.py` markdown/JSON skills | present |
| Per-target memory | `memory` table, FTS retrieval, untrusted framing | present |
| MCP client | `extensibility.py` stdio + HTTP, approval-gated | present |
| Worker plugins | entry points, disabled by default | present |
| Authenticated sessions / browser CDP | `auth_sessions` schema only; no cookie import/CDP | partial |
| LLM profiles / failover / local models | `llm_profiles.py`, `models_gateway.py` | present |
| Google Colab tunnel | Colab/OpenAI-compatible endpoint support preserved | present |
| OpenCode websearch/webfetch | `research.py` OpenCode providers | present |
| Web GUI | Vanilla-JS SPA (Chat, Tasks, Findings, Sessions, Models, Tools, Autonomy, Traces & Traffic, Extensions, Stats) | intentionally different (no build chain) |
| CLI + TUI | `cli.py`, `tui.py` incl. `tools resolve/package-search/capabilities` | present |
| PostgreSQL | SQLite WAL + versioned schema | intentionally different |
| Docker / K8s deployment | Native Linux, no Docker requirement | not copied |
| Multi-node cluster | Single-host local design | not copied |
| GPG signature verification | sha256 pin + HTTPS allowlist only | partial |

## Performance notes

Measured results live in `docs/BENCHMARK_RESULTS.md`, complexity notes in
`docs/ALGORITHM_COMPLEXITY.md` and `docs/PERFORMANCE_ARCHITECTURE.md`. No benchmark numbers
are fabricated; benchmarks that were not run in the equivalent ARTEX scenario are marked as
not comparable.
