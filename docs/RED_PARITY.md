# RED_PARITY — Red-team capability preservation

Confirms every red capability that existed before the full-spectrum blue/purple round still exists
and is tested. Full details in `docs/RED_REGRESSION.md`; ARTEX comparison in `docs/PARITY.md`.

| Capability | Still present | Tests |
|---|---|---|
| ChiefPlanner advisory + deterministic validation/fallback | yes (`chief_planner.py`) | `tests/test_chief_planner.py` |
| AutonomousLoop closed-loop planner, typed intents, durable graph/todolist/traces, approvals, budgets, crash resume | yes (`planner_loop.py`) | `tests/test_planner_loop.py` |
| Parallel hypothesis workers, failure isolation, shared budget ceiling, wall-clock deadline | yes (`planner_loop.py`) | `tests/test_parallel_planner.py` |
| Unified red+blue+purple Chief Security Planner, replan, campaign resume | yes (`unified_planner.py`) | `tests/test_unified_planner.py` |
| Web assessment engine (XSS/SQLi/redirect/traversal/API/CSRF/headers/passive) | yes (`websec_*.py`, `agents.py`) | `test_websec_and_sessions.py`, `test_broad_pentest.py` |
| Sandbox (bwrap/firejail/unshare/rlimit, no off switch) + seccomp/Landlock + fail-closed degraded | yes (`sandbox.py`, `seccomp.py`, `landlock.py`) | `test_sandbox.py`, `test_adversarial.py` |
| Scope/egress guard, DNS pinning, proxy + HTTPS MITM, auth sessions | yes (`egress_guard.py`, `traffic.py`, `auth_sessions.py`) | `test_egress_guard.py`, `test_traffic.py`, `test_evidence_intel.py` |
| Evidence blobs, replayable evidence gate, retest lifecycle, independent validator | yes (`traffic.py`, `evidence_validator.py`, `store.py`) | planner/evidence tests |
| Kali tool integration + 5-rung tool resolution ladder + sudo safety gate + portable tool manager + GPG | yes (`tool_resolver.py`, `privilege_gate.py`, `tool_manager.py`) | `test_tool_resolver.py`, `test_tool_manager.py`, `test_gpg_tools.py` |
| Chat-first GUI/CLI/TUI, LLM profiles/failover, OpenCode websearch/webfetch, extensibility/MCP/plugins | yes | `test_chat.py`, `test_webui.py`, `test_llm_profiles.py`, `test_extensibility.py`, `test_platform.py`, `test_tui_registry.py` |
| Cross-session memory/continuity, metrics | yes | `test_memory.py`, `test_metrics.py` |
| Offline operation | yes (`AGENTIC_KALI_OFFLINE=1`) | full suite |

What ARTEX has that Cyber does not: Docker/PostgreSQL multi-node worker fleet, Go-native engine,
AGPL sandbox runner, cluster-level scheduling. These are intentionally not copied (license + no
Docker/PostgreSQL constraint); Cyber provides the local-first equivalent plus stronger tool
ownership/ladder, sudo safety gate, and full blue/purple subsystems ARTEX lacks.

No red feature was removed, disabled, or gated behind the new blue/purple features.
