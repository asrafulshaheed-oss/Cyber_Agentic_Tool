# Red-Team Regression Report

Purpose: confirm the full-spectrum blue/purple work did not weaken or remove any offensive
capability. Red functionality is additive-compatible: no red test was deleted and all red suites
remain green in the full offline suite.

## 1. Verified baseline

- Full offline suite on this checkout: **516 passed** (Python 3.14.11, ~95 s).
- CI matrix: Python 3.11 / 3.12 / 3.13, offline (`AGENTIC_KALI_OFFLINE=1`).
- Static checks: `compileall` clean, `node --check app.js` clean, Python 3.11 AST audit of all
  modules/tests clean (no PEP 701/newer syntax), manifest/capabilities/ATLAS JSON valid, 27 Sigma
  rules valid, coverage generators reproduce documents byte-identically.

## 2. Red capabilities preserved (checklist)

| Capability | Module | Verification |
|---|---|---|
| Offensive ChiefPlanner (advisory + deterministic validation) | `chief_planner.py` | `tests/test_chief_planner.py` |
| Closed-loop AutonomousLoop: typed intents, durable todolist/graph, trace dedupe, budgets, approvals, crash resume | `planner_loop.py` | `tests/test_planner_loop.py` (9 tests incl. local vulnerable app end-to-end, kill + resume, prior-proof dedupe) |
| Parallel hypothesis workers, failure isolation, wall-clock deadline, shared budget ceiling | `planner_loop.py` | `tests/test_parallel_planner.py` (8 tests) |
| Unified red+blue+purple planner, classification, replan, campaign resume | `unified_planner.py` | `tests/test_unified_planner.py` (11 tests) |
| Web assessment (XSS, SQLi, redirect, traversal, API, CSRF, passive, headers) | `websec_*.py`, `agents.py` | `tests/test_websec_and_sessions.py`, `tests/test_broad_pentest.py`, swarm/slash tests |
| Native sandbox (bwrap/firejail/unshare/rlimit; no off switch), seccomp/Landlock, fail-closed degraded tier | `sandbox.py`, `seccomp.py`, `landlock.py` | `tests/test_sandbox.py` (12), `tests/test_adversarial.py` (13) |
| Egress allowlist, DNS pinning, noise governor, recording proxy + HTTPS MITM, auth sessions | `egress_guard.py`, `traffic.py`, `auth_sessions.py` | `tests/test_egress_guard.py`, `tests/test_traffic.py`, `tests/test_evidence_intel.py` |
| Traffic/evidence blobs, replayable evidence gate, retest lifecycle, independent EvidenceValidator | `traffic.py`, `store.py`, `evidence_validator.py` | planner tests, `tests/test_evidence_intel.py`, CLI/webui replay/retest tests |
| Tool resolution ladder (PATH -> pinned portable -> sudo safety gate -> package search -> alternative), privilege classifier | `tool_resolver.py`, `privilege_gate.py`, `tool_manager.py` | `tests/test_tool_resolver.py` (97+), `tests/test_tool_manager.py`, `tests/test_gpg_tools.py` |
| Cross-session continuity, memory isolation, metrics | `continuity.py`, `extensibility.py`, `metrics.py` | `tests/test_memory.py`, `tests/test_metrics.py` |
| Chat/GUI/CLI/TUI/extensibility/MCP/plugins | `chat.py`, `webui.py`, `cli.py`, `tui.py`, `extensibility.py` | `tests/test_chat.py`, `tests/test_webui.py`, `tests/test_extensibility.py`, `tests/test_platform.py`, `tests/test_tui_registry.py`, `tests/test_search_tui.py` |

## 3. Changes touching shared code in this round

- `sandbox.py`: closed the `unshare` tier read-write host-`/` leak by making `/` read-only and only
  the workspace writable; honest isolation reporting; rlimit tier fails closed when Landlock/seccomp
  cannot be installed. Regression tests added; red sandbox tests stay green.
- `store.py` / `blue_state.py`: additive schema v8 tables only; red tables unchanged, migrations
  idempotent (`PRAGMA user_version`). Existing databases are not destroyed.
- `detect/engine.py`, `respond/*`, CLI/WebUI: new blue/purple paths; red API routes and CLI
  commands unchanged, existing WebUI tests still assert CSRF/masking/approval gates.
- No reference repository (`ARTEX`, `Argus-Agentic-SOC-Platform`, `agentic-attack-detections`)
  was modified.

## 4. Offline red integration checks (CI)

- `tests/test_planner_loop.py::test_planner_integration_vuln_lab_proved_lifecycle_and_report`
  (local mock vulnerable app -> recon -> exploit -> recorded proof -> confirmed -> verified ->
  retest -> report, no Docker/network).
- `tests/test_planner_loop.py::test_planner_resume_after_process_kill` (durable SQLite resume).
- `tests/test_adversarial.py` scope/egress/classifier/sandbox/tamper refusals.

## 5. Conclusion

Red capability is preserved and improved only where shared safety layers were hardened
(sandbox write confinement/fail-closed). No regression observed; full suite green.
