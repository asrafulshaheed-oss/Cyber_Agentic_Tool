# Red Team Architecture

Cyber's red-team engine is the original closed-loop autonomous assessment pipeline, preserved and
extended for the unified planner. This document is the concise operator map; deeper design notes remain
in `docs/PROJECT_*.md`, `docs/ARTEX_*.md`, `docs/PARITY.md` and `README.md`.

## Pipeline

1. **Bootstrap** (`AutonomousLoop._bootstrap`): environment detection, installed/portable tool
   discovery, methodology research, sandbox self-test trace (isolation level + applied protections).
2. **Closed-loop planner** (`planner_loop.py`): durable wake-ups read the exploration graph, asset
   graph, todolist, recent traces, findings, approvals, budgets, memory and skills. Deterministic
   planner emits typed intents only:
   `recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`.
3. **Advisory LLM Chief Planner** (`chief_planner.py`): optional strategic proposals over an
   untrusted-framed state snapshot; deterministic validation enforces allowed kinds, authorized targets,
   known finding IDs, bypass-key stripping, priority clamp; deterministic lifecycle intents are the floor;
   any failure falls back transparently.
4. **Parallel hypothesis workers**: discovered endpoint parameters fan out into per-technique
   `exploit_attempt` intents (`xss, sqli, open_redirect, path_traversal, api_exposure`) executed as
   sibling workers under one assessment budget. Each completion writes traces/graph/evidence
   immediately; a failed/timed-out/exhausted worker only ends its own branch.
5. **Evidence lifecycle**: findings move `suspected → confirmed → verified → retested → fixed |
   still_present | regressed`. Verification requires replayable trace/raw-byte-bound evidence and the
   independent `evidence_validator`; retest replays the same proof and diffs the response.
6. **Web assessment engine** (`websec_*.py`): bounded crawl, passive checks, active safe PoCs
   (XSS, SQLi error+boolean, login bypass, open redirect, traversal, API exposure) through the
   recording HTTP session (scope + egress + noise governor + optional HTTPS MITM evidence capture).
7. **Scope, privilege and sandbox**: `security.py` scope confirmation/PolicyEngine/PrivilegeGuard,
   `sandbox.py` native containment (bwrap → firejail → unshare → rlimit with fail-closed degraded tier),
   `egress_guard.py` allowlist/DNS pinning/metadata denies, `privilege_gate.py` SAFE/CAUTION/DESTRUCTIVE
   classifier and TTY sudo safety gate, `tool_resolver.py` 5-rung tool ladder, `tool_manager.py`
   pinned portable tools with optional GPG verification.
8. **Reporting** (`reporting.py`): verified-by-default markdown/HTML/JSON/bounty reports with
   lifecycle, evidence/trace IDs and remediation; suspected/all opt-in.
9. **Continuity** (`continuity.py`): `_finalize` persists a compact redacted per-target memory note;
   the next campaign's `session_context` surfaces prior findings/alerts/incidents/assets/coverage.

## Resume

All planner state is in SQLite. `AutonomousLoop.resume(assessment_id)` requeues intents left `running`
by a killed process and continues from durable budgets/todolist/graph state. `planner resume <id>` CLI
and WebUI planner views expose the same state.

## Unified planner integration

`UnifiedPlanner` routes `red` and `combined` objectives to `AutonomousLoop` via `UnifiedLoop` (or the
existing `Orchestrator.run_assessment` path unchanged). Combined campaigns cross-inform red with the
asset's alert/incident history and feed verified findings back into purple validation through `replan`.
