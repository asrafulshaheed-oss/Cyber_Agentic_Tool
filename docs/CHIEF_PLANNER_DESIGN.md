# Chief Planner Design (three-tier hierarchy)

Implements the hierarchy required by im.md / imi.md while keeping Cyber's local-first stdlib
architecture and the existing `planner_loop.py` / `chief_planner.py` / `defender_planner.py`
components.

## 1. Hierarchy

```
TIER 0  chief security planner — UnifiedPlanner (unified_planner.py)
        owns mission: objective, targets, asset class, autonomy policy, campaign budget
        reads shared graph, incident board, coverage matrix, continuity context
        emits campaign intents / sub-plans only — never executes tools
              |
              +-------------------------+--------------------------+
              v                         v                          v
TIER 1  RED domain planner      BLUE domain planner       PURPLE coordinator
        chief_planner.py        defender_planner.py       respond/purple.py
        planner_loop.py         DefenderLoop              rule_from_finding + simulate
        offensive todolist      incident/detection        bridges red <-> blue
              |                         |                          |
              +-------------------------+--------------------------+
              v
TIER 2  specialist red workers (recon/web/server/host/code/evidence/swarm/websec)
        specialist blue workers (triage/investigation/threat-intel/forensics/
        response-executor/detection-engineer/compliance/remediation)
        transient, context-isolated, parallel; communicate only via SQLite + graph
```

## 2. Contract enforcement in code

Every sub-plan / Tier-1 intent persisted under `task_id = campaign_id` in `intents` includes:
`{intent_id, parent_campaign, tier, domain, type/runner, target, constraints, budget,
expected_evidence, subplan_id}`; results are stored as structured records with
`{intent_id, status, traces, evidence, graph_updates, next_suggestions}` where available.
`UnifiedLoop` writes each sub-plan intent before dispatch and its status/result on completion;
`resume()` recovers crashed `running` sub-plans and requeues active intents, skipping finished
work (tested in `tests/test_unified_planner.py`).

## 3. Deterministic authority

- Objective classification: `classify_objective` -> `red | blue | combined | purple`.
- Deterministic floor: `deterministic_subplans` always included.
- LLM advisory (optional): `UnifiedPlanner` reuses `chief_planner.provider_ready`, wraps snapshot
  data as untrusted, parses bounded JSON, then `validate_subplans` enforces domain allowlist,
  scope check on every target, per-domain task allowlist, priority clamp 0–9, max 4 sub-plans and
  strips bypass/privilege keys (`approved`, `sudo`, `bypass_scope`, `skip_approval`, `override`,
  `urgent`, `emergency`, ...). Invalid/timeout/mock-only falls back automatically and records the
  reason.
- `allow_combined=False` can refuse combined campaigns; budget row persisted on campaign;
  `UnifiedLoop` enforces shared wall-clock/token/turn ceiling across siblings.

## 4. Budgets and failure isolation

- One `budgets` row per campaign; wall-clock deadline passed to red loop and enforced around
  sibling tasks; expired siblings cancelled and marked `exhausted` without hanging.
- Sub-plans run concurrently in the same round (`asyncio.create_task`); an exception/timeout in
  one sibling returns `{ok: false, error}` for that sibling only; others complete.
- Worker failure never aborts unrelated workers (planner_loop per-intent exhaustion + tests).

## 5. Closed-loop replan

`replan(campaign_id)` re-reads fresh shared state:
- verified/reported finding whose mapped technique has no rule -> append purple
  `rule_from_finding` sub-plan;
- open in-scope alert without blue triage -> append blue `defender_loop` sub-plan (priority 0 if
  asset has verified finding, else 1);
- open alert on verified-finding asset with existing blue sub-plan -> boost priority to 0 and add
  `informed_by`;
- no new evidence -> no-op (no duplicate sub-plans).

## 6. Durable state

`campaigns` (`objective, mode, status, targets_json, asset_class, plan_json, result_json,
budget_json, created, updated`), `coverage_matrix`, shared graph/findings/alerts/incidents/audit.
`docs/PLANNER_ARCHITECTURE.md` contains code-level details and flow diagrams; tests in
`tests/test_unified_planner.py`, `tests/test_chief_planner.py`, `tests/test_defender.py`,
`tests/test_planner_loop.py`, `tests/test_parallel_planner.py`.
