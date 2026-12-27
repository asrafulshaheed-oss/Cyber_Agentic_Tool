# Planner Architecture (Unified Red + Blue + Purple)

Cyber has one top-level **Chief Security Planner** (`agentic_kali/unified_planner.py`) over three
domain specialists. Deterministic code owns authority; the LLM is advisory at every level.

```
                    natural-language objective / alert / incident
                                     |
                                     v
                 UnifiedPlanner (unified_planner.py)
    classify_objective -> red | blue | combined | purple
    deterministic_subplans (safety floor)  +  optional LLM advisory proposal
    validate_subplans (scope, domains, tasks, bypass-key strip, clamp)
    persists durable campaign (campaigns table) + audit ledger
                                     |
          +--------------------------+---------------------------+
          v                          v                           v
   RED sub-planner            BLUE sub-planner            PURPLE coordinator
   ChiefPlanner +             DefenderPlanner +           respond/purple.py
   AutonomousLoop             DefenderLoop                rule_from_finding +
   (planner_loop.py)          (defender_planner.py)       simulate_attack
          |                          |                           |
          +--------------------------+---------------------------+
                                     |
                          shared SQLite state + asset graph
             (findings, alerts, incidents, coverage_matrix, events, memory)
                                     |
                         UnifiedLoop (closed loop)
    round 1: pending sub-plans run as parallel siblings under ONE campaign budget
             (wall-clock deadline / tokens / turns; per-sibling failure isolation)
                                     |
                     replan(campaign_id) re-reads the shared graph
             verified finding without rule -> purple rule_from_finding sub-plan
             new in-scope alert           -> blue triage sub-plan (priority 1)
             alert on verified-finding asset -> blue triage priority 0 + informed_by
                                     |
    round 2: newly added sub-plans run; changes recorded in plan.replan_changes + audit
```

## 1. Objective classification (deterministic)

`classify_objective(objective, targets=..., alert_id=..., incident_id=...)`:

| Example objective | Mode | Sub-plans |
|---|---|---|
| `pentest this target` / `run a vulnerability assessment` | `red` | red assessment |
| `triage this alert` / `monitor this environment` | `blue` | governed defender loop |
| `assess and harden this asset` | `combined` | red assessment + blue detection-coverage review (or defender loop when live alerts exist) |
| `validate detection coverage for T1059` / `purple team exercise` | `purple` | purple coordinator |
| ambiguous with `alert_id` / `incident_id` | `blue` | governed defender loop |
| legacy plain assessment text | `red` | unchanged existing behavior |

## 2. Sub-plan decomposition and cross-informing

Each sub-plan carries `domain`, `runner`, `planner`, `objective`, `targets`, `tasks`, `priority`,
`status`, `step_id`, `informed_by`. The planner reads `continuity.session_context(targets, objective)`
— prior findings, alerts, incidents, assets, purple coverage and memory — and:

- attaches linked finding/alert/incident IDs to `informed_by` for each target;
- raises red assessment priority to 0 when the target has live alerts;
- raises blue triage priority to 0 when a verified red finding exists on the target (purple escalation);
- isolates context strictly per target (another target's data is never mixed in).

## 3. LLM advisory contract and fallback

`UnifiedPlanner` reuses the exact pattern of `ChiefPlanner`/`DefenderPlanner`:

- `chief_planner.provider_ready(router, timeout)` probes real (non-mock) providers; mock-only or
  unreachable routers fall back without calling the model.
- Snapshot data is wrapped with `security.wrap_untrusted` and marked untrusted.
- The model returns JSON `{"reasoning": "...", "subplans": [{domain, objective, targets, priority, tasks}]}`.
- `validate_subplans` deterministically enforces: domain ∈ `{red, blue, purple}`, every target
  inside the confirmed scope (or declared targets when no scope manager is present), tasks filtered to
  per-domain allowlists, priority clamped 0–9, at most 4 proposed sub-plans, payload bypass/privilege keys
  (`approved`, `sudo`, `bypass_scope`, `skip_approval`, `override`, `urgent`, `emergency`, …) stripped.
- Deterministic sub-plans are the floor and are always kept; invalid JSON, timeout, error, empty/invalid
  proposal or disabled mode transparently falls back to the deterministic plan with reason recorded.
- Every campaign creation/replan writes `campaigns` + `audit_log` (`campaign_planned`,
  `campaign_planned_fallback`, `campaign_replanned`, `campaign_completed`).

The LLM can never authorize an action, expand scope, add targets, change risk tiers or bypass approvals.

## 4. Closed-loop replan

`UnifiedPlanner.replan(campaign_id, context=None)` re-reads fresh shared-graph state and mutates the
persisted campaign plan only when new information warrants it:

| New information | Plan change |
|---|---|
| verified/reported findings whose mapped technique has no detection rule | append purple sub-plan `runner=rule_from_finding` (`tasks=[rule_from_finding, simulate]`, priority 0) |
| open in-scope alert with no blue triage sub-plan | append blue `runner=defender_loop` sub-plan (priority 0 if asset has a verified finding else 1) |
| open alert on asset with verified finding and existing blue sub-plan priority > 0 | boost blue priority to 0, attach `informed_by` |
| existing blue sub-plan without `alert_id` | attach newest alert ID |

Each change is appended to `plan.replan_changes` with `action`/`domain`/`reason`; re-running replan
with no new evidence is a no-op (no duplicate sub-plans). Tests assert the plan output before/after and
the full mid-run round-2 execution of a replanned purple scenario.

## 5. UnifiedLoop budgets and failure isolation

- One campaign budget row (`budgets.task_id = campaign_id`): optional `max_wall_s`, `max_tokens`,
  `max_turns`. The wall-clock deadline is passed as `max_wall_s` to the red loop and enforced around
  sibling tasks; expired siblings are cancelled and marked `exhausted` without hanging.
- Red and blue sub-plans are scheduled with `asyncio.create_task` in the same round and overlap; a
  worker exception is caught and returned as `{ok: false, error}` for that sub-plan only — siblings
  continue and complete.
- Each sub-plan status is persisted (`done` / `failed` / `exhausted`), the campaign status is
  `completed` or `paused`, and the result includes compact per-subplan summaries, budget usage and
  current blue-team KPIs.

## 6. Durable state (schema v5)

- `campaigns(id, objective, mode, status, targets_json, asset_class, plan_json, result_json,
  budget_json, created, updated)` — plan, replan history, status and result survive restart.
- `coverage_matrix(technique, asset, tested, detected, rule_id, evidence_id, updated)` — latest
  purple-team harness outcome per technique × asset (evidence rows remain the append-only proof).
- Existing red tables (`graph_nodes/edges`, `assets`, `todolist`, `intents`, `traces`, `findings`,
  `evidence_links`, `approvals`, `budgets`) and blue tables (`events`, `detections`, `alerts`,
  `detection_rules`, `incidents`, `incident_timeline`, `response_actions`, `audit_log`,
  `autonomy_policies`, `system_flags`) are shared unchanged.

## 7. Entry points

- CLI: `campaign plan|run|list|show|replan`, `kpis`.
- WebUI: `GET /api/campaigns`, `GET /api/campaigns/<id>`, `POST /api/campaigns/plan|run|replan`,
  `GET /api/soc/kpis`; SOC view panel with objective/targets → Plan / Run, campaign list + Replan,
  KPI strip.
- Python: `UnifiedPlanner`, `UnifiedLoop`, `classify_objective`, `deterministic_subplans`,
  `validate_subplans`; existing `ChiefPlanner`, `AutonomousLoop`, `DefenderPlanner` and `DefenderLoop`
  remain unchanged public interfaces (the unified planner dispatches to them).

## 8. Tests

`tests/test_unified_planner.py`:
classification/route matrix; deterministic decomposition per mode; cross-informed priority escalation;
LLM merge/strip/scope-drop; invalid JSON/timeout/error/mock/disabled fallbacks; replan plan change and
no-op idempotence; continuity round-trip + target isolation; parallel sibling execution; failure
isolation; shared wall-clock cancellation; mid-run replan executing a purple rule-from-finding scenario;
end-to-end blue triage through `UnifiedLoop`.
`tests/test_metrics.py` covers MTTD/MTTR/TP-FP/red→blue feedback; `tests/test_blue_cli.py` and
`tests/test_webui.py` cover CLI/API surfaces.


## Review2 hardening: anchor-linked prior proofs + durable hierarchy contracts

- **Prior proofs via anchors** — `store.asset_context(target)` returns `proved_findings` (anchored
  `finding` nodes joined to the findings table with evidence ids), `tested_params` (persistent asset
  params) and `prior_attempts` (typed intent traces from earlier assessments whose target is the asset).
  `AutonomousLoop` includes this as `WakeSnapshot.prior_proofs`; `continuity.session_context` exposes it
  to the unified planner and its LLM brief. Exploit-attempt planning skips `(url, param, technique)`
  combinations already successfully attempted in a previous assessment.
- **Durable Tier-1 hierarchy intents** — before dispatch, `UnifiedLoop` persists one `intents` row per
  sub-plan (`task_id = campaign_id`) carrying `{tier: 1, domain, parent_campaign, subplan_id,
  runner/planner, target, constraints, budget, expected_evidence}`; on completion it writes the result
  contract `{intent_id, status, domain, ok, traces, evidence, graph_updates, next_suggestions}`.
  `UnifiedLoop.resume(campaign_id)` resets crashed `running` sub-plans to `pending`, requeues their
  intents and re-runs only pending work (CLI `campaign resume`, `POST /api/campaigns/resume`).
