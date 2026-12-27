ROLE: You are consolidating and deepening Cyber_Agentic_Tool's red-team and blue-team
capability into one unified planning system, on top of everything already built
(sandbox.py, privilege_gate.py, tool_resolver.py, chief_planner.py, defender_planner.py,
detect/, respond/, store.py's shared asset graph).

DO NOT TOUCH: no-Docker constraint, Kali-native tool-first ladder, Colab model gateway,
the existing SAFE/CAUTION/DESTRUCTIVE risk tiers (extend their use, don't redesign them),
the scope invariant (every action resolves to a confirmed in-scope asset, no emergency
bypass, ever).

## 0. FIX-FIRST GATE — do not proceed past this section until both are resolved
- `tests/test_adversarial.py::test_adversarial_sandbox_escape_fs_write_syscalls_and_network`:
  diagnose why a write outside the sandbox's allowed path succeeded. If the sandbox
  silently falls back to a weaker isolation tier when bwrap/unshare mount setup fails
  (e.g. restricted environment, missing privilege), it must either (a) make the fallback
  tier itself correctly deny the write, or (b) if it truly cannot enforce containment at
  the degraded tier, refuse to run the tool at all and report `degraded`/unsafe rather
  than running with a false sense of protection. Silent weaker-than-claimed containment
  is the one failure mode worse than refusing to run.
- `docs/DEFENSE_COVERAGE.md`'s `T1053.003 tested_not_detected` entry: fix the cron-
  persistence Sigma rule (`tools/detection_rules/cron_persistence.yml`) so the existing
  purple-team simulation for it actually detects, and confirm via the same purple-team
  harness, not by hand-editing the coverage doc.
Write a regression test for each fix. Report both fixes explicitly before moving on.

## 1. Unify the planners (new: agentic_kali/planner.py, or extend chief_planner.py)
- Today chief_planner.py (offensive) and defender_planner.py (defensive) are separate
  entry points. Build one top-level Planner that owns both as sub-planners and decides,
  per objective, whether it needs offensive sub-tasks, defensive sub-tasks, or both:
    * "assess and harden this asset" → recon + vuln-find (red) AND detection-coverage
      check + rule deployment (blue) as one coordinated plan, sharing the same budget.
    * "triage this alert" → defensive triage, but checks the asset's existing red-team
      findings (already linked in store.py) to inform severity/priority.
    * "pentest this target" → red-only, unchanged from today.
    * "monitor this environment" → blue-only, unchanged from today.
  The top-level planner's job is classification + decomposition + cross-informing the
  two sides via the shared graph — it should NOT re-implement what chief_planner.py or
  defender_planner.py already do well; it dispatches to them.
- Both sub-planners already have an LLM-call + deterministic-fallback pattern
  (chief_planner.py's `_provider_ready`/`_fallback`). Reuse that exact pattern for the
  top-level planner too — same failure mode, same tested behavior, don't invent a third
  pattern.

## 2. Closed-loop depth: plan → act → observe → replan
- Extend planner_loop.py's parallel-hypothesis-worker model so it applies across BOTH
  red and blue sub-tasks concurrently under one shared budget ceiling (tokens/turns/
  wall-clock/host-concurrency) — a red worker and a blue worker on the same asset run
  as siblings, same failure-isolation rule (one exhausting its budget doesn't stop
  the other).
- After each worker round, the top-level planner re-reads the shared graph (new red
  findings, new blue alerts) and re-prioritizes remaining work — this is the actual
  "closed loop" ARTEX has that a flat task list doesn't: new information changes the
  plan, not just the findings.

## 3. Purple-team-gated coverage growth (quality over quantity)
- Grow technique coverage deliberately: for every new detection rule added, it ships
  WITH a purple-team simulation that proves it fires, before it's counted as `covered`
  in DEFENSE_COVERAGE.md. A rule with no passing simulation stays `no_detection_rule`
  or `tested_not_detected` in the doc — never hand-edit the doc to claim coverage the
  harness didn't verify.
- Target the next ~10 highest-value ATT&CK techniques not yet covered (prioritize
  Initial Access, Lateral Movement, Exfiltration — currently thin categories per the
  existing coverage table) rather than padding easy ones.

## 4. Continuity and real KPIs (extend memory.py, metrics.py)
- Cross-session memory: the asset graph, open findings, and alert history for a given
  target/environment persist and inform the next session's planning (don't re-discover
  from zero each run against a target seen before).
- metrics.py should track and surface in the SOC UI: mean time to detect, mean time to
  respond (per risk tier), true/false positive counts per rule (from purple-team runs
  AND from real triage outcomes if the user marks an alert as a false positive), and
  red-to-blue feedback rate (how often a red finding on an asset correlates with a
  later alert on that same asset — this is your actual differentiator metric versus
  ARTEX, which has no blue side to compare against).

## 5. Testing (alongside each section, not after)
- Unit + integration tests for the unified planner's classification/dispatch logic
  (does it correctly route red-only, blue-only, and combined objectives).
- A test asserting the closed-loop replan actually changes plan output when new
  graph information appears mid-run (not just that workers run in parallel).
- Purple-team simulation tests for every new detection rule from Section 3 — no rule
  merges without one.

##
