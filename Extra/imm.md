ROLE: You are extending Cyber_Agentic_Tool (this directory) into a unified red+blue+
purple platform, with three reference repos available in sibling directories:
  ../ARTEX                      (AGPL-3.0)
  ../Argus-Agentic-SOC-Platform (Apache-2.0)
  ../agentic-attack-detections  (MIT)

LICENSING RULES — different per source, follow exactly:
- ../ARTEX (AGPL-3.0): architecture-reference ONLY, as in all prior work. Read for
  design understanding; never copy or closely paraphrase code. Clean-room reimplement.
- ../Argus-Agentic-SOC-Platform (Apache-2.0) and ../agentic-attack-detections (MIT):
  BOTH are compatible with this project's Apache-2.0 license. You MAY directly adapt
  or port real code, rule content, and data structures from these two. When you do,
  update NOTICE to credit the source (project name, copyright holder, license, and
  which files/ideas were adapted) — this is required by Apache-2.0's NOTICE-propagation
  terms and is good practice for MIT too. Never claim adapted content as fully original
  in commit messages or docs; say "adapted from X" plainly.

DO NOT REGRESS: run the full existing test suite before and after this work; it must
not have fewer passing tests than before. Every existing red-team capability (sandbox,
tool_resolver, privilege_gate, egress_guard, traffic/evidence, chief_planner) and every
existing blue/purple capability (detect/, respond/, unified_planner, purple-verified
coverage discipline) stays intact and testable — this is additive, not a rewrite.

## 0. FIX-FIRST CARRYOVER (confirm or fix before new feature work)
The `unshare` sandbox tier reports `isolation: medium, degraded: False` but does not
enforce filesystem write-confinement to the task workspace (confirmed: a write outside
the workspace succeeds, though it doesn't escape to the real host — it's scoped to the
tier's own mount namespace). Either make this tier enforce write-confinement correctly,
or make `isolation_details`/`degraded` honestly reflect that this specific guarantee is
absent at this tier, so callers (including the new respond/ actions below) never assume
stronger containment than what's actually active. Add a regression test for whichever
fix you choose.

## 1. Pull from agentic-attack-detections (MIT — direct adaptation allowed)
- Import/adapt the `behaviors/` category: detection logic for "this traffic looks like
  an AI agent" independent of which named framework it is (timing rhythm, scripted API
  burst patterns, user-agent clustering) — this is a genuinely different detection axis
  from your current per-technique Sigma rules, and your highest-value gap. Wire it into
  detect/engine.py as its own rule class, purple-team-verified like everything else.
- Build a rule EXPORT pipeline (new: agentic_kali/detect/export.py) that compiles your
  own detect/ rules to Sigma, YARA and Suricata formats — study their `generated/`
  folder's compilation approach for the pattern. This lets Cyber_Agentic_Tool's own
  detections plug into a SIEM/IDS the user already runs, not just its own engine.
- Adapt their decoy/honeytoken concept (`decoys/`) for a host/on-prem equivalent since
  you're not cloud-only: honey files, a honey local user account, canary API keys/
  config values seeded into likely-to-be-grepped locations — alert when anything
  touches them. Each install should roll its own randomized set, per their design.
- Skip porting their specific framework-fingerprint folders (artex/, cairn/, etc.) wholesale
  — those are about detecting OTHER tools, not relevant to what Cyber_Agentic_Tool defends.
  The `behaviors/`, `general/`, and decoy DESIGN are the valuable parts to take.

## 2. Pull from Argus-Agentic-SOC-Platform (Apache-2.0 — direct adaptation allowed)
- Add a lightweight CMDB-style asset-context extension to store.py: business-criticality
  and ownership tags on assets, which feed into respond/risk.py's prioritization (an
  alert on a tagged-critical asset should outrank the same alert on a low-value one).
- Add a minimal persistent case/incident model that survives across sessions for a given
  environment (today's incidents live per-run; make them queryable and updatable across
  multiple invocations against the same protected environment) — study their `tickets`
  app's data model, adapt the schema, don't port their Django-specific code verbatim if
  your stack differs structurally.
- Add a scheduler (new: agentic_kali/scheduler.py) so the detect→respond loop can run
  continuously or on a cron, not only per manual invocation — study their
  workflows/orchestrator app for the pattern.
- Add an external-integration policy layer (new: agentic_kali/integration_policy.py),
  modeled on their `external_tool_policy.py`/`internal_tool_permissions.py`: an explicit
  allowlist of which external systems (a real SIEM, ticketing system, EDR) the agent may
  reach and what it may do with each — this is a DIFFERENT axis from privilege_gate.py
  (which governs "is this local command dangerous"); this one governs "is this external
  system/integration in scope at all." Both must pass before an action proceeds.

## 3. Purple-team discipline carries forward unconditionally
Every new detection rule, whether freshly written or adapted from agentic-attack-
detections, ships WITH a purple-team simulation proving it fires, exactly as the
existing rules do. docs/DEFENSE_COVERAGE.md stays script-generated only — never
hand-edited, including for rules adapted from the new source.

## 4. Testing
- Regression: full existing suite passes, count did not decrease.
- New unit tests per adapted module (behavior detection, decoys, CMDB criticality
  weighting, scheduler, integration policy).
- Purple-team tests for every new/adapted detection rule before it counts as covered.
- A test confirming red-team capability is unaffected: run an existing red-team test
  scenario end-to-end after all changes land, same result as before.

## 5. Documentation
- Update NOTICE with explicit attribution for anything adapted from Argus or
  agentic-attack-detections (project, files/ideas, license).
- Update docs/PARITY.md, docs/BLUE_TEAM.md, docs/DEFENSE_COVERAGE.md, and add
  docs/ARGUS_ADAPTATIONS.md / docs/AAD_ADAPTATIONS.md listing exactly what was pulled
  from each source and how it was changed.

Work 0 → 1 → 2 → 3 → 4 → 5 in order. Section 0 is a hard gate, same as before.
