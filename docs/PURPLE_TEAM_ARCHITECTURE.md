# Purple Team Architecture

Purple-team validation is the evidence gate between red findings and blue detections. Every
detection rule ships with a safe synthetic simulation that proves the real engine actually
fires an alert; coverage documentation is generated, never hand-edited.

## 1. Loop

```
red verified finding (asset + technique + evidence)
        |
        v
detect/engine.py::rule_from_finding -> candidate Sigma rule (not auto-enabled silently)
        |
        v
respond/purple.py::run_red_finding_scenario
   synthetic event matching the finding pattern -> real DetectionEngine.ingest
        |
        v
detected?  -> evidence(kind=purple_test) + coverage_matrix upsert + link to finding
        |
        v
UnifiedPlanner.replan: verified finding w/o rule -> purple sub-plan
        |
        v
unified_planner.UnifiedLoop runs purple sub-plan in next round, updates coverage
```

Blue detection also feeds red: open alert on an asset with a verified finding raises blue
triage priority and adds an `informed_by` link; `replan` can add blue triage sub-plans.

## 2. Components

| Component | Role |
|---|---|
| `agentic_kali/respond/purple.py` | `synthetic_events(technique, asset)`, `simulate_attack`, `run_red_finding_scenario`, `coverage_matrix`, `defense_coverage_markdown` |
| `agentic_kali/detect/behaviors.py` | 20 AI-agent behaviour rules + `simulate_behavior`, `behavior_purple_suite`, `behavior_purple_status`, `atlas_coverage` |
| `tools/detection_rules/*.yml` | 27 starter Sigma-style rules synced from `detect/engine.py::_STARTER_RULES` |
| `tools/atlas/atlas-techniques.json` | 235 MITRE ATLAS techniques (2026.11, MIT vendored from AAD) |
| `scripts/generate_defense_coverage.py` | Creates temp DB + lab scope, runs all ATT&CK rule simulations + behaviour simulations, writes `docs/DEFENSE_COVERAGE.md`; exits nonzero if a mapped technique is not verified |
| `scripts/generate_atlas_coverage.py` | Runs all behaviour simulations through the real engine and writes `docs/ATLAS_COVERAGE.md`; exits nonzero if mapped ATLAS techniques are untested |

## 3. Quality gates

- Scope invariant: out-of-scope simulations return `out of scope, no action taken` and are audited.
- A technique counts as covered only when the harness itself records a detection alert; stored
  evidence (`evidence.kind='purple_test'`) is the source of truth, not rule tags.
- Every behaviour rule has a parametrized purple test (`tests/test_behaviors.py`) and every
  Sigma starter rule has a scenario (`tests/test_purple.py`).
- CI regenerates `DEFENSE_COVERAGE.md` and fails on `tested_not_detected`.
- Weak base rules (Bedrock enum/invoke) intentionally stay below single-signal alert threshold;
  their correlation rule raises the verified alert.

## 4. Current measured coverage

- ATT&CK catalog: 46 techniques; 27 with Sigma rules; 27/27 purple-verified; gaps documented
  in `docs/DEFENSE_COVERAGE.md`.
- Behaviour axis: 20 rules, 20/20 purple-simulated, 18 direct alert-verified (2 weak base rules
  verified through the correlation rule).
- ATLAS: 6 mapped techniques, 6/6 purple-verified (see `docs/ATLAS_COVERAGE.md`).
- Negative testing: Sigma rule unit tests cover non-matching events (`tests/test_detect.py`);
  behaviour rules only alert above configured confidence.

## 5. Robustness / evasion testing

The detection engine is tested for event-ordering tolerance (pipeline `_order_stats`), missing
fields (event schema normalization defaults), malformed records (dead-letter isolation), time
windows for correlation chains, and threshold/fusion behaviour (a weak single signal cannot
alert). Adversarial tests cover scope bypass, forged/urgent approvals, cross-asset replay and
tamper resistance (`tests/test_adversarial.py`, `tests/test_purple.py`).

## 6. Honest limits

- Simulations are synthetic telemetry, labelled `purple-team-simulation`/`behavior-simulation`;
  they do not prove real production detection effectiveness or false-positive rate.
- Auto-generated rules from free-text finding titles use heuristic technique mapping; web
  exploitation patterns are covered more reliably than non-web findings.
- No sanitized real-world PCAP/log corpus is bundled (licensing); operators should replay their
  own logs through `ingest_stream`/`evaluate` for production validation.
