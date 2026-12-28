# Detection Engineering

How rules are authored, stored, evaluated, validated, exported and traced in Cyber_Agentic_Tool.
Everything runs locally with the stdlib (no mandatory pySigma/SIEM service).

## 1. Rule sources and lifecycle

| Source | Where | Enabled by default | Notes |
|---|---|---|---|
| `starter` | `detect/engine.py::_STARTER_RULES` synced to `tools/detection_rules/*.yml` | yes | 27 Sigma-style rules; shipped rules refreshed when fixed, operator rules never overwritten |
| `file` | extra `*.yml` in `tools/detection_rules/` | yes | loaded after starter pack |
| `operator` | CLI `detect rules add` / WebUI `POST /api/soc/rules` | yes | validated through Sigma parser before storage |
| `auto` | `DetectionEngine.rule_from_finding` (red->blue bridge) | stored in `detection_rules` | generated from verified red findings; purple-validated |
| corpus import | `detect/sigma_corpus.py::import_sigma_corpus` | **no** | third-party Sigma pack import (provenance, upstream path/license, ATLAS tags); must be reviewed + enabled explicitly |

`detection_rules` table stores id, source, language, rule text, enabled flag, version, MITRE
technique, severity, title, description, ATLAS tags, auto-generated flag, upstream provenance and
timestamps. `detect rules test` / `DetectionEngine.test_rule` evaluates a candidate rule against
events before activation. Version/history is preserved through the table's updated fields and
audit ledger; `set_rule_enabled` toggles without deleting.

## 2. Native Sigma subset engine (`detect/sigma.py`)

Supported: YAML mapping/list rules, `logsource`, `detection` selections, field modifiers
(`contains`, `startswith`, `endswith`, `re`, `all`, `base64`, `base64offset`, `cidr`, `exists`,
`gt/gte/lt/lte`, `windash`), boolean conditions (`and`/`or`/`not`, parentheses, `1 of`, `all of`,
`1 of them`, `all of them`), aggregation `| count(...) by field >= N`, `timeframe`, `level`,
`tags` -> ATT&CK technique mapping, `id/title/description/author/status`.

Not supported: full Sigma correlation rules (`near`/`sequence`/`temporal`), arbitrary Sigma
backends, pySigma plugin functions. The parser rejects malformed YAML/rules safely; imported
malicious/unsupported rules are never executed and remain disabled.

## 3. Engine pipeline (`detect/engine.py`)

1. **Scope invariant** (`detect/scope.py`): event asset must resolve in confirmed scope / asset
   graph; out-of-scope events are logged and never detected (`out_of_scope`, alert `in_scope=0`).
2. **Signature signals**: compiled rules evaluated over event + bounded window; aggregation rules
   over `timeframe`.
3. **Behavioural baselines**: per-host/user first-seen process/destination sets, login-hour
   windows, DGA entropy/length heuristic, new sudo users — deviations produce a confidence, not a
   binary.
4. **Correlation chains**: failed-auth burst -> success -> sudo -> outbound; port scans; DNS
   tunnelling; C2 beacon regularity; exfil volume; multi-source logins; plus SIEM-specific chains.
5. **AI-agent behaviour axis** (`detect/behaviors.py`): 20 rules (web UA/config probes, registry
   writes, agent spawning attack tools, local model servers, model-weight/settings writes,
   model-API proxy traffic, AI-Hulud DNS/file/loader, Bedrock/EC2/Azure OpenAI abuse, decoy
   tripwire). Each rule has ATT&CK + ATLAS metadata and a synthetic simulator.
6. **Threat-intel enrichment** (`detect/threat_intel.py`): O(1) IOC matching on src/dst IP,
   domain (parent suffix), URL, hash; allowlist suppression; failures are contained (never break
   detection).
7. **Confidence fusion**: noisy-OR combination of signature/behaviour/correlation/threat-intel
   signals; configurable `alert_threshold` and `single_signal_threshold` — a single weak signal
   never raises an alert.
8. **Alert creation**: deterministic alert IDs, dedupe/suppression, asset graph linkage, CMDB
   criticality boost, verified-red-finding boost, optional auto-open incident for high confidence.

## 4. Authoring & testing workflow

1. Add rule YAML (`tools/detection_rules/` or `detect rules add <file>`).
2. Add matching synthetic event branch in `respond/purple.py::synthetic_events` (or behaviour
   simulator) and a parametrized test in `tests/test_purple.py` / `tests/test_behaviors.py`.
3. Add positive AND negative event tests (`tests/test_detect.py`): rule must match positive and
   must not match benign/noisy variants.
4. Run `python3 scripts/generate_defense_coverage.py` / `generate_atlas_coverage.py` — the doc
   is regenerated from stored purple evidence; `tested_not_detected` fails CI.
5. Export for external SIEM/IDS with `python3 cyber-agent.py export rules --format sigma|yara|suricata`
   (`detect/export.py` writes provenance headers + manifest; Sigma export includes behaviour rules).

## 5. Rule export (`detect/export.py`)

- `export_sigma` — stored Sigma rules + behaviour rules converted to Sigma YAML (indicator pairs,
  selection maps, `condition: selection`, provenance comments, `attack.*`/`atlas.*` tags).
- `export_yara` — indicator strings + metadata (rule id, technique, severity, source) with safe
  escaping, atomic writes.
- `export_suricata` — alert rules over HTTP/DNS/TLS buffers with stable SIDs derived from rule ID.
- `export_rules(fmt, out_dir)` writes files atomically plus `manifest.json`; CLI `export rules`,
  WebUI `POST /api/soc/export`.

## 6. Source attribution

- Behaviour rules + ATLAS catalogue adapted from MIT `agentic-attack-detections`
  (`docs/AAD_ADAPTATIONS.md`, `NOTICE`); each rule records its upstream path.
- Starter Sigma rules and correlation logic are original to Cyber_Agentic_Tool.
