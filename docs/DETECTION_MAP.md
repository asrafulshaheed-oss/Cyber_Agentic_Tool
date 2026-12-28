# DETECTION_MAP — Red techniques -> blue detection rules

Mapping from red-team techniques/tools used by Cyber's planner to detection rules in
Cyber (starter pack + auto-generated + behaviour axis) and to the MIT `agentic-attack-detections`
corpus. Authoritative measured status is generated in `docs/DEFENSE_COVERAGE.md` and
`docs/ATLAS_COVERAGE.md`.

## 1. Planner techniques -> detection coverage

| Red technique / finding class | ATT&CK | Cyber detection rule (starter) | Purple verified | AAD corpus relevance |
|---|---|---|---|---|
| SQL injection / web exploitation (T1190) | T1190 | `sigma-web-sqli-001`, auto rule from finding | yes | general web/SQLi rules |
| Reflected XSS / web exploitation | T1190 | auto rule from finding pattern | yes (red-finding scenario) | general web rules |
| SSH password brute force | T1110 | `sigma-ssh-bruteforce-001` (+ correlation chain) | yes | general auth rules |
| Valid account login / session | T1078 | `sigma-ssh-accepted-001` | yes | general |
| Sudo / privilege escalation | T1548 | `sigma-sudo-use-001` | yes | general |
| Reverse shell / shell execution | T1059.004 | `sigma-reverse-shell-001` | yes | behaviours process_creation + general |
| Credential dumping | T1003 | `sigma-cred-dump-001` | yes | general |
| Persistence via cron | T1053.003 | `sigma-cron-001` | yes | general persistence |
| Persistence systemd/service | T1543, T1547 | starter rules | yes | general |
| Account creation/manipulation | T1136, T1098 | starter rules | yes | general |
| Defense evasion / indicator removal | T1070 | starter rule | yes | general |
| File permission modification | T1222 | starter rule | yes | general |
| Command & control / DNS / web protocol | T1071, T1071.004 | starter rules | yes | general network |
| Exfiltration (C2, alt protocol) | T1041, T1048 | starter rules | yes | general |
| Ingress tool transfer | T1105 | starter rule | yes | general |
| Ransomware / impact | T1486, T1490 | starter rules | yes | general |
| Web session cookie theft | T1539 | starter rule | yes | general |
| Unsecured credentials | T1552 | starter rule + decoy tripwire | yes | general + decoys |
| Discovery (port/service/account) | T1046, T1087 | starter rules | yes | general |
| Lateral movement (remote services) | T1021 | starter rule | yes | general |
| Impair defenses | T1562 | starter rule | yes | general |
| DGA C2 | T1568.002 | starter rule | yes | general network |
| AI-agent tooling behaviours (web fetch UA, config probe, registry write, model server/weights, attack-tool spawn, AI-Hulud, Bedrock/EC2/Azure abuse) | T1594, T1595.003, T1190, T1059, T1496, T1546, T1588.007, T1071.001, T1059.007, T1526, T1496.004, T1685.002, T1580, T1552, T1552.001 | `detect/behaviors.py` (20 rules) | 20/20 simulated, 18 direct alerts + 2 via correlation | directly adapted from AAD `behaviors/sigma/**` |

## 2. Catalogued ATT&CK gaps (no rule yet)

From `detect/mitre.py` catalogue (46 techniques): remaining gaps include T1018, T1027, T1036,
T1053 (parent), T1055, T1057, T1059 (parent), T1068, T1071.001 (behaviour rule exists but not a
starter Sigma rule), T1078.004, T1082, T1134, T1203, T1499, T1550, T1568, T1571, T1572, T1606.
The generated `docs/DEFENSE_COVERAGE.md` table is authoritative (27/46 with rules, 27/27
purple-verified; behaviour axis reported separately).

## 3. AAD corpus ingestion path

`detect/sigma_corpus.py::import_sigma_corpus(store, directory, source=...)` imports Sigma packs
from `agentic-attack-detections` (or any directory) into `detection_rules`:

- Parses each YAML with the native Sigma parser, records upstream relative path, repo, license
  (MIT), ATT&CK technique, ATLAS tags and a bucket (`behaviors` / `general` / framework).
- Idempotent upsert; imported rules are stored **disabled** until an operator reviews/enables them.
- Corpus stats via `corpus_stats(store)`; CLI `detect rules` / WebUI `/api/soc/sigma-corpus/import`.
- Only validated, reviewed rules should be enabled; coverage statistics never count disabled
  corpus rules as purple-covered until simulated.

## 4. Red -> Blue feedback

Verified red finding -> `rule_from_finding` auto Sigma rule -> `run_red_finding_scenario` replay ->
detection evidence -> `coverage_matrix` -> `UnifiedPlanner.replan` adds purple sub-plan if a
verified finding has no detection rule; alert on an asset with a verified finding raises blue
triage priority. See `docs/PURPLE_TEAM_ARCHITECTURE.md`.
