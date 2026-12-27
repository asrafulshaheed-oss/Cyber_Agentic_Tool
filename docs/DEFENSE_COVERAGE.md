# Defense Coverage (MITRE ATT&CK)

- Catalog techniques: 46
- Techniques with a detection rule: 14
- Techniques tested by purple-team simulation: 14
- Techniques with a verified detection: 13
- Purple-team tests recorded: 14

> Coverage is backed by stored purple-team test evidence (`evidence.kind = purple_test`), not by a filled-in matrix alone.

| Technique | Name | Tactic | Rule | Tests | Detected | Tested assets | Status |
|---|---|---|---|---|---|---|---|
| T1003 | OS Credential Dumping | Credential Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1046 | Network Service Discovery | Discovery | yes | 1 | 1 | 10.0.0.5 | covered |
| T1053.003 | Cron | Persistence / Execution | yes | 1 | 0 | 10.0.0.5 | tested_not_detected |
| T1059.004 | Unix Shell | Execution | yes | 1 | 1 | 10.0.0.5 | covered |
| T1070 | Indicator Removal | Defense Evasion | yes | 1 | 1 | 10.0.0.5 | covered |
| T1071 | Application Layer Protocol | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1071.004 | DNS | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1078 | Valid Accounts | Defense Evasion / Persistence / Privilege Escalation | yes | 1 | 1 | 10.0.0.5 | covered |
| T1110 | Brute Force | Credential Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1136 | Create Account | Persistence | yes | 1 | 1 | 10.0.0.5 | covered |
| T1190 | Exploit Public-Facing Application | Initial Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1486 | Data Encrypted for Impact | Impact | yes | 1 | 1 | 10.0.0.5 | covered |
| T1548 | Abuse Elevation Control Mechanism | Privilege Escalation | yes | 1 | 1 | 10.0.0.5 | covered |
| T1562 | Impair Defenses | Defense Evasion | yes | 1 | 1 | 10.0.0.5 | covered |
| T1568.002 | Domain Generation Algorithms | Command and Control | no | 0 | 0 | - | no_detection_rule |
