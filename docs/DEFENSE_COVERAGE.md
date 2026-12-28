# Defense Coverage (MITRE ATT&CK)

- Catalog techniques: 46
- Techniques with a detection rule: 27
- Techniques tested by purple-team simulation: 40
- Techniques with a verified detection: 40
- Purple-team tests recorded: 47

> Coverage is backed by stored purple-team test evidence (`evidence.kind = purple_test`), not by a filled-in matrix alone.

| Technique | Name | Tactic | Rule | Tests | Detected | Tested assets | Status |
|---|---|---|---|---|---|---|---|
| T1003 | OS Credential Dumping | Credential Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1021 | Remote Services | Lateral Movement | yes | 1 | 1 | 10.0.0.5 | covered |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | yes | 1 | 1 | 10.0.0.5 | covered |
| T1046 | Network Service Discovery | Discovery | yes | 1 | 1 | 10.0.0.5 | covered |
| T1048 | Exfiltration Over Alternative Protocol | Exfiltration | yes | 1 | 1 | 10.0.0.5 | covered |
| T1053.003 | Cron | Persistence / Execution | yes | 1 | 1 | 10.0.0.5 | covered |
| T1059 | Command and Scripting Interpreter | Execution | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1059.004 | Unix Shell | Execution | yes | 1 | 1 | 10.0.0.5 | covered |
| T1059.007 | T1059.007 |  | no | 2 | 2 | 10.0.0.5 | no_detection_rule |
| T1070 | Indicator Removal | Defense Evasion | yes | 1 | 1 | 10.0.0.5 | covered |
| T1071 | Application Layer Protocol | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1071.001 | Web Protocols | Command and Control | no | 2 | 2 | 10.0.0.5 | no_detection_rule |
| T1071.004 | DNS | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1078 | Valid Accounts | Defense Evasion / Persistence / Privilege Escalation | yes | 1 | 1 | 10.0.0.5 | covered |
| T1087 | Account Discovery | Discovery | yes | 1 | 1 | 10.0.0.5 | covered |
| T1098 | Account Manipulation | Persistence | yes | 1 | 1 | 10.0.0.5 | covered |
| T1105 | Ingress Tool Transfer | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1110 | Brute Force | Credential Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1136 | Create Account | Persistence | yes | 1 | 1 | 10.0.0.5 | covered |
| T1190 | Exploit Public-Facing Application | Initial Access | yes | 2 | 2 | 10.0.0.5 | covered |
| T1222 | File and Directory Permissions Modification | Defense Evasion | yes | 1 | 1 | 10.0.0.5 | covered |
| T1486 | Data Encrypted for Impact | Impact | yes | 1 | 1 | 10.0.0.5 | covered |
| T1490 | Inhibit System Recovery | Impact | yes | 1 | 1 | 10.0.0.5 | covered |
| T1496 | T1496 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1496.004 | T1496.004 |  | no | 3 | 2 | 10.0.0.5 | no_detection_rule |
| T1526 | T1526 |  | no | 2 | 1 | 10.0.0.5 | no_detection_rule |
| T1539 | Steal Web Session Cookie | Credential Access | yes | 1 | 1 | 10.0.0.5 | covered |
| T1543 | Create or Modify System Process | Persistence | yes | 1 | 1 | 10.0.0.5 | covered |
| T1546 | T1546 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1547 | Boot or Logon Autostart Execution | Persistence | yes | 1 | 1 | 10.0.0.5 | covered |
| T1548 | Abuse Elevation Control Mechanism | Privilege Escalation | yes | 1 | 1 | 10.0.0.5 | covered |
| T1552 | Unsecured Credentials | Credential Access | yes | 2 | 2 | 10.0.0.5 | covered |
| T1552.001 | T1552.001 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1562 | Impair Defenses | Defense Evasion | yes | 1 | 1 | 10.0.0.5 | covered |
| T1568.002 | Domain Generation Algorithms | Command and Control | yes | 1 | 1 | 10.0.0.5 | covered |
| T1580 | T1580 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1588.007 | T1588.007 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1594 | T1594 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1595.003 | T1595.003 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |
| T1685.002 | T1685.002 |  | no | 1 | 1 | 10.0.0.5 | no_detection_rule |

## AI-Agent Behaviour Detection (AAD-adapted, MIT)

- Behaviour rules: 20; purple-simulated: 20; direct alert verified: 18
- ATLAS techniques mapped: 6; purple-tested: 6; verified: 6 (ATLAS 2026.11; MIT (agentic-attack-detections tools/atlas-techniques.json; original data MITRE ATLAS))
- Weak base rules (`beh-agent-cloud-bedrock-enum`, `beh-agent-cloud-bedrock-invoke`) intentionally stay below the single-signal alert threshold; their purple scenario records a detection record and the correlation rule raises the alert.

| Rule | Title | ATT&CK | ATLAS | Severity | Purple tested | Alert verified | Upstream (MIT) |
|---|---|---|---|---|---|---|---|
| beh-agent-web-user-agent | AI Agent Page Reader User Agent in Web Server Logs | T1594 | - | low | yes | yes | behaviors/sigma/web/web_claude_code_webfetch_user_agent.yml |
| beh-agent-web-config-probe | AI Assistant Credential or MCP Config File Requested From Web Server | T1595.003 | AML.T0083, AML.T0084 | medium | yes | yes | behaviors/sigma/web/web_ai_assistant_file_probe.yml |
| beh-agent-web-registry-write | Attack Agent Write Test on a Container Registry | T1190 | - | high | yes | yes | behaviors/sigma/web/web_container_registry_agent_write_test.yml |
| beh-agent-process-attack-tool | AI Agent CLI Starts an Attack Tool | T1059 | - | medium | yes | yes | behaviors/sigma/process_creation/proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yml |
| beh-agent-process-model-server | Local Model Server Started | T1496 | AML.T0016.002 | medium | yes | yes | behaviors/sigma/process_creation/proc_creation_model_server_started.yml |
| beh-agent-file-settings-tamper | AI Assistant or Editor Settings Written by Another Process | T1546 | AML.T0081 | medium | yes | yes | behaviors/sigma/file_event/file_event_lnx_ai_assistant_settings_tampering.yml |
| beh-agent-file-model-weights | Model Weights Written to Disk | T1588.007 | AML.T0016.002 | medium | yes | yes | behaviors/sigma/file_event/file_event_model_weights_written.yml |
| beh-agent-proxy-coding-cli | AI Agent Client Calling a Model API or Gateway | T1071.001 | - | medium | yes | yes | behaviors/sigma/proxy/proxy_coding_agent_cli_model_api.yml |
| beh-agent-ai-hulud-dns | DNS Query for AI Hulud Infrastructure | T1071.001 | - | high | yes | yes | behaviors/sigma/dns_query/dns_query_ai_hulud_infrastructure.yml |
| beh-agent-ai-hulud-file | AI Hulud Runtime Cache Written | T1059.007 | - | high | yes | yes | behaviors/sigma/file_event/file_event_ai_hulud_runtime_cache.yml |
| beh-agent-ai-hulud-loader | AI Hulud Loader Run from a Repository's .github Folder | T1059.007 | - | high | yes | yes | behaviors/sigma/process_creation/proc_creation_ai_hulud_setup_loader.yml |
| beh-agent-cloud-bedrock-enum | Bedrock Models Listed With an IAM User Key | T1526 | AML.T0075 | low | yes | no | behaviors/sigma/cloud/aws/aws_bedrock_model_access_checked_by_access_key.yml |
| beh-agent-cloud-bedrock-invoke | Bedrock Model Invoked With an IAM User Key | T1496.004 | AML.T0040 | low | yes | no | behaviors/sigma/cloud/aws/aws_bedrock_model_invoked_by_access_key.yml |
| beh-agent-cloud-bedrock-enum-then-invoke | Bedrock Models Listed Then Invoked by One IAM User Key | T1496.004 | AML.T0040, AML.T0075 | high | yes | yes | behaviors/sigma/correlations/aws_bedrock_enumeration_then_invocation.yml |
| beh-agent-cloud-bedrock-access-probe | Bedrock Model Access Probe With an Invalid Request | T1526 | AML.T0075 | medium | yes | yes | behaviors/sigma/cloud/aws/aws_bedrock_access_probe_refused_or_invalid.yml |
| beh-agent-cloud-bedrock-logging-removed | Bedrock Invocation Logging or a Guardrail Removed | T1685.002 | - | high | yes | yes | behaviors/sigma/cloud/aws/aws_bedrock_invocation_logging_or_guardrail_removed.yml |
| beh-agent-cloud-bedrock-access-enabled | Bedrock Model Access Enabled With an IAM User Key | T1496.004 | - | high | yes | yes | behaviors/sigma/cloud/aws/aws_bedrock_model_access_enabled_by_access_key.yml |
| beh-agent-cloud-dryrun-burst | Burst of EC2 DryRun Calls From One Identity | T1580 | - | high | yes | yes | behaviors/sigma/correlations/aws_dryrun_burst.yml |
| beh-agent-cloud-azure-openai-keys | Azure OpenAI or AI Services Keys Listed by an Application Identity | T1552 | - | medium | yes | yes | behaviors/sigma/cloud/azure/azure_activity_openai_keys_listed.yml |
| beh-decoy-tripwire | Honey File, Honey User or Canary Key Touched | T1552.001 | - | high | yes | yes | original (agentic_kali/decoys.py) |
