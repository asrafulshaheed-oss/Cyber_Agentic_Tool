# Adaptations from `Argus-Agentic-SOC-Platform` (Apache-2.0)

Upstream: `Argus-Agentic-SOC-Platform` — Copyright 2026 SECLINK, licensed under the
**Apache License, Version 2.0**.

Cyber_Agentic_Tool re-implemented several SOC-platform patterns from Argus as
clean-room Python modules. No Argus source file was copied verbatim; the concepts and
data shapes were adapted to this project's SQLite store, audit ledger and CLI/WebUI.

## What was adapted

| Area | Argus concept / module | Cyber_Agentic_Tool location |
|------|------------------------|-----------------------------|
| CMDB asset inventory (asset class, criticality 1–5, owner/team, environment, tags; alert priority boost for valuable assets) | asset inventory model | `agentic_kali/cmdb.py` (`CmdbMixin`, `criticality_priority_boost`), wired into `store.Store` and `detect/engine.py` alert prioritisation |
| External tool / integration allowlist policy (exact system match, capability grants, direction, state-changing approval, configuration drift detection) | `ai_assistant/external_tool_policy.py` | `agentic_kali/integration_policy.py` (`register_system`, `authorize`, `check_drift`, `revoke_system`) |
| Persistent case model (owner, SLA, comments, merge) | case management | `agentic_kali/blue_state.py` (persistent cases) |
| Scheduled SOC workflows (detection sweep, decoy check, SLA escalation, intel purge, coverage refresh) | scheduled task runner concept | `agentic_kali/workflow_scheduler.py` (cron/interval parser, durable run ledger, retries, audit) |

## What is original to Cyber_Agentic_Tool

* All storage schema, SQL, audit-chain integration and concurrency handling.
* The combined `authorize()` decision combining the external-system allowlist with the
  project's own privilege gate (`privilege_gate.classify_command`), default-deny.
* The workflow scheduler's cron parser, interval calculation, retry/backoff and
  per-run result ledger.
* The CLI (`asset`, `workflow`, `integration`) and WebUI surfaces.

## Apache License 2.0 notice

Adapted content remains under the Apache License, Version 2.0 — the same license as
this repository (`LICENSE`). Upstream attribution:

```
Copyright 2026 SECLINK

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
