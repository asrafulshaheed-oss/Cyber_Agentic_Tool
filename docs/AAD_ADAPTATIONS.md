# Adaptations from `agentic-attack-detections` (MIT)

Upstream: `agentic-attack-detections` — Copyright (c) 2026 ThreatDefence Pty Ltd and
contributors, licensed under the **MIT License**.

Cyber_Agentic_Tool incorporates adapted content and re-implemented behaviour from that
project. In keeping with the MIT license, this file records what was adapted, where it
lives, and the upstream copyright/license notice.

## What was adapted

| Area | Upstream source | Cyber_Agentic_Tool location |
|------|-----------------|-----------------------------|
| ATLAS technique catalogue (235 techniques, dataset 2026.11) | `tools/atlas-techniques.json` | `tools/atlas/atlas-techniques.json` (verbatim vendored, MIT header in file) |
| AI-agent behaviour detection axis (20 behaviour rules + simulators) | `behaviors/sigma/**` (web, process, file, proxy, dns, cloud) | `agentic_kali/detect/behaviors.py` |
| Decoy / honeytoken word pools and generation concept | `decoys/decoy.py` | `agentic_kali/decoys.py` (word pools adapted; file-generation, manifest, tripwire scanning and audit are original) |
| External Sigma corpus import concept | repository layout (per-framework folders, generated mirrors) | `agentic_kali/detect/sigma_corpus.py` (clean-room importer: own parser, SQLite provenance, idempotent upsert) |

All behaviour rules expose their upstream `source` path (e.g.
`behaviors/sigma/web/web_claude_code_webfetch_user_agent.yml`) and an explicit
`license` field so provenance is auditable per rule. Exported Sigma/YARA/Suricata rules
generated from behaviour rules carry the upstream attribution in their header comments.

## What is original to Cyber_Agentic_Tool

* The detection engine wiring (event-window correlation, asset resolution, alert
  creation, evidence binding, dedupe, rate limits).
* The decoy deployment, manifest, touch-scan, synthetic `decoy_touch` tripwire event
  and detection-engine integration.
* The Sigma corpus importer (YAML parsing through the project's own Sigma parser,
  provenance columns, enable/disable preservation, audit logging).
* All Sigma/YARA/Suricata export code.

## MIT License notice

```
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
