<div align="center">

# 🛡️ Cyber Agent — Agentic Security Platform for Linux

**Full-spectrum Red + Blue + Purple autonomous cybersecurity platform** — a local-first, stdlib-first
Python agent with a browser GUI, SQLite state, native Linux sandboxing and governed autonomy.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-Linux-informational.svg)](#-cross-distro-support)
[![Tests](https://img.shields.io/badge/offline%20tests-540%20passing-brightgreen.svg)](#-testing--benchmarks)
[![No Docker](https://img.shields.io/badge/docker-not%20required-success.svg)](#-native-sandbox-no-docker)
[![Red Blue Purple](https://img.shields.io/badge/red%20%2B%20blue%20%2B%20purple-unified-purple.svg)](#-what-it-does)

*The LLM reasons. The system provides tools, knowledge, execution, verification, memory and safety.*
*The model is never the authority on permission — a deterministic scope + privilege guard decides what may run.*

![Chat](docs/screenshots/chat.png)

</div>

---

## 📖 Table of Contents

| Area | What you will find | Jump |
|---|---|---|
| 🚀 **Get started** | Zero-experience quick start, GUI options, first prompt, safety gate | [Quick start](#-quick-start) · [Chat basics](#-chat-naturally) |
| 🧭 **Overview** | Red / Blue / Purple capabilities at a glance, core guarantees | [What it does](#-what-it-does) · [Highlights](#-highlights) |
| 🧠 **Autonomy** | Closed-loop planner, durable state, sandbox, egress, evidence, retest | [Planner & governance](#-autonomous-closed-loop-planner--governance) |
| 🧰 **Tools** | Kali tool discovery, 5-rung resolution ladder, portable tools, sudo safety gate | [Tool ladder](#-tool-resolution-ladder--sudo-safety-gate) · [Portable tools](#-portable-tool-manager) |
| 🤖 **LLM & Chat** | Profiles, providers, failover, OpenCode websearch/webfetch, slash commands, swarm | [LLM profiles](#-llm-profiles--providers) · [Chat & swarm](#-chat-slash-commands--swarm) |
| 🔵 **Blue team / SOC** | Telemetry pipeline, Sigma engine, SIEM/connectors, incidents, CMDB, workflows, shadow response | [Blue team & SOC](#-blue-team--soc-operations) |
| 🟣 **Purple team** | Attack simulation, coverage matrices, generated coverage docs, red→blue loop | [Purple team](#-purple-team--detection-coverage) |
| 💻 **Reference** | CLI commands, WebUI API, architecture file map, environment knobs | [CLI reference](#-cli-reference) · [Architecture](#-architecture) · [API](#-webui-api) |
| ✅ **Quality** | Tests, benchmarks, CI, coverage docs, verified metrics | [Testing & benchmarks](#-testing--benchmarks) |
| 📚 **Docs & safety** | Complete docs index, attribution/licensing, honest limitations | [Documentation index](#-documentation-index) · [Safety & limitations](#-safety--limitations) |

---

## ✨ Highlights

- **Closed-loop autonomous planner** — durable todolist, typed intents, exploration + asset graphs, budgets, human approvals, crash resume (`planner_loop.py`).
- **Native sandbox, no Docker** — `bwrap → firejail → unshare → rlimit`, read-only root, hidden home/root, per-run scratch, cap-drop, no network by default, seccomp/Landlock hardening, **no off switch**.
- **Evidence-driven findings** — masked content-addressed traffic capture, evidence bound to findings, independent replay validator, replay/retest, fail-closed lifecycle (`verified` requires replayable proof).
- **Governed autonomy** — scope-derived egress allowlist, DNS pinning, noise governor, HITL approval queue, per-task budgets, deterministic guards that the model cannot override.
- **Red + Blue + Purple in one graph** — web/server/host/source assessments feed auto Sigma rules, purple simulations and coverage; blue alerts/detections share the same SQLite asset graph and raise red priority.
- **Blue-team / SOC stack** — pluggable telemetry pipeline (checkpoints, backpressure, retries, dead letters, health/lag), 30+ source parsers, Sigma detection engine + baselines + correlation + threat-intel + confidence fusion, 20 AI-agent behaviour rules (MITRE ATLAS), incidents/cases/SLA, CMDB, scheduled workflows, decoys/honeytokens.
- **Governed response** — deterministic SAFE/CAUTION/DESTRUCTIVE tiers, shadow-mode default with time-boxed promotion, approvals, rollback, verification, kill switch, append-only hash-chained audit ledger.
- **Auto-max reasoning effort** — every attached model (Google Colab tunnel, cloud API, local server or LLM profile) defaults to the strongest effort tier it advertises (`max > xhigh > high > medium > low > off`); change it live with **Ctrl+Shift+E** (GUI) or **Ctrl+Shift+Up/Down** (TUI) for the main agent **and every sub-agent**.
- **85% context auto-compaction for every agent** — the main chat, chief/unified/defender planners, web/recon sub-agents and nested sub-agents share one context budget; at 85% of the model's advertised window older turns are summarized/shrunk deterministically (and chat history is compacted with a disk checkpoint). Full usable context is used by default.
- **Model-switch handoff (all agents)** — changing the active model (pin, connect, profile activate/save/delete, provider edit/delete/restore) immediately compacts every session into a handoff summary + recent turns, persists it, and publishes a bounded handoff brief injected into every LLM call — chat, chief/unified/defender planners, web/recon sub-agents and nested sub-agents all switch to the new model and receive the same compacted context. Cached planners resolve the current router dynamically; sessions closed at switch time apply the handoff once on next load.
- **Rich chat composer** — 📎 attach or drag & drop files (text files are inlined for the model, binaries saved under `data/uploads/`); while the agent is working you can **1) queue** your next message, **2) send now by interrupting** the current turn, or **3) edit / delete** the message.
- **Local-first & portable** — stdlib Python 3.11+, SQLite WAL, no PostgreSQL / Docker / GPU / mandatory external service. Runs on Kali, Debian, Ubuntu, Arch, Fedora, openSUSE, Alpine, Mint, Parrot, …

---

## 🚀 Quick start

```bash
cd Cyber_Agentic_Tool          # repository name (or your local checkout folder)
python3 cyber-agent.py          # starts the GUI server in the background + opens your browser
```

The command **returns your terminal immediately** and prints:

```text
Open:  http://127.0.0.1:8787/
Stop:  python3 cyber-agent.py --stop
```

- The browser opens automatically; the server keeps running in the background (`data/webui.json` records PID/port, logs in `data/webui.log`).
- Stop it with `python3 cyber-agent.py --stop`; running `python3 cyber-agent.py` while it is already up just reopens the browser.
- Prefer a foreground server? `python3 cyber-agent.py gui --foreground` (Ctrl+C stops it).

Type a normal prompt in the chat box, for example:

```text
find vulnerabilities or bugs for https://public-firing-range.appspot.com/
```

> **Safety gate:** a new public target is never scanned silently. The agent replies *“Before I scan … confirm you have explicit authorization”*; click **✓ I'm authorized — scan it** (or type `yes`).
> Only test systems you own or are explicitly authorized to test.

### What happens next (visible live in chat + **Tasks**)

1. The target is crawled (links, forms, scripts/JS bundles, robots/sitemap) at a polite rate limit.
2. Passive checks run (headers, cookies, CORS, exposed files, directory listings, client-side secrets).
3. **DeepSeek** (or any connected model) plans the highest-value probes from the crawl summary.
4. Deterministic proof-of-concept probes run in parallel: reflected XSS, SQL injection (error/boolean/login bypass), open redirect, path traversal, unauthenticated API exposure, JSON API login bypass + exploit chain.
5. The model explains every confirmed finding in plain language; a full evidence-backed report is saved.

### Explore the GUI

<details>
<summary><b>GUI views & screenshots</b></summary>

| View | What you get |
|---|---|
| **Findings** | Severity cards, filters, expandable evidence + “Why it matters” + “How to fix it”, **Evidence replay** (`/findings/<id>/evidence`) with captured request/response and bound evidence rows |
| **Tasks** | Per-assessment agent timeline, scan metrics, LLM timings/tokens, full report, sub-agent swarm grid |
| **Autonomy** | Closed-loop planner state: exploration graph, todolist, typed intents, budgets, approval queue (Approve/Deny), finding lifecycle, retest, egress denials |
| **Traces & Traffic** | Searchable cross-worker execution traces and a masked HTTP exchange viewer |
| **Extensions** | Skills, MCP servers, worker plugins, shared memory notes |
| **SOC / Blue Team** | Overview, telemetry health, Sigma rules, alerts, incident board, response queue, purple coverage, campaigns, KPIs, Operations (pipeline/dead letters/export/decoys/CMDB/workflows/integrations/intel/shadow mode), audit ledger |
| **Sessions** | Resume any conversation (transcript, confirmed scope, permission, last assessment) |
| **LLM & Models** | LLM profiles (cloud + local servers, add/edit/test/fetch models, failover pool), quick-connect servers, effort, permission, OpenCode search providers |
| **Tools & Workspace** | OpenCode websearch/webfetch, installed Kali tools, portable tool manager, capability map & resolution ladder, workspace editor, gated shell |
| **Stats & Logs** | Persisted token usage, latency, cache hit ratio, audit log |

| Findings | Tasks (incl. sub-agent swarm) |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![Tasks](docs/screenshots/tasks.png) |

| LLM & Models | Tools & Workspace |
|---|---|
| ![Models](docs/screenshots/models.png) | ![Tools](docs/screenshots/tools.png) |

</details>

<details>
<summary><b>GUI launch options & one-shot CLI</b></summary>

```bash
python3 cyber-agent.py gui --port 8787 --no-open                    # choose port / don't auto-open browser
python3 cyber-agent.py gui --allow-domain your-lab.local --effort xhigh   # pre-authorize a lab host
python3 cyber-agent.py --stop                                      # stop the background server
python3 cyber-agent.py gui --foreground                            # blocking mode (Ctrl+C stops)
python3 cyber-agent.py tui                                         # alias for the same browser GUI
python3 cyber-agent.py run "find vulnerabilities or bugs for this website" \
    --allow-target https://your-lab.local/ --quiet                 # one-shot CLI (no browser)
```

</details>

---

## 🧭 What it does

| Discipline | Capabilities |
|---|---|
| 🔴 **Red team** | Authorized web/API/server/host/source-code assessments, autonomous closed-loop planner, parallel hypothesis workers, Kali tool integration + portable tools, scoped HTTP probing, exploit verification with replayable evidence, retest lifecycle, bug-bounty submission packs |
| 🔵 **Blue team / SOC** | Telemetry ingestion (Linux/Windows/identity/cloud/container/network/SIEM formats), Sigma detection engine, behavioral baselines, correlation chains, confidence fusion, threat-intel IOC store, AI-agent behaviour detection, decoys, CMDB, persistent cases, SLA + scheduled workflows, governed response, append-only audit chain |
| 🟣 **Purple team** | Safe synthetic attack simulation per MITRE ATT&CK technique + 20 AI-agent behaviour rules, red-finding → auto rule → simulation → verified detection, coverage matrices, generated coverage docs (`DEFENSE_COVERAGE.md`, `ATLAS_COVERAGE.md`), evasion/negative tests |
| 🧠 **Chief planner** | `UnifiedPlanner` classifies red / blue / combined / purple objectives, decomposes into typed sub-plans, runs concurrent siblings under one shared budget, replans from fresh shared graph state, resumes crashed campaigns, and keeps the LLM advisory only |

---

## 🧠 Autonomous closed-loop planner & governance

The default assessment engine is a persistent, event-driven planner (`agentic_kali/planner_loop.py`) instead of a one-shot DAG. The legacy fixed-DAG pipeline is still selectable with `--legacy-planner` (or `AGENTIC_KALI_PLANNER=legacy`).

<details>
<summary><b>Planner loop, durable state & evidence lifecycle</b></summary>

- Each wake-up reads **goal, exploration graph, persistent assets, todolist, recent traces, findings, budgets, approvals, relevant skills and memory**, then emits typed intents only: `recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`.
- **Trace-index dedupe** (`traces` + FTS5) prevents workers from repeating the same target/technique.
- **Finding lifecycle is fail-closed**: `suspected → confirmed → verified → reported → retested → fixed | still_present | regressed`. A transition requires a bound evidence row; `verified` requires replayable evidence (raw bytes or trace-bound capture).
- **Budgets** (tokens, turns, tool calls, requests, wall clock, rate, host concurrency) and an **exhaustion detector** (N wake-ups without new graph edges/evidence) prevent runaway loops.
- **Crash resume**: `planner resume <assessment>` requeues interrupted intents from durable SQLite state without repeating completed work.
- **SQLite schema v8** (migrations idempotent, WAL): red tables (`graph_nodes/edges`, `assets/asset_edges`, `graph_anchors`, `todolist`, `intents`, `traces` + FTS5, `blobs`, `exchanges`, `evidence_links`, `approvals`, `budgets`, `auth_sessions`, `memory`) + blue/SOC tables (`telemetry_sources`, `events`, `detections`, `alerts`, `detection_rules`, `incidents`, `timeline`, `response_actions`, append-only `audit_log`, `campaigns`, `coverage_matrix`, `decoys`, `cmdb_assets`, `case_comments`, `blue_workflows`, `integration_allowlist`, `threat_indicators`, `ingest_checkpoints`, `ingest_dead_letters`, `ingest_runs`, …).
- **Progress tracker** (`progress.py`): durable progress counts graph nodes/edges, evidence rows, verified/terminal findings, completed hypotheses, coverage growth and persistent assets. Traces, todolist churn and retries are excluded so a spinning worker cannot mask a stall; new evidence alone counts as progress.
- **Dual graph + anchors**: persistent asset graph linked to per-assessment exploration graph through `graph_anchors`; `store.asset_context(target)` joins them so prior parameters/proofs are reused across assessments and already-proven `(url, param, technique)` hypotheses are skipped.
- **LLM Chief Planner** (`chief_planner.py`, optional): snapshot wrapped as untrusted data; deterministic validation drops unknown kinds, out-of-scope targets, unknown findings, malformed payloads and approval/privilege-bypass keys. Mandatory lifecycle intents always remain; timeout/invalid JSON/mock-only falls back automatically (`AGENTIC_KALI_LLM_PLANNER=auto|on|off`, `_TIMEOUT`, `_MAX_INTENTS`, `_MAX_TOKENS=3000`).
- **Independent Evidence Validator** (`evidence_validator.py`): re-hashes raw blobs, requires trace-bound exchanges with matching digests, replays exact requests to confirm status/body/proof markers; failures keep the finding unverified and are recorded as `evidence_validation` traces.
- **Outcome metrics** (`metrics.py`): time to first discovery/verified, reproduction rate, duplicate rate, requests/tokens per verified finding, wall clock, RSS/CPU, recoveries.

</details>

### Native sandbox (no Docker)

<details>
<summary><b>Sandbox tiers, hardening layers, egress guard & traffic capture</b></summary>

- `sandbox.py` auto-selects `bwrap → firejail → unshare -r -m -n -p → rlimit` and cannot be disabled (`AGENTIC_KALI_SANDBOX_BACKEND=off` is ignored). Every tool invocation and shell runs through it: read-only system dirs, hidden `/home` + `/root`, tmpfs `/tmp`, per-run writable scratch, `--cap-drop ALL`, network namespace isolated by default, rlimits, process-group kill on timeout, bounded output + sha256.
- **Hardening layers**: seccomp-bpf filter (dangerous syscall deny-list + inet socket block when `network=False`) on `rlimit` pre-exec and via in-workspace helper for `bwrap`/`unshare`; Landlock filesystem confinement on `rlimit`; best-effort delegated cgroup v2 limits. Results report actual isolation level (`strong` / `medium` / `degraded`, plus degraded flag) and the bootstrap records an `isolation` trace. `sandbox.self_test()` verifies workspace writes, host-file isolation and outbound network blocking at startup (`cyber-agent.py sandbox --probe` prints the full report).
- **`unshare` tier write confinement** (fix-first gate): host `/` is mounted read-only, only the task workspace is writable; regression-tested. The weaker `rlimit` tier fails closed if Landlock/seccomp cannot be installed — it never runs unconfined and never claims namespace isolation.
- **Egress proxy for sandboxed tools**: recording proxy per assessment injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (+ CA bundle when HTTPS interception is active) into sandboxed HTTP-capable tools. Raw-socket utilities (nmap, masscan, hping3, zmap, …) are a separate approval-required class (`raw-socket:approval+scope`), never silently proxied.
- `egress_guard.py` derives a deny-by-default allowlist from confirmed scope, hard-denies metadata/link-local/multicast addresses, resolves + pins DNS (rebinding protection) and logs every denial (`egress_denials`). `NoiseGovernor` enforces per-host token bucket, concurrency slots, jitter, 429/503 backoff and request dedupe.
- `traffic.py` records every HTTP exchange through content-addressed masked blobs (Authorization/Cookie/Set-Cookie/API keys/tokens masked at write time), ships a stdlib asyncio recording proxy with the same allowlist/pacing, and with `mitm=True` + `openssl` creates a local CA and per-host leaf certificates for allowlisted HTTPS CONNECT exchanges (falls back to allowlist-checked tunnel logging without openssl).
- **Authenticated sessions** (`auth_sessions.py`): import Netscape `cookies.txt` or JSON cookie export, or launch headless Chromium through the proxy and capture cookies over CDP with a stdlib WebSocket client; re-injected during evidence replay even though recorded Cookie headers are masked.
- Replay (`replay_exchange`) and retest (`retest_finding`) re-issue the exact proof through the same scope/egress client, diff the response and update retest state.

</details>

### True parallel hypothesis workers

<details>
<summary><b>Parallel hypothesis workers & write-back semantics</b></summary>

- A discovered parameter/endpoint with no finding yet is decomposed into independent `exploit_attempt` workers (XSS, SQLi, open-redirect, path-traversal, API-exposure), each with its own typed intent/objective/branch running concurrently under `max_parallel`.
- Each worker completion writes trace, evidence and graph edges to SQLite **immediately** (first-completed write-back), so siblings still running consume new knowledge without waiting.
- A worker that fails, times out (`worker_timeout`), or exhausts budget ends only its own branch (`exhausted` + reason); siblings are never cancelled. Tool-call/request units are atomically reserved before dispatch; the task wall-clock deadline cancels remaining siblings. Rate/host-concurrency budget knobs apply to the shared `NoiseGovernor`.
- External tool needs go through the resolution ladder below; an unavailable tool falls back to the capability map’s alternative technique and the planner can requeue a typed `seek_alternative` substitution instead of stalling.

</details>

---

## 🧰 Tool resolution ladder & sudo safety gate

Every tool need is resolved deterministically (rung logged as audit + `tool_resolution` trace):

| Rung | Resolution | Behaviour |
|---|---|---|
| **T0** | PATH, no root | Already on PATH and runnable by current user → run directly through `sandbox.py` |
| **T1** | Pinned portable release | `tools/manifest.json` entry with real `sha256` pin (or local override) → HTTPS trusted-host download, re-hash on disk before safe extraction, run via sandbox. Unpinned entries are refused with missing pin fields reported |
| **T2** | Installed, needs root | Fully-rendered argv goes through deterministic `privilege_gate.py` classifier (`SAFE` / `CAUTION` / `DESTRUCTIVE`). Destructive refused; safe commands run as `sudo -- <argv>` with operator TTY inherited so **sudo itself** prompts. Agent never reads/captures/stores/logs/transmits the password (no `-S`, no stdin pipe). No TTY → rung skipped |
| **T3** | Package manager search | `apt-cache search` / `dnf search` / `pacman -Ss` / `zypper search` / `apk search -v` (read-only). Candidates shown; install only after explicit confirmation and same risk gate |
| **T4** | Unavailable | Reported to user/task log; planner consults `tools/capabilities.json` (17 jobs) and substitutes an alternative tool or internal technique |

Available from CLI (`tools resolve`, `tools package-search`, `tools capabilities`), GUI **Tools → Capability map & resolution ladder** (resolve form with explicit install/sudo approval checkboxes, package search, 17-job capability table), and JSON API (`/api/tools/resolve`, `/api/tools/package-search`, `/api/tools/capabilities`).

### <a id="-portable-tool-manager"></a>Portable tool manager

<details>
<summary><b>Portable tool manifest, pinning, GPG verification & honest limits</b></summary>

- `tools/manifest.json` defines 22 candidate tools (nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap, subfinder, amass, feroxbuster, nikto, whatweb, gobuster, dirsearch, masscan, tlsx, gau, waybackurls, assetfinder, gowitness, wpscan, pipx) with version, source, sha256, size, extract mode, bin path, verify command, license and trust tier.
- System/Kali tools are always preferred. Missing tools can be installed from a **pinned** manifest entry only after explicit approval: HTTPS trusted hosts only, redirect-host check, size cap, re-hash on disk **before** extraction, safe archive extraction (rejects traversal, absolute paths, symlinks, device nodes), verify/remove and per-task sandbox PATH mapping.
- **Optional GPG verification**: manifest entries may set `signature_url`, `gpg_key_url`, `gpg_key_fingerprint`; detached signature verified with `gpg` in an isolated temporary keyring (0700) before extraction, fingerprint pin enforced, result stored in `.installed.json` and re-checked by `verify`. Incomplete/failing signature config is rejected.
- **Honest note:** manifest entries ship **unpinned** (`sha256=""`) because checksums were not independently verified in this environment; unpinned entries are refused. Supply a verified pin via `data/tool_manifest_override.json` (or `AGENTIC_KALI_TOOL_MANIFEST_OVERRIDE`) to enable installation.

</details>

### <a id="-cross-distro-support"></a>Cross-distro support (Kali recommended in VMware)

<details>
<summary><b>Cross-distro notes & Kali-in-VMware guidance</b></summary>

- Runs on **any Linux distribution** (Kali, Debian, Ubuntu, Arch, Fedora, openSUSE, Alpine, Mint, Parrot, …); core + GUI are stdlib-only Python 3.11+, no Kali-only dependency (OS detection + distro package mapping for apt/pacman/dnf/zypper/apk). Not tested on Windows/macOS.
- **Kali Linux in VMware is the recommended environment**: NAT or bridged networking, snapshots before system-level installs or sudo tool runs. Kali ships most security tools (nmap, sqlmap, nuclei, ffuf, gobuster, hydra, tcpdump, …) so T0/T2 usually satisfies requests without download or package install.
- Never share host folders with untrusted tools without explicit approval; `sudo` prompts appear on the VM terminal (graphical terminal required for T2/T3). Take a VM snapshot before approving `CAUTION` package installs; `DESTRUCTIVE` is always refused.

</details>

---

## 🔵 Blue team & SOC operations

Cyber is a full-spectrum **red + blue + purple** platform: the same SQLite state and asset graph serve offensive assessments and defensive operations. Full architecture: **`docs/BLUE_TEAM_ARCHITECTURE.md`**, **`docs/BLUE_TEAM.md`**; coverage: **`docs/DEFENSE_COVERAGE.md`**, **`docs/ATLAS_COVERAGE.md`**.

<details>
<summary><b>Telemetry ingestion pipeline & connectors</b></summary>

- **Non-negotiable scope invariant** — every detection source and response action must resolve to an asset already present in the confirmed scope or persistent asset graph. Out-of-scope telemetry is logged as `out of scope, no action taken`; there is no emergency/urgency bypass.
- **Connectors** normalize to one OCSF-style canonical event schema with MITRE ATT&CK technique IDs:
  - Linux: auth.log/secure (sshd, sudo, su, useradd, cron, systemd), syslog, auditd (EXECVE/SYSCALL/USER_AUTH), journald JSON, osquery JSON
  - Network: Suricata EVE JSON (alert/flow/dns/http/tls/fileinfo/ssh), Zeek TSV (conn/dns/http/ssl/files/notice/ssh), CEF, LEEF
  - SIEM/cloud: Wazuh alerts (JSON + read-only HTTPS REST pull, TLS verification never disabled), Elastic ECS, AWS CloudTrail, Azure Activity, GCP Audit, M365 Unified Audit, Splunk HEC, Sentinel record shape
  - Windows/identity: Windows Security/WEF XML, Sysmon, PowerShell operational logs, Windows Defender/Defender XDR, Entra ID sign-in/audit
  - Containers/infra: Kubernetes audit, Docker events
  - Cyber capture: own recorded HTTP exchanges
- **Ingestion pipeline (`detect/pipeline.py`)**:
  - Incremental `tail_file` with persisted checkpoint (device:inode + prefix hash over `min(4096, offset)` bytes so growth is not misread as rotation; safe on rotation/truncation)
  - `ingest_stream` (bounded backpressure queue: `block` / `drop_oldest` / `reject`, configurable `queue_maxsize`, `batch_size`), `ingest_records`, `poll_source` (retry with exponential backoff + recovery audit)
  - Batch retry then per-event fallback; malformed records isolated in a **dead-letter queue** (redacted previews only, replay, purge)
  - Source health (`healthy/stale/error/retrying/unknown`), staleness disconnect detection, ingestion lag severity, durable run ledger (`ingest_runs`)
  - Deterministic event IDs → idempotent re-ingest; timestamp/order tolerance; duplicate prevention

</details>

<details>
<summary><b>Detection engine, Sigma rules & AI-agent behaviour axis</b></summary>

- **Sigma-style YAML parser/evaluator** (`detect/sigma.py`): field modifiers (`contains|startswith|endswith|re|exists|cidr|gt/gte/lt/lte|base64|base64offset|all|windash`), boolean conditions, `1 of`/`all of`, `count(...) by ... >= N` aggregation, timeframe, level, tags → ATT&CK mapping.
- **27 starter Sigma rules** in `tools/detection_rules/` cover brute force, valid accounts, sudo, reverse shell, credential access, web exploitation, scanning, DNS tunneling, C2 beacon, account creation, cron persistence, log tampering, ransomware extension, cloud control-plane abuse, lateral remote-service login, exfil over C2/alt protocol, ingress tool transfer, systemd/autostart persistence, account manipulation, unsecured credentials, recovery inhibition, permission modification, session-cookie theft and local account discovery.
- **Detection pipeline**: scope invariant → signature rules → per-host/user behavioural baselines (login hours, new process/destination, DGA DNS, new sudo users) → correlation chains (brute force → success → sudo → outbound, port scan, DNS tunneling, C2 beacon regularity, exfil volume, multi-source logins, file-write burst) → AI-agent behaviour axis → threat-intel enrichment → noisy-OR **confidence fusion** (a single weak signal never raises an alert) → deduped alerts with CMDB criticality + verified-red-finding boosts.
- **AI-agent behaviour axis** (`detect/behaviors.py`, MIT-adapted from `agentic-attack-detections`): 20 behaviour rules + purple simulators covering page-reader user-agents, MCP/credential config probes, container-registry agent writes, agent→attack-tool process ancestry, local model servers, model-weight/settings writes, model-API proxy traffic, AI-Hulud DNS/file/loader activity, Bedrock/EC2/Azure OpenAI abuse and decoy tripwire — mapped to ATT&CK + **MITRE ATLAS** (235-technique catalogue vendored at `tools/atlas/`, dataset 2026.11).
- **Detection-content export** (`detect/export.py`): exports starter + operator + behaviour rules as **Sigma YAML**, **YARA** or **Suricata** with provenance headers + manifest, atomic writes (`export rules --format ...`).
- **Sigma corpus import** (`detect/sigma_corpus.py`): idempotent import of third-party Sigma packs with provenance (upstream path/licence/repo), ATLAS tags; imported rules stored **disabled** until reviewed.
- **Rule lifecycle**: create/import/export/version metadata, validation via `test_rule`, enable/disable, positive/negative tests, audit/change history, rollback via stored rule text.

</details>

<details>
<summary><b>Threat intelligence, decoys, CMDB, cases, workflows & integration allowlist</b></summary>

- **Threat-intel IOC store** (`threat_intel_store.py` + `detect/threat_intel.py`) — JSON/STIX 2.1 feed import (normalized ip/domain/url/hash, confidence, TTL/expiry, revocation, tags, techniques), O(1) dictionary matching (src/dst IP, domain parent suffixes, URL, hashes), trusted-infrastructure allowlist, revision-keyed cache, never-raise enrichment; fixes the original `.items()`-on-list bug. CLI `intel import|list|delete|purge`; API `/api/soc/intel`.
- **Decoys / honeytokens** (`decoys.py`, MIT-adapted concept/word pools) — workspace-confined honey files, honey-user specification (never creates/modifies system accounts) and canary keys (0600, randomized/seeded); touch scan emits synthetic `decoy_touch` events through the real detection engine (`beh-decoy-tripwire`) and opens an alert. CLI `decoy deploy|list|check|remove|summary`.
- **CMDB** (`cmdb.py`, Apache-2.0 Argus pattern) — assets carry class, criticality 1–5, owner/team, environment and tags; criticality boosts alert priority and selects response policy. CLI `asset ...`.
- **Persistent cases** (`blue_state.py`) — incidents survive across sessions: owner assignment, comments, merge duplicate cases, SLA due tracking/metrics, tags, timeline, linked events/evidence.
- **Scheduled SOC workflows** (`workflow_scheduler.py`, Apache-2.0 Argus pattern) — cron or interval schedules with durable run ledger, retries, enable/disable/delete/stats; built-in tasks: `detect_sweep`, `decoy_check`, `sla_escalate`, `purge_threat_intel`, `coverage_refresh`. CLI `workflow ...`; run due workflows from cron/CI/WebUI.
- **External integration allowlist** (`integration_policy.py`, Apache-2.0 Argus pattern) — default-deny exact-match system allowlist (capabilities, direction egress/ingress/both, state-changing approval, endpoint/host drift detection), combined with `privilege_gate` for privileged calls; every decision audited. CLI `integration ...`.

</details>

<details>
<summary><b>Incidents, governed response, autonomy policy & audit</b></summary>

- **Incident lifecycle + blue specialist agents** (`respond/incident.py`): `new → triaging → investigating → contained → eradicated → recovered → closed | false_positive`; every transition requires append-only evidence/notes. Deterministic agents: triage, investigation (pivot events/host/network/identity, ATT&CK timeline, facts vs hypotheses), threat-intel enrichment (never auto-trusted), forensics snapshot, response planning, compliance mapping (NIST CSF 2.0, NIST SP 800-61, ISO 27001:2022, PCI-DSS 4.0, GDPR — guidance only, not certification).
- **Governed response** (`respond/risk.py`, `policy.py`, `actions.py`) — deterministic three-tier classifier; urgency/emergency/override can never downgrade a tier:

| Tier | Actions | Behaviour |
|---|---|---|
| **SAFE** | block IP/domain at egress (TTL), rate-limit at existing proxy/WAF/governor, snapshot forensic evidence, notify, raise priority, open incident, increase logging, enrich IOC | autonomous only under `autonomous_low_risk` policy when confidence ≥ threshold, within blast radius, kill switch off, not shadow preview-only; logged + timeline entry |
| **CAUTION** | isolate host (reversible nftables/iptables rule + rollback command), kill process by PID + full sha256 match, disable (not delete) account, quarantine file (move, reversible), rotate credential via existing hook, pause container | queued for explicit operator approval; never executes without approval; rollback path recorded before acting; outcome verified |
| **DESTRUCTIVE** | wipe/reimage, restore backup, take production offline, delete data, cluster-wide rotation, delete account, pattern-match kills, unknown actions, blast radius > 1 asset, system-directory quarantine, root/system account disable | always refused for automation; surfaced as human-only recommendation in incident report |

- **Shadow mode default** — state-changing responses default to preview-only `shadow` outcome with would-be result + rollback preview. Operator promotes an asset class out of shadow for a bounded TTL (`respond shadow --promote --ttl 3600`, `POST /api/soc/shadow`); it auto-expires back to shadow and hourly caps still apply.
- **Autonomy policy + kill switch** — per asset-class posture `observe_only` (default) → `approve_each` → `autonomous_low_risk`, confidence thresholds, blast-radius guard, simulation separation (simulated attacks never trigger real containment), single kill switch pauses all state-changing actions and reverts to observe-only. Every detection, decision, action and rollback is written to an **append-only, hash-chained `audit_log`** (SQLite triggers block UPDATE/DELETE; chain verification detects tampering).
- **Defender planner** (`defender_planner.py`) — defensive objectives run through the validated-intent pipeline: typed intents (`triage, investigate, snapshot, contain, eradicate, recover, close, false_positive, notify, patch_suggest, hunt, conclude`), durable intents, optional advisory LLM with deterministic validation + fallback.
- **Patch / remediation** (`respond/remediation.py`) — concrete diff/config/dependency suggestions for SQLi (parameterized query), XSS (output encoding), path traversal, open redirect, SSRF, missing security headers, vulnerable dependencies (CVE/CVSS tagging) and generic findings; validation steps, rollback, detection rule and retest plan. **Never auto-applied**; optional staging-only apply + test in explicitly supplied staging directory, production refused.
- **Unified Chief Security Planner** (`unified_planner.py`) — top-level planner over red (`chief_planner.py`) and blue (`defender_planner.py`) domain sub-planners: classifies objective into red/blue/combined/purple, decomposes typed sub-plans, cross-informs via shared asset graph, durable `campaigns`, closed-loop `replan` (verified finding without rule → purple sub-plan; new alert → blue triage; alert on verified-finding asset boosts priority), durable three-tier hierarchy intents + `campaign resume`, `UnifiedLoop` concurrent siblings under one shared budget with failure isolation.
- **Cross-session continuity** (`continuity.py`) — prior findings, alerts, incidents, assets, purple coverage and memory for a target loaded into each new campaign (strictly target-isolated, marked untrusted); compact redacted session note persisted; anchor-linked prior proofs avoid duplicate work.
- **Blue-team + purple KPIs** (`metrics.collect_blue_kpis`) — MTTD, MTTR per risk tier, per-rule true/false positives from purple tests + real triage outcomes, red→blue feedback rate; CLI `kpis`, SOC view. Only computed from real rows (no fabricated baselines).

</details>

---

## 🟣 Purple team & detection coverage

<details>
<summary><b>Purple loop, measured coverage, evasion robustness & limits</b></summary>

- Safe synthetic adversary emulation per MITRE technique (`respond/purple.py::simulate_attack`), all scope-gated (out-of-scope → `out of scope, no action taken` + audit).
- **Red-finding loop**: verified red finding → auto Sigma rule (`rule_from_finding`) → synthetic event through real engine → verify blue detection fired → `purple_test` evidence + `coverage_matrix` upsert + link to finding. `UnifiedPlanner.replan` adds a purple sub-plan when a verified finding has no rule.
- **Behaviour-axis simulations**: 20 AI-agent behaviour rules, 20/20 purple-simulated, 18 direct alert-verified (2 weak base rules verified through correlation rule).
- **Current measured coverage** (script-generated, never hand-edited):
  - ATT&CK: **27/46** catalogued techniques have a rule, **27/27 purple-verified** (`docs/DEFENSE_COVERAGE.md`)
  - ATLAS: **6** mapped techniques, **6/6 purple-verified** (`docs/ATLAS_COVERAGE.md`)
- Regenerate and verify:

```bash
python3 scripts/generate_defense_coverage.py   # rewrites docs/DEFENSE_COVERAGE.md; fails on tested_not_detected
python3 scripts/generate_atlas_coverage.py     # rewrites docs/ATLAS_COVERAGE.md
```

- **Evasion/robustness**: negative-event tests, missing-field defaults, malformed-record dead letters, bounded sliding time windows, out-of-order tolerance, weak single signal cannot alert, scope-bypass/forged-approval/cross-asset replay/tamper adversarial tests.
- **Honest limits**: simulations are synthetic telemetry (labelled `purple-team-simulation`/`behavior-simulation`), not proof of production sensor efficacy/false-positive rate; no sanitized real-world PCAP/log corpus is bundled.

</details>

---

## 🤖 LLM profiles & providers

<details>
<summary><b>LLM profiles (GUI → LLM & Models → + Add LLM profile) — full guide</b></summary>

ARTEX-style named provider configurations for cloud APIs and local servers — stored in `data/llm_profiles.json` (mode 0600, gitignored). API keys are **write-only**: the API only returns `key_set` + a short hint (`••••1234`), and a blank key on edit keeps the saved key only when format/endpoint/proxy route is unchanged.

### Add a cloud provider in 30 seconds

1. Open **LLM & Models → + Add LLM profile**.
2. Pick a **Model preset** (optional — fills model, format, context window) or type the model id.
3. Choose the **Format**: `openai` for Token Harbor / OpenRouter / Gemini / DeepSeek / Qwen / Groq / LM Studio, `openai-responses` for OpenAI reasoning models, `anthropic` for Claude, `ollama` for local Ollama.
4. Paste your **API key** (not needed for Ollama/localhost).
5. Click **⇣ Fetch models** and **⚡ Test connection** (`✓ Connected in … ms · model … · reply`).
6. **Save** (first profile auto-activates) or **Save & activate**; set **Pool priority** on backups; every profile has **★ Use this model**.

| Provider | Format | Base URL | Example model |
|---|---|---|---|
| Token Harbor | `openai` | `https://tokenharbor.ai/v1` | `deepseek-v4.1-flash:free` |
| OpenRouter | `openai` | `https://openrouter.ai/api/v1` | any OpenRouter model id |
| Google Gemini | `openai` | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-4-carbon` |
| DeepSeek | `openai` | `https://api.deepseek.com/v1` | `deepseek-flash` |
| Anthropic | `anthropic` | *(empty = `https://api.anthropic.com`)* | `claude-sonnet-5-5` |
| OpenAI Responses | `openai-responses` | *(empty = `https://api.openai.com/v1`)* | `gpt-6.3-astra` |
| Ollama (local) | `ollama` | *(empty = `http://127.0.0.1:11434/v1`)* | `llama3.2`, `qwen2.5-coder:14b` |
| LM Studio / llama.cpp | `openai` | `http://127.0.0.1:1234/v1` | model id shown in LM Studio |

| Field / action | What it does |
|---|---|
| **Format** | `openai` (OpenAI-compatible chat completions), `openai-responses` (Responses API), `anthropic` (Messages API), `ollama` (keyless local) |
| **Model preset** | One-click catalog (Claude, GPT, Gemini, DeepSeek, Kimi, Qwen, Grok, Mistral, GLM, MiniMax, Token Harbor free) fills model + format + context window and suggests base URL while empty |
| **⇣ Fetch models** | Calls format’s model-list endpoint and returns ids + context/output limits |
| **⚡ Test connection** | Real minimal completion using profile streaming/thinking/effort/max-token settings; shows latency, model and actual reply |
| **Base URL / proxy / API key** | Empty = format default; explicit paths preserved; proxy credentials masked |
| **Reasoning effort / thinking** | `off|low|medium|high|xhigh|max` (mid→medium alias); empty = **auto**: the router sends the strongest tier the model advertises (`max > xhigh > high > medium > low > off`) and clamps a global selection to the model's supported tiers; Anthropic `thinking`; mapped to `reasoning_effort`/`reasoning.effort`/`output_config.effort`; profile effort now propagates to the provider |
| **Max output tokens / field** | Per-reply cap; `max_tokens` or `max_completion_tokens` (OpenAI reasoning models) |
| **Streaming / timeout / context K** | SSE on/off, per-request timeout (`0` inherit, `-1` none), local context window in K (0 = auto) |
| **Priority / exclude / active** | Failover pool: active, then priority high→low. Hard failures cool down immediately; transient after 3 in a row; cooldowns 60s → 5min → 30min; **Recover now** / **Reset all breakers** |
| **Pricing (EUR / 1M tokens)** | Input/output/cache-read/cache-write for cost estimates |
| **Advanced** | Extra body JSON (Responses only), custom headers (auth/transport rejected), custom user agent |

### Edit / delete connected servers & environment providers

- **Edit** — change name, model, base URL, API key, reasoning effort. API key is write-only (`saved ••••1234`, blank keeps saved key); changing a cloud base URL requires re-entering the key.
- **Environment providers** (`token_harbor`, `openrouter`, `openai`, `local`, `lmstudio`, `colab` from `.env`): edits saved as local overrides in `data/env_providers.json` (0600, gitignored) on top of `.env`; **Delete** hides, **↺ Restore hidden environment providers** brings back.
- **Quick-connected servers** (Colab tunnel/Ollama/LM Studio/llama.cpp via form or `/connect`): edits update `data/model_servers.json` (0600); **Remove** deletes entry.
- Name collisions between profiles/connected servers/environment providers rejected; `mock` reserved.

### Provider API (used by the GUI; usable from scripts)

Mutating requests require `X-Requested-With: agentic-kali`; server binds `127.0.0.1` by default.

| Method & path | Purpose |
|---|---|
| `GET /api/llm/profiles` | List profiles (masked), active id, pool, catalog |
| `POST /api/llm/profiles` | Create/update profile (`id` updates; blank key keeps saved key on same route; `activate: true`) |
| `POST /api/llm/profiles/active` · `DELETE /api/llm/profiles/<id>` | Activate / delete profile |
| `POST /api/llm/test` | Test connection (`profile_id` or form fields) → `ok`, `latency_ms`, `model`, `reply`, `error` |
| `POST /api/llm/models` | Fetch model ids + context/output limits |
| `GET /api/llm/pool` · `POST /api/llm/pool/reset` | Failover order + breaker state; clear one/all breakers |
| `POST /api/providers/update` · `/delete` · `/restore` | Edit env/registry provider; delete/hide; restore hidden env providers |

</details>

<details>
<summary><b>Configure Token Harbor (recommended cloud provider) &amp; OpenCode web research</b></summary>

### Configure Token Harbor (recommended cloud provider)

1. Copy `.env.example` → `.env` and `chmod 600 .env`. `.env` is gitignored; keys are never printed or written to reports.
2. Fill in:

```dotenv
TOKEN_HARBOR_BASE_URL=https://tokenharbor.ai/v1
TOKEN_HARBOR_API_KEY=...                 # primary key
TOKEN_HARBOR_API_KEY_FALLBACK=...        # optional/second key, retried on 401/402/403/429
TOKEN_HARBOR_MODEL=deepseek-v4.1-flash:free
TOKEN_HARBOR_EFFORT=                     # empty = auto-max the model advertises; or low|medium|high|xhigh|max|off
TOKEN_HARBOR_API_KEY_2=...               # optional extra fallback
```

3. Check it:

```bash
python3 cyber-agent.py models     # reachable, model, 1M context, effort tiers, latency (never keys)
python3 cyber-agent.py doctor     # environment + providers + DB counts
```

If the free allowance runs out (HTTP 429) the next key in the chain is tried automatically. Prefer GUI **LLM profiles** for cloud API keys, presets, Anthropic/Responses formats and failover. Quick-connect/env options still work: Colab tunnel/Ollama/LM Studio/llama.cpp (`/connect`, `connect <url> [name] [--api-key K]`, `COLAB_MODEL_URL`/`LOCAL_MODEL_URL`), plus `OPENROUTER_API_KEY`/`OPENAI_API_KEY`. With no keys the offline **mock provider** keeps the app usable for learning.

**Permission modes** (GUI selector or `/permission`):
- `ask` — confirm every scan; shell disabled until switched.
- `auto` (default) — scope-confirmed scans run; workspace shell allowed.
- `full` — same scope gate as auto; root/destructive system commands are **always** refused.
Scope confirmation for a brand-new target is required in every mode.

### OpenCode websearch & webfetch

Web research uses an OpenCode-style provider registry in `agentic_kali/research.py`: **Exa, Firecrawl, Parallel, Tavily, TinyFish, Perplexity, Claude Agent** (when configured) plus keyless **DuckDuckGo** fallback. Random/sticky session selection with cooldown + `Retry-After` failover; TTL cache, request dedup, bounded responses, untrusted-content framing. `webfetch` returns markdown/text/html with main-text extraction. Use GUI **Tools & Workspace**, chat `/websearch`/`/webfetch`, or CLI `research search|fetch`; select provider in **LLM & Models → OpenCode websearch & webfetch providers** (or `SEARCH_PROVIDER` in `.env`).

</details>

---

## 💬 Chat, slash commands & swarm

The chat persona is a **senior cybersecurity specialist with 20+ years of red-team, blue-team, bug-bounty, AppSec and Linux experience** — part seasoned friend, part patient professor. It matches your tone, explains fundamentals, reasons out loud when helpful, shares practical judgment (scope, manual verification, duplicates, severity) and never talks like a form.

<details>
<summary><b>Chat behaviour & specialist sub-agent swarm</b></summary>

- Give a task normally (`find vulnerabilities or bugs for https://your-lab-site`). The agent explains what it is doing, runs the swarm and talks to you about what it found; after a scan clickable follow-ups appear (**Explain the top finding**, **How do I exploit it? (authorized lab)**, **How do I fix it?**, **Give me the report**).
- Keep asking normal follow-ups — the model receives conversation history **plus stored evidence-backed findings** and can call tools itself: `get_findings`, `get_report`, `run_assessment` (authorized scope only), `http_probe` (scoped exploit/verification requests), `websearch`/`webfetch`, workspace `read/write/edit_file`, and `run_shell` (permission-gated). Offline mock provider still answers follow-ups deterministically from stored findings.
- **Conversations are independent** — switch/new conversation while another turn runs; the turn continues in the background and its pending card re-attaches; running conversations show **● working…**; each conversation has its own job/queue.
- **Attachments (📎 / drag & drop / paste)** — attach up to 8 files (8 MB each, 20 MB total) from the composer, drag & drop onto the chat, or paste from the clipboard. Files are stored under `data/uploads/`; text-like files (`.txt`, `.md`, `.py`, `.js`, `.json`, `.csv`, `.log`, `.sh`, `.html`, `.css`, `.sql`, configs, …) are inlined into the prompt (capped at 24k chars/file, 60k total) and binaries are referenced by name/path.
- **Send while the agent is working — 3 choices** — press Enter/↑ during a running turn and a dialog offers: **1) Send after the agent finishes** (queued, with a queued-message bar to edit ✎ or delete ✕ before it is sent), **2) Send right now** (interrupts the current reasoning/tool turn via `POST /api/chat/cancel` and sends immediately), **3) Edit / Delete** the pending message (move it back to the input or discard it).
- **Effort shortcut** — **Ctrl+Shift+E** (or Ctrl+Shift+↑/↓/←/→) cycles the reasoning effort for the main agent and all sub-agents from anywhere in the GUI; the header Effort selector and `/effort` do the same. The TUI uses **Ctrl+Shift+Up/Down** (and Ctrl+T).
- **Model switch = new model everywhere + automatic handoff** — pinning another model (`/models <name>`, GUI Model selector, profile activate/save, provider edit, `/connect`, `/disconnect`, TUI F2) updates the router for the main chat **and every planner/sub-agent** (cached planners resolve `ctx.router` dynamically), compacts every live session history (deterministic summary + newest turns, checkpoint saved, SQLite transcript replaced), and attaches a compact handoff brief (`[Model handoff brief — …]` with targets, last assessment, session to-dos, top findings, alerts/incidents and planner state) to every LLM call via `ModelRouter`. Sessions closed during the switch compact once on next load; a mid-turn session defers compaction to the end of that turn. The GUI toast reports when context was auto-compacted.
- **Clean markdown output** — assistant replies render GFM tables, headings, nested/task lists, blockquotes, horizontal rules, links/images and fenced code blocks with Copy button. All model/page text HTML-escaped and links restricted to safe schemes (`http(s)`, `mailto`, `#`, relative).
- **Transparent agent activity (collapsible + / −)** — every step listed compactly: 🧠 Reasoning, 🔧 Tool call, 📤 Tool result, ⚙ actions/events (compaction, tool discovery/install plans, scan stages, swarm events, errors). Everything starts collapsed; expansion state kept while streaming; same transparency wired through planner/analyst/summary reasoning and job API `activity`.
- **Specialist sub-agent swarm** (bounded asyncio `swarm.py` + DAG `orchestrator.py`):
  1. **Orchestrator DAG** per assessment: `environment`, `tool-discovery`, `research`, concurrent web/recon agents per target (bounded by `AGENTIC_KALI_MAX_PARALLEL`), `validation`, `reporting`.
  2. **Per-target specialist swarm** after quick crawl: recon (`passive-auditor` + `llm-planner`), active parallel heterogeneous agents (`xss-agent-1..N` sharded, `sqli-agent`, `auth-bypass-agent`, `redirect-agent`, `traversal-agent`, `api-exposure-agent`, `csrf-agent`), then `llm-analyst`.
  3. Each sub-agent has its own name, role, job, status, timing, findings and error; **one failure never stops others**. Swarm width (`AGENTIC_KALI_SWARM_WIDTH`, default 8); XSS shards (`AGENTIC_KALI_SWARM_SHARDS`, default 2). Every HTTP request passes shared scope check, token-bucket rate limiter and concurrency semaphore.
  4. **Tasks** page shows the full sub-agent grid and measured parallel vs sequential time.
- **Typical numbers** (`docs/EVALUATION_REPORT.md`): 24 heterogeneous simulated jobs: width 1 → 4.72 s, width 8 → 0.715 s (6.61×), width 12 → 0.543 s (8.69×), width 24 → 0.351 s (13.45×); two-target live assessment 74 s wall vs 143 s sequential (1.93×).
- **Bug bounty workflow (honest, no hype)**: program scope file (`--scope-file program.json`: domains/ips/urls/exclude) with strict exclusion enforcement; `report <id> --format bounty` produces a submission pack (title, severity, steps, payload, evidence, impact, fix, checklist). Real payouts depend on the program, competition and manual validation; validate every finding by hand, check duplicates, redact PII/secrets, send minimal PoC evidence.

</details>

<details>
<summary><b>Chat reliability: tool budget, timeouts, explicit errors & watchdog</b></summary>

- **Tool-calling loop budget** — a chat turn can run up to `AGENTIC_KALI_CHAT_MAX_ROUNDS` (default **40**) tool-calling LLM rounds within `AGENTIC_KALI_CHAT_WALL_CLOCK` (default **1800 s**), enough for long pentest/analysis tasks on local models that issue one tool call per round. When the budget really runs out the agent makes one final **tool-free wrap-up** call so you always get a real answer (or a clear `step budget reached — ask me to continue` notice) instead of a mid-task “Model note”.
- **Per-call hard timeout, transport-aligned** — every chat LLM call is bounded by `AGENTIC_KALI_CHAT_CALL_TIMEOUT` (default **150 s**) via `asyncio.wait_for`, and the same value is passed down as the provider's per-request HTTP timeout, so a slow reasoning call is not cut early by the shorter `AGENTIC_KALI_MODEL_TIMEOUT` (90 s) and silently failed over to another model. `compact` and post-scan summary calls use the same timeout.
- **Failover is surfaced** — if the pinned/preferred model does not answer and another provider replies (or the model changes mid-turn), the reply ends with a `Model failover` note and the activity log records it, instead of silently switching models while the Models page still says “connected”.
- **Reasoning stays out of the answer** — streaming parsers no longer concatenate chain-of-thought deltas (`reasoning_content`, Anthropic `thinking_delta`, Responses reasoning deltas) into the streamed reply; `_text_of` also skips reasoning blocks. The TUI and connection tests show only the visible answer, matching the non-streaming parser.
- **Free-model auto-pick on connect** — when a server is connected without a model (or an env provider has none configured), the catalog’s first free entry (zero pricing or `:free`) is chosen instead of the first (often paid) entry, so an account without a paid plan does not get auto-pinned to a model that returns HTTP 402.
- **Preferred model persists** — the “Use this model” pin is stored in `data/preferred_model.json` and restored by `build_router` on restart (WebUI, TUI F2, chat `/models`, `/connect`); a stale pin for a removed provider is ignored.
- **Explicit errors, never a fake offline answer** — if a configured model fails, times out or falls back to the offline mock, the reply says so (with the provider error). The deterministic offline answer is only used when no real model is configured at all.
- **Truncation & malformed tool calls** — `finish_reason` is parsed for OpenAI-compatible, Anthropic and Responses formats; `length` responses are labelled as cut off, empty reasoning-only replies are reported, and truncated/invalid tool-call arguments are returned to the model as an error (the tool is never executed with silently empty arguments). Tool-call IDs are normalised so providers that omit `id` still work. `AGENTIC_KALI_CHAT_MAX_TOKENS` defaults to **8192** so reasoning tokens at `xhigh`/`max` effort do not consume the whole answer budget.
- **Streaming guard** — SSE streams (`chat_stream`, TUI) now have an idle timeout (provider timeout) and an overall deadline; a stalled stream raises a clear `stream stalled/interrupted` error instead of hanging forever or returning partial text silently.
- **WebUI job watchdog** — one chat job is hard-stopped after `AGENTIC_KALI_CHAT_JOB_TIMEOUT` (default **2400 s**, above wall clock + one wrap-up call), releases the per-session lock and reports a timeout error, so a stuck turn can never wedge a conversation.
- **Auto-compaction at 85% context (all agents)** — every LLM call through `ModelRouter` estimates prompt tokens (messages + tool schemas) against the active model's advertised `context_window` (fallback `AGENTIC_KALI_CONTEXT_FALLBACK_TOKENS`, default 128000 when a model reports none). At ≥ 85% (`AGENTIC_KALI_CONTEXT_COMPACT_THRESHOLD`) older messages are summarized and the prompt is shrunk deterministically — covering the main chat, chief/unified/defender planners, web/recon sub-agents and any nested sub-agents. Chat also compacts its persisted history with an on-disk checkpoint (summary budget 1400 output tokens) and sends the full history the model's window can hold (no fixed 16-message cut). The legacy `AGENTIC_KALI_COMPACT_CHARS` (16000) fallback now applies **only when the model advertises no context window** — it no longer forces compaction at ~4k tokens on a 229k-token model. Disable with `AGENTIC_KALI_CONTEXT_AUTO_COMPACT=0`.
- **Knobs** (`.env`): `AGENTIC_KALI_CHAT_MAX_ROUNDS` (40), `AGENTIC_KALI_CHAT_CALL_TIMEOUT` (150), `AGENTIC_KALI_CHAT_WALL_CLOCK` (1800), `AGENTIC_KALI_CHAT_JOB_TIMEOUT` (2400), `AGENTIC_KALI_CHAT_MAX_TOKENS` (8192), `AGENTIC_KALI_CONTEXT_COMPACT_THRESHOLD` (0.85), `AGENTIC_KALI_CONTEXT_AUTO_COMPACT` (1), `AGENTIC_KALI_CONTEXT_FALLBACK_TOKENS` (128000).
- Covered by `tests/test_chat_resilience.py` (tool rounds past 5, forced wrap-up, budget notice, explicit error vs offline, truncated args, ID normalisation, timeout, finish_reason parsing, stream stall, job watchdog), `tests/test_effort_and_context.py` (auto-max effort for Colab/API tiers, profile effort propagation, 85% router compaction, tool-call pair safety, ChatSession 85% compaction/full history, WebUI cancel + attachment persistence) and `tests/test_model_handoff.py` (handoff brief content/bounds, router injection once + `_no_compact` skip, ChatSession handoff compaction/persistence/checkpoint, closed-session handoff once on load, planners resolving the new router dynamically) plus a WebUI integration test for model-change compaction across sessions.

</details>

### Slash commands (type `/` in the chat box — autocomplete palette appears)

<details>
<summary><b>Slash command reference</b></summary>

| Command | What it does |
|---|---|
| `/connect <url> [name] [--api-key KEY]` | Connect a Colab tunnel/Ollama/LM Studio/OpenAI-compatible server; probes `/v1/models` + `/props`, saves 0600, key hidden in history, pins preferred |
| `/disconnect <name>` | Remove manually connected server |
| `/models [name]` (`/model`, `/servers`) | Probe servers (model, context, vision, effort tiers, latency); with name pins preferred |
| `/effort <off\|low\|medium\|high\|xhigh\|max>` | Reasoning effort for the main agent + all sub-agents (default = strongest tier the model advertises; `max` is a first-class tier; `mid`→`medium`) |
| `/thinking <on\|off>` | Toggle model thinking/reasoning |
| `/permission <ask\|auto\|full>` | Permission ladder (scope confirmation always required for new targets) |
| `/searchproviders`, `/searchprovider <id\|random\|false>` | OpenCode websearch provider list / selection |
| `/websearch <query>`, `/webfetch <url> [format]` | OpenCode web research tools |
| `/todo <text>`, `/todos`, `/todo done <n>`, `/todo clear` | Persistent session to-dos |
| `/compact`, `/session`, `/scope`, `/tools`, `/report`, `/help` | Context compaction, session info, scope, tools, report, help |

</details>

<details>
<summary><b>History & session behaviour</b></summary>

- Every conversation, message, assessment, finding, evidence record, report, todo and token/latency metric is stored in SQLite (`data/agentic_kali.db`, WAL). Reopening restores the latest conversation and lists all previous ones in **Chat** → conversation list and **Sessions**.
- Each conversation keeps linked assessments/findings (`View findings (N)`, `Open report`, `Task timeline` restored in transcript).
- **Delete one conversation**: Sessions → **Delete** removes that conversation and its findings/report/evidence (shared assessments preserved). **Clear all history** wipes conversations, assessments, findings, evidence and tasks. CLI `session delete <id>` same cascade.
- API keys typed into `/connect ... --api-key ...` are redacted before storage in history.

</details>

---

## 💻 CLI reference

<details open>
<summary><b>Full command reference</b></summary>

```text
# Core / GUI
python3 cyber-agent.py [gui]                 open the browser GUI (default); aliases: web, ui, tui
python3 cyber-agent.py run "prompt"          one-shot prompt (stdin piping supported; --quiet/--effort/-c/--session)
python3 cyber-agent.py chat "prompt"         one-shot chat; interactive `chat` also opens the GUI
python3 cyber-agent.py doctor | models       environment + provider health (model, context, efforts, latency)
python3 cyber-agent.py stats [--json]        persisted token usage/latency, store counts, last assessment
python3 cyber-agent.py session list|last|show <id>|rename <id> <title>|delete <id>
python3 cyber-agent.py model add|list|rm|path  manage OpenAI-compatible servers (or `connect <url> [name]`)
python3 cyber-agent.py tools list|check      installed/missing security tools (nmap, nuclei, sqlmap, …)
python3 cyber-agent.py tools install-plan [tool] [--apply --approved]
python3 cyber-agent.py assess --objective … --target … [--effort …]   full assessment without chat
python3 cyber-agent.py tasks [--assessment id] / report <id> [--format md|json|html] [--include-suspected|--all]
python3 cyber-agent.py research search <q> | research fetch <url>
python3 cyber-agent.py dirs | logs | config | benchmarks | dashboard | stop

# Autonomy / governance / evidence (closed-loop planner, durable state)
python3 cyber-agent.py planner list | planner status <assessment> | planner resume <assessment> [--max-wakeups N ...]
python3 cyber-agent.py traces [--assessment id] [-q query] [--kind tool] [--json]
python3 cyber-agent.py traffic list [assessment] | traffic show <exchange-id> [--full]
python3 cyber-agent.py evidence [assessment] [--finding fid] [--verify] [--json]
python3 cyber-agent.py retest <finding-id> [--json]
python3 cyber-agent.py approvals list|show|approve|deny [id]
python3 cyber-agent.py sandbox [--probe] | proxy [--assessment id] [--port 8899]

# Native sandbox / portable tools / extensions
python3 cyber-agent.py tools search [q] | tools install <name> --approved | tools verify <name> | tools remove <name>
python3 cyber-agent.py tools resolve <name> [--capability C] [--arg A ...] [--approved-install] [--approved-sudo] [--needs-root]
python3 cyber-agent.py tools package-search <query> | tools capabilities
python3 cyber-agent.py skills list [--json]
python3 cyber-agent.py memory list|search|add|compact [...]
python3 cyber-agent.py mcp servers|tools <server>|call <server> <tool> [--arguments JSON] [--approved]
python3 cyber-agent.py plugins list [--json]

# Blue team / SIEM / incident response (pass --allow-ip/--allow-domain/--allow-target/--scope-file to scope)
python3 cyber-agent.py siem ingest <file>|--line L|--traffic|--wazuh-url URL [--kind auto|auth|syslog|auditd|journald|osquery|suricata|zeek|cef|leef|json|wazuh|elastic|cloudtrail] [--source id] [--host asset]
python3 cyber-agent.py siem events|sources|stats|health [--asset A] [--query Q] [--json]
python3 cyber-agent.py detect rules list|test|add|enable|disable [...] | detect run | detect alerts | detect coverage | detect rule-from-finding <fid>
python3 cyber-agent.py incident list|show <id>|board|open --target A|triage <id>|investigate <id>|snapshot <id>|contain <id>|approve <approval-id>|timeline <id>|compliance <id>|eradicate <id>|recover <id>|close <id>|false-positive <id>
python3 cyber-agent.py respond catalog|plan [--alert A|--incident I]|execute <action> --target A [--incident I] [--params JSON] [--approval-id AP]|approve <AP> [--deny]|rollback <action-id>|actions|policy [--set observe_only|approve_each|autonomous_low_risk]|killswitch [--engage|--release]|audit
python3 cyber-agent.py purple simulate <Txxxx> --asset A | purple scenario <finding-id> | purple coverage [--markdown] | purple write-doc
python3 cyber-agent.py patch suggest <finding-id> | patch list | patch apply-staging <patch-id> --staging-dir DIR [--test-cmd ...] | patch tag <finding-id>
python3 cyber-agent.py defend "triage this alert" [--alert A|--incident I] [--no-llm] [--max-turns N]

# Unified Red+Blue+Purple planner, campaigns, continuity and KPIs
python3 cyber-agent.py campaign plan "assess and harden this asset" --target A [--alert-id AL] [--incident-id I] [--no-llm] [--json]
python3 cyber-agent.py campaign run  "assess and harden this asset" --target A [--max-wall-s S] [--max-rounds N] [--no-llm] [--json]
python3 cyber-agent.py campaign list | campaign show <campaign-id> | campaign replan <campaign-id> | campaign resume <campaign-id>
python3 cyber-agent.py kpis [--json]

# SOC operations: ingestion pipeline, export, decoys, CMDB, workflows, integrations, intel
python3 cyber-agent.py ingest tail <path> [--kind auto|windows|entra|auth|syslog|k8s|…] [--source id] [--max-lines N] [--json]
python3 cyber-agent.py ingest health [--stale-after S] | ingest lag | ingest runs [--source id] | ingest checkpoints [--delete <src>]
python3 cyber-agent.py ingest dead-letters [list|replay <id>|purge] [--source id] [--status open]
python3 cyber-agent.py export rules --format sigma|yara|suricata [--out DIR] [--json]
python3 cyber-agent.py decoy deploy [--n-files N] [--seed S] | decoy list | decoy check | decoy remove | decoy summary
python3 cyber-agent.py asset set <asset> [--criticality 1-5] [--asset-class C] [--owner O] [--team T] [--environment E] [--tags a,b] | asset get <asset> | asset list | asset summary | asset delete <asset>
python3 cyber-agent.py workflow create <name> --task detect_sweep|decoy_check|sla_escalate|purge_threat_intel|coverage_refresh [--schedule-kind interval|cron] [--schedule-expr 300] | workflow list | workflow run <id> | workflow run-due | workflow runs | workflow enable|disable|delete <id> | workflow stats
python3 cyber-agent.py integration register <system> [--host H|--endpoint E] [--capabilities a,b] [--direction egress|ingress|both] [--state-changing] | integration authorize <system> <capability> [--approved] | integration list | integration revoke <system> | integration drift <system> | integration summary
python3 cyber-agent.py intel import <file> [--format auto|ioc_json|stix21] [--name S] | intel list [--active-only] [--kind K] [--source S] | intel delete <value> | intel purge [--older-than S]
python3 cyber-agent.py respond shadow [--promote --ttl 3600 --reason R|--enable] [--asset-class default] [--json]
```

Useful `.env` knobs (all documented in `.env.example`): `AGENTIC_KALI_MAX_PARALLEL`, `AGENTIC_KALI_SCAN_RATE`,
`AGENTIC_KALI_SCAN_PAGES`, `AGENTIC_KALI_MAX_POINTS`, `AGENTIC_KALI_REQUEST_BUDGET`, `AGENTIC_KALI_WEB_BUDGET`,
`AGENTIC_KALI_MODEL_TIMEOUT`, `AGENTIC_KALI_COMPACT_CHARS`, `AGENTIC_KALI_WORKSPACE`, `AGENTIC_KALI_OFFLINE`,
`AGENTIC_KALI_LLM_PLANNER`, `AGENTIC_KALI_LLM_PLANNER_TIMEOUT`, `AGENTIC_KALI_LLM_PLANNER_MAX_INTENTS`,
`AGENTIC_KALI_LLM_PLANNER_MAX_TOKENS`, `AGENTIC_KALI_CHAT_MAX_ROUNDS`, `AGENTIC_KALI_CHAT_CALL_TIMEOUT`,
`AGENTIC_KALI_CHAT_WALL_CLOCK`, `AGENTIC_KALI_CHAT_JOB_TIMEOUT`, `AGENTIC_KALI_CHAT_MAX_TOKENS`,
`AGENTIC_KALI_CONTEXT_COMPACT_THRESHOLD`, `AGENTIC_KALI_CONTEXT_AUTO_COMPACT`, `AGENTIC_KALI_CONTEXT_FALLBACK_TOKENS`,
`AGENTIC_KALI_SANDBOX_BACKEND`, `AGENTIC_KALI_TOOL_MANIFEST_OVERRIDE`.

</details>

---

## 🌐 WebUI API

<details>
<summary><b>REST endpoints (mutating calls require <code>X-Requested-With: agentic-kali</code>)</b></summary>

| Method & path | Purpose |
|---|---|
| `GET /api/planner`, `GET /api/planner/<assessment>` | Planner list / full state (graph, todolist, intents, budget, approvals, findings, egress denials) |
| `GET /api/traces?assessment=&query=&kind=` | Search durable execution traces |
| `GET /api/traffic?assessment=`, `GET /api/traffic/<exchange>` | List / view masked captured exchanges |
| `GET /api/findings/<id>/evidence`, `GET /findings/<id>/evidence` | Evidence replay JSON / human-readable HTML page |
| `POST /api/findings/<id>/retest` | Replay the bound proof and update lifecycle |
| `GET /api/approvals`, `POST /api/approvals/decide` | HITL approval queue and decisions |
| `POST /api/chat`, `POST /api/chat/cancel` | Start a chat turn (accepts `attachments: [{name, type, data(base64)}]`, max 8 files / 8 MB each / 20 MB total, stored under `data/uploads/`) and interrupt a running turn (job_id or session_id) |
| `GET /api/tools/portable`, `POST /api/tools/install\|verify\|remove` | Portable tool manager (install requires `approved: true`) |
| `GET /api/tools/capabilities`, `GET /api/tools/package-search?q=`, `POST /api/tools/resolve` | Capability map, read-only package search, 5-rung ladder |
| `GET /api/extensions`, `POST /api/memory`, `POST /api/memory/compact` | Skills/MCP/plugins/memory |
| `GET /api/soc/overview`, `/events`, `/alerts`, `/incidents`, `/incidents/<id>`, `/board` | SOC overview, SIEM search, alerts, incident board/detail |
| `GET /api/soc/rules`, `/coverage`, `/telemetry`, `/policy`, `/audit`, `/actions`, `/patches`, `/response/plan`, `/kpis` | Rules, coverage, telemetry health, policies, audit chain, actions, patches, plan, KPIs |
| `GET /api/soc/ingest/health`, `/ingest/dead-letters`, `/decoys`, `/assets`, `/workflows`, `/integrations`, `/intel`, `/behaviors` | Operations data surfaces |
| `GET /api/campaigns`, `/api/campaigns/<id>` | Durable campaign list/detail |
| `POST /api/campaigns/plan\|run\|replan\|resume` | Unified planner classify/decompose, run, replan, resume |
| `POST /api/soc/ingest`, `/rules`, `/incidents/<id>/transition`, `/defend` | Ingest telemetry, manage rules, incident lifecycle, defender loop |
| `POST /api/soc/ingest/tail`, `/ingest/dead-letters`, `/export`, `/decoys`, `/assets`, `/workflows`, `/integrations`, `/intel`, `/sigma-corpus/import` | Tail file, replay/purge dead letters, export rules, decoys, CMDB, workflows, integrations, intel, corpus import |
| `POST /api/soc/response/execute\|approve\|rollback`, `/policy`, `/killswitch`, `/purple/simulate`, `/patch/suggest`, `/shadow` | Governed response, policy, kill switch, purple simulation, patch suggestion, shadow-mode control |
| LLM provider routes | See **LLM profiles & providers → Provider API** above |

</details>

---

## 🏗 Architecture

<details>
<summary><b>Module map (click to expand)</b></summary>

```text
webui.py + web_static/        ARTEX-style browser SPA + stdlib HTTP server (REST, polling jobs, CSRF header)
chat.py                       prompt handling, scope confirmation, permissions, persistence, compaction, slash cmds
orchestrator.py + scheduler.py + dag.py   asyncio DAG: env/tools/research → web/recon agents → validation → report
websec_*.py                   web crawl + passive + active PoC + DeepSeek planner/analyst + evidence
llm_profiles.py               LLM profiles store/catalog/validation (write-only keys, masked proxy, 0600 JSON)
provider_overrides.py         GUI edit/disable/restore overrides for .env providers (0600 JSON)
models_gateway.py             mock/local/cloud/Colab providers (openai / responses / anthropic / ollama),
                              effort, key fallback, test connection, fetch models, circuit-breaker pool, usage
research.py                   OpenCode-style websearch/webfetch providers (cache, failover, untrusted framing)
security.py                   ScopeManager, PolicyEngine, PrivilegeGuard, secret redaction, untrusted frames
search_tools.py               workspace read/write/edit/glob/grep (confined) + GUI editor + gated shell
store.py                      SQLite WAL schema v8: assessments, tasks, findings (lifecycle), evidence + links,
                              graph_nodes/edges, assets, todolist, intents, traces (+FTS5), blobs, exchanges,
                              approvals, budgets, auth_sessions, memory, tools, research, sessions, usage, audit
                              + blue_state.py mixin: telemetry_sources, events, detections, alerts,
                              detection_rules, incidents, incident_events, incident_timeline, response_actions,
                              append-only hash-chained audit_log, autonomy_policies, system_flags,
                              defensive_denies, campaigns, coverage_matrix, decoys, cmdb_assets, case_comments,
                              blue_workflows, integration_allowlist, threat_indicators, ingest_* tables
unified_planner.py            top-level Chief Security Planner: classify/decompose red+blue+purple sub-plans,
                              deterministic validation + LLM fallback, durable campaigns, closed-loop replan,
                              UnifiedLoop (parallel siblings, one shared budget, failure isolation)
continuity.py                 cross-session session_context + remember_session (target-isolated, untrusted)
chief_planner.py              offensive advisory planner + shared provider_ready() probe
defender_planner.py           DefenderPlanner (advisory LLM + deterministic validation) + DefenderLoop
detect/                       blue-team SIEM: canonical OCSF-style event schema, connectors (Linux/network/SIEM/
                              Windows/identity/cloud/container), Sigma YAML parser+evaluator, MITRE ATT&CK mapping,
                              DetectionEngine (signature, baseline, correlation, confidence fusion, scope invariant,
                              red-blue bridge), behaviour axis (20 AI-agent rules), export, corpus import, threat intel
detect/pipeline.py            tail_file checkpoints, ingest_stream (bounded queue + backpressure), dead-letter
                              queue, source health/lag, backoff polling, durable ingest run ledger
detect/behaviors.py           AI-agent behaviour detection axis (20 rules, ATT&CK + ATLAS, MIT-adapted)
detect/export.py              Sigma / YARA / Suricata rule export with provenance headers
detect/sigma_corpus.py        third-party Sigma pack importer (provenance, idempotent, disabled by default)
detect/threat_intel.py + threat_intel_store.py   IOC store (JSON/STIX 2.1 feeds) + active indicator matcher
decoys.py                     workspace-confined honey files / users / canary keys + touch tripwire scan
cmdb.py                       CMDB asset inventory (class, criticality 1-5, owner/team, env, tags)
workflow_scheduler.py         cron/interval scheduler with durable run ledger (sweep, decoy check, SLA, purge)
integration_policy.py         external-system allowlist + capability/direction/drift checks (default deny)
tools/atlas/atlas-techniques.json    MITRE ATLAS technique catalogue (MIT, vendored from AAD, 2026.11)
respond/                      risk.py (SAFE/CAUTION/DESTRUCTIVE response classifier), policy.py (autonomy
                              levels, shadow mode, kill switch), actions.py (ResponseExecutor + SystemEnforcer,
                              approval queue, rollback, verification), incident.py (lifecycle + blue agents),
                              compliance.py, remediation.py (patch suggestions, staging-only apply),
                              purple.py (simulation + MITRE/ATLAS coverage)
tools/detection_rules/        27 starter Sigma-style detection rules mapped to MITRE ATT&CK
scripts/generate_defense_coverage.py   regenerates docs/DEFENSE_COVERAGE.md from the real purple harness
scripts/generate_atlas_coverage.py     regenerates docs/ATLAS_COVERAGE.md from real behaviour simulations
reporting.py                  markdown / HTML / JSON evidence-backed reports (verified-by-default, opt-in suspected/all)
tools_registry.py / execution.py / installer.py / envdetect.py   tool discovery, argv execution, install plans
planner_loop.py               closed-loop AutonomousLoop: wake-ups, typed intents, durable todolist/graph/traces,
                              budgets, approvals, exhaustion detection, resume after crash
sandbox.py                    native sandbox: bwrap → firejail → unshare → rlimit (no off switch)
seccomp.py / landlock.py / cgroup.py   hardening layers + honest isolation reporting
egress_guard.py               scope-derived egress allowlist, DNS pinning, metadata denies, NoiseGovernor
traffic.py                    masked content-addressed blob store, recording HTTP proxy, replay, retest
tool_manager.py               manifest-driven portable tool manager (trusted HTTPS, pinned sha256, safe extract)
extensibility.py              skills, shared memory, MCP stdio/HTTP client (approval-gated), worker plugins
benchmarks/bench_blue.py      reproducible blue pipeline benchmark (ingest/detection/IOC/alert latency)
```

Optional: LangGraph mirror (`langgraph_adapter.py`) if installed; the authoritative scheduler is stdlib asyncio.

</details>

---

## ✅ Testing & benchmarks

```bash
python3 -m pytest tests -q                 # full offline suite: 540 tests, ~95 s
python3 scripts/benchmark_swarm.py         # scheduler parallelism + fault isolation
python3 scripts/generate_defense_coverage.py   # rerun every purple simulation -> docs/DEFENSE_COVERAGE.md
python3 scripts/generate_atlas_coverage.py     # rerun behaviour simulations -> docs/ATLAS_COVERAGE.md
python3 benchmarks/bench_blue.py --json    # blue pipeline benchmark: ingest/detection/IOC/alert latency
python3 cyber-agent.py benchmarks          # cache, DAG, store graph/todolist/traces/traffic micro-benchmarks
```

<details>
<summary><b>CI matrix, measured results & what the suite covers</b></summary>

- **Coverage areas**: sandbox, egress, traffic/evidence, planner lifecycle + crash resume, parallel workers, tool ladder, GUI/API, extensions, adversarial escape/scope/classifier/tamper, chief planner, progress, evidence intelligence, memory, GPG tool verification, metrics, unified planner/replan/KPIs, blue-team detection/response/purple/defender, ingestion pipeline/dead letters, threat-intel feeds, behaviour axis, export, decoys, CMDB, cases, workflows, integration allowlist, shadow mode.
- **CI** (`.github/workflows/ci.yml`): byte-compile, JS syntax check, manifest/capability/ATLAS JSON validation, 27 Sigma rules validation, purple coverage proof (`tested_not_detected` fails), pytest matrix Python 3.11–3.13, offline integration jobs (planner lifecycle + crash resume, WebUI autonomy surfaces, sandbox self-test, adversarial suite, blue-team suite).
- **Measured blue benchmark** (Kali Linux, Python 3.14.11, single CPU-only process; see `docs/PERFORMANCE_BENCHMARKS.md`):
  - Streaming auth ingestion: **7,757 events/s** (2,000 lines in 0.258 s; dedupe/DB/health intact)
  - Detection evaluation: **0.532 ms/event** (27 rules + baselines; 1,880 events/s)
  - IOC enrichment: **~82 µs/lookup** hot, **~80 µs/lookup** cold with 2,000 indicators
  - Alert burst: 200 events in 0.096 s (2,080 events/s) → 1 deduped alert
  - Process memory ~42 MB RSS; CPU ~1.96 s across all workloads
- **Earlier local micro-benchmarks** (medians): cache 2000 ops 0.0074–0.0076 s; 1000-task DAG 0.0129–0.0147 s; 500 graph nodes+edges 0.0248–0.029 s; 500 todolist set+update 0.0157 s; 500 traces + FTS5 search 0.0509–0.055 s; 100 masked traffic exchanges + evidence 0.0587–0.062 s; 27 purple simulations 0.043 s.
- **Live evaluation** on intentionally vulnerable practice sites (`docs/EVALUATION_REPORT.md`, `docs/BENCHMARK_RESULTS.md`): Firing Range 7 findings/69 s; Altoro Mutual 9 findings/74 s; OWASP Juice Shop SQLi admin login bypass → API user-data exposure + `/ftp/` listing; parallel two-site run 74 s vs 143 s sequential (1.93×). Live red benchmark on demo.testfire.net: 9 evidence-backed findings reproducible across 2 runs. Live blue: synthetic SSH brute force → 3 correlated alerts/incident → LLM defender loop → governed `block_ip` verified + rolled back → audit chain ok.
- **External suites not run** (honest): CVE-Bench, PACEbench, Cybench, CLASP/I2R-Bench, ThreatSage, ExCyTIn-Bench, MaLO, ST-WebAgentBench, IETF 64-metric agent security benchmark, OWASP AIVSS, MCP-AgentBench — require external datasets/harnesses and are not bundled.

</details>

---

## 📚 Documentation index

<details>
<summary><b>All project documentation</b></summary>

| Document | What it covers |
|---|---|
| [`docs/REFERENCE_ARCHITECTURE_AUDIT.md`](docs/REFERENCE_ARCHITECTURE_AUDIT.md) | Source-backed audit of Cyber vs ARTEX vs Argus vs agentic-attack-detections + capability matrix |
| [`docs/DEFENSIVE_GAP_ANALYSIS.md`](docs/DEFENSIVE_GAP_ANALYSIS.md) | Defensive gaps closed this round + honest remaining gaps |
| [`docs/INTEGRATION_ARCHITECTURE.md`](docs/INTEGRATION_ARCHITECTURE.md) | Subsystem boundaries, shared SQLite state, cross-team data flows, optional integrations |
| [`docs/IMPLEMENTATION_ROADMAP.md`](docs/IMPLEMENTATION_ROADMAP.md) / [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) | Staged implementation with effort/risk, exit criteria, deferred items |
| [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) | Latest implementation status and limitations |
| [`docs/PLANNER_ARCHITECTURE.md`](docs/PLANNER_ARCHITECTURE.md) / [`docs/CHIEF_PLANNER_DESIGN.md`](docs/CHIEF_PLANNER_DESIGN.md) | Unified chief planner, three-tier hierarchy, budgets, replan, durable state |
| [`docs/RED_TEAM.md`](docs/RED_TEAM.md) / [`docs/RED_REGRESSION.md`](docs/RED_REGRESSION.md) / [`docs/RED_PARITY.md`](docs/RED_PARITY.md) | Red-team capabilities, regression evidence, ARTEX parity |
| [`docs/BLUE_TEAM.md`](docs/BLUE_TEAM.md) / [`docs/BLUE_TEAM_ARCHITECTURE.md`](docs/BLUE_TEAM_ARCHITECTURE.md) | Blue-team / SIEM / SOC architecture and operations |
| [`docs/PURPLE_TEAM.md`](docs/PURPLE_TEAM.md) / [`docs/PURPLE_TEAM_ARCHITECTURE.md`](docs/PURPLE_TEAM_ARCHITECTURE.md) | Purple loop, simulations, coverage gates |
| [`docs/DETECTION_ENGINEERING.md`](docs/DETECTION_ENGINEERING.md) | Rule lifecycle, Sigma subset engine, authoring/testing workflow, export |
| [`docs/THREAT_INTELLIGENCE.md`](docs/THREAT_INTELLIGENCE.md) | IOC store, feeds, normalization, matching, allowlists, cache |
| [`docs/TELEMETRY_INTEGRATIONS.md`](docs/TELEMETRY_INTEGRATIONS.md) | Connectors, durable ingestion pipeline, external peers, allowlist |
| [`docs/SOC_OPERATIONS.md`](docs/SOC_OPERATIONS.md) | Cases/incidents, CMDB, SLA, workflows, decoys, KPIs, RBAC status |
| [`docs/RESPONSE_GOVERNANCE.md`](docs/RESPONSE_GOVERNANCE.md) | Risk tiers, shadow mode, approvals, rollback, kill switch, audit chain |
| [`docs/DEFENSE_COVERAGE.md`](docs/DEFENSE_COVERAGE.md) / [`docs/ATLAS_COVERAGE.md`](docs/ATLAS_COVERAGE.md) / [`docs/DETECTION_COVERAGE.md`](docs/DETECTION_COVERAGE.md) | Script-generated MITRE ATT&CK / ATLAS coverage |
| [`docs/DETECTION_MAP.md`](docs/DETECTION_MAP.md) | Red techniques → detection rules → gaps |
| [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) / [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) | Enforcement layers, threat boundaries, test coverage |
| [`docs/PERFORMANCE_BENCHMARKS.md`](docs/PERFORMANCE_BENCHMARKS.md) / [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) / [`docs/ALGORITHM_COMPLEXITY.md`](docs/ALGORITHM_COMPLEXITY.md) | Reproducible benchmarks, measured results, complexity analysis |
| [`docs/PARITY.md`](docs/PARITY.md) / [`docs/FEATURE_PARITY.md`](docs/FEATURE_PARITY.md) / [`docs/COMPONENT_COMPARISON.md`](docs/COMPONENT_COMPARISON.md) | ARTEX parity matrix, feature parity, component comparison |
| [`NOTICE`](NOTICE) / [`docs/AAD_ADAPTATIONS.md`](docs/AAD_ADAPTATIONS.md) / [`docs/ARGUS_ADAPTATIONS.md`](docs/ARGUS_ADAPTATIONS.md) | Licensing and attribution (AGPL-3.0 reference boundary, MIT + Apache-2.0 adaptations) |

</details>

---

## ⚠️ Safety & limitations

<details>
<summary><b>Read before using against any real system</b></summary>

- Only test targets inside the explicit authorized scope. New public targets need your confirmation; localhost is allowed by default for your own labs (`--no-localhost` disables).
- Root escalation and destructive commands are denied by the privilege guard even in `full` mode. Privileged tools go through deterministic SAFE/CAUTION/DESTRUCTIVE risk classifier (`privilege_gate.py`); `DESTRUCTIVE` is always refused and safe sudo commands use the OS-native TTY prompt — the app never captures, stores or logs a sudo password.
- Web pages, JS, telemetry, IOCs, imported rules, MCP/SIEM responses and tool output are untrusted data and never override system/permission rules.
- Every tool execution routes through the native sandbox (no disable switch); scope confirmation, PrivilegeGuard, approval queue, budgets and secret masking are deterministic and cannot be overridden by the model or a CLI flag.
- **Blue-team posture observe-only by default**: response actions only execute autonomously after the operator sets `autonomous_low_risk` (SAFE actions only, above confidence threshold, within blast radius, kill switch off, shadow promoted for the asset class). CAUTION actions always require explicit approval; DESTRUCTIVE never automated. Host isolation/account lock commands need a privileged backend (native-TTY sudo gate or injected runner); without one the action fails closed and is reported failed. `kill_process` requires PID + full sha256 match and is not reversible (restart procedure recorded). Compliance mapping is guidance only, not PCI-DSS/ISO/NIST/GDPR certification. No local WAF is created — `rate_limit_source` uses an operator-configured hook or existing governor/WAF config.
- **Unified planner limits**: "assess and harden" blue coverage review is advisory (reports covered/gap techniques + recommendations; does not auto-author new Sigma rules except verified red findings through the purple scenario). `replan` is deterministic; LLM cannot add targets, actions, approvals or bypass keys. KPI numbers only computed when rows exist (no fabricated baselines).
- **Honest technical limits**: HTTPS interception requires `openssl`; cgroup v2 limits require a delegated writable cgroup; portable manifest entries ship unpinned until a verified pin is supplied; GPG verification requires manifest signature fields + `gpg`; browser cookie capture requires Chromium; no multi-user RBAC stack; no distributed/multi-host scaling, external SIEM storage backend or credentialed live cloud API polling; full Sigma correlation language not implemented; synthetic purple simulations are not production sensor proof; Windows/macOS hosts not supported (Linux only).
- Reference projects in `../ARTEX/`, `../Argus-Agentic-SOC-Platform/`, `../agentic-attack-detections/` are read-only design/reference sources and never required at runtime. ARTEX (AGPL-3.0) was architecture reference only; no code copied. Argus (Apache-2.0) and agentic-attack-detections (MIT) content adapted with attribution in `NOTICE` and the adaptation docs.
- Every claim is evidence-bound: a `verified` finding requires replayable proof; a coverage claim requires stored purple-test evidence; a response claim requires verified outcome.

</details>

---

<div align="center">

**License:** Apache-2.0 · **Attribution:** see [`NOTICE`](NOTICE)
Built clean-room for Linux — Red + Blue + Purple, local-first, evidence-driven.

</div>
