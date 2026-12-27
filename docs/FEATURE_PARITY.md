# Feature Parity — Crush-Colab features in Agentic Tool for Kali

Goal: everything Crush-Colab offers for an agentic CLI should exist here, adapted to an
ARTEX-style **browser GUI** (newest user requirement), with **websearch/webfetch from the
OpenCode provider system** (`agentic_kali/research.py`), never from Crash Club / crush web code.

Legend: ✅ implemented and tested · ◐ adapted/partial with documented difference · — intentionally not included
(not needed for the cybersecurity workflow; listed honestly).

## 1. Servers, models, providers

| ARTEX / Crush-Colab capability | Here | Status |
|---|---|---|
| LLM **profiles** (named cloud/local provider configs) | `llm_profiles.py` + GUI **LLM & Models → + Add LLM profile** (cards, edit modal, **★ Use this model** left of Test unless the profile is active + preferred, delete); `data/llm_profiles.json` (0600). Fields: name, format, model, base URL, write-only API key (hint only), proxy (masked), context K, thinking, effort, streaming, max tokens + field, timeout, priority, pool-exclude, prices, extra body, custom headers, user agent; `/api/llm/profiles*` endpoints | ✅ |
| Wire formats: OpenAI-compatible, **OpenAI Responses**, **Anthropic Messages**, **Ollama** | `OpenAICompatProvider` in `models_gateway.py` — format-aware endpoints, auth headers, message/tool translation, SSE streaming, response parsing, key fallback; Anthropic `/anthropic` gateways fall back to OpenAI model-list path | ✅ |
| **Test connection** with real reply | `POST /api/llm/test` + GUI **⚡ Test connection** (form or saved profile): real minimal completion with the profile's own streaming mode, thinking/effort and max-token field; returns ok / latency_ms / model / reply / error; saved key used only on its saved route | ✅ |
| **Fetch models** from endpoint | `POST /api/llm/models` + GUI **⇣ Fetch models**: format-specific candidate URLs, ids + context/output limits, model picker + datalist; keyless local endpoints allowed | ✅ |
| **Model catalog** presets | `MODEL_CATALOG` + `GET /api/llm/catalog` + GUI preset picker (provider, model id, format, context K, suggested base URL filled only while empty) | ✅ |
| **Failover pool + circuit breaker** | `BreakerRegistry` shared by every GUI session router: active profile first, then priority high → low; hard failures open at once, transient after 3, cooldown 60s → 5min → 30min, auto-recovery, reset per profile / all (`/api/llm/pool`, `/api/llm/pool/reset`, GUI pool strip) | ✅ |
| **Edit / delete connected & environment providers** | Every non-mock card under **Connected servers & environment providers** has **Edit** (name, model, base URL, API key, effort) and **Delete/Remove**. Env providers are edited via `data/env_providers.json` (0600) overrides, deleted = hidden with one-click restore (`/api/providers/update|delete|restore`); quick-connect servers edit `data/model_servers.json`. Blank key keeps saved key on same route; changing a cloud base URL requires a new key; names collide-checked; `mock` protected | ✅ |
| Cost ledger (EUR / 1M tokens) | Per-profile price fields persisted + shown on cards; usage tokens recorded per provider/model in SQLite (`stats`) | ◐ (pricing displayed, no per-call cost roll-up) |
| `model add/list/rm/path` server list | `python3 cyber-agent.py model add|list|rm|path`, GUI **LLM & Models**, chat slash commands `/connect <url> [name] [--api-key KEY]`, `/disconnect`, `/models [name]`, `/servers`; registry `data/model_servers.json` (0600, gitignored) + `data/colab.env` reader | ✅ |
| Any OpenAI-compatible endpoint (Colab tunnel, Ollama, LM Studio, llama.cpp, OpenRouter, Token Harbor, OpenAI) | `OpenAICompatProvider` in `models_gateway.py`; env table in `config.py`; `/v1/models` + `/props` probing | ✅ |
| Auto-detect model, context window, max output, vision, reasoning tiers, latency | `health()` parses `/v1/models` metadata (context, supported_parameters, reasoning.efforts/can_disable, modalities) and `/props` for llama.cpp; cached 45 s in GUI | ✅ |
| Server list status / `--json` / `rm --noconnect` | `model list [--json] [--no-probe]`, GUI provider cards with online/offline, latency, effort tiers; manual remove | ◐ (`rm --noconnect --wait` not implemented; GUI shows status) |
| `/connect` interactive + `/model` picker | Chat slash `/connect` (URL, name, `--api-key`, redacted from history, probe + pin), `/disconnect`, `/models [name]`; GUI connect form + model `<select>`; CLI `connect`/`model` | ✅ |
| Multi-key / free-tier quota fallback | Token Harbor primary + `TOKEN_HARBOR_API_KEY_FALLBACK`; `OpenAICompatProvider` retries next key on HTTP 401/402/403/429 and remembers active key (unit-tested) | ✅ |
| Server dies → switch + auto-continue in-flight turn | Router health-aware fallback between providers per call; in-flight turn is not migrated mid-stream | ◐ |

## 2. Reasoning effort

| Capability | Here | Status |
|---|---|---|
| `/effort` offers exactly tiers accepted by server | GUI selectors (`#sel-effort`, Models page), chat `/effort`, `/thinking on|off`, TUI `/effort`, CLI `--effort`; `/models` returns `efforts` from server; `off` omits `reasoning_effort`; `max` alias → `xhigh` | ✅ |
| Send effort to model | `body["reasoning_effort"]` in `OpenAICompatProvider._body`; verified live with Token Harbor `deepseek-v4.1-flash:free` at `xhigh` | ✅ |
| Per-server independent tiers | models page shows each provider's accepted tiers | ✅ |
| Thinking off | `off` omits `reasoning_effort`; Token Harbor advertises `can_disable` | ✅ |

## 3. Sessions, persistence, compaction

| Capability | Here | Status |
|---|---|---|
| Persistent sessions / transcript / context resume | SQLite `sessions`, `messages`, `session_meta`, `usage` tables; `session list|last|show|rename|delete`, `run -c/--session`, GUI auto-resumes latest conversation + lists all history, restores transcript, confirmed scope, permission, all linked assessment IDs, todos | ✅ |
| Delete conversation history + linked findings | Sessions → Delete cascades session messages + its linked assessments/findings/evidence/tasks (shared assessments kept); "Clear all history" wipes all history/findings; CLI `session delete` cascades | ✅ |
| Auto-compact at threshold + `/compact` | `ChatSession.should_compact()` threshold `AGENTIC_KALI_COMPACT_CHARS` (16000), `compact()` summarizes older turns via model (offline deterministic fallback), keeps recent 4 turns verbatim, `/compact` manual; checkpoint JSON under `data/compactions/` (last 5 kept) | ✅ |
| Stale tool output pruned / replaced transcript on disk | Original messages stay in SQLite; compaction checkpoints preserve replaced turns; tool progress events are summarized/collapsed in GUI | ◐ |
| Auto-continue on token-limit truncation / server switch | Planner/analyst replies that are truncated fall back to deterministic checks; no silent continuation loop. Planner token limit raised to 4500 after a real truncation finding | ◐ |
| Loop bounds | Bounded web crawl/points/requests/time; bounded LLM calls (planner + analyst + summary); plan JSON validated; no free tool-call loop | ✅ |
| `/btw` side-question, image attachments, worktree | — (not needed for web security assessments) | — |

## 4. Permissions & safety

| Capability | Here | Status |
|---|---|---|
| Permission ladder (`ask` / `auto` / `full`) | GUI selector, Models page, chat slash `/permission`, `ChatSession.permission`, persisted per session; **ask** confirms every scan and blocks shell until switched; **auto** scope-confirmed scans run; **full** same scope gate | ✅ |
| New-target scope confirmation always required | `ChatSession` extracts targets, asks "Before I scan … confirm authorization", GUI shows one-click "✓ I'm authorized — scan it" quick reply; GUI/CLI never scan an unconfirmed public target | ✅ |
| Root escalation always reviewed | `PrivilegeGuard` + `privilege_gate.py` hard-coded risk classifier (SAFE/CAUTION/DESTRUCTIVE) reviews the fully-rendered argv before any sudo; DESTRUCTIVE always refused (system-dir recursive rm/chmod/chown, block-device dd/mkfs/fdisk/parted/wipefs, shutdown/reboot/systemctl poweroff, firewall flush, `/etc/passwd|shadow|sudoers` edits, core package removal, kill -9 1, userdel, passwd other users, root shells, `curl|sh`, writes outside scratch, out-of-scope targets); CAUTION (e.g. package install, service restart) needs explicit approval; safe raw-socket tools (nmap -O, masscan, tcpdump) run as `sudo -- <argv>` with the operator's TTY inherited so sudo prompts directly — the agent never reads/captures/stores/logs the password (no `-S`, no stdin pipe); no TTY skips the rung. Shell guard still blocks `sudo/su/doas/pkexec/runuser` in TUI/GUI service shell | ✅ |
| Native sandbox for every tool invocation (no Docker) | `sandbox.py`: bwrap → firejail → unshare → rlimit fallback; read-only root, hidden home, tmpfs /tmp, per-run scratch, cap-drop ALL, no-network default, rlimits, process-group kill, output cap + sha256; no off switch (`AGENTIC_KALI_SANDBOX_BACKEND=off` ignored); `Supervisor` and chat/TUI/GUI shells all routed through it | ✅ |
| Egress control + traffic capture + evidence binding | `egress_guard.py` scope allowlist, metadata/link-local hard deny, DNS pinning, NoiseGovernor (token bucket/backoff/dedupe/host slots), denial log; `traffic.py` masked content-addressed blobs, recording HTTP proxy, replay/retest, evidence links; fail-closed finding lifecycle (verified requires replayable evidence) | ✅ |
| Portable tool manager + 5-rung resolution ladder | `tools/manifest.json` (22 candidates) + `tool_manager.py` + `tool_resolver.py` + `tools/capabilities.json`: (1) PATH non-root tool via sandbox; (2) pinned portable manifest entry — HTTPS trusted hosts, redirect check, re-hash before safe extraction, explicit approval, per-task sandbox PATH; unpinned entries refused with missing pin fields; (3) installed-but-root tool through risk classifier + native-TTY sudo gate; (4) read-only package search (`apt-cache`/`dnf`/`pacman`/`zypper`) shows candidates, install only on explicit confirmation through the same risk+sudo gate; (5) unavailable → report + capability-map alternative (17 jobs) substituted by the planner. Every rung logged as audit + `tool_resolution` trace. CLI `tools resolve|package-search|capabilities` + GUI API `/api/tools/capabilities|package-search|resolve`. Manifest ships unpinned until a verified pin is supplied via override (no fabricated checksums) | ✅ |
| File tools confined to workspace | `search_tools._resolve` rejects traversal; GUI workspace additionally hides/denies `.env*` (except `.env.example`), `.git`, `data/`, caches | ✅ |
| YOLO flags (`-y`/`-yy`) | Not needed; scope/privilege gates are deterministic and cannot be bypassed by a flag | — |

## 5. Orchestration: parallel subagents

| Capability | Here | Status |
|---|---|---|
| Parallel subagents | asyncio DAG `TaskGraph` + bounded `Scheduler`; env/tool/research tasks in parallel, then per-target web/recon agents in parallel, then validation/reporting; measured 2-target live run wall 74 s vs 143 s sequential (1.93×). **Per-target specialist swarm** (`swarm.py`): `llm-planner` + `passive-auditor`; then `xss-agent-1..N` (sharded), `sqli-agent`, `auth-bypass-agent`, `redirect-agent`, `traversal-agent`, `api-exposure-agent`, `csrf-agent` all run concurrently with different jobs, bounded width `AGENTIC_KALI_SWARM_WIDTH` (default 8), fault isolation; then `llm-analyst`. Live Juice Shop swarm run: 10 sub-agents, 0 failures, 54 s. Swarm benchmark: 24 heterogeneous jobs width 1→4.72 s vs width 8→0.715 s (6.61×) vs width 24→0.351 s (13.45×). GUI Tasks page renders the sub-agent grid. **Closed-loop parallel hypothesis workers** (`planner_loop.py`): discovered parameters without findings fan out into per-technique `exploit_attempt` intents; each completion writes trace/evidence/graph edges immediately for concurrent siblings; failed/timed-out workers become `exhausted` (own branch only) without cancelling siblings; atomic budget reservation + wall-clock deadline keep global budgets a ceiling across all workers; external-tool workers fall back to capability-map alternative techniques | ✅ |
| Parent/child agent dependency handling | Dependencies + blocked/failed isolation (unit-tested; benchmark fault-isolation check) | ✅ |
| Fan-out sized to server slots | Bounded by `AGENTIC_KALI_MAX_PARALLEL` and per-target HTTP semaphore/rate limiter (server slot metadata not exposed by Token Harbor) | ◐ |
| Agent dispatch/send/status like Crush | No interactive subagent chat messages; GUI Tasks page shows live agent timeline/stats per assessment | ◐ |

## 6. Tools

| Area | Here | Status |
|---|---|---|
| Files: read/write/edit/glob/grep | `search_tools.py` (`read_file`, `write_file`, `edit_file`, `glob_search`, `grep_search`), GUI Workspace, TUI `/read` `/write` `/edit` `/glob` `/grep` | ✅ |
| Shell: commands, timeout, output cap, audit | GUI Shell panel (`/api/shell`), TUI `/bash` / `!cmd`, `Supervisor` for security tools; scrubbed env, timeouts, output caps, SQLite audit log; no background job streaming | ◐ |
| Web: websearch + webfetch via **OpenCode** providers | `research.py` provider registry: Exa, Firecrawl, Parallel, Tavily, TinyFish, Perplexity, Claude Agent + keyless DuckDuckGo; sticky session, cooldown/Retry-After failover, TTL cache, dedup; webfetch markdown/text/html with extraction; GUI Tools page, chat `/websearch` `/webfetch`, CLI `research search|fetch`; DuckDuckGo redirect URLs decoded | ✅ |
| MCP, skills, plugins | `extensibility.py`: skills (markdown/JSON, relevance-scored, untrusted-framed), shared memory (relevance + compaction), MCP stdio+HTTP client with exact-argv approval gate and redaction, worker plugins via entry points (disabled by default); CLI `skills/memory/mcp/plugins`, GUI Extensions | ✅ |
| Code intelligence (LSP), hooks | — (not needed for web pentest agent; no code copied from reference projects) | — |
| Planning: todo list | `/todo <text>`, `/todo done n`, `/todo undo n`, `/todo clear`, `/todos`; persisted in `session_meta`; shown in GUI conversation panel | ✅ |
| Built-in Crush slash commands (`/commit`, `/review`, …) | Replaced by security workflow commands (`/websearch`, `/webfetch`, `/compact`, `/permission`, `/todo`, `/report`, `/effort`, `/scope`, `/tools`) | ◐ |
| Natural conversational agent + tools | Chat is normal multi-turn conversation with session history + stored findings context; LLM tool-calling loop: `get_findings`, `get_report`, `run_assessment` (scope-gated), `http_probe` (scope-gated exploit/verify), `websearch`/`webfetch`, workspace file tools, `run_shell` (permission/privilege-gated); follow-up questions never trigger scans; natural post-scan reply + GUI follow-up chips; offline deterministic fallback | ✅ |
| Beyond web: server / host / code / bug bounty | ServerEngine (DNS, ports/services, risky services, TLS/certs, web swarm), HostAuditEngine (blue-team Linux hardening), CodeAuditEngine (secrets, injection sinks, software/config), senior red+blue-team persona in chat, `--scope-file` program scope with exclusions, `report --format bounty` submission pack, `audit-host`/`audit-code` commands | ✅ |
| Web vulnerability assessment (our differentiator) | `websec_http`, `websec_passive`, `websec_active`, `websec_engine`: crawler + JS endpoint extraction, passive checks, DeepSeek planner, active PoCs (XSS/SQLi/login bypass/open redirect/traversal/API exposure/CSRF), DeepSeek analyst, evidence + reports | ✅ |

## 7. UI / CLI / platform

| Capability | Here | Status |
|---|---|---|
| Background GUI + stop | `python3 cyber-agent.py` (any Linux distro) starts the server detached in the background, waits for health, opens the default browser and returns the terminal; prints `Stop: python3 cyber-agent.py --stop`; PID/URL in `data/webui.json`, logs in `data/webui.log`; duplicate start reuses running server; `--foreground` blocks; `tui` alias; `main.py` compatibility shim (incl. `python3 main.py --stop`) | ✅ |
| Iterative browser GUI (ARTEX theme, dark default) | `webui.py` (stdlib HTTP server + asyncio loop, REST + polling jobs) + `web_static/` SPA: sidebar Functions/System, Chat with conversation list + bubbles + tool activity + `/` slash autocomplete palette, Tasks timeline + **sub-agent swarm grid**, Findings stat cards/filters/expandable evidence + **Evidence replay** (`/findings/<id>/evidence`), Sessions (finding counts, delete/clear history), LLM & Models, Tools & Workspace + **Portable tool manager**, **Autonomy** (graph, todolist, typed intents, budgets, approval queue, finding lifecycle, egress denials), **Traces & Traffic** (searchable traces + masked exchange viewer), **Extensions** (skills/MCP/plugins/memory), Stats & Logs; dark theme default + light toggle; mobile layout | ✅ |
| Switch conversations while a turn is running | Per-conversation client job map (`S.running[key]`) + per-session server lock: switching/new conversation never stops the turn; pending card re-attaches on return, list shows **● working…**, background completion toast; independent chats can run concurrently | ✅ |
| Markdown rendering in chat | `renderMarkdown`/`renderMdChunk`: GFM tables (incl. blank lines between rows, alignment), ATX/setext headings, nested/task lists, blockquotes, `<hr>`, images, safe links, fenced code with language label + Copy; table cells and inline text HTML-escaped, unsafe link schemes (`javascript:`/`data:`) dropped; CRLF normalized | ✅ |
| Transparent agent activity (reasoning / tools / events) | Structured job `activity` records from `ChatSession.activity()`: model reasoning (`reasoning_content`/thinking, scan planner/analyst/summary), tool calls with arguments, tool results, compacting, tool discovery/install plans (distro package / portable download), scan stages + sub-agent swarm events, errors. GUI renders each step collapsed with a **+** toggle (expands to **−** and collapses again; state preserved while streaming), preview line in the header, monospace detail body | ✅ |
| Model selector follows GUI-configured models | Saving/activating an LLM profile pins `preferred`; rename/delete keep the pin in sync; top-bar selector lists profiles + connected servers + env providers and reflects manual pins immediately | ✅ |
| `run` one-shot / piped prompt / `--quiet` / `--effort` | `agentic-kali run "prompt" [--quiet] [--allow-target/--allow-domain/--allow-ip] [--effort] [-c/--session]`; generic prompt works when target pre-authorized on CLI | ✅ |
| `stats`, `usage`, `logs`, `dirs`, `session` | `stats [--json]` (persisted tokens/latency per model + purpose, store, last assessment), `logs`, `dirs`, `session …`; GUI Stats & Logs | ✅ |
| `-D/--data-dir`, `-C/--cwd` | Environment variables `AGENTIC_KALI_DATA_DIR` / `AGENTIC_KALI_DB` / `AGENTIC_KALI_WORKSPACE`; `dirs` prints them | ◐ |
| Any Linux distribution | os-release detection + package adapters (Debian/Ubuntu/Kali, Arch, Fedora, openSUSE, generic); stdlib only for core + GUI + background/stop lifecycle; works identically on non-Kali distros; Kali tools are auto-discovered when present | ✅ |
| Windows/macOS | Target is Linux; not tested on Windows/macOS | — |

## Notes on independence
ARTEX screenshots and Crush-Colab README were used for **design reference only**. No ARTEX (AGPL-3.0) or
Crush code was copied; the GUI, web engine and agent logic are clean-room Python. Websearch/webfetch
providers are the OpenCode-style system in `agentic_kali/research.py`; Crash Club web code is never imported.


## Review-driven improvements (session 2)

- **Reliability**: Python 3.11 f-string compatibility fix; progress tracker counts evidence
  rows, graph changes, verified/terminal findings, completed hypotheses, coverage growth and
  persistent assets; planner emits `planner_progress` events and avoids false exhaustion.
- **LLM Chief Planner**: advisory strategic intent proposals over the model router, strictly
  validated by deterministic code (typed kinds, scope, known finding IDs, payload allowlist,
  bypass-key stripping, bounded count/priority); deterministic lifecycle intents and
  conclusions remain authoritative; automatic deterministic fallback.
- **Sandbox/egress hardening**: seccomp-bpf deny-list + inet socket block, Landlock
  confinement on the degraded rlimit tier, best-effort cgroup v2, isolation level reporting,
  startup self-test, recording-proxy env injection for sandboxed HTTP tools, approval-required
  raw-socket tool class, classifier hardening for combined shell flags and command wrappers.
- **Evidence intelligence**: local-CA HTTPS MITM recording proxy, cookie import + headless
  Chromium CDP session capture, independent replay-based EvidenceValidator, dual-graph
  anchors + prior-asset reuse.
- **Ecosystem**: optional GPG signature verification for portable tools, memory provenance/
  confidence/expiry/dedupe/target isolation, outcome metrics, adversarial test suite in CI.

## Blue-team / SIEM / SOC pass (2026-12-27)

Cyber is now full-spectrum **red + blue + purple**; ARTEX remains pentest-only and has no equivalent of:

- **Telemetry ingestion**: host (auth.log, syslog, auditd, journald, osquery), network (Suricata EVE, Zeek,
  Cyber traffic capture), SIEM (Wazuh JSON/REST, CEF, LEEF, Elastic ECS, CloudTrail read-only) → one
  OCSF-style canonical event schema with MITRE ATT&CK tagging (`detect/`).
- **Detection engine**: Sigma-style YAML rules (27 starter rules, every one purple-verified), behavioral baselines, correlation chains
  (brute→success→sudo→outbound, port scan, DNS tunnel, C2 beacon, exfil, multi-source login, file-write
  burst), noisy-OR confidence fusion, auto-generated rules from verified red findings.
- **Shared red+blue graph**: alerts/detections/incidents live in the same SQLite store and asset graph as
  red findings; verified findings raise alert priority and vice versa.
- **Section 0 scope invariant**: every event/response resolves to confirmed scope/asset graph; out-of-scope
  is logged as "out of scope, no action taken"; no bypass flag; urgency cannot bypass it.
- **Governed response**: deterministic SAFE/CAUTION/DESTRUCTIVE classifier, observe-only default policy,
  approve-each / autonomous-low-risk, confidence thresholds, blast-radius guard, kill switch, approval
  queue bound to (action, target), rollback recorded before execution, verification, append-only
  hash-chained audit ledger, structured incident timeline.
- **Incident lifecycle + blue agents**: evidence-required transitions, triage/investigation/threat-intel/
  forensics/response/compliance agents, compliance mapping (guidance only).
- **Defender planner**: same validated-intent pipeline as the red planner with scope checks, bypass-key
  stripping, deterministic fallback and durable intents.
- **Unified Chief Security Planner**: one top-level planner classifying objectives into red / blue /
  combined / purple sub-plans, cross-informing through the shared graph, durable campaigns, closed-loop
  replan (verified finding without rule → purple validation; alert on vulnerable asset → escalated
  triage), and `UnifiedLoop` parallel red+blue siblings under one shared budget with failure isolation.
- **Cross-session continuity + real KPIs**: target-isolated prior-session context + session memory notes;
  MTTD, MTTR per risk tier, per-rule purple/triage TP-FP, and red→blue feedback rate surfaced in CLI/SOC UI.
- **Purple team + remediation**: safe synthetic adversary emulation, red-finding scenario verification,
  MITRE coverage matrix (`docs/DEFENSE_COVERAGE.md`), patch/config/dependency diffs with CVE/CVSS and
  staging-only apply (never auto-applied to production).
- **SOC UI + CLI**: WebUI SOC / Blue Team view + `/api/soc/*`; CLI `siem`, `detect`, `incident`, `respond`,
  `purple`, `patch`, `defend`.

Deliberate limitations (documented in `docs/BLUE_TEAM.md` §10): Sigma subset, lightweight baselines,
coarse governor fallback for rate limiting when no hook/WAF config is supplied, hook-dependent actions,
local SQLite event store, guidance-only compliance mapping. See `docs/PARITY.md` §9 for the full matrix.
