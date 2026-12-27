# Cyber Agent — Agentic Tool for Linux

**An autonomous, multi-agent cybersecurity assistant with an ARTEX-style browser GUI.**
Runs on **any Linux distribution** — Kali, Debian, Ubuntu, Arch, Fedora, openSUSE, Alpine, Mint, Parrot, … (Kali tools are auto-detected when present, and every distro gets package-manager-aware install plans). Clean-room Python, stdlib-first — no Docker, no GPU required.

- **Closed-loop autonomous planner** — durable todolist, typed intents, exploration + asset graphs, budgets, approvals, crash resume (`planner_loop.py`).
- **Native sandbox (no Docker)** — `bwrap` → `firejail` → `unshare` → `rlimit`, read-only root, hidden home, per-run scratch, cap-drop, no network by default, no off switch.
- **Evidence-driven findings** — masked content-addressed traffic capture, evidence bound to findings, replay, retest, fail-closed lifecycle (a finding cannot be `verified` without replayable proof).
- **Governed autonomy** — scope-derived egress allowlist, DNS pinning, noise governor, HITL approval queue, per-task budgets; deterministic guards cannot be overridden by the model.
- **Portable tool manager + extensibility** — manifest-driven verified downloads, per-task sandbox PATH, skills, shared memory, approval-gated MCP client, worker plugins.
- **Blue team / SIEM / SOC (full-spectrum red + blue + purple)** — pluggable telemetry connectors (auth.log, syslog, auditd, journald, osquery, Suricata EVE, Zeek, CEF, LEEF, Wazuh, Elastic ECS, CloudTrail, traffic capture), Sigma-style YAML detections mapped to MITRE ATT&CK, behavioral baselines + correlation chains + confidence fusion, incident lifecycle with timeline, governed response actions (SAFE/CAUTION/DESTRUCTIVE, rollback, kill switch, append-only hash-chained audit), purple-team coverage, and patch/remediation suggestions.

> *The LLM reasons. The system provides tools, knowledge, execution, verification, memory and safety.*
> The model is never the authority on permission: a deterministic scope + privilege guard decides what may run.

![Chat](docs/screenshots/chat.png)

## Quick start (zero experience)

```bash
cd Cyber_Agentic_Tool          # repository name (or your local checkout folder)
python3 cyber-agent.py          # starts the GUI server in the background + opens your browser
```

The command **returns your terminal immediately** (no Ctrl+C needed) and prints:

```text
Open:  http://127.0.0.1:8787/
Stop:  python3 cyber-agent.py --stop
```

The browser opens automatically. You can keep using the terminal for other commands; the server keeps running
in the background (`data/webui.json` records its PID/port, logs go to `data/webui.log`).
To stop it later: **`python3 cyber-agent.py --stop`** (the old `python3 cyber-agent.py ...` / `python3 cyber-agent.py --stop` still works as a compatibility shim).
Running `python3 cyber-agent.py` while it is already up just reopens the browser at the running server.
Prefer a classic foreground server? `python3 cyber-agent.py gui --foreground` (Ctrl+C stops it).

Type a normal prompt in the chat box, for example:

```
find vulnerabilities or bugs for https://public-firing-range.appspot.com/
```

**Safety gate:** a new public target is never scanned silently. The agent replies
*"Before I scan … confirm you have explicit authorization"*; click **✓ I'm authorized — scan it** (or type `yes`).
Only test systems you own or are explicitly authorized to test.

What happens next (visible live in the chat and the **Tasks** page):
1. The target is crawled (links, forms, scripts/JS bundles, robots/sitemap) at a polite rate limit.
2. Passive checks run (headers, cookies, CORS, exposed files, directory listings, client-side secrets).
3. **DeepSeek** (or any connected model) plans the highest-value probes from the crawl summary.
4. Deterministic proof-of-concept probes run in parallel: reflected XSS, SQL injection (error/boolean/login
   bypass), open redirect, path traversal, unauthenticated API exposure, JSON API login bypass + exploit chain.
5. The model explains every confirmed finding in plain language; a full evidence-backed report is saved.

Then explore:
- **Findings** — severity cards, filters, expandable evidence + "Why it matters" + "How to fix it", and **Evidence replay** (`/findings/<id>/evidence`) showing the captured request/response and bound evidence rows.
- **Tasks** — per-assessment agent timeline, scan metrics, LLM timings/tokens, full report.
- **Autonomy** — closed-loop planner state: exploration graph, todolist, typed intents, budgets, human approval queue (Approve/Deny), finding lifecycle, retest, egress denials.
- **Traces & Traffic** — searchable cross-worker execution traces and a masked HTTP exchange viewer.
- **Extensions** — skills, MCP servers, worker plugins, shared memory notes.
- **Sessions** — resume any conversation (transcript, confirmed scope, permission, last assessment).
- **LLM & Models** — LLM profiles (cloud API providers + local servers, add/edit/test/fetch models, failover pool), quick-connect servers, effort, permission, OpenCode search providers.
- **Tools & Workspace** — OpenCode websearch/webfetch, installed Kali tools, **portable tool manager** (manifest + sha256 verification, explicit approval), workspace editor, gated shell.
- **Stats & Logs** — persisted token usage, latency, cache hit ratio, audit log.

| Findings | Tasks (incl. sub-agent swarm) |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![Tasks](docs/screenshots/tasks.png) |

| LLM & Models | Tools & Workspace |
|---|---|
| ![Models](docs/screenshots/models.png) | ![Tools](docs/screenshots/tools.png) |

### GUI options

```bash
python3 cyber-agent.py gui --port 8787 --no-open                    # choose port / don't auto-open browser
python3 cyber-agent.py gui --allow-domain your-lab.local --effort xhigh   # pre-authorize a lab host
python3 cyber-agent.py --stop                                      # stop the background server
python3 cyber-agent.py gui --foreground                            # blocking mode (Ctrl+C stops)
python3 cyber-agent.py tui                                         # alias for the same browser GUI
python3 cyber-agent.py run "find vulnerabilities or bugs for this website" \
    --allow-target https://your-lab.local/ --quiet                 # one-shot CLI (no browser)
```

### Chat naturally — not a command robot

The chat is a real conversation between you and the AI agent, like Crush-Colab/OpenCode/ARTEX:
- Give a task normally (`find vulnerabilities or bugs for https://your-lab-site`). The agent explains what it is
  doing, runs the swarm, and then talks to you about what it found (highlighting the top issues and how they were
  verified) instead of dumping a rigid status template. After a scan, clickable follow-ups appear:
  **Explain the top finding**, **How do I exploit it? (authorized lab)**, **How do I fix it?**, **Give me the report**.
- Keep asking anything: *"bro, you find that vulnerability? explain the vulnerability"*, *"show me the proof"*,
  *"how would a red teamer exploit this?"*, *"what's the impact?"*, *"how do I fix it?"*, or general security
  questions. These are normal chat — they do **not** re-trigger scans.
- The model receives the conversation history **plus the stored evidence-backed findings of this session** and can
  call tools itself: `get_findings`, `get_report`, `run_assessment` (authorized scope only), `http_probe` (scoped
  exploit/verification requests), `websearch`/`webfetch` (OpenCode providers), workspace `read/write/edit_file`, and
  `run_shell` (permission-gated). So it can explain a finding from evidence, give concrete exploitation steps/PoCs
  and even run scoped follow-up probes for your authorized pentest/red-team work.
- Offline (mock provider) the agent still answers follow-ups deterministically from the stored findings
  (explanation, PoC/payload, fix). See `benchmark_logs/live_chat_explain.txt` and `live_chat_exploit.txt` for real
  DeepSeek follow-up answers about the Juice Shop SQLi/login and `/ftp/` findings.
- **Conversations are independent.** You can switch to another conversation (or start a new one) while the agent is
  still working in the current one — the turn keeps running in the background and its pending card re-attaches when
  you come back. The conversation list marks running conversations with **● working…**, and a toast tells you when a
  background turn finishes. Each conversation has its own job/queue, so a slow scan never blocks other chats.
- **Clean markdown output** — assistant replies render GFM tables, headings, nested/task lists, blockquotes,
  horizontal rules, links/images and fenced code blocks (with a language tag and **Copy** button) instead of raw
  `|`, `---` or ```` ``` ```` noise. All model/page text is HTML-escaped before rendering and links are restricted
  to safe schemes (`http(s)`, `mailto`, `#`, relative), so reply content cannot inject HTML or `javascript:` links.
- **Transparent agent activity (collapsible + / −)** — while the agent works and after it finishes, every step is
  listed compactly: **🧠 Reasoning** (the model's `reasoning_content`/thinking blocks), **🔧 Tool call** (tool name +
  arguments), **📤 Tool result** (what the tool returned), plus **⚙ actions/events** such as *Compacting
  conversation*, tool discovery/install plans, scan stages, sub-agent swarm events and errors. Everything starts
  **collapsed** with a **+** button; click **+** beside a row to expand its details (button turns **−**) and click
  **−** to collapse it again. Expansion state is kept while the turn streams. The same transparency is wired through
  the scan pipeline: planner/analyst/summary reasoning, per-task start/finish events, and tool discovery/install
  plans (official package or portable download plan) are emitted as structured activity (job API: `activity`).

### Slash commands (type `/` in the chat box — an autocomplete palette appears)

| Command | What it does |
|---|---|
| `/connect <url> [name] [--api-key KEY]` | Connect a **Colab tunnel**, Ollama, LM Studio or any OpenAI-compatible server; probes `/v1/models` + `/props`, saves it (0600, key hidden in history), pins it as preferred. Example: `/connect https://xxx.trycloudflare.com colab --api-key sk-...` |
| `/disconnect <name>` | Remove a manually connected server |
| `/models [name]` (`/model`, `/servers`) | Probe all servers (model, context, vision, effort tiers, latency); with a name pins preferred |
| `/effort <off\|low\|medium\|high\|xhigh\|max>` | Reasoning effort (xhigh = max; `max` is accepted as an alias) |
| `/thinking <on\|off>` | Toggle model thinking/reasoning (`off` disables it; `on` restores default xhigh) |
| `/permission <ask\|auto\|full>` | Permission ladder (scope confirmation always required for new targets) |
| `/searchproviders`, `/searchprovider <id\|random\|false>` | OpenCode websearch provider list / selection |
| `/websearch <query>`, `/webfetch <url> [format]` | OpenCode web research tools |
| `/todo <text>`, `/todos`, `/todo done <n>`, `/todo clear` | Persistent session to-dos |
| `/compact`, `/session`, `/scope`, `/tools`, `/report`, `/help` | Context compaction, session info, scope, tools, report, help |

The same controls are also in the GUI top bar (Model / Effort / Permission) and the **LLM & Models** page.

### History is saved — and deletable

- Every conversation, message, assessment, finding, evidence record, report, todo and token/latency metric is
  stored in SQLite (`data/agentic_kali.db`, WAL). Reopening `python3 cyber-agent.py` restores your latest
  conversation automatically and lists all previous ones in **Chat** → conversation list and **Sessions**.
- Each conversation keeps its linked assessments/findings (`View findings (N)`, `Open report`, `Task timeline`
  buttons are restored in the transcript when you come back).
- **Delete one conversation:** Sessions → **Delete** removes that conversation **and its findings/report/evidence**
  (shared assessments are preserved). **Delete all history:** Sessions → **Clear all history** wipes conversations,
  assessments, findings, evidence and tasks. CLI: `python3 cyber-agent.py session delete <id>` (same cascade).
- API keys typed into `/connect ... --api-key ...` are redacted before being stored in conversation history.

## LLM profiles (GUI → LLM & Models → **+ Add LLM profile**)

ARTEX-style named provider configurations for cloud APIs and local servers — stored in
`data/llm_profiles.json` (mode 0600, gitignored). API keys are **write-only**: the API only ever returns
`key_set` + a short hint (`••••1234`), and a blank key on edit keeps the saved key only when the
format/endpoint/proxy route is unchanged.

### Add a cloud provider in 30 seconds

1. Open **LLM & Models → + Add LLM profile**.
2. Pick a **Model preset** (optional — fills model, format and context window) or type the model id.
3. Choose the **Format**: `openai` for Token Harbor / OpenRouter / Gemini / DeepSeek / Qwen / Groq / LM Studio,
   `openai-responses` for OpenAI reasoning models, `anthropic` for Claude, `ollama` for a local Ollama server.
4. Paste your **API key** (not needed for Ollama or localhost endpoints).
5. Click **⇣ Fetch models** to load the endpoint's model list (or keep the preset id), then **⚡ Test connection** —
   you should see `✓ Connected in … ms · model … · reply: “…”`.
6. Click **Save** (the first profile auto-activates) or **Save & activate**. The active profile heads the failover
   pool and is **pinned as the preferred model**, so the top-bar **Model** selector immediately shows and uses it.
   Every profile card except the one currently in use has **★ Use this model** (left of **⚡ Test**) — click it to
   switch to that model and pin it as preferred; once selected the button disappears from that card. Selecting a
   different model in the top-bar selector brings it back (you can also pick any model in the top-bar selector). Set **Pool priority** on backups and add as
   many providers as you like. Renaming or deleting the pinned profile keeps the pin in sync.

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
| **Format** | `openai` (OpenAI-compatible chat completions: Token Harbor, OpenRouter, Gemini, DeepSeek, Qwen, Groq, LM Studio, llama.cpp), `openai-responses` (OpenAI Responses API), `anthropic` (Anthropic Messages API, `x-api-key` + `anthropic-version`), `ollama` (keyless local server) |
| **Model preset** | One-click model catalog (Claude, GPT, Gemini, DeepSeek, Kimi, Qwen, Grok, Mistral, GLM, MiniMax, Token Harbor free) fills model + format + context window, and suggests the official base URL while the field is empty |
| **⇣ Fetch models** | Calls the format's model-list endpoint (`/models`, Anthropic `/v1/models` with OpenAI-path fallback for `/anthropic` gateways, Ollama `/v1/models`) and returns ids + context/output limits |
| **⚡ Test connection** | Sends a real minimal completion using the profile's own streaming mode, thinking/effort settings and max-token field; shows latency, model and the actual reply (empty reply = failure) |
| **Base URL / proxy / API key** | Empty base URL = format default; explicit paths (`/v1beta/openai`, `/api/paas/v4`) are preserved; proxy credentials are masked in responses |
| **Reasoning effort / thinking** | `off|low|medium|high|xhigh` (alias `max`); Anthropic `thinking: enabled/disabled`; mapped to `reasoning_effort` (OpenAI), `reasoning.effort` (Responses) or `output_config.effort` + `thinking` (Anthropic) |
| **Max output tokens / field** | Per-reply cap; `max_tokens` or `max_completion_tokens` (OpenAI reasoning models, `openai` format only) |
| **Streaming / timeout / context K** | SSE on/off (tested with the same mode), per-request timeout (`0` inherit, `-1` none), local context window in K tokens (0 = auto) |
| **Priority / exclude / active** | Active profile heads the failover pool, then priority high → low. Hard failures (401/402/403/404/400/422) cool down immediately; transient failures after 3 in a row; cooldowns 60s → 5min → 30min; **Recover now** / **Reset all breakers** clear them |
| **Pricing (EUR / 1M tokens)** | Input/output/cache-read/cache-write, for cost estimates |
| **Advanced** | Extra body JSON (Responses only), custom headers (`Name: Value` lines, auth/transport headers rejected), custom user agent |

The same profiles are used by chat, the planner/analyst swarm and every GUI session; the legacy
quick-connect form (`data/model_servers.json`) and `.env` providers remain supported and are shown under
**Connected servers & environment providers**.

### Edit / delete connected servers & environment providers

Every card under **Connected servers & environment providers** (except the offline `mock` fallback) has
**Edit** and **Delete / Remove** actions:

- **Edit** — change **name, model, base URL, API key and reasoning effort**. The API key is write-only:
  the field shows a hint (`saved ••••1234`) and leaving it blank keeps the saved key. Changing the base URL of
  a cloud provider requires entering the key again (a saved credential is never silently sent to a new host).
- **Environment providers** (`token_harbor`, `openrouter`, `openai`, `local`, `lmstudio`, `colab` from `.env`):
  edits are saved as local overrides in `data/env_providers.json` (mode 0600, gitignored) on top of `.env`, so
  you never have to hand-edit `.env` from the GUI. **Delete** hides the provider; a
  **↺ Restore hidden environment providers** button appears under the grid to bring it back (with its overrides).
  Environment fallback keys stay available as fallbacks when you set a new primary key.
- **Quick-connected servers** (Colab tunnel / Ollama / LM Studio / llama.cpp added with the form or `/connect`):
  edits update `data/model_servers.json` (0600); **Remove** deletes the entry.
- Name collisions between profiles, connected servers and environment providers are rejected; `mock` is reserved.

### Provider API (used by the GUI; usable from scripts)

All mutating requests require the header `X-Requested-With: agentic-kali` (CSRF guard); the server binds
`127.0.0.1` by default.

| Method & path | Purpose |
|---|---|
| `GET /api/llm/profiles` | List profiles (masked: `key_set`, `api_key_hint`, masked proxy), active id, pool, catalog |
| `POST /api/llm/profiles` | Create/update a profile (`id` updates; blank `api_key` keeps the saved key on the same route; `activate: true` also activates) |
| `POST /api/llm/profiles/active` · `DELETE /api/llm/profiles/<id>` | Activate / delete a profile |
| `POST /api/llm/test` | Test connection: `{"profile_id": "…"}` (saved profile, stored key) or form fields; returns `ok`, `latency_ms`, `model`, `reply`, `error` |
| `POST /api/llm/models` | Fetch model ids + context/output limits from the endpoint (`profile_id` or form fields) |
| `GET /api/llm/pool` · `POST /api/llm/pool/reset` | Failover order + breaker state; clear one/all breakers |
| `POST /api/providers/update` | Edit an env/registry provider: `{kind: "env"|"registry", provider_id, name, base_url, model, api_key, effort}` (blank key keeps the saved key on the same route) |
| `POST /api/providers/delete` | Delete/hide a provider: `{kind: "env"|"registry", provider_id}` (`mock` is refused) |
| `POST /api/providers/restore` | Re-enable deleted environment providers (`{}` for all, or `{provider_id}`) |

Example: create a Token Harbor profile and test it without touching the browser:

```bash
curl -s -X POST http://127.0.0.1:8787/api/llm/profiles \
  -H 'Content-Type: application/json' -H 'X-Requested-With: agentic-kali' \
  -d '{"name":"token-harbor","format":"openai","model":"deepseek-v4.1-flash:free",
       "base_url":"https://tokenharbor.ai/v1","api_key":"YOUR_KEY","reasoning_effort":"xhigh"}'
curl -s -X POST http://127.0.0.1:8787/api/llm/test \
  -H 'Content-Type: application/json' -H 'X-Requested-With: agentic-kali' \
  -d '{"profile_id":"p_…"}'
```

## Configure Token Harbor (recommended cloud provider)

1. Copy `.env.example` → `.env` and `chmod 600 .env`. `.env` is gitignored; keys are never printed or written to reports.
2. Fill in:
   ```dotenv
   TOKEN_HARBOR_BASE_URL=https://tokenharbor.ai/v1
   TOKEN_HARBOR_API_KEY=...                 # primary key
   TOKEN_HARBOR_API_KEY_FALLBACK=...        # optional/second key, retried automatically on 401/402/403/429
   TOKEN_HARBOR_MODEL=deepseek-v4.1-flash:free
   TOKEN_HARBOR_EFFORT=xhigh                # low | medium | high | xhigh (alias: max) | off
   TOKEN_HARBOR_API_KEY_2=...               # optional extra fallback
   ```
3. Check it:
   ```bash
   python3 cyber-agent.py models     # shows reachable, model, 1.0M context, effort tiers, latency (never keys)
   python3 cyber-agent.py doctor     # environment + providers + DB counts
   ```
   If the free allowance runs out (HTTP 429) the next key in the chain is tried automatically.

Prefer the GUI **LLM profiles** above for cloud API keys, model presets, Anthropic/Responses formats and failover.
Quick-connect and env options still work: Colab tunnel / Ollama / LM Studio / llama.cpp (`/connect` in the GUI,
`python3 cyber-agent.py connect <url> [name] [--api-key K]`, or `COLAB_MODEL_URL` / `LOCAL_MODEL_URL` in `.env`),
plus `OPENROUTER_API_KEY` / `OPENAI_API_KEY` in `.env`. With no keys at all, the offline **mock provider** keeps
the app usable for learning.

**Reasoning effort**: change it from the GUI top bar / Models page, chat `/effort low|xhigh|off`, or
`--effort` on the CLI. The agent passes `reasoning_effort` to the model; `off` omits it.

**Permission modes** (GUI selector or `/permission`):
- `ask` — confirm every scan; shell is disabled until you switch.
- `auto` (default) — scope-confirmed scans run; workspace shell is allowed.
- `full` — same scope gate as auto; root/destructive system commands are **always** refused.
Scope confirmation for a brand-new target is required in every mode.

## OpenCode websearch & webfetch

Web research uses an OpenCode-style provider registry implemented in `agentic_kali/research.py`
(**never** Crash Club code):

- Providers: **Exa, Firecrawl, Parallel, Tavily, TinyFish, Perplexity, Claude Agent** (when configured)
  plus keyless **DuckDuckGo** fallback. Random/sticky session selection with cooldown + `Retry-After`
  failover; TTL cache, request dedup, bounded responses, untrusted-content framing.
- `webfetch` returns `markdown`, `text` or `html` with main-text extraction.
- Use it in the GUI **Tools & Workspace** page, chat `/websearch <query>` / `/webfetch <url> [format]`,
  TUI-era commands, or CLI: `python3 cyber-agent.py research search "nmap NSE"` / `research fetch <url>`.
- Choose a provider in **LLM & Models → OpenCode websearch & webfetch providers** (or `SEARCH_PROVIDER` in `.env`).

## A senior specialist in your corner

The chat persona is a **senior cybersecurity specialist with 20+ years of red-team, blue-team, bug-bounty, AppSec and
Linux experience** — equal parts seasoned friend and patient professor. It matches your tone, explains fundamentals,
reasons out loud when helpful, shares practical judgment (scope, manual verification, duplicates, severity), and never
talks like a form. It is **one agent** with specialist sub-agent swarms for hands-on work across the whole security
lifecycle:

| Domain | What the agent can do | Command / prompt |
|---|---|---|
| Web apps & APIs | crawl, JS endpoint discovery, DeepSeek planner, XSS, SQLi (error/boolean/login/JSON API), open redirect, path traversal, API exposure, exploit chain, headers/CORS/exposed files, evidence report | `find vulnerabilities or bugs for https://target` |
| Server pentesting | DNS, nmap `-sV` (or pure-Python TCP fallback), risky services (Redis/Docker/DB/SMB/RDP/Telnet…), TLS/certificate review, version disclosure, then full web swarm on discovered web ports | `pentest server 10.0.0.5` (authorized scope) / `assess --target 10.0.0.5` |
| Source code / software | static secrets (masked), SQLi/injection sinks, eval/deserialization/command exec, XSS sinks, TLS verify off, debug/chmod 777, missing lockfiles, committed `.env` secrets | `/code_audit` tool · `audit-code [path]` · chat `audit this codebase` |
| Linux host / blue team | SSH config, UID 0 accounts, shadow permissions, NOPASSWD sudo, firewall status, kernel sysctls, listening sensitive services, SUID review | chat `audit my host` / `blue team audit` · `audit-host` |
| Bug bounty | program scope file (`--scope-file program.json`: domains/ips/urls/exclude) with strict exclusion enforcement, evidence-backed findings, submission-ready pack | `report <id> --format bounty` |
| Knowledge & research | OpenCode websearch/webfetch, installed Kali tool discovery, installer plans with approval, scoped `http_probe`/`run_shell` tools in chat | ask anything |

**Bug bounty workflow (honest, no hype):** real payouts depend on the program, competition and **manual validation**.
Use the program's scope file so out-of-scope hosts are blocked deterministically; never test outside the program rules;
validate every finding by hand and check for duplicates before submitting; redact PII/secrets; only send minimal
proof-of-concept evidence. `report <id> --format bounty` produces a submission pack (title, severity, steps, payload,
evidence, impact, fix, checklist). This tool helps you find and verify candidates faster — it does not guarantee
accepted reports.

## Specialist sub-agent swarm (parallel, heterogeneous work)

One goal is split across **specialist sub-agents that do different jobs at the same time**, coordinated by a
bounded asyncio swarm runner (`agentic_kali/swarm.py`) and the DAG orchestrator (`orchestrator.py`):

1. **Orchestrator DAG** (per assessment): `environment`, `tool-discovery`, `research`, plus one **web/recon agent
   per target** run concurrently (bounded by `AGENTIC_KALI_MAX_PARALLEL`), then `validation`, then `reporting`.
2. **Per-target specialist swarm** (after a quick crawl):
   - **Recon phase (parallel):** `passive-auditor` (headers, cookies, CORS, exposed files, directory listings, JS
     secrets, comments) + `llm-planner` (DeepSeek decomposes crawl into focus probes / API candidates).
   - **Active phase (parallel, heterogeneous):** `xss-agent-1..N` (sharded XSS endpoints, context-aware),
     `sqli-agent` (error/boolean SQLi), `auth-bypass-agent` (form login SQLi + JSON API login + token exploit
     chain), `redirect-agent` (open redirect), `traversal-agent` (path traversal), `api-exposure-agent`
     (unauthenticated APIs from JS), `csrf-agent`.
   - **Analysis phase:** `llm-analyst` explains every finding in beginner language.
3. Each sub-agent has its own name, role, job, status, timing, finding count and error; **one failure never stops
   the others** (fault isolation). Swarm width (`AGENTIC_KALI_SWARM_WIDTH`, default 8) bounds concurrency; XSS
   shards (`AGENTIC_KALI_SWARM_SHARDS`, default 2) scale endpoint coverage. Every HTTP request still passes the
   shared scope check, token-bucket rate limiter and concurrency semaphore.
4. The **Tasks** page shows the full sub-agent grid for each assessment (role, job, status, duration, findings)
   and the measured parallel vs sequential time.

Typical numbers (see `docs/EVALUATION_REPORT.md`, `benchmark_logs/swarm_benchmark.txt`):
- 24 heterogeneous simulated specialist jobs: width 1 → 4.72 s, width 8 → 0.715 s (6.61×), width 12 → 0.543 s (8.69×), width 24 → 0.351 s (13.45×).
- Two-target live assessment (Firing Range + Altoro, real DeepSeek): **74 s wall vs 143 s sequential (1.93×)**.
- Live Juice Shop with the specialist swarm: **54 s wall**, 10 sub-agents (10 completed, 0 failed), 4 high findings
  including the SQLi login bypass → admin token → user-data exposure chain and confidential `/ftp/` listing.

## Autonomous closed-loop planner, native sandbox & evidence pipeline

The default assessment engine is now a persistent, event-driven planner (`agentic_kali/planner_loop.py`)
instead of a one-shot DAG. The legacy fixed-DAG pipeline is still available with `--legacy-planner`
(or `AGENTIC_KALI_PLANNER=legacy`).

### Planner loop & durable state
- Each wake-up reads the current **goal, exploration graph, persistent assets, todolist, recent traces,
  findings, budgets, approvals, relevant skills and memory**, then emits typed intents only:
  `recon, probe, exploit_attempt, verify, retest, escalate_chain, seek_alternative, conclude`.
- **Trace-index dedupe** (`traces` + FTS5) prevents workers from repeating the same target/technique.
- **Finding lifecycle is fail-closed**: `suspected → confirmed → verified → reported → retested →
  fixed | still_present | regressed`. A transition requires a bound evidence row; `verified` requires
  replayable evidence (raw bytes or a trace-bound capture).
- **Budgets** (tokens, turns, tool calls, requests, wall clock, rate, host concurrency) and an
  **exhaustion detector** (N wake-ups without new graph edges/evidence) prevent runaway loops.
- **Crash resume**: `planner resume <assessment>` requeues interrupted intents from durable SQLite state
  without repeating completed work.
- SQLite schema v3 adds: `graph_nodes/edges`, `assets/asset_edges`, `graph_anchors`, `todolist`, `intents`,
  `traces` (+FTS5), `blobs`, `exchanges`, `evidence_links`, `approvals`, `budgets`, `auth_sessions`, `memory`.
- **Progress tracker** (`progress.py`): durable progress counts exploration graph nodes/edges, evidence rows,
  verified/terminal findings, completed hypotheses, coverage growth (targets/endpoints/params/services) and
  persistent assets. Traces, todolist churn and retries are excluded so a worker spinning on the same failing
  tool cannot mask a stall; new evidence alone counts as progress (fixes false "exhausted" conclusions).
- **Dual graph + anchors**: the persistent asset graph (`assets/asset_edges`) is linked to each per-assessment
  exploration graph (`graph_nodes/edges`) through `graph_anchors`; `store.asset_context(target)` joins them,
  and the planner reuses parameters from prior assessments' asset graph before rediscovering them.
- **LLM Chief Planner** (optional, `agentic_kali/chief_planner.py`): when a healthy non-mock model exists
  (`AGENTIC_KALI_LLM_PLANNER=auto|on|off`, default `auto`; `AGENTIC_KALI_LLM_PLANNER_TIMEOUT=20`;
  `AGENTIC_KALI_LLM_PLANNER_MAX_INTENTS=6`; `AGENTIC_KALI_LLM_PLANNER_MAX_TOKENS=3000`) it reads a compact untrusted-framed snapshot and proposes typed
  intents. Independent deterministic validation drops unknown kinds, out-of-scope targets, unknown finding
  IDs, malformed payloads and any approval/privilege-bypass keys (`approved`, `sudo`, `bypass_scope`,
  `skip_sandbox`, `password`, ...). Mandatory deterministic lifecycle intents are always kept, deterministic
  conclusions are authoritative, and timeout/invalid JSON/mock-only environments fall back to the
  deterministic planner. Decisions and rejected proposals are persisted as `planner` traces and counted
  against the token budget.
- **Independent Evidence Validator** (`evidence_validator.py`): before `verified`, a separate validator checks
  linked evidence rows, re-hashes every raw blob (tamper detection), requires trace-bound recorded exchanges
  with matching digests, and replays the exact request to confirm status/body (or proof markers). Verdicts are
  persisted as `evidence_validation` traces; any failure keeps the finding unverified.
- **Outcome metrics** (`metrics.py`): each finalized assessment records time to first discovery, time to first
  verified finding, independent reproduction rate, duplicate investigation rate, requests/tokens per verified
  finding, wall clock, peak RSS/CPU and recovery count (`result["metrics"]` + `metrics` trace).

### Native sandbox & egress governance (no Docker)
- `sandbox.py` auto-selects `bwrap → firejail → unshare -r -m -n -p → rlimit` and cannot be disabled
  (`AGENTIC_KALI_SANDBOX_BACKEND=off` is ignored). Every tool invocation and shell runs through it:
  read-only system dirs, hidden `/home` + `/root`, tmpfs `/tmp`, per-run writable scratch, `--cap-drop ALL`,
  network namespace isolated by default, rlimits, process-group kill on timeout, bounded output + sha256.
- **Hardening layers**: seccomp-bpf filter (dangerous syscall deny-list + inet socket block when
  `network=False`) on the `rlimit` pre-exec path and through an in-workspace exec helper for `bwrap`/`unshare`;
  Landlock filesystem confinement for `rlimit`; best-effort delegated cgroup v2 limits. Each result reports
  its actual isolation level (`strong` / `medium` / `degraded`, plus a `degraded` flag for `rlimit`) and the
  bootstrap records an `isolation` trace. `sandbox.self_test()` verifies workspace writes, host-file isolation
  and outbound network blocking at startup (`cyber-agent.py sandbox --probe` prints the full report).
- **Egress proxy for sandboxed tools**: the planner starts a recording proxy per assessment and injects
  `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (+ CA bundle when HTTPS interception is active) into sandboxed
  HTTP-capable tools. Raw-socket utilities (nmap, masscan, hping3, zmap, ...) cannot use an HTTP proxy and
  are handled as a separate approval-required class (`raw-socket:approval+scope`), never silently proxied.
- `egress_guard.py` derives a deny-by-default allowlist from the confirmed scope, hard-denies
  metadata/link-local/multicast addresses, resolves + pins DNS (rebinding protection), and logs every denial
  (`egress_denials`, visible in **Autonomy** and CLI).
- `NoiseGovernor` enforces per-host token bucket, concurrency slots, jitter, 429/503 backoff and request dedupe.
- `traffic.py` records every HTTP exchange through content-addressed masked blobs (Authorization, Cookie,
  Set-Cookie, API keys and tokens are masked at write time), and ships a stdlib asyncio recording proxy
  (`cyber-agent.py proxy`) with the same allowlist and pacing. With `mitm=True` and the `openssl` CLI it
  creates a local CA (`proxy_ca/`, 0700 dir, 0600 key), mints per-host leaf certificates and records
  allowlisted HTTPS CONNECT exchanges too; without openssl it falls back to allowlist-checked tunnel logging.
- **Authenticated sessions** (`auth_sessions.py`): import a Netscape `cookies.txt` or JSON cookie export
  (target-filtered, expired cookies dropped) or launch headless Chromium through the recording proxy and
  capture cookies over CDP using a stdlib WebSocket client. Stored sessions are applied to `HttpSession` and
  planner probes, and re-injected during evidence replay even though recorded Cookie headers are masked.
- Replay (`replay_exchange`) and retest (`retest_finding`) re-issue the exact proof through the same
  scope/egress client, diff the response, and update the finding's retest state.

### True parallel hypothesis workers
- A discovered parameter/endpoint with no finding yet is decomposed into independent
  `exploit_attempt` workers (XSS, SQLi, open-redirect, path-traversal, API-exposure), each with
  its own typed intent, objective and branch — they run concurrently under `max_parallel`.
- Each worker completion writes its trace, evidence and graph edges to SQLite **immediately**
  (first-completed write-back), so sibling workers still running can consume a discovered
  endpoint/asset from the shared exploration + asset graph without waiting for the batch.
- A worker that fails, times out (`worker_timeout`), or exhausts budget ends only its own branch
  and is recorded as intent status `exhausted` with its reason; siblings are never cancelled.
- Tool-call/request units are atomically reserved before dispatch and the task wall-clock
  deadline cancels remaining siblings, so global budgets remain a ceiling across ALL concurrent
  workers combined (never per-worker unbounded). Rate/host-concurrency budget knobs are applied
  to the shared `NoiseGovernor`.
- When a worker needs an external tool (e.g. sqlmap/dalfox), it goes through the resolution
  ladder below; an unavailable tool falls back to the capability map's alternative technique and
  the planner can requeue a typed `seek_alternative` substitution instead of stalling.

### Tool-resolution ladder & sudo safety gate
Every tool need is resolved deterministically (rung logged as audit + `tool_resolution` trace):
1. **T0 — PATH, no root**: already on PATH and runnable by the current user -> run directly
   through `sandbox.py`.
2. **T1 — pinned portable release**: `tools/manifest.json` entry with a real `sha256` pin
   (or local override) -> HTTPS trusted-host download, re-hash on disk before safe extraction,
   run through the sandbox. Unpinned entries are refused and the missing pin fields are reported.
3. **T2 — installed but needs root**: the fully-rendered argv goes through the hard-coded
   `privilege_gate.py` risk classifier (`SAFE` / `CAUTION` / `DESTRUCTIVE`). Destructive commands
   are refused outright; safe ones print the exact command and run as `sudo -- <argv>` with the
   operator's TTY inherited so **sudo itself** prompts. The agent never reads, captures, stores,
   logs or transmits the password (no `-S`, no stdin pipe). Without a TTY this rung is skipped.
4. **T3 — package manager search**: `apt-cache search` / `dnf search` / `pacman -Ss` /
   `zypper search` / `apk search -v` (read-only, no root). Candidates are shown; installation happens only after
   explicit confirmation and goes through the same risk classifier + native sudo gate.
5. **T4 — unavailable**: reported to the user/task log; the planner consults
   `tools/capabilities.json` and substitutes an alternative tool or internal technique.

The ladder is available from the CLI (`tools resolve`, `tools package-search`, `tools capabilities`),
the GUI **Tools → Capability map & resolution ladder** panel (resolve form with explicit
install/sudo approval checkboxes, package search, and the 17-job capability table), and the
JSON API (`/api/tools/resolve`, `/api/tools/package-search`, `/api/tools/capabilities`).

### Kali Linux in VMware (recommended environment)
- Run Cyber Agent inside a **Kali Linux VM in VMware** (NAT or bridged networking, snapshots
  recommended before system-level package installs or sudo tool runs). The host OS is never
  targeted by default; tools run in the guest.
- The app works on plain Debian/Ubuntu/Arch/Fedora/openSUSE too, but Kali already ships most
  security tools (nmap, sqlmap, nuclei, ffuf, gobuster, hydra, tcpdump, ...), so rung T0/T2
  usually satisfies requests without any download or package install.
- Never share host folders with untrusted tools without explicit approval; `sudo` prompts
  appear on the VM terminal (a graphical terminal is required for rung T2/T3).
- Take a VM snapshot before approving `CAUTION` package installations; the risk classifier
  always refuses `DESTRUCTIVE` commands (disk tools, recursive deletes of system dirs, firewall
  flushes, auth-database edits, core package removal, root shells).

### Portable tool manager
- `tools/manifest.json` defines 22 candidate tools (nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap,
  subfinder, amass, feroxbuster, nikto, whatweb, gobuster, dirsearch, masscan, tlsx, gau, waybackurls,
  assetfinder, gowitness, wpscan, pipx) with version, source, sha256, size, extract mode, bin path,
  verify command, license and trust tier.
- System/Kali tools are always preferred. Missing tools can be installed from a **pinned** manifest entry
  only after explicit approval (`--approved` or GUI confirmation): HTTPS trusted hosts only, redirect-host
  check, size cap, re-hash on disk **before** extraction, safe archive extraction (rejects traversal,
  absolute paths, symlinks, device nodes), verify/remove and per-task sandbox PATH mapping.
- **Optional GPG verification**: manifest entries may set `signature_url`, `gpg_key_url` and
  `gpg_key_fingerprint`; when present, the detached signature is verified with `gpg` in an isolated temporary
  keyring (0700) before extraction, the fingerprint pin is enforced, and the verification result is stored in
  `.installed.json` and re-checked by `verify`. Incomplete or failing signature configuration is rejected.
- **Honest note:** repo manifest entries ship **unpinned** (`sha256=""`) because checksums were not
  independently verified in this environment; unpinned entries are refused. Supply a verified pin via
  `data/tool_manifest_override.json` (or `AGENTIC_KALI_TOOL_MANIFEST_OVERRIDE`) to enable installation.

### Extensibility
- **Skills** — markdown/JSON skill files with triggers, targets, tools and prompt fragments; relevance-scored
  and framed as untrusted data (`UNTRUSTED_SKILL_DATA`).
- **Shared memory** — per-target/per-project notes with provenance (`source`, `client`), confidence scores,
  optional TTL/expiry (expired notes excluded from retrieval and purged on compaction), duplicate-content
  detection (same scope + normalized hash updates the existing row), freshness/confidence-weighted relevance
  retrieval, strict target/assessment scope isolation, untrusted framing (`UNTRUSTED_MEMORY_DATA`) and
  compaction; never auto-trusted as fact.
- **MCP** — stdio and HTTP JSON-RPC clients with exact-argv approval gate, per-server tool allowlist,
  secret redaction and trace records (`mcp servers|tools|call`).
- **Worker plugins** — Python entry points (`agentic_kali.workers`), disabled by default, explicit env
  opt-in/allowlist; results still pass through the normal guards and budgets.

### Blue team / SIEM / incident response (SOC)

Cyber is now a full-spectrum **red + blue + purple** platform: the same SQLite state and asset graph
serve offensive assessments and defensive operations. Full architecture: **`docs/BLUE_TEAM.md`**;
MITRE coverage table: **`docs/DEFENSE_COVERAGE.md`**; response risk-tier table:
**`docs/SECURITY_ARCHITECTURE.md`**.

- **Non-negotiable scope invariant** — every detection source and every response action must resolve to
  an asset already present in the confirmed scope or the persistent asset graph. Out-of-scope telemetry
  is logged and surfaced as `out of scope, no action taken`; there is no emergency/urgency bypass.
- **Telemetry ingestion (`agentic_kali/detect/`)** — pluggable connectors normalize to one OCSF-style
  canonical event schema with MITRE ATT&CK technique IDs: Linux auth.log/secure (sshd, sudo, su,
  useradd, cron, systemd), syslog, auditd (EXECVE/SYSCALL/USER_AUTH), journald JSON, osquery JSON,
  Suricata EVE JSON (alert/flow/dns/http/tls/fileinfo/ssh), Zeek TSV (conn/dns/http/ssl/files/notice/ssh),
  CEF, LEEF, Wazuh alerts (JSON + read-only HTTPS REST pull), Elastic ECS, AWS CloudTrail records, and
  Cyber's own captured HTTP exchanges. Events are deduplicated and idempotent on re-ingest.
- **Detection engine (`detect/engine.py`, `detect/sigma.py`)** — stdlib Sigma-style YAML parser/evaluator
  (field modifiers `contains|startswith|endswith|re|exists|cidr|gt/gte/lt/lte|base64|all|windash`,
  boolean conditions, `1 of`/`all of`, `count(...) by ... >= N` aggregation). **27 starter rules** in
  `tools/detection_rules/` cover brute force, valid accounts, sudo, reverse shell, credential access,
  web exploitation, scanning, DNS tunneling, C2 beacon, account creation, cron persistence, log tampering,
  ransomware extension, cloud control-plane abuse, lateral remote-service login, exfil over C2, exfil over
  alternative protocol, ingress tool transfer, systemd persistence, autostart persistence, account
  manipulation, unsecured credentials, recovery inhibition, permission modification, session-cookie theft and
  local account discovery. Plus: per-host/per-user behavioral baselines
  (login hours, new process/destination, DGA DNS, new sudo users), correlation chains
  (brute force → success → sudo → outbound, port scan, DNS tunneling, C2 beacon regularity, exfil volume,
  multi-source logins, file-write burst), noisy-OR **confidence fusion** (a single weak signal never
  raises an alert) and local IOC matching.
- **Shared red+blue graph** — alerts/detections/incidents are written into the same `store.py` database
  and persistent asset graph as red-team findings. A verified finding on an asset raises the priority of
  alerts later seen touching that asset, and a new alert raises priority when a finding is linked
  (`detect.engine.link_finding_to_blue`). A verified red finding auto-generates a Sigma rule for the
  exploitation behavior (purple-team loop).
- **Incident lifecycle + blue specialist agents (`respond/incident.py`)** —
  `new → triaging → investigating → contained → eradicated → recovered → closed | false_positive`;
  every transition requires an append-only evidence row. Deterministic agents: triage, investigation
  (pivot events/host/network/identity, ATT&CK timeline, facts vs hypotheses), threat-intel enrichment
  (never auto-trusted), forensics snapshot, response planning, compliance mapping (NIST CSF 2.0,
  NIST SP 800-61, ISO 27001:2022, PCI-DSS 4.0, GDPR — guidance only, not a certification claim).
- **Governed response (`respond/risk.py`, `respond/policy.py`, `respond/actions.py`)** — deterministic
  three-tier classifier reusing `privilege_gate.py`'s pattern; urgency/emergency/override can never
  downgrade a tier:

  | Tier | Actions | Behaviour |
  |---|---|---|
  | **SAFE** | block IP/domain at egress (TTL), rate-limit at existing proxy/WAF/governor, snapshot forensic evidence, notify, raise priority, open incident, increase logging, enrich IOC | autonomous only under `autonomous_low_risk` policy when confidence ≥ threshold and within blast radius; logged + timeline entry |
  | **CAUTION** | isolate host (reversible nftables/iptables rule with rollback command), kill process by PID + full sha256 match, disable (not delete) account, quarantine file (move, reversible), rotate credential via existing hook, pause container | queued for explicit operator approval; never executes without approval; rollback path recorded before acting; outcome verified |
  | **DESTRUCTIVE** | wipe/reimage, restore backup, take production offline, delete data, cluster-wide rotation, delete account, pattern-match kills, unknown actions, blast radius > 1 asset | always refused for automation; surfaced as a human-only recommendation in the incident report |

- **Autonomy policy + kill switch** — per asset-class posture `observe_only` (default) → `approve_each`
  → `autonomous_low_risk`, confidence thresholds, blast-radius guard, red/blue simulation separation
  (simulated attacks never trigger real containment), and a single kill switch that pauses all
  state-changing actions and reverts to observe-only. Every detection, decision, action and rollback is
  written to an append-only, hash-chained `audit_log` (SQLite triggers block UPDATE/DELETE; chain
  verification detects tampering).
- **Defender planner (`defender_planner.py`)** — defensive objectives ("triage this alert") run through
  the same validated-intent pipeline as offensive ones: typed intents (`triage, investigate, snapshot,
  contain, eradicate, recover, close, false_positive, notify, patch_suggest, hunt, conclude`), durable
  intents, optional advisory LLM with deterministic validation (scope check, known IDs only, bypass-key
  stripping, priority clamp) and automatic fallback.
- **Patch / remediation (`respond/remediation.py`)** — concrete diff/config/dependency suggestions for
  SQLi (parameterized query), XSS (output encoding), path traversal, open redirect, SSRF, missing
  security headers, vulnerable dependencies (CVE/CVSS tagging) and generic findings; validation steps,
  rollback, detection rule and retest plan. **Never auto-applied**; optional staging-only apply + test
  in an explicitly supplied staging directory, production is refused.
- **Purple team (`respond/purple.py`)** — safe synthetic adversary emulation per MITRE technique,
  red-finding → auto rule → simulated event → verify blue detection fired, and a coverage matrix backed
  by stored `purple_test` evidence (`docs/DEFENSE_COVERAGE.md`). Every rule ships with a passing purple
  simulation: **27/46 catalogued techniques have a rule and 27/27 are purple-verified**, regenerated from the
  real harness with `scripts/generate_defense_coverage.py` (latest outcome also persisted in the
  `coverage_matrix` table).
- **Unified Chief Security Planner (`unified_planner.py`)** — one top-level planner over the existing red
  (`chief_planner.py`) and blue (`defender_planner.py`) domain sub-planners. It classifies an objective
  into red-only (`pentest this target`), blue-only (`triage this alert`, `monitor this environment`),
  combined (`assess and harden this asset` → offensive assessment + detection-coverage review) or purple
  (`validate detection coverage`), decomposes it into typed sub-plans, and cross-informs both sides through
  the shared asset graph (a verified finding on an asset escalates alerts on that asset; live alerts raise
  assessment priority). Campaign state is durable (`campaigns` table). The LLM is advisory only: the same
  provider-health check, untrusted-data snapshot framing, deterministic validation (authorized targets only,
  allowed domain/task names, bypass-key stripping, clamp) and transparent fallback as the other planners.
  **Closed loop:** after each worker round the planner re-reads the graph (`replan`); a verified finding
  with no detection rule adds a purple `rule_from_finding` sub-plan, a new in-scope alert adds/boosts a blue
  triage sub-plan, and every change is recorded in `replan_changes` + the audit ledger.
  **Durable three-tier hierarchy:** every Tier-1 sub-plan is persisted as a typed intent row under the
  campaign (`intents.task_id = campaign_id`) with the contract fields `{tier, domain, parent_campaign,
  subplan_id, runner/planner, target, constraints, budget, expected_evidence}` before dispatch and a
  result record on completion (`{intent_id, status, domain, ok, traces, evidence, graph_updates,
  next_suggestions}`). `campaign resume <id>` / `POST /api/campaigns/resume` resets crashed `running`
  sub-plans to `pending`, requeues their intents and finishes only what is left.
- **Concurrent campaign execution (`UnifiedLoop`)** — red and blue sub-plans run as parallel siblings under
  one shared campaign budget (wall-clock deadline/tokens/turns), with per-sibling failure isolation (one
  failing or exhausting never cancels the other) and a replan between rounds. See `docs/PLANNER_ARCHITECTURE.md`.
- **Cross-session continuity (`continuity.py`) + anchor-linked prior proofs** — prior findings, alerts,
  incidents, assets, purple coverage and memory for a target are loaded into each new campaign (strictly
  target-isolated, marked untrusted) and each red assessment persists a compact redacted session note so the
  next run starts from prior knowledge. `store.asset_context()` joins `graph_anchors` to exploration nodes,
  findings/evidence and cross-assessment intent traces so the planner snapshot, continuity view and LLM brief
  carry *"what has already been tried on this asset and what did it prove"*: proved findings, tested
  parameters, and prior attempts. The planner skips `(url, param, technique)` hypotheses already proven in a
  previous assessment instead of duplicating work.
- **Blue-team + purple KPIs (`metrics.collect_blue_kpis`)** — MTTD (alert time − earliest triggering event),
  MTTR per risk tier (SAFE/CAUTION/DESTRUCTIVE), per-rule true/false positives from purple tests and real
  triage outcomes (an alert or its incident marked `false_positive`), and the red→blue feedback rate (red
  findings on an asset followed by a blue alert on the same asset). Surfaced by `kpis` CLI and the SOC view.

### WebUI autonomy API (usable from scripts)
Mutating calls require `X-Requested-With: agentic-kali`.
| Method & path | Purpose |
|---|---|
| `GET /api/planner`, `GET /api/planner/<assessment>` | Planner list / full state (graph, todolist, intents, budget, approvals, findings, egress denials) |
| `GET /api/traces?assessment=&query=&kind=` | Search durable execution traces |
| `GET /api/traffic?assessment=`, `GET /api/traffic/<exchange>` | List / view masked captured exchanges |
| `GET /api/findings/<id>/evidence`, `GET /findings/<id>/evidence` | Evidence replay JSON / human-readable HTML page |
| `POST /api/findings/<id>/retest` | Replay the bound proof and update lifecycle |
| `GET /api/approvals`, `POST /api/approvals/decide` | HITL approval queue and decisions |
| `GET /api/tools/portable`, `POST /api/tools/install|verify|remove` | Portable tool manager (install requires `approved: true`) |
| `GET /api/tools/capabilities`, `GET /api/tools/package-search?q=`, `POST /api/tools/resolve` | Capability map, read-only package search, 5-rung tool-resolution ladder (install/sudo require explicit approval flags) |
| `GET /api/extensions`, `POST /api/memory`, `POST /api/memory/compact` | Skills/MCP/plugins/memory |
| `GET /api/soc/overview`, `/api/soc/events`, `/api/soc/alerts`, `/api/soc/incidents`, `/api/soc/incidents/<id>`, `/api/soc/board` | SOC overview, SIEM search, alerts, incident board/detail (timeline, plan, compliance) |
| `GET /api/soc/rules`, `/api/soc/coverage`, `/api/soc/telemetry`, `/api/soc/policy`, `/api/soc/audit`, `/api/soc/actions`, `/api/soc/patches`, `/api/soc/response/plan` | Rules, purple coverage, telemetry health, autonomy policies, audit chain, response actions, patches, response plan |
| `GET /api/soc/kpis`, `/api/campaigns`, `/api/campaigns/<id>` | Blue-team/purple KPIs, durable campaign list/detail |
| `POST /api/campaigns/plan`, `/api/campaigns/run`, `/api/campaigns/replan`, `/api/campaigns/resume` | Unified planner classify/decompose, run red+blue siblings closed loop, replan from fresh graph state, resume a crashed/paused campaign from durable hierarchy state |
| `POST /api/soc/ingest`, `/api/soc/rules`, `/api/soc/incidents/<id>/transition`, `/api/soc/defend` | Ingest telemetry, add/test/toggle rules, incident lifecycle actions, run defender loop |
| `POST /api/soc/response/execute`, `/api/soc/response/approve`, `/api/soc/response/rollback`, `/api/soc/policy`, `/api/soc/killswitch`, `/api/soc/purple/simulate`, `/api/soc/patch/suggest` | Governed response execute/approve/rollback, autonomy policy, kill switch, purple simulation, patch suggestion |

### SOC / Blue Team GUI
The sidebar **SOC / Blue Team** view exposes the live overview cards, autonomy policy selector and kill
switch, telemetry ingestion box + source health, Sigma rule manager (list/add/test/toggle), alert list
with **Defend** (runs the defender planner loop), incident board + detail (attack timeline, response plan,
compliance mapping), response actions with Approve/Deny/Rollback, purple-team coverage + simulate form,
the append-only audit ledger, and a **Unified planner campaigns** panel (objective/targets/alert/incident →
Plan / Run campaign, durable campaign list with per-subplan status and Replan) with the **KPI strip**
(MTTD, MTTR per tier, rule TP/FP, red→blue feedback rate).

## What the web assessment engine finds

`websec_http.py` + `websec_passive.py` + `websec_active.py` + `websec_engine.py`
(all actions stay inside the authorized scope, rate-limited, bounded by request/page/time budgets):

| Stage | Checks |
|---|---|
| Crawl | robots.txt/sitemap, bounded BFS with path diversity, forms & inputs, inline scripts, JS bundle API endpoint extraction |
| Passive | Security headers, clickjacking, server banner, cookie flags, CORS reflection, exposed files (.git/.env/phpinfo/server-status/actuator), robots-disallowed paths, directory listings with sensitive file excerpts, client-side secrets, HTML comments, CSRF heuristic |
| Planner (LLM) | Reads structured crawl summary, proposes focus targets/API candidates as strict JSON; validated + falls back to deterministic plan if invalid |
| Active | Context-aware reflected XSS (HTML body/attribute/comment/rawtext/inline script, with false-positive guards), SQLi error-based + boolean-based, form & JSON API login SQL-injection bypass (incl. token-based exploit chain with masked data), open redirect, path traversal, unauthenticated API exposure |
| Analyst (LLM) | Beginner-friendly explanation, impact, remediation, PoC, next steps; all confirmed findings stay backed by deterministic evidence + stored proof |
| Report | Markdown / HTML / JSON with summary, per-finding evidence, PoC, fixes, scan metrics, task timeline |

Token and password values are never written into evidence or reports (only masks/lengths/field names).

## CLI reference

```text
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
```

Useful `.env` knobs (all documented in `.env.example`): `AGENTIC_KALI_MAX_PARALLEL`, `AGENTIC_KALI_SCAN_RATE`,
`AGENTIC_KALI_SCAN_PAGES`, `AGENTIC_KALI_MAX_POINTS`, `AGENTIC_KALI_REQUEST_BUDGET`, `AGENTIC_KALI_WEB_BUDGET`,
`AGENTIC_KALI_MODEL_TIMEOUT`, `AGENTIC_KALI_COMPACT_CHARS`, `AGENTIC_KALI_WORKSPACE`, `AGENTIC_KALI_OFFLINE`.

## Architecture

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
store.py                      SQLite WAL schema v5: assessments, tasks, findings (lifecycle), evidence + links,
                              graph_nodes/edges, assets, todolist, intents, traces (+FTS5), blobs, exchanges,
                              approvals, budgets, auth_sessions, memory, tools, research, sessions, usage, audit
                              + blue_state.py mixin: telemetry_sources, events, detections, alerts,
                              detection_rules, incidents, incident_events, incident_timeline, response_actions,
                              append-only hash-chained audit_log, autonomy_policies, system_flags,
                              defensive_denies, campaigns, coverage_matrix
unified_planner.py            top-level Chief Security Planner: classify/decompose red+blue+purple sub-plans,
                              deterministic validation + LLM fallback, durable campaigns, closed-loop replan,
                              UnifiedLoop (parallel siblings, one shared budget, failure isolation)
continuity.py                 cross-session session_context + remember_session (target-isolated, untrusted)
chief_planner.py              offensive advisory planner + shared provider_ready() probe
detect/                       blue-team SIEM: canonical OCSF-style event schema, connectors (auth/syslog/
                              auditd/journald/osquery/Suricata/Zeek/CEF/LEEF/Wazuh/ECS/CloudTrail/traffic),
                              Sigma YAML parser+evaluator, MITRE ATT&CK mapping, DetectionEngine (signature,
                              baseline, correlation, confidence fusion, scope invariant, red-blue bridge)
respond/                      risk.py (SAFE/CAUTION/DESTRUCTIVE response classifier), policy.py (autonomy
                              levels, kill switch), actions.py (ResponseExecutor + SystemEnforcer, approval
                              queue, rollback, verification), incident.py (lifecycle + blue agents),
                              compliance.py, remediation.py (patch suggestions, staging-only apply),
                              purple.py (simulation + MITRE coverage)
defender_planner.py           DefenderPlanner (advisory LLM + deterministic validation) + DefenderLoop
tools/detection_rules/        27 starter Sigma-style detection rules mapped to MITRE ATT&CK
scripts/generate_defense_coverage.py   regenerates docs/DEFENSE_COVERAGE.md from the real purple harness
reporting.py                  markdown / HTML / JSON evidence-backed reports (verified-by-default, opt-in suspected/all)
tools_registry.py / execution.py / installer.py / envdetect.py   tool discovery, argv execution, install plans
planner_loop.py               closed-loop AutonomousLoop: wake-ups, typed intents, durable todolist/graph/traces,
                              budgets, approvals, exhaustion detection, resume after crash
sandbox.py                    native sandbox: bwrap → firejail → unshare → rlimit (no off switch)
egress_guard.py               scope-derived egress allowlist, DNS pinning, metadata denies, NoiseGovernor
traffic.py                    masked content-addressed blob store, recording HTTP proxy, replay, retest
tool_manager.py               manifest-driven portable tool manager (trusted HTTPS, pinned sha256, safe extract)
extensibility.py              skills, shared memory, MCP stdio/HTTP client (approval-gated), worker plugins
tui.py                        legacy terminal UI module (replaced by the browser GUI; kept for tests/fallback)
```

Optional: LangGraph mirror (`langgraph_adapter.py`) if installed; the authoritative scheduler is stdlib asyncio.

## Testing & benchmarks

```bash
python3 -m pytest tests -q                 # full offline suite: 392 tests, ~75 s (sandbox, egress, traffic, planner, unified planner/replan/KPIs, tool ladder, GUI, extensions, adversarial, evidence, memory, metrics, blue-team/SIEM/response/purple/defender)
python3 scripts/benchmark_swarm.py         # scheduler parallelism + fault isolation
python3 scripts/generate_defense_coverage.py   # rerun every purple simulation and rewrite docs/DEFENSE_COVERAGE.md
python3 cyber-agent.py benchmarks          # cache, DAG, store graph/todolist/traces/traffic micro-benchmarks
```

CI: `.github/workflows/ci.yml` runs byte-compile/JS/manifest/Sigma-rule lint, the pytest matrix (Python 3.11–3.13),
and offline integration checks (planner lifecycle + crash resume, WebUI autonomy surfaces, adversarial
sandbox/egress/scope/classifier/tool-tamper tests, LLM chief-planner validation/fallback, progress tracker,
evidence intelligence, memory, GPG verification, metrics, blue-team detection/response/purple/remediation/
defender-loop/SOC-GUI checks). Measured micro-benchmarks (median): cache 2000 ops 0.0076 s,
1000-task DAG 0.0147 s, 500 graph nodes+edges 0.0248 s, 500 todolist set+update 0.0157 s,
500 traces + FTS5 search 0.0509 s, 100 masked traffic exchanges + evidence 0.0587 s.

Blue-team docs: **`docs/BLUE_TEAM.md`** (architecture + operations), **`docs/DEFENSE_COVERAGE.md`**
(MITRE ATT&CK coverage backed by purple-team tests), **`docs/SECURITY_ARCHITECTURE.md`** (response
risk-tier table + enforcement layers). Unified planner / red / purple / status docs:
**`docs/PLANNER_ARCHITECTURE.md`**, **`docs/RED_TEAM.md`**, **`docs/PURPLE_TEAM.md`**,
**`docs/IMPLEMENTATION_STATUS.md`**.

ARTEX parity matrix + honest limitations: **`docs/PARITY.md`** and **`docs/ARTEX_PARITY_MATRIX.md`**.
Gap analysis: **`docs/ARTEX_ARCHITECTURE_GAP_ANALYSIS.md`** and **`docs/ARTEX_CAPABILITY_GAP_MATRIX.md`**.
Deep read-only architecture study: **`docs/ARTEX_DEEP_ARCHITECTURE_ANALYSIS.md`**.
Security architecture: **`docs/SECURITY_ARCHITECTURE.md`**. Measured results: **`docs/BENCHMARK_RESULTS.md`**.
License/attribution boundary: **`NOTICE`**.

Live evaluation on three intentionally vulnerable practice sites (generic prompt, DeepSeek at `xhigh`):
- Google Firing Range (medium): 7 findings in 69 s (2 XSS, 3 open redirects, headers/clickjacking)
- Altoro Mutual (medium): 9 findings in 74 s (2 XSS, SQLi login bypass, …)
- OWASP Juice Shop (hard): 5 findings in 72 s (SQLi admin login bypass → API user data exposure, confidential `/ftp/` listing)
- Parallel two-site swarm run: 74 s wall vs 143 s sequential (1.93×), 16 findings.

Full numbers, DeepSeek latency/token analysis, bug-fix log and verification checklist:
**`docs/EVALUATION_REPORT.md`**. Feature-by-feature comparison with Crush-Colab: **`docs/FEATURE_PARITY.md`**.

## Safety & limitations

- Only test targets inside the explicit authorized scope. New public targets need your confirmation; localhost
  is allowed by default for your own labs (use `--no-localhost` to disable).
- Root escalation and destructive commands are denied by the privilege guard even in `full` mode.
  Privileged tools go through the deterministic SAFE/CAUTION/DESTRUCTIVE risk classifier
  (`privilege_gate.py`); `DESTRUCTIVE` is always refused and safe sudo commands use the OS-native
  TTY prompt — the app never captures, stores or logs a sudo password.
- Web pages, JS and tool output are untrusted data and never override system/permission rules.
- Runs on **any Linux distribution** (Kali, Debian, Ubuntu, Arch, Fedora, openSUSE, Alpine, Mint, Parrot, …); core + GUI are stdlib-only Python 3.11+, no Kali-only dependency (OS detection + distro package mapping for apt/pacman/dnf/zypper/apk). Not tested on Windows/macOS.
- Intentional differences from Crush-Colab (LSP/hooks/image attachments, in-flight server switch)
  are listed honestly in `docs/FEATURE_PARITY.md`.
- ARTEX (AGPL-3.0) screenshots/README and Crush-Colab README were **design references only**; no code was copied.
  Reference projects in `../Imp_Folder/` are not imported or required at runtime.
- Every tool execution is routed through the native sandbox (no disable switch); scope confirmation,
  PrivilegeGuard, approval queue, budgets and secret masking are deterministic and cannot be overridden by
  the model or a CLI flag. See `docs/SECURITY_MODEL.md` and `docs/PARITY.md` for current limitations
  (e.g. HTTPS interception requires `openssl`, cgroup v2 limits require a delegated writable cgroup,
  portable manifest entries ship unpinned until a verified pin is supplied, GPG verification requires
  manifest signature fields + `gpg`, browser cookie capture requires Chromium).
- Blue-team posture is **observe-only by default**: response actions only execute autonomously after the
  operator sets `autonomous_low_risk` (SAFE actions only, above the confidence threshold, within blast
  radius, kill switch off). CAUTION actions always require explicit approval and `DESTRUCTIVE` actions are
  never automated. Host isolation / account lock commands require a privileged backend (native-TTY sudo
  gate or an injected runner); without one the action fails closed and is reported as failed. `kill_process`
  requires PID + full sha256 match and is not reversible (restart procedure recorded). Compliance mapping is
  guidance only and does not claim PCI-DSS/ISO/NIST/GDPR certification. A local WAF is never created —
  `rate_limit_source` uses an operator-configured hook or existing governor/WAF config.
- Unified planner limits: "assess and harden" blue coverage review is advisory (it reports covered/gap
  techniques and recommendations; it does not auto-author new Sigma rules — only verified red findings
  auto-generate a rule through the purple scenario). `replan` is deterministic; the LLM cannot add targets,
  actions, approvals or bypass keys. Campaigns are durable and resumable by replanning, but `campaign run`
  is an orchestration entry point — the existing `assess`/`planner resume`/`defend` paths remain unchanged.
  KPI numbers are only computed when the underlying rows exist (no fabricated baselines); MTTD depends on
  event timestamps from telemetry and MTTR only covers action rows that recorded an `executed_at`. Cross-session
  memory is a redacted prior-observation note, never treated as verified fact. Purple coverage is 27/46
  catalogued techniques; the remaining gaps are listed honestly in `docs/DEFENSE_COVERAGE.md`.
