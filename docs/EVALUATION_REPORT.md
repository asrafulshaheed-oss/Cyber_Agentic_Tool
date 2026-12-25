# Evaluation Report — DeepSeek (Token Harbor) on Agentic Tool for Kali

Date: 2026-12-25 · Host: Kali GNU/Linux Rolling (doctor reported 2026.4), Python 3.14, 4 vCPU / 7 GB RAM
Model: `deepseek-v4.1-flash:free` via `https://tokenharbor.ai/v1`, reasoning effort **xhigh**
(primary key + fallback key configured in `.env`, mode 0600; fallback path unit-tested, live runs stayed on the primary key).

## 1. Method

- Each practice site was tested **one by one, medium first**, with a **normal generic prompt**:
  `find vulnerabilities or bugs for this website` (no vulnerability hints, no site-specific instructions).
- Authorization was given explicitly on the command line (`--allow-target <url>`) — no scope bypass.
- Command used: `python3 cyber-agent.py run "find vulnerabilities or bugs for this website" --allow-target <url> --quiet`.
- Reports were regenerated from the SQLite store with `python3 cyber-agent.py report <assessment_id>`.
- Logs: `benchmark_logs/final_*.md|txt|err`; screenshots of the GUI: `docs/screenshots/`.

## 2. Live results (medium → hard)

| # | Site (difficulty) | Assessment | Wall time | Engine time | HTTP req. | Pages / API endpoints | Findings | DeepSeek planner | DeepSeek analyst |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Google Firing Range — `public-firing-range.appspot.com` (medium) | `A-05d378303d64` | 69 s | 59.4 s (crawl 7.9 s) | 126 | 24 / 0 | **7** (2 high, 4 medium, 1 low) | 13.9 s · 2,973 tok | 19.9 s · 4,105 tok |
| 2 | Altoro Mutual — `demo.testfire.net` (medium) | `A-e14eb8f1be0d` | 74 s | 65.1 s (crawl 8.3 s) | 92 | 16 / 2 | **9** (3 high, 1 medium, 3 low, 2 info) | 10.3 s · 3,041 tok | 24.2 s · 4,716 tok |
| 3 | OWASP Juice Shop — `demo.owasp-juice.shop` (hard) | `A-4c5044c2eb65` | 72 s | 62.9 s (crawl 7.1 s) | 46 | 1 / 50 (from `main.js`) | **5** (3 high, 1 low, 1 info) | 8.7 s · 1,870 tok | 24.6 s · 4,407 tok |
| 4 | **Parallel swarm:** sites #1 + #2 in one run | `A-f9a1b7ff82fc` | **74 s** | two agents 51.9 s & 62.4 s concurrently | 124 + 90 | 24 / 0 and 16 / 2 | **16** (5 high, 5 medium, 4 low, 2 info) | 7.3 s + 6.9 s | 19.1 s + 23.2 s |

### 2.1 Medium #1 — Google Firing Range
- Confirmed **reflected XSS** (`q`) on `/reflected/parameter/body` and `/reflected/parameter/head` with exact
  unescaped payloads in evidence.
- Confirmed **3 open redirects** (`url`) on `/redirect/parameter`, `/redirect/parameter/NOSTARTSWITHJS`, `/urldom/redirect`.
- Clickjacking (no `X-Frame-Options`/`frame-ancestors`) and grouped missing-hardening-headers finding.
- DeepSeek recognised the site as an intentionally vulnerable training range and phrased the summary for a beginner.
- **Bugs caught by this run and fixed:** (a) first planner call hit `max_tokens=2000` and was truncated → raised
  to 4500 and added explicit invalid-JSON handling; (b) deterministic injection points were starved by the first
  crawled category (`/angular/*`) → added round-robin selection across first path segments; (c) XSS payloads were
  made context-aware (HTML body, quoted/unquoted attribute, `<script src>`, HTML comment, rawtext tags, inline script)
  after earlier false positives on malformed attribute breakouts.

### 2.2 Medium #2 — Altoro Mutual demo
- Confirmed **reflected XSS** in `search.jsp?query=` and in feedback `name` (POST `/sendFeedback`).
- Confirmed **SQL injection authentication bypass** on `POST /doLogin`: baseline invalid login → 302 to
  `login.jsp`; payload `uid=' OR '1'='1' -- `, `passw=x` → 302 to `/bank/main.jsp` with a new `AltoroAccounts`
  cookie. Evidence contains status/location/cookie name only, no session values.
- Clickjacking, missing headers, weak cookie attributes, CSRF heuristic (marked `potential`, confidence 0.5),
  server banner info, and an HTML comment leaking an admin-login hint (the planner/analyst also noticed it).
- DeepSeek's planner correctly proposed the search parameter, feedback form, login endpoint and redirect parameter.

### 2.3 Hard #3 — OWASP Juice Shop demo
- SPA has no HTML forms/links; the crawler fetched the Angular bundle `main.js` and extracted **50 API endpoints**.
- Confirmed **SQL injection auth bypass** on JSON API `POST /rest/user/login` with `email="' OR 1=1--"`,
  `password="x"` → HTTP 200, 717-char bearer JWT, claims `role=admin`, `email=ad***@juice-sh.op` (token never logged).
- Confirmed **API data exposure after login bypass**: `GET /api/Users` with the admin token → 200, 26 records
  (fields include `email`, `role`, `deluxetoken`, `lastloginip`, `profileimage`; values masked in the report).
- Confirmed **directory listing with sensitive files** at `/ftp/` (robots-disallowed): `acquisitions.md`
  ("This document is confidential!…"), encrypted announcement, coupon/backup packages, etc.
- Low: 3 missing security headers; Info: public API endpoints from JavaScript.
- **Bugs caught by this run and fixed:** first Juice Shop run found only 3 low/info items because (a) robots-exposed
  directory listing markup uses `<title>listing directory /ftp/` (marker added, file excerpts retrieved as proof),
  (b) JSON login APIs were not tested for SQLi (added `probe_api_login` + token-based exploit chain), (c) a transient
  Heroku 503 produced a 2-finding report (added one retry after 3 s on 429/502/503/504). Two consecutive attempts
  were required: the first landed on a Heroku 503, the second (reported here) succeeded.

## 3. Parallel / swarm / sub-agent benchmark

### 3.1 Real end-to-end parallel run
- One assessment, two targets → the DAG runs both web agents concurrently after tool discovery:
  Firing Range engine 51.9 s, Altoro engine 62.4 s overlapping; total wall **74 s** including the final lead-analyst
  summary. Sequential sum of the individual runs = 69 s + 74 s = **143 s** → **1.93× speedup** (theoretical ideal 2×;
  remaining overhead is setup + final summary call).
- All 7 tasks completed; 16 findings persisted and validated; planner calls ran concurrently (7.3 s and 6.9 s),
  analyst calls (19.1 s and 23.2 s) overlapping.

### 3.2 Scheduler swarm micro-benchmark (`scripts/benchmark_swarm.py`)
12 simulated I/O agent tasks × 0.25 s, median of 3 runs through the real `Scheduler`/`TaskGraph`:

| max_parallel | median wall | speedup | efficiency |
|---|---|---|---|
| 1 | 3.005 s | 1.00× | 100% |
| 2 | 1.503 s | 2.00× | 100% |
| 4 | 0.751 s | 4.00× | 100% |
| 6 | 0.501 s | 6.00× | 100% |
| 8 | 0.501 s | 6.00× | 75% (only 2 waves of 6) |

Fault isolation check: `good=completed`, `sibling=completed`, `bad=failed`, dependent `child=blocked` in 0.101 s.

### 3.3 Micro-benchmarks (`python3 cyber-agent.py benchmarks`)
- Cache: 2000 set+get × 5 repeats → median **7.4 ms**, peak traced 181 KB (LRU+TTL, O(1)).
- DAG: building a 1000-task dependency chain → median **13.9 ms**, peak traced 686 KB.

## 4. How DeepSeek (`deepseek-v4.1-flash:free`, effort xhigh) performed

**Strengths observed**
- Followed the "find vulnerabilities or bugs" prompt without hints and autonomously proposed high-value targets
  (search/feedback/login/redirect for Altoro; `/rest/products/search`, `/rest/user/login`, `/api/Users`, `/api/SecurityAnswers`
  for Juice Shop; reflected/escape/redirect/Angular pages for Firing Range).
- Produced valid structured JSON plans/analyses in most runs; when one plan was truncated at the token cap, the
  system's deterministic fallback still found real bugs, and raising the cap fixed it.
- Wrote clear beginner-level explanations, distinguished intentionally vulnerable training sites from real systems,
  and produced actionable next steps and remediations.
- Analyst calls succeeded on every finding set (5–9 findings), including the exploit chain, without leaking secrets.
- Combined with deterministic evidence probes, the agent found **real** issues on all three sites: 2 XSS + 3 open
  redirects, 2 XSS + SQLi login bypass, and SQLi login bypass → admin token → user data exposure + confidential
  directory listing — all from generic prompts.

**Measured model latency / tokens (23 persisted calls across development + finals)**
- 58,508 total tokens (23,762 prompt / 34,746 completion); average latency **10.9 s**, max 24.6 s.
- By purpose: web-planner avg **9.6 s** (max 13.9 s, avg ~2.4k tok); web-analyst avg **20.1 s** (max 24.6 s, avg ~3.8k tok);
  final summary avg **5.8 s** (~2.1k tok). Planning is fast; xhigh analysis dominates wall time.
- `max_tokens`: planner requires ≥ 4.5k with xhigh reasoning to avoid truncation; analyst 3.5k was sufficient in all runs.

**Limitations / mitigations**
- xhigh analysis latency (16–25 s per site) is the main time cost; could be lowered with `/effort high|medium`
  (GUI selector/`--effort`) at some cost in summary depth.
- Occasional imprecise wording in free-text (e.g., calling the admin-authenticated `/api/Users` a missing-access-control
  issue instead of "sensitive data reachable with the bypassed admin token"); the evidence chain remains accurate.
- LLM reliability is never trusted for evidence: all confirmed findings come from deterministic probes with stored
  proof; LLM output enriches planning and explanations only and falls back cleanly when unavailable/truncated.
- Token Harbor free quota can return 429; `OpenAICompatProvider` automatically retries the next configured key on
  401/402/403/429 (verified with a local fake provider test), and routing falls back to other healthy providers.

## 5. Functional verification checklist

| Area | Verification | Result |
|---|---|---|
| Browser GUI launch | `python3 cyber-agent.py` → default `gui`; opens default browser via `webbrowser.open`; `--no-open` supported; `tui` alias maps to GUI | ✅ (unit test + local server) |
| GUI e2e (headless Chromium/Selenium) | Chat send/poll (`UI_OK` in 2.0 s), conversation list update, scope-confirmation reply rendered with one-click "I'm authorized" button, Findings stat cards/filter/expand via chevron **and** row, Tasks timeline/detail, Sessions table, Models page, Tools workspace hides `.env`, Stats no NaN, **0 console errors** | ✅ |
| GUI chat with real Token Harbor | `Reply with exactly: UI_OK` → 2.0 s, session persisted, 7 conversations listed | ✅ |
| Web assessment engine | Local synthetic vulnerable lab (pytest): XSS in body/attr/comment/inline-script, **no** false positive on HTML-escaped reflection, SQLi error-based, form login bypass, JSON login bypass + bearer-token exploit chain (asserts token/PII never stored), open redirect, path traversal, dir listing with sensitive file, `.env`, headers/clickjacking | ✅ |
| Security & scope | CSRF header required on GUI mutations (403 without), cross-origin blocked, workspace traversal/`.env` denied, shell blocked in ask mode and for sudo/rm -rf, workspace confinement | ✅ |
| Persistence | Store dedupe (stable finding IDs), sessions/messages/meta, usage persistence, compaction checkpoint, resume restores transcript/scope/permission/last assessment | ✅ |
| Providers | Token Harbor health (1.0M ctx, effort tiers low/medium/high/xhigh/off), xhigh chat, key fallback on 429, `off` omits effort, `max`→`xhigh` | ✅ |
| Websearch/webfetch | OpenCode provider registry (9 providers incl. keyless DuckDuckGo), DuckDuckGo redirect URL decoding, webfetch markdown/text/html, GUI Tools page search/fetch, chat `/websearch` `/webfetch` | ✅ |
| Crush parity | Sessions/compaction/effort/permission ladder/todos/file tools/shell/model management/run/stats/logs/dirs/parallel subagents — see `docs/FEATURE_PARITY.md`; LSP/MCP/hooks/plugins/images are documented as not included | ◐ |
| Automated tests | `python3 -m pytest tests -q` → **58 passed** (gateway, web engine local lab + sub-agent swarm, swarm runner fault isolation, chat slash commands `/connect`/`/models`/`/effort`/`/thinking` + key redaction, history cascade delete/clear, store, file tools, DDG decode, reporting, CLI parser, GUI HTTP/API/security, background GUI start/already-running/`--stop`) | ✅ |
| Background server lifecycle | `python3 cyber-agent.py gui --no-open --port 8791` returns terminal immediately, prints stop command, `/health` OK; `python3 cyber-agent.py --stop` stops process, clears `data/webui.json`; duplicate start reports already running; `python3 main.py --stop` compatibility shim works | ✅ |
| History persistence/delete | Reopen restores transcript + linked findings; session delete cascades linked assessment/findings/evidence/tasks; Clear all history wipes everything; linked finding counts shown in Sessions | ✅ |

## 6. Reproduce
```bash
cd kali-cyber-agentic
python3 -m pytest tests -q                       # 58 tests, offline
python3 scripts/benchmark_swarm.py               # parallel scheduler benchmark
python3 cyber-agent.py benchmarks                       # cache + DAG micro-benchmarks
python3 cyber-agent.py doctor && python3 cyber-agent.py models # Token Harbor health + effort tiers
python3 cyber-agent.py                                  # open ARTEX-style GUI in default browser
# one-shot generic test against an authorized practice target:
python3 cyber-agent.py run "find vulnerabilities or bugs for this website" \
  --allow-target https://public-firing-range.appspot.com/ --quiet
python3 cyber-agent.py report <assessment-id>           # full evidence-backed markdown report
```
Only test systems you own or are explicitly authorized to test. Never commit `.env` (gitignored, mode 0600).


## 7. Specialist sub-agent swarm (added after the initial live runs)

The three single-site runs in §2 and the parallel run in §3.1 were recorded before the final swarm refactor;
their findings/probes are unchanged, but the probes are now assigned to **heterogeneous specialist sub-agents**
(`agentic_kali/swarm.py` + `websec_engine.py`):
- Recon phase (parallel): `passive-auditor` and `llm-planner`.
- Active phase (parallel, different jobs): `xss-agent-1..N` (sharded XSS), `sqli-agent`, `auth-bypass-agent`
  (form login + JSON login + token exploit chain), `redirect-agent`, `traversal-agent`, `api-exposure-agent`,
  `csrf-agent` — bounded by `AGENTIC_KALI_SWARM_WIDTH` (default 8), one agent failing never stops the swarm.
- Analysis phase: `llm-analyst`.
Every sub-agent records name, role, job, phase, status, elapsed time, findings and error; results appear in the
web task `statistics.swarm`, the markdown report, and the GUI Tasks page sub-agent grid.

### Live validation with the specialist swarm (real Token Harbor DeepSeek, xhigh)
- **OWASP Juice Shop, assessment `A-ed5a819dd5b8`**: generic prompt, wall **54 s**, 47.2 s engine, 46 HTTP requests,
  10 sub-agents (10 completed, 0 failed, max concurrent 3 as reported for overlapping phases; swarm width 8),
  phase elapsed 41.37 s vs serial sum 54.12 s; planner 9.1 s/1,829 tok; analyst 22.4 s/4,560 tok; **6 findings**
  (4 high: `/ftp/` directory listing with confidential files; SQLi JSON login bypass; token-authenticated user-data
  exposure chain; plus low headers and API info). Logs: `benchmark_logs/swarm_juiceshop.md`.
- Local synthetic vulnerable lab test now also asserts ≥10 distinct sub-agent roles ran with
  `failed == 0` and `max_concurrent >= 2` while still detecting XSS/SQLi/login-bypass/open-redirect/traversal/
  directory-listing/API-chain findings (51 tests total).

### Swarm scaling benchmark (`scripts/benchmark_swarm.py`, 24 heterogeneous jobs 0.05–0.35 s, median of 3)
| swarm width | median wall | speedup | efficiency | max concurrent |
|---|---|---|---|---|
| 1 | 4.722 s | 1.00× | 100% | 1 |
| 2 | 2.467 s | 1.91× | 95.7% | 2 |
| 4 | 1.296 s | 3.64× | 91.1% | 4 |
| 8 | 0.715 s | 6.61× | 82.6% | 8 |
| 12 | 0.543 s | 8.69× | 72.4% | 12 |
| 24 | 0.351 s | 13.45× | 56.0% | 24 |

Limits, honestly: the swarm is bounded by configuration and by target politeness/rate limits and model-API limits
(not thousands of agents); specialists are deterministic probe roles plus LLM planner/analyst calls, not arbitrary
free-form LLM agents spawning more LLM agents. For multiple targets, each target gets its own specialist swarm
running in parallel via the DAG (validated by the two-target run: 74 s vs 143 s).

## 8. UX additions: background server, slash commands, history
- Entry point is now **`cyber-agent.py`** for any Linux distribution (`main.py` kept as compatibility shim).
  `python3 cyber-agent.py` starts the GUI detached in the background, opens the browser and returns the terminal;
  it prints `Stop: python3 cyber-agent.py --stop`. `--foreground` keeps blocking mode; state in `data/webui.json`,
  logs in `data/webui.log`; duplicate launches reuse the running server.
- Slash commands in chat (with `/` autocomplete palette in the GUI): `/connect <url> [name] [--api-key KEY]`,
  `/disconnect <name>`, `/models [name]` (`/model`, `/servers`), `/effort`, `/thinking on|off`, `/permission`,
  `/searchproviders`, `/searchprovider`, `/websearch`, `/webfetch`, `/compact`, `/session`, `/todo(s)`, `/scope`,
  `/tools`, `/report`, `/help`. API keys are redacted before conversation history is stored.
- All conversations, linked findings and reports persist in SQLite; reopening shows the previous history. Sessions
  page shows linked finding counts; deleting a conversation cascades its assessment/findings/evidence/tasks (shared
  assessments kept); "Clear all history" wipes all conversations + findings + reports.


## 9. Natural conversational agent (follow-ups, explanation, red-team/exploitation help)
- `ChatSession` now routes normal messages (questions, explanations, exploitation/red-team asks, general chat) to an
  LLM tool-calling loop instead of scan heuristics. `wants_scan()` only triggers scans for real scan requests and
  never for follow-ups like "bro, you find that vulnerability? explain the vulnerability" (covered by tests).
- System context includes conversation history plus the session's stored, evidence-backed findings (title, asset,
  param, payload, evidence, explanation, impact, remediation, PoC). The model can call tools: `get_findings`,
  `get_report`, `run_assessment` (scope checked), `http_probe` (scope checked PoC/verification), `websearch`/`webfetch`
  (OpenCode providers), workspace `read_file`/`write_file`/`edit_file`, `run_shell` (permission + privilege guard).
- After a scan, the LLM writes a natural conversational reply (no rigid "Done. Assessment …" template) and the GUI
  offers follow-up chips (explain / exploit in authorized lab / fix / report). Offline mock answers deterministically
  from stored findings (explanation, payload/PoC, remediation).
- Tool-calling support was added to `OpenAICompatProvider` (`tools`, `tool_choice`, `ChatResult.tool_calls`) and is
  covered by a fake-provider test that returns a `get_findings` tool call and verifies the model receives the tool result.
- Live DeepSeek validation (generic follow-ups after the Juice Shop swarm scan):
  - `live_chat_explain.txt`: natural explanation of the SQLi login bypass with request, baseline vs payload evidence
    (401 → 200 + 717-char JWT, role=admin), why `' OR 1=1--` works and the query mechanics.
  - `live_chat_exploit.txt`: continued the same session (`run -c`) asking how to exploit the top finding →
    concrete `/ftp/` enumeration commands, file-by-file impact, `.bak` bypass notes — natural red-team guidance.


## 10. Senior persona, beyond-web engines, bug-bounty workflow
- Persona: chat system prompts now establish a warm, seasoned cybersecurity specialist with 20+ years across red team,
  blue team, bug bounty, AppSec and Linux — like a close friend + professor — with natural conversation, first-principles
  explanations and practical exploitation/hardening guidance; tool loop includes get_findings/get_report/run_assessment/
  http_probe/websearch/webfetch/read/write/edit_file/run_shell/host_audit/code_audit.
- `server_audit.py`: `ServerEngine` (DNS + nmap/TCP port sweep, risky-service classification, TLS/cert review, full web
  swarm on web ports; swarm grid), `HostAuditEngine` (6 blue-team sub-agents: SSH config, accounts/shadow/sudo, kernel
  sysctls, firewall, listening services, SUID), `CodeAuditEngine` (3 agents: secrets, injection sinks, supply-chain/
  config; masks secret values; workspace-confined). Orchestrator routes IP/CIDR/hostname targets to the server engine;
  chat recognizes `audit this codebase` / `audit my host` and exposes `code_audit`/`host_audit` tools; CLI adds
  `audit-host`, `audit-code [path]`.
- Bug bounty: `security.scope_from_file` (JSON domains/ips/urls/exclude → Scope with exclusions enforced), `--scope-file`
  on assess/run/chat/gui/tui (GUI service builds fresh scopes from the program scope file), `reporting.to_bounty`
  (`report <id> --format bounty`) creates a submission pack with manual-verification/duplicate/scope checklist.
- Tests: `tests/test_broad_pentest.py` (5 tests: code audit + secret masking, host audit + sshd analysis, server engine
  local HTTP/TLS/web/risky service, persona/tools/audit intents, bounty report + scope file). Suite: **58 passed**.
