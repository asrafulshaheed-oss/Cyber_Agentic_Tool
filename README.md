# Agentic Tool for Kali

Autonomous, multi-agent, hybrid-AI cybersecurity assistant. Built for Kali,
works across Debian/Ubuntu/Parrot/Arch/Fedora/Mint/openSUSE. Clean-room
Python implementation (Apache-2.0) informed by ARTEX, OpenCode-Colab and
Crush-Colab — no code copied from them (ARTEX is AGPL-3.0; Crash Club web
code is explicitly never used, see `docs/OPENCODE_WEB_INTEGRATION.md`).

**Principle:** *The LLM reasons. The system provides tools, knowledge,
execution, verification, memory and safety.* The LLM is never the authority
on permission: a deterministic scope + PrivilegeGuard decides what may run.

## Quick start (offline, no keys)

```bash
cd kali-cyber-agentic
python3 main.py doctor
python3 main.py tools check
python3 main.py assess --objective "inventory my lab host" --target 127.0.0.1
python3 -m pytest tests -q
```

## Chat with it — TUI like Crush/OpenCode (recommended)

This project is **independent**: reference projects in `../Imp_Folder/` were
study material only — no code, imports or runtime dependency on them (ARTEX,
Crush-Colab, Colab-OpenCode, notebook). It runs natively on Kali, no Docker.

```bash
python3 main.py tui        # or: python3 main.py chat   (same TUI on a terminal)
you> /connect https://your-colab-tunnel.trycloudflare.com colab
agent> Connected colab → model=… context=… vision=yes effort=… latency=…
you> hey find bugs and vulnerabilities in 127.0.0.1
agent> Scanning 127.0.0.1 within authorized scope… (agents run in parallel)
agent> Done. Assessment A-… finished … no findings …
you> what did you find?
```

- `/connect <url> [name] [--api-key K]` — connect **any** AI server
  (Colab tunnel, Ollama, LM Studio, llama.cpp, OpenRouter…). It probes
  `/v1/models` + `/props` in parallel (model/context/vision/effort/latency),
  saves it in `data/model_servers.json` (mode 0600), and survives restarts.
  Also reads a Colab-OpenCode-style `data/colab.env` if present.
  CLI equivalents: `python3 main.py connect <url> [name]`, `… servers`.
- `/servers` probe all · `/models <name>` pin preferred (failover still applies)
  · `/scope` `/tools` `/report` `/new` `/help` `/exit`
- **Search (OpenCode's system):** `/websearch` (Exa/Firecrawl/Parallel/Tavily/
  TinyFish/Perplexity providers, random/sticky + cooldown failover,
  `/searchproviders` `/searchprovider <id|random|false>`), `/webfetch <url>
  [markdown|text|html]`, `/grep` `/glob` `/read` for the workspace. The TUI
  layout/keybinds mirror OpenCode V2: centered block logo home screen,
  `┃` input box ("Build auto · model provider · effort"), `ctrl+p` command
  palette, `shift+tab` Build/Plan agents, `ctrl+t` effort, `<leader>`=ctrl+x
  (`m` models, `a` agents, `s` servers, `n` new, `b` sidebar, `q` quit),
  `esc` interrupt, page-up/down scrolling, session header + `●`/`⎿` tool lines.
- General chat streams token-by-token from the connected model; scan
  requests run the native agent swarm with live progress lines.

One-shot: `python3 main.py chat "find vulnerabilities in https://your-lab-site"`
(pre-authorize with `--allow-target <target>`). New targets outside scope
are never scanned silently — chat asks you to confirm authorization first
(reply `yes scan <target>`), then adds it to that session's scope.

The built-in **mock provider** makes doctor/models/assess fully functional
offline. For real models, copy `.env.example` → `.env` and set e.g.
`COLAB_MODEL_URL` (fresh Cloudflare-tunnel URL from your Colab notebook —
it changes every run), `OPENROUTER_*`, or a local Ollama/LM Studio URL.
Keys live only in `.env`/process env — never in code, logs or reports.

## Commands

```text
agentic-kali doctor                  environment + provider health + store counts
agentic-kali models                  probe all configured providers (/v1/models + /props)
agentic-kali tools list|check        discover installed tools, versions, manifests
agentic-kali tools install-plan [t]  dry-run install plan (--apply --approved to execute;
                                     sudo password is handled by the OS prompt, never by us)
agentic-kali scope show              print effective scope template
agentic-kali assess --objective … --target … [--allow-ip …] [--allow-domain …]
agentic-kali tasks / report <id>     history and evidence-backed reports (md/json/html)
agentic-kali research search|fetch   OpenCode-style web research (cached, deduped)
agentic-kali dashboard [--port]      optional FastAPI (or stdlib) status dashboard
agentic-kali benchmarks              cache/DAG micro-benchmarks with memory tracing
agentic-kali stop                    write emergency-stop flag (data/STOP)
```

## Architecture (Phases 1-7 in one build)

`envdetect` (os-release + distro adapters) → `models_gateway` (mock/local/
cloud/Colab, health probes, fallback routing) → `tools_registry` +
`execution` Supervisor (argv arrays, timeouts, output caps, audit) →
`installer` (plan → verify → approve → validate) → `research` agents →
`orchestrator` DAG (`scheduler`: bounded parallel, fault isolation) →
`security` (ScopeManager, PolicyEngine, PrivilegeGuard P0-P4) →
`store` (SQLite WAL, evidence append-only) → `reporting` / `dashboard`.
LangGraph is supported via an optional mirror (`langgraph_adapter`) when
installed; the authoritative scheduler is stdlib asyncio so the tool runs
on modest CPU-only machines with zero required dependencies.

Full design: `docs/ARCHITECTURE.md`, `docs/SOURCE_PROJECT_ANALYSIS.md`,
`docs/OPENCODE_WEB_INTEGRATION.md`, `docs/PERFORMANCE_ARCHITECTURE.md`.
Progress/handoff log: `progress/` (updated during development).

## Safety

Only assess targets inside an explicit authorized scope. Destructive,
stealth, persistence, credential-theft and exfiltration actions are denied
by policy and logged. Web/tool content is untrusted data, never instructions.
