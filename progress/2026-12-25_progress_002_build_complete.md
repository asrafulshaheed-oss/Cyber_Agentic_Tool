# Progress 002 — Build complete (2026-12-25, handoff)
User decisions: all Phases 1-7; Colab-Opencode is the OpenCode reference (Imp_Folder/Colab-Opencode analyzed); env+mock providers; SQLite clean-room Apache-2.0.
## Done (kali-cyber-agentic/)
- Core: config(.env/env, secret-free repr), envdetect(os-release, debian/arch/fedora/suse adapters), cache(LRU+TTL+dedup coalescing+metrics), dag(Kahn O(V+E), indegree release, hash dedup), scheduler(bounded asyncio, fault isolation, retries, emergency stop), store(SQLite WAL indexed, append-only evidence).
- Gateway: MockProvider + OpenAICompat(local/lmstudio/ollama/openrouter/token_harbor/colab/openai) probing /v1/models+/props (Colab-OpenCode contract), capability detect, scored fallback router, usage counters. LangGraph: optional mirror only (not installed; doctor reports honestly).
- Tools: 15-tool catalog manifests, parallel discovery+version validation (15/15 on this host), Supervisor(argv arrays, env scrub, timeouts, 1MB cap, audit), nmap/curl/dig adapters with injection-rejecting validators + nmap parser.
- Installer: plan exists>equivalent>distro-package>manual, apt/pacman/dnf/zypper argv, sha256 verify, approval gate, dry-run default; privileged apply via inherited tty/OS prompt only.
- Research: OpenCode-style WebClient; MockWeb + HttpWeb(exa/parallel/ddg-lite via env keys, Retry-After backoff) + OpencodeSidecarWeb seam (precise blocker, no silent fallback). ZERO Crash/Crush web code (grep-verified). ResearchManager rank/dedup/bounded fetch, untrusted wrapping.
- Agents/orchestrator: environment, tool_discovery, research, recon/network, web, validation(evidence-gated), reporting; DAG plan env+tools+research(parallel)->recon/web->validation->reporting; findings persisted+validated.
- Security: ScopeManager allowlist-only, PolicyEngine, PrivilegeGuard P0-P4 deterministic, redact(), wrap_untrusted(), STOP-file emergency stop.
- Reporting/dashboard: md/json/html reports; FastAPI app when available else stdlib server (/health,/api/status,/api/tasks,/api/tools).
- Docs: all 13 required docs in docs/. Tests: 16 passed. Benchmarks in docs/BENCHMARK_RESULTS.md.
## Bugs found+fixed during verification
1. DAG validate stale indegrees missed post-add cycles -> recompute from dependencies.
2. Task rows persisted mid-run as "running" -> re-persist final statuses after scheduler.run(); re-ran E2E: 6/6 completed.
## Verified
- pytest 16 passed (offline env keys unset); doctor (Kali detected, mock reachable); tools check 15 installed; E2E assess 127.0.0.1 offline (real nmap, evidence stored, report generated data/report-smoke.md); out-of-scope 8.8.8.8 rejected; install-plan nmap=exists; dashboard app constructs.
## Honest limits / next
- LangGraph mirror untested (package absent; not faked). Raise: pip install langgraph in a venv inside project if wanted.
- Colab-Opencode copy lacks bin/opencode+source: OpencodeSidecarWeb cannot delegate search/fetch until a build exposing them is supplied (documented blocker, not substituted).
- Portable-release auto-install intentionally manual-plan only (no signature infra yet).
- Notebook hard-coded Parallel/Exa keys: ROTATE (owner), never copied here.
- Live Colab smoke test pending a running tunnel URL in .env (COLAB_MODEL_URL).
- dig/gobuster version strings imperfect (help-text first lines) — non-blocking.
