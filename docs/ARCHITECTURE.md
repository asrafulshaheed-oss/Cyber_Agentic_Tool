# Architecture
Layers: CLI/dashboard -> Orchestrator(planner) -> DAG scheduler(bounded asyncio) -> agents(environment, tool_discovery, research, recon/network, web, validation, reporting) -> adapters(registry manifests) -> Execution Supervisor(argv, caps, audit) -> scope/policy/PrivilegeGuard (independent, deterministic) -> SQLite store(assessments,tasks,tools,findings,evidence,research,audit) -> reporting.
Model gateway sidecar: MockProvider | OpenAICompat(local/lmstudio/ollama/openrouter/token_harbor/colab/openai) with parallel health probes, capability detection (/v1/models, /props), scoring router (complexity/privacy/latency), fallback.
Research sidecar: WebClient(websearch/webfetch) -> env providers(exa/parallel/ddg-lite)/mock/opencode-sidecar seam; ResearchManager dedup+rank+bounded fetch; content wrapped untrusted.
Install sidecar: plan(existing>equivalent>distro package>manual) -> sha256 verify -> approval gate -> runner (interactive tty/OS prompt) -> re-probe+register.
Concurrency: Kahn DAG O(V+E), indegree counters, semaphore-bounded workers, fault isolation (dependents BLOCKED, unrelated continue), retries, STOP-file emergency stop. Optional LangGraph mirror in langgraph_adapter.py; stdlib scheduler authoritative so zero required deps.
Modules: agentic_kali/{config,envdetect,cache,dag,scheduler,store,security,models_gateway,tools_registry,execution,installer,research,agents,orchestrator,reporting,dashboard,perf,cli}.py; main.py; tests/.

## Addendum: TUI + model registry (independent, Crush/OpenCode-style)
- `tui.py` (Rich): header + parallel server table + conversation, live swarm progress lines, streamed model replies (SSE), slash commands /connect /servers /models /disconnect /scope /tools /report /new.
- `model_registry.py`: data/model_servers.json (0600) + optional colab.env blocks (COLAB_AGENT_URL/MODEL/API_KEY, empty ignored). build_router() loads registry first, then env providers; router.preferred pins user choice with health-gated failover (dead Colab tunnel 530/DNS => skipped, next healthy server answers — same contract as Colab-OpenCode mock servers).
- Independence: shipped code contains zero references/imports to reference folders; ARTEX/Crush/OpenCode remain study material only. Execution is native host subprocesses (Supervisor), no Docker anywhere.

## Addendum: Unified Red+Blue+Purple architecture (schema v5)

- `unified_planner.py`: `UnifiedPlanner` classifies an objective (red / blue / combined / purple),
  decomposes it via `deterministic_subplans`, optionally merges validated LLM advisory sub-plans (shared
  `chief_planner.provider_ready` pattern), persists durable campaigns (`campaigns`), and `replan()`s from
  fresh shared-graph state (`replan_changes`). `UnifiedLoop` dispatches red (`AutonomousLoop`), blue
  (`DefenderLoop` / coverage review), and purple (`rule_from_finding` / simulation) sub-plans as parallel
  siblings under one campaign budget/deadline with per-sibling failure isolation.
- `continuity.py`: target-isolated `session_context` (prior findings/alerts/incidents/assets/coverage/
  memory) + `remember_session` written on red finalize.
- `metrics.collect_blue_kpis`: MTTD, MTTR per risk tier, per-rule purple/triage TP-FP, red→blue feedback.
- `store.py` schema v5 adds `campaigns`, `coverage_matrix`; `respond/purple.py` records latest harness
  outcome into `coverage_matrix`; `scripts/generate_defense_coverage.py` regenerates
  `docs/DEFENSE_COVERAGE.md` from the real purple harness (27/46 techniques, 27/27 verified).
- Detailed design: `docs/PLANNER_ARCHITECTURE.md`, `docs/RED_TEAM.md`, `docs/PURPLE_TEAM.md`,
  `docs/BLUE_TEAM.md`, `docs/SECURITY_ARCHITECTURE.md`.
