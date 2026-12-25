# Component Comparison
| Subsystem | ARTEX | Colab-OpenCode | Crush-Colab | Chosen here |
|---|---|---|---|---|
| Orchestration | Go planner/workers, dual graphs | OpenCode agents/skills, provider-agnostic history | Go agent+subagents, sessions | Python DAG+asyncio scheduler; LangGraph optional mirror |
| Model serving | multi-provider profiles, rotation/failover | colab provider: probe /models+/props, 15s probes, redirect failover | llamaprops detection of tunnel server | Gateway mirroring OpenCode probing contract; MockProvider for offline |
| Tool exec | sandboxed workers, egress/lanlock guards | local tools, permission modes, root always asks | local shell/LSP/MCP/web tools | Supervisor argv arrays + caps/audit; PrivilegeGuard root=approval |
| Web research | webfetch sandbox/egress tests | stock OpenCode web tools (required reference) | web tools exist but FORBIDDEN for us | Independent env-provider adapters + mock + sidecar seam; ZERO Crush web code |
| Memory | PostgreSQL dual graph | sessions/config registry | sqlite sessions, filetracker | SQLite WAL store, append-only evidence, Postgres-ready schema |
| Install | docker images per task | n/a | install.sh builds | Dry-run planner + approval + OS-prompt runner; sha256 verify |
License note: ARTEX AGPL-3.0 -> concepts only; OpenCode bundle MIT (package.json) -> no code needed; Crush patterns read-only.
