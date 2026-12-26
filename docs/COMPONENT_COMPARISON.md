# Component Comparison
| Subsystem | ARTEX | Colab-OpenCode | Crush-Colab | Chosen here |
|---|---|---|---|---|
| Orchestration | Go event-driven planner/workers, dual graphs | OpenCode agents/skills, provider-agnostic history | Go agent+subagents, sessions | Persistent closed-loop `AutonomousLoop` (typed intents, durable todolist/graph/traces, resume); legacy DAG kept selectable |
| Model serving | multi-provider profiles, rotation/failover | colab provider: probe /models+/props, 15s probes, redirect failover | llamaprops detection of tunnel server | Gateway mirroring OpenCode probing contract; MockProvider for offline |
| Tool exec | Docker sandbox, egress/landlock guards, recording MITM proxy | local tools, permission modes, root always asks | local shell/LSP/MCP/web tools | Native `bwrap`→`firejail`→`unshare`→rlimit sandbox (no off switch), scope-derived egress guard + DNS pinning + noise governor, masked traffic/evidence capture, replay/retest; PrivilegeGuard root=approval |
| Web research | webfetch sandbox/egress tests | stock OpenCode web tools (required reference) | web tools exist but FORBIDDEN for us | Independent env-provider adapters + mock + sidecar seam; ZERO Crush web code |
| Memory | PostgreSQL dual graph + shared worker memory | sessions/config registry | sqlite sessions, filetracker | SQLite schema v3: per-assessment exploration graph + persistent asset graph, FTS5 trace index, todolist, budgets, approvals, untrusted-framed memory + compaction |
| Install | docker images per task | n/a | install.sh builds | Dry-run planner + approval + OS-prompt runner; portable manifest manager with trusted HTTPS hosts, pinned sha256, safe extraction, per-task sandbox PATH (manifest pins intentionally unset until verified) |
License note: ARTEX AGPL-3.0 -> concepts only; OpenCode bundle MIT (package.json) -> no code needed; Crush patterns read-only.
