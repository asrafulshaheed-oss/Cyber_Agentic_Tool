# Decisions
1. Output folder kali-cyber-agentic/ inside Cyber-Agentic-Tool/ (Rule.md beats todo.md folder naming).
2. All Phases 1-7 in one go (user choice) — each phase functional+tested, with documented honest limits (no fake langgraph/web claims).
3. SQLite first (WAL, indexed, pragma user_version), Postgres-ready layer (user choice) — lighter than Postgres on 4-core/6.7GB host.
4. Clean-room Apache-2.0 (user choice); ARTEX AGPL concepts only, zero copied code.
5. Env-var providers + MockProvider (user choice); Colab URL is per-run env, keys never in code; notebook keys must be rotated.
6. Web: OpenCode-style normalized interface; backends mock/env-providers/sidecar-seam. Crash Club websearch/webfetch: never imported/copied/fallback (performance.md).
7. Zero required runtime deps (stdlib core); pydantic/fastapi/langgraph optional. Scheduler stdlib asyncio (bounded) authoritative; LangGraph mirror optional.
8. Privilege: root-capable => approval, password only via OS tty prompt (mirrors Colab-OpenCode permission.ts behavior).
