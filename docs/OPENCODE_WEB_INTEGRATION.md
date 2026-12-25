# OpenCode Web Integration
Requirement (performance.md): websearch/webfetch MUST follow OpenCode; Crash Club (Crush) web code MUST NOT be used in any form (source/adapters/plugins/fallback).
Findings from Imp_Folder/Colab-Opencode: it is a stock OpenCode CLI binary bundle + colab provider; the copy contains README/skills + work-status probes (mock_colab.py etc.), NOT bin/opencode or opencode-dev/ source, and stock OpenCode exposes websearch/webfetch as in-agent tools, not a standalone CLI command.
Implemented seam (research.py):
- WebClient protocol identical in spirit: async websearch(query,max_results,timeout)->[SearchResult], webfetch(url)->FetchResult (title/url/snippet/domain/date/status/error fields; dates only when provider supplies them).
- Backends: MockWeb (offline/tests); HttpWeb with env-selected Exa/Parallel/DuckDuckGo-Lite (our own code, keys via env, Retry-After backoff, TTL+dedup cache); OpencodeSidecarWeb(OPENCODE_BIN) which fails loudly with a precise blocker if a binary without a standalone search command is configured — it never silently substitutes Crush code.
- Pipeline: ResearchManager: query -> websearch -> rank(official bonus) -> dedup -> bounded parallel fetch -> notes(1500c) -> wrap_untrusted context (6000c) -> store.
To use a real OpenCode build later: provide a build/endpoint exposing search/fetch (or OPENCODE_BIN wrapper script emitting the normalized JSON) and set OPENCODE_BIN; no agent code changes needed.
Audit: `grep -ri crush agentic_kali/research.py` shows only comments forbidding it; imports contain no crush/colab-crush references.
