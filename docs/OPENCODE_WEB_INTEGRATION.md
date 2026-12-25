# OpenCode Web Integration
Requirement (performance.md): websearch/webfetch MUST follow OpenCode; Crash Club (Crush) web code MUST NOT be used in any form (source/adapters/plugins/fallback).
Findings from Imp_Folder/Colab-Opencode: it is a stock OpenCode CLI binary bundle + colab provider; the copy contains README/skills + work-status probes (mock_colab.py etc.), NOT bin/opencode or opencode-dev/ source, and stock OpenCode exposes websearch/webfetch as in-agent tools, not a standalone CLI command.
Implemented seam (research.py):
- WebClient protocol identical in spirit: async websearch(query,max_results,timeout)->[SearchResult], webfetch(url)->FetchResult (title/url/snippet/domain/date/status/error fields; dates only when provider supplies them).
- Backends: MockWeb (offline/tests); HttpWeb with env-selected Exa/Parallel/DuckDuckGo-Lite (our own code, keys via env, Retry-After backoff, TTL+dedup cache); OpencodeSidecarWeb(OPENCODE_BIN) which fails loudly with a precise blocker if a binary without a standalone search command is configured — it never silently substitutes Crush code.
- Pipeline: ResearchManager: query -> websearch -> rank(official bonus) -> dedup -> bounded parallel fetch -> notes(1500c) -> wrap_untrusted context (6000c) -> store.
To use a real OpenCode build later: provide a build/endpoint exposing search/fetch (or OPENCODE_BIN wrapper script emitting the normalized JSON) and set OPENCODE_BIN; no agent code changes needed.
Audit: `grep -ri crush agentic_kali/research.py` shows only comments forbidding it; imports contain no crush/colab-crush references.

## Update: OpenCode V2 search system (implemented)
Providers (docs/websearch, verified against installed opencode 2.6.7): exa (EXA_API_KEY),
firecrawl (FIRECRAWL_API_KEY), parallel (PARALLEL_API_KEY), tavily (TAVILY_API_KEY),
tinyfish (TINYFISH_API_KEY, optional), perplexity (PERPLEXITY_API_KEY, listed only when
connected), claude-agent (only with a connected Claude Agent; unavailable here, listed
as not-connected). Selection persisted in data/websearch.json or SEARCH_PROVIDER env:
specific id | "random" | false(disabled). Random mode is session-sticky; 429 -> cooldown
Retry-After or 60s; 402/432/quota/provider-error -> 15 min; direct selection never fails
over (WebSearchService in research.py). Keyless duckduckgo remains an explicit extra +
last-resort fallback, labelled as not an OpenCode provider.
Codebase search tools (search_tools.py, OpenCode Tools semantics): grep (regex/literal,
path/include/case/limit100/30s), glob (** pattern, hidden, limit100), read (offset/limit,
2000 lines/50KiB pages, numbered, binary rejected). Workspace-confined.
TUI slash: /websearch /webfetch [markdown|text|html] /grep /glob /read /searchproviders
/searchprovider. Natural triggers: "search the web for X", "grep for X", "find files
matching X", "fetch <url>".
