# Progress 005 — TUI matches OpenCode V2 + full search system
Evidence: captured installed opencode 2.6.7 home+session screens via pty/pyte; docs/websearch + docs/tools fetched.
## TUI (tui.py rewritten, prompt_toolkit full-screen)
- Home: centered block logo, centered ┃ input box w/ placeholder + in-box "Build auto · model provider · effort", ╹▀▀ bottom, centered "<cwd>:branch shift+tab agents ctrl+p commands", version bottom-right.
- Session: header title+, user ┃ blocks, agent indented + meta "Build · model · secs", tools ●/⎿, full-width bottom box, footer cwd:branch + tok + ctrl+p commands.
- Keys: ctrl+p palette (filtered, arrows/enter/esc), shift+tab Build/Plan, ctrl+t effort cycle (server caps), F2 cycle server, ctrl+l clear, esc interrupt, pgup/pgdn scroll, ctrl+c clear/cancel/exit, ctrl+d exit-empty, leader ctrl+x: m/a/s/n/b/q. Plan mode = research-only, no active scan.
- Bugs fixed via screenshots: KeyBindings import, Condition->filters, Window weight->Dimension, PromptMargin tuples, s-tab binding, leader-key typing passthrough, palette-kind filtering, home double-box (single editable centered box).
## Search system
- WebSearchService mirrors OpenCode V2: providers exa/firecrawl/parallel/tavily/tinyfish/perplexity/claude-agent (+duckduckgo keyless extra); selection persisted data/websearch.json / SEARCH_PROVIDER (specific|random|false); random session-sticky; 429 cooldown Retry-After|60s; 402/432/quota/error 15min; direct never fails over. TinyFish/claude-agent honestly unavailable here.
- webfetch formats markdown|text|html, timeout<=120s.
- search_tools.py: grep/glob/read with OpenCode limits, workspace-confined. Slash + natural triggers in TUI.
## Verified
- 31/31 pytest. PTY screenshots: home matches capture layout; scan session shows ● agent lines/⎿ done + meta; ctrl+p palette renders.
- Known cosmetic delta: home box starts ~8 cols left of exact center in this prompt_toolkit build (72-col target); session layout matches.
