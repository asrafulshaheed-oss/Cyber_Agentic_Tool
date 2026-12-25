# Progress 004 — TUI + /connect any AI (user: like crush-colab/opencode chat, works like ARTEX without Docker, INDEPENDENT of Imp_Folder)
- Clarified + enforced: Imp_Folder/* = study material only. grep: zero Imp_Folder references/imports in agentic_kali/*.py (test_independence_no_imp_folder_imports).
- model_registry.py: ModelServer{name,base_url,model,api_key(repr-hidden)}; JSON store data/model_servers.json chmod 600; colab.env parser (repeated COLAB_AGENT_URL/MODEL/API_KEY blocks); add/remove dedup.
- models_gateway: OpenAICompatProvider.chat_stream (SSE via thread+queue, fallback pre-token), ModelRouter.chat_stream + preferred pin (health-gated), build_router loads registry servers first.
- tui.py (Rich): header (distro/servers/scope/no-Docker), parallel probe table (model/context/vision/effort/latency/status), /connect auto-detect+save+rebuild router, /servers, /models pin, /disconnect, /new; scan turns via ChatSession with live swarm lines; general chat streams.
- CLI: `tui`, `connect <url> [name] [--api-key]`, `servers`; interactive `chat` now opens TUI on TTY (plain REPL when piped).
- Verified: 23/23 tests (registry 0600, colab.env parse, local mock-Colab probe+stream, router pin, slash parsing, independence). CLI smoke: connect to local mock server auto-detected Smoke-Qwen/65536/vision/efforts, saved registry; servers table correct; TUI /servers+turn+/models smoke OK.
- Live-user step: in TUI `/connect <fresh-colab-tunnel-url> colab`, or any Ollama/LMStudio/cloud URL; then just talk.
