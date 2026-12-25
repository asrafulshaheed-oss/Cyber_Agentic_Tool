# Progress 003 — Conversational chat mode (user correction: "talk like normal, agent does the rest")
- Added agentic_kali/chat.py: ChatSession.handle(text) free-text -> extract_targets(URL/IP/CIDR/hostname regex) -> scope gate (unauthorized => ask confirmation, pending_targets, reply "yes scan X" adds to live session Scope only) -> Orchestrator.run_assessment -> findings/report follow-ups from store (/help,/scope,/tools,/report, "what did you find?").
- Intent parsing deterministic-first (works mock/small models); real provider only phrases replies, never decides permission.
- CLI: `chat` REPL + `chat "<msg>"` one-shot (--allow-target pre-auth). README updated.
- Bug fixed: "what did you find?" misrouted to scan branch (contains "find") -> report branch when no targets.
- Tests: tests/test_chat.py (extraction, help, no-target ask, unauthorized->confirm->scan with FakeOrchestrator, follow-up). Suite: 18 passed.
- Smoke verified: piped REPL "hey find bugs and vulnerabilities in 127.0.0.1" -> 6/6 tasks done, follow-up answered; one-shot 8.8.8.8 -> confirmation asked, nothing scanned.
