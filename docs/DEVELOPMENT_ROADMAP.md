# Development Roadmap (user chose: all phases in one build, 2026-12-25)
- Phase 1 Foundation: DONE — pyproject, envdetect, CLI skeleton, DAG scheduler, SQLite store.
- Phase 2 Hybrid gateway: DONE — mock + OpenAI-compat (local/cloud/Colab), /models+/props probing, fallback router, usage counters.
- Phase 3 Tools+execution: DONE — catalog(15 tools)/manifests/discovery, Supervisor, nmap/curl adapters+parsers, evidence capture.
- Phase 4 Installation: DONE(plan+verify+gate) — distro plans apt/pacman/dnf/zypper, dry-run default, approval-gated interactive runner, sha256. Portable auto-download intentionally NOT auto-executed (manual plan action).
- Phase 5 Research+agents: DONE — OpenCode-style WebClient (never Crash Club), ResearchManager, 8 specialist agents, parallel fault-isolated scheduler.
- Phase 6 Security+memory: DONE — scope/policy/PrivilegeGuard/audit, SQLite persistence, security tests.
- Phase 7 Reporting+dashboard: DONE — md/json/html reports, FastAPI-or-stdlib dashboard, benchmarks.
Next upgrades (see progress/): install langgraph in venv for checkpoint mirror e2e; add portable-release verifier with signature checks; live Colab URL smoke test when tunnel is up; dashboard task controls behind auth.
