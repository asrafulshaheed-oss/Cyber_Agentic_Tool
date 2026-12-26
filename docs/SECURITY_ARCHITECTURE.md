# Security Architecture

Cyber_Agentic_Tool is a local-first autonomous security platform. Security is enforced by a
deterministic policy layer that the LLM/planner can never bypass. This document describes
every enforcement layer, its code location and its tests.

## 1. Defense layers (outer → inner)

| Layer | Enforcement | Code |
|---|---|---|
| Target scope | Every host/URL is checked against the confirmed engagement scope before any packet or tool run; new targets require explicit confirmation. Metadata/link-local/loopback-not-scoped destinations are hard-denied; DNS is resolved and pinned to prevent rebinding. | `security.py` (`ScopeManager`, `PrivilegeGuard`), `egress_guard.py` |
| Permission modes | `ask` / `auto` / `full` chat permission ladder. `ask` confirms every scan; shell is blocked until switched. No flag bypasses scope confirmation. | `chat.py`, `webui.py`, `tui.py` |
| Privilege classification | Every privileged command is rendered as an argv array and classified by a hard-coded deterministic classifier (`SAFE` / `CAUTION` / `DESTRUCTIVE`) independent of the LLM. | `privilege_gate.py::classify_command` |
| Sudo gate | `DESTRUCTIVE` is refused outright. `CAUTION` requires explicit approval. `SAFE` privileged tools (e.g. `nmap -O`, `masscan`, `tcpdump`) run as `sudo -- <argv>` with the operator's TTY inherited so the OS `sudo` prompts directly. No `-S`, no stdin pipe, no password capture/storage/logging; only rendered argv + exit status are logged. Headless/API runs skip the rung. | `privilege_gate.py::SudoSafetyGate` |
| Sandbox | Every tool execution goes through `SandboxRunner`: bubblewrap (preferred) → firejail → unshare → rlimit fallback. No off switch (`AGENTIC_KALI_SANDBOX_BACKEND=off` is ignored). RO root, hidden home/root, tmpfs `/tmp`, per-run scratch under `data/runs/`, cap-drop ALL, no network by default, rlimits, process-group kill on timeout, bounded output + sha256. The weaker rlimit tier is explicitly labelled and never claims filesystem/network isolation. | `sandbox.py` |
| Egress + noise | Scope-derived allowlist; per-host token bucket, concurrency cap, jitter, 429/503 backoff, request dedupe; denials persisted (`egress_denials`). | `egress_guard.py` |
| Budgets + approvals | Per-task budgets (turns/tool calls/requests/tokens/wall clock) with atomic reservation across parallel workers; durable HITL approvals (pending/approved/denied, reusable per argv within a task). | `store.py`, `planner_loop.py` |
| Tool integrity | Portable downloads: HTTPS trusted hosts only, redirect host check, size cap, pinned sha256 required (unpinned refused with missing pin fields), re-hash on disk before extraction, safe archive extraction (no traversal/absolute/symlink/device). Package installs are read-only searches until explicit confirmation. | `tool_manager.py`, `tool_resolver.py`, `tools/manifest.json` |
| Evidence integrity | Content-addressed sha256 blobs (0600), secrets masked at write time, append-only evidence rows, replayable evidence gate: a finding cannot become `verified` without bound evidence + trace; replay/retest re-issues the exact proof. | `traffic.py`, `store.py`, `reporting.py` |
| Untrusted content | Tool/web output is framed as untrusted data (`wrap_untrusted`); fetched web content cannot change permissions or execution. | `security.py`, `research.py` |
| Secret handling | Env/`.env` only; redaction in logs, traces, reports, traffic viewer and GUI; API keys never printed (config prints provider names only). | `security.py::redact`, `webui.py` |
| Extensibility | Skills are data-only; MCP tool calls and plugins require explicit approval/allowlist and go through the same policy engine. | `extensibility.py` |
| Fault isolation | One worker's failure/timeout/budget exhaustion ends only its own branch (`exhausted` + reason); unrelated workers and the task continue. | `planner_loop.py` |

## 2. Privilege levels (P0–P4) mapped to the classifier

| Level | Meaning | Classifier policy |
|---|---|---|
| P0 | Read-only inspection | `SAFE` — runs without elevation |
| P1 | Authorized non-destructive network assessment within scope | `SAFE` — auto within scope + budgets |
| P2 | Writes inside the task scratch/workspace | `SAFE`/`CAUTION` — confined to scratch |
| P3 | System-level changes / privileged execution (package install, service restart, raw sockets) | `CAUTION` (approval) or `SAFE` raw-socket tool through native-TTY sudo |
| P4 | Destructive / unacceptable (disk format, block-device writes, system-dir recursive delete/chmod/chown, power control, firewall flush, auth-database edits, core package removal, root shells, `curl|sh`, out-of-scope targets) | `DESTRUCTIVE` — always refused |

## 3. Hard-deny examples (non-exhaustive)

`rm -rf /`, recursive delete/chmod/chown outside scratch, `dd of=/dev/sd*`, `mkfs.*`,
`fdisk`/`parted` writes, `wipefs`, `shutdown`/`reboot`/`poweroff`/`systemctl poweroff`,
`iptables -F`, `nft flush`, edits to `/etc/passwd|shadow|sudoers`, `userdel`,
`passwd` for another user, `kill -9 1`, `curl ... | sh`, writes to system paths, and any
network target outside confirmed scope.

## 4. What is NOT claimed

- No third-party TLS MITM CA: Cyber captures its own HTTP(S) exchanges directly; the
  recording proxy logs/allowlists CONNECT tunnels.
- No GPG signature verification for portable tools; sha256 pin + HTTPS allowlist only.
- rlimit fallback tier provides resource limits, not filesystem/network isolation; it is
  labelled as such and only used for the interactive sudo path (setuid binaries cannot run
  inside unprivileged user namespaces).
- Raw-socket tools bypass an application-level HTTP proxy; scope is enforced at the
  tool-adapter layer and network namespaces when available.

## 5. Test coverage

- `tests/test_tool_resolver.py` — risk classifier must-refuse and must-allow cases, sudo
  gate (destructive refusal, no-TTY skip, safe raw-socket run, CAUTION approval, no output
  capture), sandbox `run_interactive`, all five ladder rungs.
- `tests/test_sandbox.py`, `tests/test_egress_guard.py`, `tests/test_tool_manager.py`,
  `tests/test_traffic.py` — containment, network isolation, egress/scope, tool integrity,
  masking and evidence binding.
- `tests/test_parallel_planner.py`, `tests/test_planner_loop.py` — failure isolation,
  budget ceiling, wall-clock deadline, crash resume, approvals.
- `tests/test_webui.py` — CSRF guard on every mutation route, secret masking in traffic
  and evidence views, approval-gated tool install/resolve.
