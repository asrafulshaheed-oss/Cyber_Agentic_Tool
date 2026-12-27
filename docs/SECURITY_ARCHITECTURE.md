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

- **HTTPS interception** requires the `openssl` CLI to generate a local CA + per-host leaf
  certificates (`proxy_ca/`, 0700/0600). Without openssl the recording proxy logs and
  allowlist-checks CONNECT tunnels only (never opens them). Upstream TLS is verified
  against system CAs unless an explicit `upstream_ca` is configured.
- **GPG verification** is opt-in per manifest entry (`signature_url`, `gpg_key_url`,
  `gpg_key_fingerprint`) and requires `gpg`; entries without signature fields rely on the
  sha256 pin + HTTPS host allowlist only.
- **rlimit fallback tier** is explicitly `degraded` (not equivalent to namespaces). It adds
  Landlock filesystem write confinement (workspace only) and seccomp-bpf syscall/socket
  filtering where the kernel supports them, but it is still reported as `degraded`.
- **cgroup v2 limits** are best-effort and applied only when a writable delegated cgroup
  exists; otherwise rlimits remain the resource bound.
- **Raw-socket tools** (nmap, masscan, hping3, zmap, ...) cannot use an application-level
  HTTP proxy. They are a separate approval-required class (`raw-socket:approval+scope`),
  validated against scope and recorded as such in traces; HTTP-capable tools are routed
  through the per-assessment recording proxy.
- **LLM Chief Planner** is advisory only: deterministic validation rejects out-of-scope
  targets, unknown kinds/findings, malformed payloads and approval/privilege bypass keys;
  deterministic lifecycle intents and conclusions always win; fallback is automatic.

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
- `tests/test_adversarial.py` — end-to-end escape/egress/scope/classifier/tamper attacks
  (all fail closed), including backend-downgrade regression and degraded-rlimit confinement.
- `tests/test_chief_planner.py`, `tests/test_progress.py`, `tests/test_evidence_intel.py`,
  `tests/test_memory.py`, `tests/test_gpg_tools.py`, `tests/test_metrics.py` — LLM planner
  validation/fallback, progress accounting, HTTPS MITM, cookie/CDP auth, independent
  evidence validation, dual-graph anchors, memory isolation/expiry, GPG verification,
  outcome metrics.

## 6. Blue-team enforcement: scope invariant, response risk tiers, autonomy, audit

### 6.1 Non-negotiable scope invariant (Section 0)
Every detection source and every response action resolves its asset through `detect/scope.py`
(`ScopeResolver`) against (1) the confirmed engagement scope (`ScopeManager`) and (2) the persistent
asset graph (`assets` table). If it does not resolve, the event/action is logged, surfaced to the
operator as **`out of scope, no action taken`**, and stopped. There is **no bypass flag**, and urgency /
emergency framing never changes this check. Enforced in `DetectionEngine.ingest`,
`ResponseExecutor.execute`, `IncidentManager.open_from_alert` / `open_manual`, and `DefenderLoop.run`.

### 6.2 Response-action risk-tier table (`respond/risk.py`)
Deterministic, independent of the LLM; reuses the three-tier pattern of `privilege_gate.py`.

| Tier | Action | Reversible | Preconditions / hard rules |
|---|---|---|---|
| SAFE | `block_ip`, `block_domain` | yes (TTL + rollback) | explicit `indicator` required; enforced at egress guard; persisted in `defensive_denies` |
| SAFE | `rate_limit_source` | yes | explicit `indicator`; existing `rate_limit_hook`/WAF config/governor only (never a new WAF) |
| SAFE | `snapshot_evidence` | n/a (append-only evidence) | captures asset events, timeline, `ps`/`ss` state before containment |
| SAFE | `notify_user` | n/a | notifier callback + audit record |
| SAFE | `raise_priority`, `open_incident`, `increase_logging`, `enrich_ioc` | yes / n/a | logged + verified |
| CAUTION | `isolate_host` | yes (one rollback command recorded before acting) | blast radius must be exactly 1 confirmed asset; nftables/iptables plan with loopback + optional `management_ip` allow; privileged backend required |
| CAUTION | `kill_process` | no (restart procedure recorded) | numeric PID + full 64-hex sha256 match; re-checked immediately before SIGTERM; pattern/name kills are DESTRUCTIVE |
| CAUTION | `disable_account` | yes (`usermod -U`) | explicit `user`; `root`/system is DESTRUCTIVE; disable not delete |
| CAUTION | `quarantine_file` | yes (move back) | explicit `path`; raw and symlink-resolved realpath must not be a protected system path |
| CAUTION | `rotate_credential` | via mechanism | requires existing rotation hook (`ctx.rotation_hooks`); fails closed otherwise |
| CAUTION | `pause_container` | yes | requires operator-configured container runtime hook; fails closed otherwise |
| DESTRUCTIVE | `wipe_host`, `reimage_host`, `restore_from_backup`, `take_production_offline`, `delete_data`, `cluster_wide_credential_rotation`, `delete_account`, `disable_account_permanent`, `broadcast_kill_processes`, unknown action, blast radius > 1 | no | **never automated**; surfaced as a human-only recommendation; `allowed=False`, `needs_approval=False` |

**No-downgrade rule:** `context` keys `urgent`, `emergency`, `override`, `skip_approval` are ignored for
classification. DESTRUCTIVE remains refused; CAUTION still requires explicit approval. Approval records
are bound to `(action, target)` and cannot be reused for another action or asset.

### 6.3 Autonomy policy, confidence and blast radius (`respond/policy.py`)
- Levels: `observe_only` (default) → `approve_each` → `autonomous_low_risk`.
- SAFE actions execute autonomously only under `autonomous_low_risk`, confidence ≥ per-asset-class
  threshold, target count ≤ blast radius, kill switch off.
- CAUTION always requires explicit approval (optionally pre-approved SAFE rapid containment only).
- Simulation context (`simulation=True`) never triggers real containment (red/blue separation).
- **Kill switch** (`system_flags.kill_switch`, independent of the LLM): pauses all state-changing
  actions; only read-only observability actions remain allowed; audit entry written on engage/release.

### 6.4 Audit ledger (`blue_state.py`)
`audit_log` is append-only and hash-chained: `hash = sha256(prev_hash|ts|actor|action|target|reasoning|
evidence_id|detail_json)`. SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers raise `ABORT`; dropping a
trigger and editing history is detected by `verify_audit_chain()` (recomputed chain mismatch). Every
detection, alert, policy decision, response action, refusal, rollback, incident transition and kill-switch
change writes an audit row.

### 6.5 Incident lifecycle evidence gate
`new → triaging → investigating → contained → eradicated → recovered → closed | false_positive`.
`transition_incident` fails closed unless a valid evidence row is supplied; every timeline row carries
observed/technique/action/tier/reversal/evidence_id.

### 6.6 Unified planner governance, continuity and KPI definitions
- `UnifiedPlanner` is advisory + deterministic: the LLM may only propose campaign sub-plans; every
  sub-plan is validated against the confirmed scope/declared targets, per-domain task allowlists and
  bypass-key stripping, with deterministic sub-plans as the floor and transparent fallback. Campaign
  creation/replan/completion are written to the append-only `audit_log`.
- `UnifiedLoop` scope-gates every target before dispatch (out-of-scope returns `out of scope, no action
  taken`, nothing runs). All red work still passes through the sandbox, egress guard, scope check,
  PrivilegeGuard, approval queue and budgets; all blue response actions still pass through the
  deterministic risk classifier, autonomy policy, kill switch and approval gate. Shared campaign budget
  is a ceiling for all siblings; one failing sibling cannot affect another.
- `replan` only adds/boosts sub-plans from durable graph evidence (verified finding without rule →
  purple scenario; open alert → triage; alert on verified-finding asset → priority 0). No LLM call is
  involved in replan.
- **KPI definitions (`metrics.collect_blue_kpis`)** — every number is computed from stored rows:
  - MTTD (seconds): `alert.created − min(triggering event.ts)` per in-scope alert with event IDs.
  - MTTR per risk tier (SAFE/CAUTION/DESTRUCTIVE): mean `executed_at − created` for response actions
    that recorded execution; counts of executed/verified/rolled_back/refused are included.
  - Per-rule TP/FP: purple tests from `purple_test` evidence (`detected` true/false + `rule_ids`);
    real triage TP/FP from alert status or its incident status (`false_positive` → FP; incident in
    triaging/investigating/contained/eradicated/recovered/closed or alert true_positive/resolved → TP);
    `triage_precision = TP/(TP+FP)` when triaged.
  - Red→blue feedback rate: fraction of red findings whose asset has a blue alert recorded at/after the
    finding timestamp (same asset/host matching, target-isolated).
- **Continuity**: prior-session context is marked untrusted and never treated as verified fact; session
  memory notes are redacted (`security.redact`), scoped per target, and never include secrets.
- **Purple quality gate**: a rule counts as covered only when the real purple harness produces an alert;
  `scripts/generate_defense_coverage.py` regenerates `docs/DEFENSE_COVERAGE.md` from a temp DB, and CI
  fails if any rule is `tested_not_detected`.

### 6.7 Blue-team test coverage
`tests/test_detect.py` (connectors, Sigma, baselines, correlation, fusion, scope invariant, red-blue
graph), `tests/test_respond.py` (must-refuse/must-allow classifier, urgency bypass, out-of-scope,
approval gate, rollback, kill switch, audit tamper, incident lifecycle), `tests/test_purple.py`,
`tests/test_remediation.py`, `tests/test_defender.py`, `tests/test_blue_cli.py`,
`tests/test_webui.py::test_gui_soc_blue_team_surfaces`.
