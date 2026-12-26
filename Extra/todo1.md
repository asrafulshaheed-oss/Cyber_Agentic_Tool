You are upgrading the Cyber_Agentic_Tool repo (agentic_kali/ package) to close the capability
gap with ARTEX (github.com/BaaRai/ARTEX), WITHOUT adopting Docker. Constraints:
- Must run natively on Kali/Debian/Arch/etc, no containers.
- Must auto-detect and wrap installed Kali tools (nmap, nikto, sqlmap, ffuf, gobuster,
  subfinder, nuclei, amass, whatweb, wpscan, etc.) behind one consistent interface.
- Must also support downloading portable/standalone tool binaries at runtime from
  trusted sources (official GitHub Releases of well-known security tools), with
  mandatory checksum verification before ever executing a downloaded binary.
- Must preserve and STRENGTHEN every existing safety gate — do not remove or weaken
  the scope-confirmation prompt, PrivilegeGuard, or the "ask before scanning a new
  public target" behavior in chat.py/security.py. Any new autonomy must go through
  the same approval model, not around it.

Work through these in order, one PR-sized change at a time:

## 1. Sandboxing without Docker (replaces ARTEX's sandbox/, landlock/, sandbox_proxy.go)
- Wrap every tool invocation (native Kali tool OR downloaded portable tool) in:
  - a new Linux user namespace + mount namespace (unshare/bubblewrap/firejail —
    pick bubblewrap, it's in Debian/Kali repos, no root daemon needed)
  - a restricted filesystem view: read-only system dirs, a dedicated writable
    scratch dir per task, no access to the rest of the user's home/workspace
  - resource limits via cgroups v2 (CPU/mem/pids) so a runaway tool can't hang the host
  - seccomp-bpf default profile to block dangerous syscalls from spawned tools
- Add `agentic_kali/sandbox.py`: `run_sandboxed(argv, network_policy, fs_policy, limits) -> ToolResult`
  Every call site in execution.py/tools_registry.py should route through this, no exceptions.

## 2. Egress control without Docker (replaces ARTEX's egress/, egress-guard/, egress_denials.go)
- Since there's no container network namespace by default, give each sandboxed tool
  its own network namespace (unshare -n) with a veth pair back to a local policy proxy.
- Build `agentic_kali/egress_guard.py`: an allowlist of hosts/IPs a running task may
  reach (the confirmed scope + resolved DNS only), enforced via nftables rules applied
  to that task's netns. Deny and LOG everything else; surface denials in the report
  the same way ARTEX's egress_denials.go does (as a finding-adjacent signal, not silently).

## 3. Evidence binding (replaces ARTEX's evidence/, capture.go, terminal_proof.go)
- Add a transparent HTTP(S) capture layer (mitmproxy in scriptable/embedded mode,
  or httptools-based proxy) that every scan's HTTP traffic flows through.
- Every Finding in store.py must carry a reference to the exact captured request/response
  pair(s) that prove it — store raw bytes keyed by finding ID, not just a text description.
- Add a `/findings/<id>/evidence` view in webui.py that replays the captured exchange,
  so a human can verify the finding independent of the LLM's narrative.

## 4. Knowledge representation (replaces ARTEX's knowledge/, coldgraph.go, attack_state.go)
- Extend store.py's SQLite schema into two logical tables/graphs:
  - `assets` graph: hosts, endpoints, params, technologies discovered — persistent
    across sessions for the same target.
  - `exploration` graph: what was tried, against what asset, what came out, linked
    back to assets via an anchor ID — one per assessment, not merged with other targets.
- orchestrator.py's planner should read prior `assets` state before planning new probes
  on a target it has seen before, instead of re-discovering from scratch each session.

## 5. Native + portable tool layer (your differentiator vs ARTEX)
- `agentic_kali/tools_registry.py`: for each supported tool, define
  {name, kali_package, detect_cmd, portable_source_url, sha256_pin, min_version, argv_template}.
- Detection order: (a) already on PATH / Kali package installed → use it directly,
  (b) not installed → offer to install via apt (existing installer.py flow), or
  (c) user allows portable fallback → download the pinned release asset over HTTPS,
  verify sha256 (and GPG signature if the project publishes one) against a hardcoded
  pin in this repo (never trust a checksum fetched from the same untrusted source),
  store under a dedicated tools/ dir, chmod it minimally, then ALWAYS execute it
  through sandbox.py from step 1 — a downloaded binary gets the same containment
  as everything else, no exceptions.
- Maintain the pin list (name, version, URL, sha256) as a versioned JSON file in the
  repo so upgrades are an auditable diff, not a silent runtime fetch-whatever's-latest.

## 6. Planner/worker depth (replaces ARTEX's assembly.go, budget.go, capability_chain.go)
- Expand orchestrator.py/dag.py/swarm.py so a single objective decomposes into
  sub-tasks dispatched to parallel workers with their own budgets (max requests,
  max time, max tool calls), mirroring ARTEX's budget.go/host_budget.go — not just
  a flat probe list.
- Add a capability/approval chain: certain tool classes (e.g. active exploitation,
  not just passive recon) require an explicit higher permission tier even in "auto" mode.

## 7. Testing & CI (closes the 10-vs-1200 test gap)
- Add unit tests for sandbox.py and egress_guard.py FIRST — these are safety-critical
  and currently have zero coverage of their own (they don't exist yet).
- Add a GitHub Actions workflow: lint, unit tests, and an integration test that runs
  a full assessment against a local throwaway vulnerable app (e.g. Juice Shop via apt/pip
  install, not Docker) and asserts expected findings are produced.
- Add adversarial tests: attempt sandbox escape, attempt egress bypass, attempt to
  get the agent to scan an unconfirmed target — all must fail closed.

Do NOT, at any point, add a flag or mode that bypasses the scope-confirmation gate,
the privilege guard, or the sandbox for "convenience" — ARTEX's advantage isn't just
features, it's that its autonomy is hard to short-circuit. Match that property, not
just the feature checklist.

Work one numbered section at a time, update docs/FEATURE_PARITY.md and
docs/COMPONENT_COMPARISON.md as you go so the gap-closing is tracked honestly,
and write tests alongside each change rather than after.
