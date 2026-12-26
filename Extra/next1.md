ROLE: You are upgrading Cyber_Agentic_Tool (this directory) to close the capability gap
with ARTEX, whose full source is readable at ../ARTEX in this same parent directory.

READ-ONLY REFERENCE RULE (license boundary, non-negotiable):
ARTEX is AGPL-3.0; Cyber_Agentic_Tool is Apache-2.0. You may read ../ARTEX exhaustively
to understand its architecture, algorithms, and design decisions (planner loop, budgets,
evidence binding, knowledge graph shape, etc.) — but every line you write in
Cyber_Agentic_Tool must be an independent, clean-room implementation in your own words/
structure. Never copy/paste or closely paraphrase ARTEX source. If a design is genuinely
inseparable from AGPL-specific code, describe the *concept* in a comment instead of
porting the implementation. Record what you learned from ARTEX vs. what you built
independently in docs/PARITY.md as you go.

DO NOT TOUCH these existing Cyber_Agentic_Tool differentiators — they are intentional
and must survive this work unchanged:
- The Kali-native-tool-first execution philosophy (see "TOOL RESOLUTION LADDER" below —
  you're extending it, not replacing it with ARTEX's Docker model).
- The Colab/remote-model gateway (model_registry.py, /connect, colab.env) — unrelated
  to ARTEX, leave as-is.
- No Docker requirement, ever, for any feature added in this pass.

GOAL: Implement a tool-resolution ladder and a true parallel multi-agent execution model,
on top of the sandbox/egress/evidence work already merged (sandbox.py, egress_guard.py,
traffic.py, tool_manager.py, planner_loop.py).

## 1. Tool resolution ladder (extend tool_manager.py / tools_registry.py)

For every capability a task needs (e.g. "port scan", "subdomain enum", "XSS probe"),
resolve a runnable tool in this exact order, logging which rung was used:

  1. Already on PATH, runnable by the current user with NO elevated privileges
     → use directly, through the existing sandbox.py wrapper.
  2. Not available, or only works with root
     → check tools/manifest.json for a portable release binary. If present AND
       pinned (non-empty sha256 in manifest or in data/tool_manifest_override.json):
       download over HTTPS from the pinned URL only, re-verify sha256 before
       extracting, extract safely (reject path traversal/symlinks/device files,
       already implemented in tool_manager.py), run it through sandbox.py like
       any other tool. If unpinned, refuse and tell the user what pin is missing
       (existing behavior — keep it).
  3. No portable binary available/works for this OS+arch
     → check whether it's installed locally but requires root to run.
       Before ever constructing a sudo invocation:
         a. Run the command's fully-rendered argv through a hard-coded risk
            classifier (deny-list of destructive patterns: recursive deletes
            or chmod/chown on `/`, `/etc`, `/boot`, `/home` outside the task's
            own scratch dir; disk/partition tools (`dd`, `mkfs*`, `fdisk`,
            `parted`, `wipefs`) targeting a block device; `shutdown`/`reboot`/
            `systemctl poweroff`; firewall flush (`iptables -F`, `nft flush`);
            editing `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`; package
            removal of core system packages; anything writing outside the
            confirmed engagement scope). This classifier is independent code,
            not an LLM judgment call — the LLM may request sudo, but this
            classifier has the actual veto.
         b. If flagged risky: refuse, log why, tell the user, do NOT prompt
            for sudo.
         c. If judged safe (e.g. `nmap -O`, `masscan`, raw-socket tools needing
            CAP_NET_RAW): print the exact command you're about to run, and
            invoke it as `sudo <argv>` letting sudo's own terminal prompt
            request the password directly from the user's TTY. The agent
            process must never read, capture, log, store, or transmit the
            password — it only waits for the subprocess to return. If no TTY
            is available (e.g. headless/API mode), skip this rung entirely
            rather than failing silently or faking a prompt.
  4. Still not runnable
     → search the local package manager for a matching package, without
       installing anything yet: `apt-cache search <name>` / `dnf search <name>`
       / `pacman -Ss <name>` (detect which is present). Show the user the
       candidate package(s) found. Only proceed to install if the user
       confirms, and route any resulting root install through the exact same
       risk-classifier + sudo-prompt flow as step 3.
  5. Nothing found anywhere (not on PATH, no portable release, no package)
     → report clearly to the user and to the task log that this capability
       is unavailable, and have the planner (see below) substitute an
       alternative tool/technique for the same sub-goal instead of stalling.

## 2. True parallel multi-agent execution (extend orchestrator.py / planner_loop.py)

- A single objective (e.g. "find injection points on this target") should be
  decomposable into multiple independent hypotheses/techniques, dispatched to
  separate concurrent workers (e.g. one agent tries SQLi via sqlmap, another
  tries manual payload crafting, another tries a different tool entirely for
  the same capability) rather than one linear tool chain.
- One worker exhausting its budget or failing to reach its sub-goal must NOT
  block or cancel sibling workers pursuing the same or adjacent goals — only
  that worker's own branch ends (mark its intent `exhausted`, with reason).
- Any worker's successful finding/asset discovery is written back to the
  shared asset/exploration graph immediately so other concurrent workers can
  use it (e.g. a discovered endpoint from recon feeds all probing workers,
  not just the one that found it).
- Respect existing global budgets (tokens/turns/requests/wall clock/host
  concurrency) as a ceiling across ALL parallel workers combined, not per
  worker unbounded — parallelism must not become a way to bypass budgets.

## 3. Non-negotiable invariants (do not weaken these, in this or any future pass)
- Scope confirmation and PrivilegeGuard stay mandatory before any scan of a
  new target, with no bypass flag.
- No command runs outside sandbox.py's containment, portable or system tool,
  sudo or not.
- The sudo path never stores, echoes back, or logs the password; only the
  rendered command and its exit status are logged.
- Every new capability gets unit tests alongside it (risk-classifier test
  cases are the highest priority — test both "must refuse" and "must allow"
  examples explicitly).

## 4. Documentation
Update docs/PARITY.md and docs/FEATURE_PARITY.md with the new tool-resolution
ladder and parallel-agent model as Cyber_Agentic_Tool's own design (not an
ARTEX feature — this is where it diverges from and arguably exceeds ARTEX,
which uses a single Docker sandbox model and does not auto-discover/escalate
through system package managers).

Work section by section (1 → 2 → 3 → 4), write tests with each section, and
run the full test suite after each section before moving to the next.
