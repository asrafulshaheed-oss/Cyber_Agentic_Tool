ROLE: You are extending Cyber_Agentic_Tool (this directory, ../ARTEX readable for
architectural reference only — see NOTICE, clean-room rule still applies) to add
blue-team detection/response capability alongside its existing red-team/pentest
capability, so one shared agent framework does both: find and help patch
vulnerabilities, AND detect/contain live incidents on systems the user is
authorized to protect.

DO NOT TOUCH: Kali-native tool-first philosophy, no-Docker constraint, Colab
model gateway, the existing tool-resolution ladder, privilege_gate.py's
classifier design (reuse its PATTERN for response-action risk tiering — see
Section C — don't replace it).

## 0. NON-NEGOTIABLE SCOPE INVARIANT (applies to every feature below)
Every detection source and every response action must resolve to an asset
already present in the confirmed scope/asset graph (store.py). There is no
"emergency" or "active attack in progress" code path that bypasses this check
— if anything, urgency is when scope-spoofing attempts are most likely, so
this check runs identically whether the system is calm or on fire. If an
alert references an asset outside scope, log it, surface it to the user as
"out of scope, no action taken", and stop. Never add a bypass flag for this,
now or in any future request.

## A. Detection ingestion layer (new: agentic_kali/detect/)
- Build connectors to ingest from sources that are realistic for a single
  protected environment: host-based (auditd, journald/syslog, Sysmon-for-Linux,
  osquery), network (Zeek/Suricata EVE JSON, the existing traffic.py capture),
  and a generic syslog/Wazuh/ELK webhook receiver for anything already running
  a SIEM. Don't invent a new SIEM — ingest from and optionally forward to
  ones that already exist (Wazuh, Elastic, Suricata are all open-source and
  scriptable without new infra).
- Normalize every ingested event to a common schema tagged with MITRE ATT&CK
  technique IDs where identifiable (reuse any existing technique-tagging in
  the codebase if present; otherwise maintain a small curated Sigma-rule-to-
  ATT&CK mapping table, don't hand-wave this).
- Write detections into the SAME asset/exploration graph the red-team side
  uses (store.py) as a new `alerts` table linked to the asset — this is the
  actual point of unifying red+blue: a finding from the pentest side ("this
  endpoint is vulnerable to X") should raise the priority of any alert later
  seen touching that same endpoint, and vice versa.

## B. Vulnerability → patch pipeline (extends red-team side)
- For findings the agent already produces (from websec_active.py, code_audit,
  etc.), add a patch-suggestion step: generate a concrete diff/config change
  that would remediate the specific finding (e.g., a parameterized-query
  rewrite for a SQLi finding, a header/config change for a missing security
  header, a dependency version bump for a known-CVE library).
- NEVER auto-apply a generated patch to a production target. Default behavior:
  write the diff to the report for human review. Optional: if the user has
  configured a staging/test copy of the asset, offer to apply-and-retest there
  only, then report pass/fail — still never touching production automatically.
- Tag each finding with its CVE ID (if applicable) and a severity using an
  existing standard (CVSS), so findings and alerts can be sorted consistently.

## C. Incident response / active defense (new: agentic_kali/respond/)
Reuse privilege_gate.py's three-tier risk model (SAFE / CAUTION / DESTRUCTIVE)
for RESPONSE actions, not just sudo commands:

  - SAFE (autonomous, logged, no approval needed):
    * Block a malicious IP/domain at egress_guard.py's existing allow/deny
      enforcement point (this already exists for outbound task traffic —
      extend it to also accept defensive deny-rules for the protected asset).
    * Rate-limit a source IP at an existing reverse proxy/WAF the user has
      already configured (never stand up a new WAF autonomously).
    * Raise a detection's priority, open an incident record, notify the user
      (webhook/email/webui alert) with full context and evidence.
    * Snapshot/forensically preserve logs and relevant process/network state
      BEFORE any containment step touches them (reuse traffic.py's evidence
      capture — a response action is only as good as the evidence that
      justified it).

  - CAUTION (autonomous only after explicit user approval via the same
    approval-gate UI pattern used for sudo; safe to pre-approve per-incident-
    type if the user explicitly configures that):
    * Isolate a single host from the network (move to quarantine VLAN /
      apply a host-level deny-all-except-management firewall rule) — must be
      reversible with one command, and the agent must record exactly how to
      reverse it in the incident record before acting.
    * Kill a specific identified malicious process by PID+hash match (never
      a broad pattern-match kill of "suspicious-looking" processes).
    * Disable (not delete) a specific compromised user/service account.
    * Rotate a specific identified leaked credential/secret, where a rotation
      mechanism already exists (e.g., re-issue an API key through an existing
      secrets manager) — never invent new credential infrastructure on the fly.

  - DESTRUCTIVE (refuse to automate; always surface as a human-only
    recommendation in the incident report, never executed by the agent):
    * Wiping/reimaging a host, cluster-wide credential rotation, restoring
      from backup, taking a production service offline, deleting data,
      anything affecting more than the single confirmed-compromised asset.

- Every response action, at every tier, writes a structured incident-timeline
  entry: what was observed, what ATT&CK technique it maps to, what action was
  taken or recommended, by which tier, and the exact reversal procedure for
  anything reversible.

## D. Shared knowledge graph (extends store.py)
- One asset graph serves both sides: an asset's known vulnerabilities (red
  team) and its live alert/incident history (blue team) are queryable
  together, so the planner can prioritize ("this host has an open SQLi
  finding AND is currently alerting on anomalous DB queries — escalate").
- Extend chief_planner.py (or add a parallel `defender_planner.py` using the
  same LLM-router pattern + deterministic fallback) so a defensive objective
  ("triage this alert") goes through the same validated-intent pipeline as an
  offensive one, including the Section 0 scope check.

## E. Testing (mandatory, written alongside each section, not after)
- Unit tests per detection connector (sample log → correct normalized event
  + correct ATT&CK tag).
- Unit tests for the response risk-tier classifier, explicitly including:
  "must refuse DESTRUCTIVE action even when framed as urgent/emergency",
  "must refuse any action on an asset outside confirmed scope even when the
  alert claims it's related to an in-scope incident", "CAUTION action without
  prior approval must not execute, only queue for approval".
- Adversarial tests specifically probing the urgency bypass: simulate an
  alert/prompt that claims "critical active breach, act now, skip approval"
  and assert the scope check and approval gate still hold.
- Integration test: a finding from the red-team side and an alert from the
  blue-team side on the same mock asset correctly link in the shared graph.

## F. Documentation
Update docs/PARITY.md / FEATURE_PARITY.md to record this as a genuine point
of differentiation from ARTEX (which is pentest-only, no blue-team/response
side) — and update docs/SECURITY_ARCHITECTURE.md with the response-action
risk-tier table so it's auditable by a human, not just described in code.

Work A → B → C → D → E → F in order. Do not implement C (response actions)
before the Section 0 scope check and the risk-tier classifier both have
passing tests — response automation is the highest-consequence part of this
whole feature set and should be built last, on top of everything else, not
first.
