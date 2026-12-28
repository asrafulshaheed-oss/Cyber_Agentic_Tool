# Response Governance

Defensive response is the highest-consequence code path in Cyber_Agentic_Tool. Deterministic code
decides authority; the LLM/planner may only propose. Default posture is observe-only and
shadow-mode for state-changing actions.

## 1. Enforcement stack

1. **Scope invariant (Section 0)** — every response action resolves its target through
   `detect/scope.py::ScopeResolver` against confirmed scope and the persistent asset graph.
   Out-of-scope -> logged, `out of scope, no action taken`, stopped. No bypass flag; urgency or
   "emergency" wording never relaxes this.
2. **Risk classification** (`respond/risk.py::classify_response_action`) — hard-coded action
   catalog + context checks (target, params, CMDB asset class/criticality, blast radius,
   system-directory paths, root accounts) independent of the LLM.
3. **Policy** (`respond/policy.py::AutonomyPolicy.decide`) — per-asset-class level
   (`observe_only` default / `approve_each` / `autonomous_low_risk`), confidence threshold,
   blast-radius guard (N hosts/users needs explicit approval), hourly execution cap, shadow mode
   + TTL promotion, kill switch.
4. **Approval gate** (`store.approvals` + `ResponseExecutor.approve`) — durable requested/
   approved/denied records; a fabricated/urgent approval field in a plan/tool output is ignored
   (only the approval row + operator decision counts). Approval is bound to action + target.
5. **Execution + verification** (`respond/actions.py`) — executes only allowed actions, verifies
   resulting state, records pre-state/rollback reference, evidence snapshot, timeline and
   append-only audit entry. If only a command was submitted without verified state, it is not
   reported verified.
6. **Rollback** — recorded before/at execution; `ResponseExecutor.rollback(action_id)` reverts
   reversible actions (defensive deny deletions, account re-enable, unquarantine, firewall/nft
   plan reversal, etc.) and audits outcome. Irreversible actions carry restart/remediation steps
   instead of a rollback claim.
7. **Integration policy** — external systems must be allowlisted
   (`integration_policy.authorize`); state-changing capability requires approval and allowed
   direction/endpoint; drift is denied.
8. **Audit ledger** — append-only hash-chained `audit_log`; SQLite triggers block UPDATE/DELETE;
   `verify_audit_chain` checks integrity; every detection decision, action, approval, rollback,
   integration decision and policy change is recorded with reasoning and evidence pointers.

## 2. Risk tiers (`respond/risk.py`)

| Tier | Actions | Rule |
|---|---|---|
| SAFE | `block_ip`, `block_domain`, `rate_limit_source`, `raise_priority`, `open_incident`, `notify_user`, `snapshot_evidence`, `increase_logging`, `enrich_ioc` | autonomous only if policy permits (`autonomous_low_risk`), confidence threshold, caps, not shadow-preview-only; all reversible/TTL where applicable |
| CAUTION | `isolate_host`, `kill_process`, `disable_account`, `rotate_credential`, `quarantine_file`, `pause_container` | explicit approval required; extra hard rules (kill requires PID + full sha256 match; system-dir quarantine / root account disable classified DESTRUCTIVE; irreversible ones flagged) |
| DESTRUCTIVE | `wipe_host`, `reimage_host`, `restore_from_backup`, `take_production_offline`, `delete_data`, `cluster_wide_credential_rotation`, `delete_account`, `disable_account_permanent`, `broadcast_kill_processes` | always refused for automation even if urgent/override; surfaced as human-only recommendation |

`risk.py` enforces at classification and `actions.py` re-checks at execution; tests assert both.

## 3. Shadow mode

- State-changing actions default to shadow: recorded with `shadow_mode=1`, outcome `shadow`
  (would-be result + rollback preview), no system change.
- Operator promotes an asset class out of shadow for a bounded TTL:
  `respond shadow --promote --ttl 3600 --asset-class default --reason ...` or
  `POST /api/soc/shadow {action:"promote", ttl_seconds:...}`; `shadow_status` shows the effective
  state with expiry; auto-expiry returns to shadow; hourly cap still applies.
- Existing live-execution tests explicitly promote the policy first; default tests assert
  preview-only behaviour.

## 4. Kill switch

`respond killswitch engage|release` / `POST /api/soc/killswitch` sets `system_flags`; while engaged
no autonomous action executes (policy returns deny/shadow). Tested mid-incident
(`test_respond.py`, `test_defender.py`).

## 5. Blast radius, idempotency, failure semantics

- `_target_count` computes affected hosts/users; over-limit -> approval required even under
  `autonomous_low_risk`.
- Re-executing the same action+target uses approval/idempotency checks; repeated autonomous
  actions are capped per hour.
- Privileged actions (`SystemEnforcer`) require a configured runner/sudo gate; without one they
  fail closed and are reported as failed (never as successful submission).
- `isolate_host` builds an explicit nft/iptables plan; rollback reverses it; tests use injected
  runners, never touch the real firewall.

## 6. Red/blue separation

Red simulations and purple-team traffic are labelled (`purple-team-simulation`,
`behavior-simulation`, `source=...`) and never silently trigger live blue containment on
operator assets; any overlap is treated as a simulation and audited. Detection alerts created
from red-team verified findings keep provenance and only propose actions.

## 7. Tests

`tests/test_respond.py` (risk tiers, urgency cannot downgrade, scope invariant refusal,
approval/rollback, destructive refusal, cap, kill switch, isolation plan, verification),
`tests/test_shadow.py` (shadow default, TTL promotion/expiry, hourly cap, API/CLI),
`tests/test_adversarial.py` (forged approvals, prompt injection, scope/privilege bypass),
`tests/test_defender.py`, `tests/test_purple.py`, `tests/test_cases.py`, `tests/test_webui.py`.

## 8. Honest limits

- No live-fire production testing; host/account actions need operator-supplied privileged
  backends and go through the native-TTY sudo safety gate (no password capture/storage).
- Compliance mapping (NIST/ISO/PCI/GDPR) is guidance only, not certification.
- Multi-user RBAC/API authentication is not implemented beyond local-first controls.
