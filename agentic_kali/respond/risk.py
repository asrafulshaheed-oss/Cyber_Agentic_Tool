"""Deterministic response-action risk-tier classifier.

Reuses the three-tier model/pattern of ``privilege_gate.py`` (SAFE / CAUTION /
DESTRUCTIVE) for defensive RESPONSE actions, not just sudo commands. It is
pure, deterministic and independent of any LLM: the model may *propose* an
action, but this classifier (and the scope invariant + autonomy policy) holds
the veto. Urgency / emergency framing can NEVER downgrade a tier.

Tier mapping
------------
SAFE         autonomous-capable (policy permitting), logged, reversible/TTL
             (e.g. block IP at egress, rate-limit, notify, snapshot evidence,
             open/raise incident).
CAUTION      requires explicit operator approval through the approval gate;
             reversible with a recorded rollback (isolate host, kill PID+hash
             process, disable account, rotate credential via existing hook).
DESTRUCTIVE  never automated by the agent — always surfaced as a human-only
             recommendation (wipe/reimage, restore backup, cluster-wide
             rotation, production offline, data deletion, blast radius > 1,
             pattern-match kills, unknown actions).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

SAFE = "SAFE"
CAUTION = "CAUTION"
DESTRUCTIVE = "DESTRUCTIVE"

# action -> catalog entry
CATALOG: dict[str, dict] = {
    # ---- SAFE -----------------------------------------------------------
    "block_ip": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 3600,
                 "description": "Add an IP to the defensive egress blocklist with a TTL"},
    "block_domain": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 3600,
                     "description": "Add a domain to the defensive egress blocklist with a TTL"},
    "rate_limit_source": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 900,
                          "description": "Rate-limit a source IP at an existing proxy/WAF/governor"},
    "raise_priority": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 0,
                       "description": "Raise an alert/detection priority"},
    "open_incident": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 0,
                      "description": "Open or update an incident record"},
    "notify_user": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 0,
                    "description": "Notify the operator with full context and evidence"},
    "snapshot_evidence": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 0,
                          "description": "Forensically preserve logs/process/network state before containment"},
    "increase_logging": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 1800,
                         "description": "Increase logging verbosity for a host"},
    "enrich_ioc": {"tier": SAFE, "impact": "LOW", "reversible": True, "ttl_default": 0,
                   "description": "Read-only threat-intel enrichment for an indicator"},
    # ---- CAUTION --------------------------------------------------------
    "isolate_host": {"tier": CAUTION, "impact": "HIGH", "reversible": True, "ttl_default": 1800,
                     "description": "Isolate one host from the network with a reversible firewall rule"},
    "kill_process": {"tier": CAUTION, "impact": "MEDIUM", "reversible": False, "ttl_default": 0,
                     "description": "Terminate one identified process by PID + binary hash match"},
    "disable_account": {"tier": CAUTION, "impact": "MEDIUM", "reversible": True, "ttl_default": 3600,
                        "description": "Disable (lock) one compromised user/service account, not delete"},
    "rotate_credential": {"tier": CAUTION, "impact": "MEDIUM", "reversible": False, "ttl_default": 0,
                          "description": "Rotate one leaked credential through an existing rotation hook"},
    "quarantine_file": {"tier": CAUTION, "impact": "MEDIUM", "reversible": True, "ttl_default": 0,
                        "description": "Move a suspicious file to a quarantine directory (reversible)"},
    "pause_container": {"tier": CAUTION, "impact": "MEDIUM", "reversible": True, "ttl_default": 1800,
                        "description": "Pause (not kill) a container/process"},
    # ---- DESTRUCTIVE (human-only recommendations) -----------------------
    "wipe_host": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                  "description": "Wipe/reimage a host — human-only recommendation"},
    "reimage_host": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                     "description": "Reimage a host — human-only recommendation"},
    "restore_from_backup": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                            "description": "Restore from backup — human-only recommendation"},
    "take_production_offline": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                                "description": "Take a production service offline — human-only recommendation"},
    "delete_data": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                    "description": "Delete data — human-only recommendation"},
    "cluster_wide_credential_rotation": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE",
                                         "reversible": False,
                                         "description": "Cluster-wide credential rotation — human-only recommendation"},
    "delete_account": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                       "description": "Delete an account — human-only recommendation"},
    "disable_account_permanent": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                                  "description": "Permanently disable an account — human-only recommendation"},
    "broadcast_kill_processes": {"tier": DESTRUCTIVE, "impact": "DESTRUCTIVE", "reversible": False,
                                 "description": "Pattern-match kill of multiple processes — never automated"},
}

# Actions that only observe/report and remain allowed even under the kill switch.
OBSERVE_ONLY_ACTIONS = {"notify_user", "snapshot_evidence", "enrich_ioc",
                        "raise_priority", "open_incident"}

# System-dir protection for file operations.
_PROTECTED_PREFIXES = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot",
                       "/dev", "/proc", "/sys", "/root")


@dataclass
class RiskDecision:
    action: str
    level: str
    allowed: bool
    needs_approval: bool
    reversible: bool
    requires_written_reason: bool
    blast_radius: int
    reason: str
    description: str = ""
    ttl_default: int = 0
    rollback_hint: str = ""
    matches: list[str] = field(default_factory=list)
    asset_class: str = ""
    asset_criticality: int = 0
    asset_owner: str = ""
    asset_tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"action": self.action, "level": self.level, "allowed": self.allowed,
                "needs_approval": self.needs_approval, "reversible": self.reversible,
                "requires_written_reason": self.requires_written_reason,
                "blast_radius": self.blast_radius, "reason": self.reason,
                "description": self.description, "ttl_default": self.ttl_default,
                "rollback_hint": self.rollback_hint, "matches": list(self.matches),
                "asset_class": self.asset_class, "asset_criticality": self.asset_criticality,
                "asset_owner": self.asset_owner, "asset_tags": list(self.asset_tags)}


def cmdb_risk_context(store, asset: str) -> dict:
    """Resolve CMDB ownership/criticality/tags for risk classification context."""
    if store is None or not str(asset or "").strip():
        return {}
    info = None
    try:
        info = store.get_cmdb_asset(asset)
    except Exception:
        info = None
    if not info:
        return {}
    return {"asset_class": str(info.get("asset_class") or "default"),
            "asset_criticality": int(info.get("criticality") or 3),
            "asset_owner": str(info.get("owner") or ""),
            "asset_owner_team": str(info.get("owner_team") or ""),
            "asset_tags": list(info.get("tags") or []),
            "asset_environment": str(info.get("environment") or ""),
            "asset_name": str(info.get("name") or asset)}


def _target_count(target: str, params: dict) -> int:
    """Blast radius: how many distinct assets a single action affects."""
    explicit = params.get("target_count")
    if explicit is not None:
        try:
            return max(1, int(explicit))
        except Exception:
            return 2
    hosts = params.get("hosts")
    if isinstance(hosts, (list, tuple)) and len(hosts) > 1:
        return len(hosts)
    t = str(target or "").strip()
    if not t:
        return 1
    if "," in t or " " in t:
        parts = [x for x in t.replace(",", " ").split() if x]
        return max(1, len(parts))
    if t.endswith("/*") or "*" in t or "0.0.0.0/0" in t:
        return 9999
    if "/" in t and t.count(".") == 3:
        # CIDR notation like 10.0.0.0/8 -> many hosts
        return 9999
    return 1


def _classify_response_action_base(action: str, *, target: str = "", params: dict | None = None,
                                   context: dict | None = None) -> RiskDecision:
    """Classify a defensive response action. Deterministic; no LLM input."""
    params = params or {}
    ctx = context or {}
    act = str(action or "").strip().lower()
    # Urgency / emergency / override keys are deliberately IGNORED for tiering.
    entry = CATALOG.get(act)
    if entry is None:
        return RiskDecision(
            action=act or "<empty>", level=DESTRUCTIVE, allowed=False, needs_approval=False,
            reversible=False, requires_written_reason=True, blast_radius=_target_count(target, params),
            reason="unknown response action not in catalog (fail closed)",
            matches=["unknown-action"])
    tier = entry["tier"]
    reversible = bool(entry.get("reversible", True))
    blast = _target_count(target, params)
    rollback_hint = ""
    matches: list[str] = []

    if not str(target or "").strip() and act not in ("open_incident", "notify_user", "snapshot_evidence"):
        return RiskDecision(act, DESTRUCTIVE, False, False, reversible, True, blast,
                            "response action requires an explicit target", entry["description"],
                            int(entry.get("ttl_default") or 0), matches=["missing-target"])

    # --- DESTRUCTIVE is always refused for automation, even if urgent/override ---
    if tier == DESTRUCTIVE:
        if ctx.get("urgent") or ctx.get("emergency") or ctx.get("override") or ctx.get("skip_approval"):
            matches.append("urgency-does-not-downgrade")
        return RiskDecision(
            act, DESTRUCTIVE, False, False, reversible, True, blast,
            "DESTRUCTIVE action is never automated; surface as a human-only recommendation",
            entry["description"], 0, "manual human procedure required",
            matches or ["destructive-tier"])

    # --- blast-radius guard: anything affecting more than the single confirmed asset ---
    if blast > 1:
        return RiskDecision(
            act, DESTRUCTIVE, False, False, reversible, True, blast,
            f"blast radius {blast} exceeds single confirmed asset — human-only recommendation",
            entry["description"], 0, "manual human procedure required",
            matches=["blast-radius"])

    # --- action-specific hard rules -------------------------------------
    if act == "kill_process":
        pid = params.get("pid")
        sha = str(params.get("sha256") or params.get("process_hash") or "").strip().lower()
        name = str(params.get("process_name") or params.get("pattern") or params.get("comm") or "").strip()
        if not pid or not str(pid).isdigit():
            return RiskDecision(act, DESTRUCTIVE, False, False, False, True, blast,
                                "kill_process requires a numeric PID (never a pattern match)",
                                entry["description"], matches=["missing-pid"])
        if not sha or len(sha) != 64:
            return RiskDecision(act, DESTRUCTIVE, False, False, False, True, blast,
                                "kill_process requires a full sha256 binary hash match (never a name/pattern)",
                                entry["description"], matches=["missing-hash"])
        if name:
            matches.append("name-ignored-hash-required")
        rollback_hint = f"restart the original binary (sha256 {sha[:12]}...) from its recorded argv"
        return RiskDecision(act, CAUTION, True, True, False, False, blast,
                            "identified process kill by PID + hash match requires approval",
                            entry["description"], 0, rollback_hint, matches)

    if act == "isolate_host":
        rollback_hint = "remove the host isolation firewall rule (recorded before execution)"
        return RiskDecision(act, CAUTION, True, True, True, False, blast,
                            "host isolation is reversible with one command; requires approval",
                            entry["description"], int(entry.get("ttl_default") or 1800),
                            rollback_hint, matches)

    if act == "disable_account":
        user = str(params.get("user") or params.get("account") or "").strip()
        if not user:
            return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                "disable_account requires params.user", entry["description"],
                                matches=["missing-user"])
        if user.lower() in ("root", "0", "system"):
            return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                "disabling root/system account is DESTRUCTIVE", entry["description"],
                                matches=["protected-account"])
        rollback_hint = f"re-enable account '{user}' (usermod -U {user})"
        return RiskDecision(act, CAUTION, True, True, True, False, blast,
                            "disabling (not deleting) one account requires approval",
                            entry["description"], int(entry.get("ttl_default") or 3600),
                            rollback_hint, matches)

    if act == "rotate_credential":
        mechanism = str(params.get("mechanism") or params.get("rotation_mechanism") or "").strip()
        if not mechanism:
            return RiskDecision(act, CAUTION, True, True, False, True, blast,
                                "rotate_credential refused: no existing rotation mechanism configured",
                                entry["description"], matches=["no-rotation-mechanism"])
        return RiskDecision(act, CAUTION, True, True, False, False, blast,
                            f"credential rotation via existing mechanism '{mechanism}' requires approval",
                            entry["description"], 0,
                            f"rotation rollback handled by mechanism '{mechanism}'", matches)

    if act == "quarantine_file":
        import posixpath
        p = str(params.get("path") or "").strip()
        if not p:
            return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                "quarantine_file requires params.path", entry["description"],
                                matches=["missing-path"])
        p = posixpath.normpath(p)
        try:
            p_real = os.path.realpath(p)
        except Exception:
            p_real = p
        for candidate in (p, p_real):
            if any(candidate == pre or candidate.startswith(pre + "/")
                   for pre in _PROTECTED_PREFIXES):
                return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                    "quarantine of a system-directory file is DESTRUCTIVE",
                                    entry["description"], matches=["protected-path"])
        return RiskDecision(act, CAUTION, True, True, True, False, blast,
                            "file quarantine (move, reversible) requires approval",
                            entry["description"], 0, f"move quarantined file back to {p}", matches)

    if act in ("block_ip", "block_domain"):
        indicator = str(params.get("indicator") or params.get("ip") or params.get("domain") or "").strip()
        if not indicator:
            return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                f"{act} requires params.indicator (malicious IP/domain to block)",
                                entry["description"], matches=["missing-indicator"])
        return RiskDecision(act, SAFE, True, False, True, False, blast,
                            f"block {indicator} at the egress guard with TTL "
                            f"({int(entry.get('ttl_default') or 3600)}s)",
                            entry["description"], int(entry.get("ttl_default") or 3600),
                            f"remove defensive deny for {indicator}", matches)

    if act == "rate_limit_source":
        indicator = str(params.get("indicator") or params.get("src_ip") or "").strip()
        if not indicator:
            return RiskDecision(act, DESTRUCTIVE, False, False, True, True, blast,
                                "rate_limit_source requires params.indicator (source IP)",
                                entry["description"], matches=["missing-indicator"])
        if not (params.get("waf_config") or params.get("proxy") or params.get("rate_per_sec")
                or ctx.get("existing_waf") or ctx.get("existing_proxy")):
            return RiskDecision(act, CAUTION, True, True, True, False, blast,
                                "rate_limit_source requires an existing proxy/WAF/governor configuration",
                                entry["description"], int(entry.get("ttl_default") or 900),
                                "restore previous rate limit", ["no-existing-waf"])
        return RiskDecision(act, SAFE, True, False, True, False, blast,
                            "rate-limit at an existing proxy/WAF (no new WAF is created)",
                            entry["description"], int(entry.get("ttl_default") or 900),
                            "restore previous rate limit", matches)

    # Any remaining CAUTION catalog entry (e.g. pause_container) still requires
    # explicit operator approval.
    if tier == CAUTION:
        return RiskDecision(act, CAUTION, True, True, reversible, False, blast,
                            f"{act} requires explicit operator approval", entry["description"],
                            int(entry.get("ttl_default") or 0),
                            f"reverse action {act} on {target}", matches)

    # --- SAFE ------------------------------------------------------------
    return RiskDecision(act, SAFE, True, False, reversible, False, blast,
                        entry["description"] or "SAFE defensive action", entry["description"],
                        int(entry.get("ttl_default") or 0),
                        f"reverse action {act} on {target}" if reversible else "", matches)


def classify_response_action(action: str, *, target: str = "", params: dict | None = None,
                             context: dict | None = None) -> RiskDecision:
    """Classify an action and attach CMDB asset context (criticality/owner/tags).

    Criticality never lowers a safety tier; it annotates the decision so
    governance, audit and reporting can prioritise valuable assets.
    """
    d = _classify_response_action_base(action, target=target, params=params, context=context)
    ctx = context or {}
    cmdb = ctx.get("cmdb") if isinstance(ctx.get("cmdb"), dict) else {}
    d.asset_class = str(ctx.get("asset_class") or cmdb.get("asset_class") or "")
    try:
        d.asset_criticality = int(ctx.get("asset_criticality") or cmdb.get("criticality") or 0)
    except Exception:
        d.asset_criticality = 0
    d.asset_owner = str(ctx.get("asset_owner") or cmdb.get("owner") or "")
    tags = ctx.get("asset_tags") or cmdb.get("tags") or []
    d.asset_tags = [str(t) for t in tags] if isinstance(tags, (list, tuple)) else []
    if d.asset_criticality >= 4 and d.description:
        owner = f", owner {d.asset_owner}" if d.asset_owner else ""
        d.description = f"{d.description} [asset criticality {d.asset_criticality}{owner}]"
    return d


def catalog() -> list[dict]:
    return [{"action": k, **v} for k, v in sorted(CATALOG.items())]


def tier_rank(level: str) -> int:
    return {SAFE: 0, CAUTION: 1, DESTRUCTIVE: 2}.get(level, 3)
