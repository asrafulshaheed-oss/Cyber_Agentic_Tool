"""Explicit allowlist for external systems + combined privilege gate.

Different axis from ``privilege_gate.py``:

* ``privilege_gate`` answers "is this local command dangerous?".
* ``integration_policy`` answers "is this external system/integration in
  scope at all, and what may the agent do with it?".

Modeled on the external-tool / internal-permission pattern in the Apache-2.0
Argus Agentic SOC Platform (``ai_assistant/external_tool_policy.py`` and
``internal_tool_permissions.py``): default deny, per-system allowlist row with
exact endpoint/host binding, explicit capability list, direction, a
state-changing flag, configuration-drift detection, and an approval gate.
When a local command is involved, ``authorize()`` also runs the deterministic
``privilege_gate.classify_command`` and requires BOTH gates to pass before
returning ``allowed=True``.

Every authorization decision is written to the append-only audit ledger.
"""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from .privilege_gate import DESTRUCTIVE, classify_command

DIRECTIONS = ("egress", "ingress", "both")


def _now() -> float:
    return time.time()


def _norm_caps(caps) -> list[str]:
    if caps is None:
        return []
    if isinstance(caps, str):
        caps = [c for c in caps.replace(",", " ").split() if c]
    out: list[str] = []
    for c in caps or []:
        s = str(c or "").strip().lower()
        if s and s not in out:
            out.append(s)
    return out


def _derive_host(endpoint: str, host: str = "") -> str:
    h = str(host or "").strip().lower()
    if h:
        return h
    ep = str(endpoint or "").strip()
    if not ep:
        return ""
    if "://" not in ep:
        ep = "//" + ep
    try:
        return str(urlsplit(ep).hostname or "").strip().lower()
    except Exception:
        return ""


def _check_exact_target(endpoint: str = "", host: str = "") -> tuple[str, str]:
    ep = str(endpoint or "").strip()
    h = str(host or "").strip().lower()
    if ep and "*" in ep:
        raise ValueError("wildcards are not allowed in integration endpoint (exact match only)")
    if h and "*" in h:
        raise ValueError("wildcards are not allowed in integration host (exact match only)")
    if not ep and not h:
        raise ValueError("integration allowlist requires an endpoint or host")
    derived = _derive_host(ep, h)
    if not derived:
        raise ValueError("could not derive a host from integration endpoint")
    return ep, h or derived


def _decode(row) -> dict:
    d = dict(row)
    try:
        d["capabilities"] = json.loads(d.pop("capabilities_json", "[]") or "[]")
    except Exception:
        d["capabilities"] = []
    d["state_changing"] = bool(d.get("state_changing"))
    d["enabled"] = bool(d.get("enabled", 1))
    return d


def register_system(store, system: str, *, kind: str = "generic", endpoint: str = "",
                    host: str = "", capabilities: list[str] | str | None = None,
                    direction: str = "egress", state_changing: bool = False,
                    enabled: bool = True, added_by: str = "operator",
                    note: str = "") -> dict:
    """Add or update an explicit external-system allowlist entry (exact match)."""
    sys_name = str(system or "").strip()
    if not sys_name:
        raise ValueError("system name is required")
    if "*" in sys_name:
        raise ValueError("wildcard system names are not allowed")
    ep, h = _check_exact_target(endpoint, host)
    dirn = str(direction or "egress").strip().lower()
    if dirn not in DIRECTIONS:
        raise ValueError(f"direction must be one of {DIRECTIONS}")
    caps = _norm_caps(capabilities)
    existing = get_system(store, sys_name)
    ts = _now()
    with store._lock:
        store.conn.execute(
            "INSERT INTO integration_allowlist(system, kind, endpoint, host, capabilities_json, "
            "direction, state_changing, enabled, created, updated, added_by, note) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(system) DO UPDATE SET "
            "kind=excluded.kind, endpoint=excluded.endpoint, host=excluded.host, "
            "capabilities_json=excluded.capabilities_json, direction=excluded.direction, "
            "state_changing=excluded.state_changing, enabled=excluded.enabled, "
            "updated=excluded.updated, added_by=excluded.added_by, note=excluded.note",
            (sys_name, str(kind or "generic"), ep, h, json.dumps(caps), dirn,
             int(bool(state_changing)), int(bool(enabled)),
             float((existing or {}).get("created") or ts), ts,
             str(added_by or "operator"), str(note or "")))
        store.conn.commit()
    out = get_system(store, sys_name) or {}
    try:
        store.append_audit(added_by, "integration_system_registered", sys_name,
                           f"kind={kind} host={h} endpoint={ep} caps={','.join(caps)} "
                           f"state_changing={bool(state_changing)} enabled={bool(enabled)}",
                           detail={"system": sys_name, "kind": kind, "endpoint": ep,
                                   "host": h, "capabilities": caps, "direction": dirn,
                                   "state_changing": bool(state_changing),
                                   "enabled": bool(enabled)})
    except Exception:
        pass
    return out


def get_system(store, system: str) -> dict | None:
    row = store.conn.execute("SELECT * FROM integration_allowlist WHERE system=?",
                             (str(system or "").strip(),)).fetchone()
    return _decode(row) if row else None


def list_systems(store, *, enabled: bool | None = None, limit: int = 500) -> list[dict]:
    if enabled is None:
        rows = store.conn.execute(
            "SELECT * FROM integration_allowlist ORDER BY system LIMIT ?",
            (int(limit),)).fetchall()
    else:
        rows = store.conn.execute(
            "SELECT * FROM integration_allowlist WHERE enabled=? ORDER BY system LIMIT ?",
            (int(bool(enabled)), int(limit))).fetchall()
    return [_decode(r) for r in rows]


def update_system(store, system: str, *, actor: str = "operator", **fields) -> dict:
    cur = get_system(store, system)
    if not cur:
        raise KeyError(f"integration system not found: {system}")
    return register_system(
        store, system,
        kind=fields.get("kind", cur.get("kind")),
        endpoint=fields.get("endpoint", cur.get("endpoint")),
        host=fields.get("host", cur.get("host")),
        capabilities=fields.get("capabilities", cur.get("capabilities")),
        direction=fields.get("direction", cur.get("direction")),
        state_changing=fields.get("state_changing", cur.get("state_changing")),
        enabled=fields.get("enabled", cur.get("enabled")),
        added_by=actor, note=fields.get("note", cur.get("note")))


def unregister_system(store, system: str, *, actor: str = "operator") -> bool:
    with store._lock:
        cur = store.conn.execute("DELETE FROM integration_allowlist WHERE system=?",
                                 (str(system or "").strip(),))
        store.conn.commit()
    ok = cur.rowcount > 0
    if ok:
        try:
            store.append_audit(actor, "integration_system_removed", system,
                               "allowlist entry removed")
        except Exception:
            pass
    return ok


def revoke_system(store, system: str, *, actor: str = "operator", reason: str = "") -> dict:
    cur = get_system(store, system)
    if not cur:
        raise KeyError(f"integration system not found: {system}")
    upd = register_system(
        store, system, kind=cur.get("kind"), endpoint=cur.get("endpoint"),
        host=cur.get("host"), capabilities=cur.get("capabilities"),
        direction=cur.get("direction"), state_changing=cur.get("state_changing"),
        enabled=False, added_by=actor, note=reason or cur.get("note") or "")
    try:
        store.append_audit(actor, "integration_system_revoked", system,
                           reason or "revoked / disabled")
    except Exception:
        pass
    return upd


def check_drift(store, system: str, *, endpoint: str = "", host: str = "") -> dict:
    """Detect configuration drift between a runtime target and its allowlist row."""
    sys_name = str(system or "").strip()
    row = get_system(store, sys_name)
    if not row:
        return {"drift": True, "ok": False, "reason": "system not in allowlist (default deny)",
                "system": sys_name}
    if not row.get("enabled", True):
        return {"drift": True, "ok": False, "reason": "allowlist entry disabled",
                "system": sys_name, "row": row}
    ep = str(endpoint or "").strip()
    h = str(host or "").strip().lower()
    derived = _derive_host(ep, h)
    row_ep = str(row.get("endpoint") or "")
    row_host = str(row.get("host") or "").lower()
    if h and row_host and h != row_host:
        return {"drift": True, "ok": False, "reason": "host drift: requested host differs "
                "from allowlist", "system": sys_name, "requested": h, "allowlisted": row_host}
    if derived and row_host and derived != row_host:
        return {"drift": True, "ok": False, "reason": "host drift: endpoint resolves to a "
                "different host than allowlist", "system": sys_name, "requested": derived,
                "allowlisted": row_host}
    if ep and row_ep and ep != row_ep:
        return {"drift": True, "ok": False, "reason": "endpoint drift: requested endpoint "
                "differs from allowlist", "system": sys_name, "requested": ep,
                "allowlisted": row_ep}
    if not row_ep and not row_host:
        return {"drift": True, "ok": False, "reason": "allowlist entry has no target binding",
                "system": sys_name}
    return {"drift": False, "ok": True, "reason": "configuration matches allowlist",
            "system": sys_name}


def authorize(store, system: str, capability: str, *, endpoint: str = "", host: str = "",
              direction: str = "egress", state_changing: bool = False,
              approved: bool = False, privilege_argv: list[str] | None = None,
              scratch_dir: str = "", scope_check=None,
              actor: str = "integration_policy") -> dict:
    """Combined external-integration + privilege gate. Default deny.

    Both gates must pass for ``allowed=True``:
      1. allowlist: exact system, enabled, exact endpoint/host match, capability
         granted, direction allowed, state-changing flag permitted and approved.
      2. privilege gate (when ``privilege_argv`` supplied): ``privilege_gate``
         SAFE, or CAUTION with explicit approval; DESTRUCTIVE is always denied.
    """
    sys_name = str(system or "").strip()
    cap = str(capability or "").strip().lower()
    req_ep = str(endpoint or "").strip()
    req_host = str(host or "").strip().lower()
    req_dir = str(direction or "egress").strip().lower()
    deny: list[str] = []
    needs: list[str] = []
    row = get_system(store, sys_name) if sys_name else None
    priv = None
    if not sys_name:
        deny.append("system name is required")
    elif not row:
        deny.append("system not in allowlist (default deny)")
    elif not row.get("enabled", True):
        deny.append("allowlist entry is disabled/revoked")
    if row:
        drift = check_drift(store, sys_name, endpoint=req_ep, host=req_host)
        if drift.get("drift"):
            deny.append(str(drift.get("reason") or "configuration drift"))
        stored_dir = str(row.get("direction") or "egress").lower()
        if stored_dir != "both" and req_dir and req_dir != stored_dir:
            deny.append(f"direction {req_dir!r} not allowed (allowlist permits {stored_dir!r})")
        if not cap:
            deny.append("capability is required")
        elif cap not in [str(c) for c in (row.get("capabilities") or [])]:
            deny.append(f"capability {cap!r} not granted for system {sys_name!r}")
        effective_state = bool(state_changing or row.get("state_changing"))
        if state_changing and not row.get("state_changing"):
            deny.append("allowlist entry does not permit state-changing actions")
        elif effective_state and not approved:
            needs.append("state-changing external action requires explicit operator approval")
    else:
        effective_state = bool(state_changing)
    if privilege_argv:
        try:
            risk = classify_command([str(x) for x in privilege_argv],
                                    scratch_dir=scratch_dir, scope_check=scope_check)
            priv = risk.to_dict()
            if risk.level == DESTRUCTIVE or not risk.allowed:
                deny.append(f"privilege gate denied command: {risk.reason}")
            elif risk.needs_approval and not approved:
                needs.append(f"privilege gate requires approval: {risk.reason}")
        except Exception as exc:
            priv = {"level": DESTRUCTIVE, "allowed": False,
                    "reason": f"privilege gate error: {exc}"}
            deny.append("privilege gate error")
    if deny:
        decision, allowed = "deny", False
    elif needs:
        decision, allowed = "needs_approval", False
    else:
        decision, allowed = "allow", True
    reasons = deny + needs
    out = {"allowed": allowed, "decision": decision, "system": sys_name,
           "capability": cap, "endpoint": req_ep,
           "host": req_host or (str(row.get("host") or "") if row else ""),
           "direction": req_dir, "state_changing": bool(effective_state) if row else bool(state_changing),
           "approved": bool(approved), "reasons": reasons,
           "privilege": priv, "drift": check_drift(store, sys_name, endpoint=req_ep, host=req_host)
           if row else None}
    action = {"allow": "integration_allowed", "needs_approval": "integration_needs_approval",
              "deny": "integration_denied"}[decision]
    try:
        store.append_audit(actor, action, sys_name,
                           "; ".join(reasons) or f"{cap} allowed",
                           detail={"decision": decision, "capability": cap,
                                   "endpoint": req_ep, "host": out["host"],
                                   "direction": req_dir,
                                   "state_changing": out["state_changing"],
                                   "approved": bool(approved), "reasons": reasons,
                                   "privilege": priv})
    except Exception:
        pass
    return out


def integration_summary(store) -> dict:
    rows = list_systems(store, limit=2000)
    return {"total": len(rows), "enabled": sum(1 for r in rows if r.get("enabled")),
            "state_changing": sum(1 for r in rows if r.get("state_changing")),
            "by_kind": _count(lambda r: r.get("kind") or "generic", rows),
            "by_direction": _count(lambda r: r.get("direction") or "egress", rows)}


def _count(key_fn, rows) -> dict:
    out: dict[str, int] = {}
    for r in rows:
        k = str(key_fn(r))
        out[k] = out.get(k, 0) + 1
    return out
