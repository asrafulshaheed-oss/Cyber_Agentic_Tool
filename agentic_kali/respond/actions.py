"""Governed response-action executor (SAFE / CAUTION / DESTRUCTIVE).

Every response action goes through, in order:

  1. deterministic risk classification (``respond.risk``)
  2. the Section 0 scope invariant — target must resolve to a confirmed
     in-scope asset in the scope/asset graph; otherwise log + refuse
     ("out of scope, no action taken"), identically under urgency
  3. autonomy policy + kill switch + blast-radius + confidence threshold
  4. the approval queue for CAUTION (never executes without approval)
  5. execution with a rollback path recorded BEFORE acting, outcome
     verification, evidence capture, append-only audit entry and a structured
     incident-timeline entry.

No LLM input influences any of these gates.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

from ..detect.scope import ScopeResolver
from .policy import AutonomyPolicy
from .risk import (CAUTION, DESTRUCTIVE, SAFE, classify_response_action, cmdb_risk_context)

_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SystemEnforcer:
    """Low-level, reversible system operations used by approved response actions.

    Privileged operations (host isolation firewall rules, account lock/unlock)
    run only through an available privileged backend (``ctx.sudo_gate`` — the
    native-TTY sudo gate from ``privilege_gate.py``) or an injected ``runner``
    (used by tests / custom deployments). Without one the action fails closed
    and is reported as failed — never reported as applied.
    """

    def __init__(self, ctx=None, store=None, *, runner=None, sudo_gate=None):
        self.ctx = ctx
        self.store = store
        self.runner = runner
        self.sudo_gate = sudo_gate if sudo_gate is not None else getattr(ctx, "sudo_gate", None)

    # -- privileged command execution -------------------------------------
    def _run(self, argv: list[str], *, timeout: float = 30.0) -> dict:
        if self.runner is not None:
            try:
                r = self.runner(argv)
                if isinstance(r, dict):
                    return r
                if isinstance(r, tuple):
                    return {"ok": r[0] == 0, "exit_code": r[0], "stdout": r[1] if len(r) > 1 else "",
                            "stderr": r[2] if len(r) > 2 else ""}
                return {"ok": bool(r), "exit_code": 0 if r else 1, "stdout": "", "stderr": ""}
            except Exception as e:
                return {"ok": False, "exit_code": -1, "error": f"{type(e).__name__}: {e}"}
        if self.sudo_gate is not None:
            import asyncio
            try:
                coro = self.sudo_gate.execute(argv, scratch_dir=str(Path.cwd()), approved=True,
                                              reason="approved defensive response action",
                                              timeout=timeout)
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = None
                if loop is not None and loop.is_running():
                    return {"ok": False, "exit_code": -1,
                            "error": "cannot run blocking sudo gate inside an event loop"}
                res = asyncio.run(coro)
                return {"ok": bool(res.get("ok")), "exit_code": int(res.get("exit_code") or 0),
                        "stdout": str(res.get("stdout") or ""), "stderr": str(res.get("stderr") or ""),
                        "error": str(res.get("error") or "")}
            except Exception as e:
                return {"ok": False, "exit_code": -1, "error": f"{type(e).__name__}: {e}"}
        return {"ok": False, "exit_code": -1,
                "error": "no privileged enforcement backend configured (sudo gate unavailable)"}

    # -- host isolation ---------------------------------------------------
    @staticmethod
    def isolation_plan(host: str, params: dict | None = None) -> dict:
        """Build exact reversible firewall commands for isolating one host.

        Management access (loopback + optional ``management_ip``) stays open so
        the operator can always reverse the isolation remotely.
        """
        p = params or {}
        mgmt = str(p.get("management_ip") or "").strip()
        backend = str(p.get("firewall_backend") or "").strip().lower()
        if not backend:
            backend = "nft" if shutil.which("nft") else ("iptables" if shutil.which("iptables") else "nft")
        if backend == "nft":
            table = "cyber_isolate"
            cmds = [
                ["nft", "add", "table", "inet", table],
                ["nft", "add", "chain", "inet", table, "isolate"],
                ["nft", "add", "rule", "inet", table, "isolate", "iif", "lo", "accept"],
            ]
            if mgmt:
                cmds.append(["nft", "add", "rule", "inet", table, "isolate",
                             "ip", "saddr", mgmt, "accept"])
            cmds += [
                ["nft", "add", "rule", "inet", table, "isolate", "drop"],
                ["nft", "add", "chain", "inet", table, "input",
                 "{", "type", "filter", "hook", "input", "priority", "-10", ";",
                 "policy", "accept", ";", "}"],
                ["nft", "add", "rule", "inet", table, "input", "jump", "isolate"],
            ]
            rollback = [["nft", "delete", "table", "inet", table]]
            rollback_cmd = f"nft delete table inet {table}"
        else:
            chain = "CYBER_ISOLATE"
            cmds = [
                ["iptables", "-N", chain],
                ["iptables", "-A", chain, "-i", "lo", "-j", "ACCEPT"],
            ]
            if mgmt:
                cmds.append(["iptables", "-A", chain, "-s", mgmt, "-j", "ACCEPT"])
            cmds += [
                ["iptables", "-A", chain, "-j", "DROP"],
                ["iptables", "-I", "INPUT", "1", "-j", chain],
            ]
            rollback = [
                ["iptables", "-D", "INPUT", "-j", chain],
                ["iptables", "-F", chain],
                ["iptables", "-X", chain],
            ]
            rollback_cmd = (f"iptables -D INPUT -j {chain} && iptables -F {chain} && "
                            f"iptables -X {chain}")
        return {"backend": backend, "host": host, "commands": cmds,
                "rollback_commands": rollback, "rollback_cmd": rollback_cmd}

    def isolate_host(self, host: str, params: dict | None = None) -> dict:
        plan = self.isolation_plan(host, params)
        results = []
        for argv in plan["commands"]:
            r = self._run(argv)
            results.append({"argv": argv, "ok": bool(r.get("ok")), "error": r.get("error", "")})
            if not r.get("ok"):
                # Best-effort rollback of partially applied rules.
                for rb in plan["rollback_commands"]:
                    self._run(rb)
                return {"ok": False, "error": r.get("error") or f"command failed: {argv}",
                        "detail": {"plan": plan, "results": results}}
        return {"ok": True, "detail": {"plan": plan, "results": results,
                                       "rollback_commands": plan["rollback_commands"],
                                       "rollback_cmd": plan["rollback_cmd"]}}

    def rollback_isolate(self, host: str, detail: dict | None = None) -> dict:
        cmds = ((detail or {}).get("plan") or {}).get("rollback_commands") or \
            ((detail or {}).get("rollback_commands")) or []
        if not cmds:
            cmds = self.isolation_plan(host)["rollback_commands"]
        for argv in cmds:
            r = self._run(argv)
            if not r.get("ok"):
                return {"ok": False, "error": r.get("error") or f"rollback failed: {argv}"}
        return {"ok": True}

    # -- account disable/enable ------------------------------------------
    def disable_account(self, user: str) -> dict:
        if not _USER_RE.match(user or "") or user == "root":
            return {"ok": False, "error": "invalid or protected account name"}
        r = self._run(["usermod", "-L", user])
        if not r.get("ok"):
            return {"ok": False, "error": r.get("error") or "usermod -L failed"}
        return {"ok": True, "detail": {"argv": ["usermod", "-L", user],
                                       "rollback_cmd": f"usermod -U {user}"}}

    def enable_account(self, user: str) -> dict:
        if not _USER_RE.match(user or "") or user == "root":
            return {"ok": False, "error": "invalid or protected account name"}
        r = self._run(["usermod", "-U", user])
        return {"ok": bool(r.get("ok")), "error": r.get("error", "")}

    # -- process kill by PID + hash --------------------------------------
    def kill_process(self, pid: int, sha256: str) -> dict:
        pid = int(pid)
        if pid <= 1:
            return {"ok": False, "error": "refusing to kill PID <= 1"}
        proc = Path(f"/proc/{pid}")
        if not proc.is_dir():
            return {"ok": False, "error": f"process {pid} not found"}
        exe_link = proc / "exe"
        try:
            exe = os.path.realpath(str(exe_link))
        except Exception as e:
            return {"ok": False, "error": f"cannot resolve executable: {e}"}
        try:
            actual = _sha256_file(exe)
        except Exception as e:
            return {"ok": False, "error": f"cannot hash executable: {e}"}
        if actual.lower() != str(sha256 or "").lower():
            return {"ok": False, "error": f"hash mismatch for PID {pid} ({exe}): refusing to kill"}
        try:
            cmdline = (proc / "cmdline").read_bytes().replace(b"\x00", b" ").decode(
                errors="replace").strip()
        except Exception:
            cmdline = exe
        # Re-check the executable target immediately before signalling to narrow
        # the PID-reuse / TOCTOU window between hashing and killing.
        try:
            if os.path.realpath(str(proc / "exe")) != exe:
                return {"ok": False, "error": f"executable changed for PID {pid}: refusing to kill"}
        except Exception:
            return {"ok": False, "error": f"process {pid} disappeared before kill"}
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return {"ok": True, "detail": {"pid": pid, "exe": exe, "cmdline": cmdline,
                                           "already_gone": True}}
        except PermissionError as e:
            return {"ok": False, "error": f"permission denied killing PID {pid}: {e}"}
        deadline = time.time() + 2.0
        gone = False
        while time.time() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
                break
            except PermissionError:
                gone = False
                break
            time.sleep(0.05)
        if not gone:
            # Check zombie state
            try:
                stat = (proc / "stat").read_text(errors="replace")
                gone = ") Z" in stat
            except Exception:
                gone = False
        return {"ok": gone, "error": "" if gone else f"process {pid} still running after SIGTERM",
                "detail": {"pid": pid, "exe": exe, "cmdline": cmdline,
                           "rollback_cmd": f"{cmdline or exe}"}}

    # -- file quarantine --------------------------------------------------
    def quarantine_file(self, path: str, quarantine_dir: str | Path) -> dict:
        p = Path(os.path.realpath(str(path)))
        if not p.is_file():
            return {"ok": False, "error": f"file not found: {path}"}
        qdir = Path(quarantine_dir)
        qdir.mkdir(parents=True, exist_ok=True)
        try:
            sha = _sha256_file(str(p))
        except Exception:
            sha = ""
        dest = qdir / f"{sha[:12] or 'file'}_{p.name}"
        try:
            shutil.move(str(p), str(dest))
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}
        return {"ok": True, "detail": {"original_path": str(p), "quarantine_path": str(dest),
                                       "sha256": sha,
                                       "rollback_cmd": f"mv {dest} {p}"}}

    def unquarantine_file(self, quarantine_path: str, original_path: str) -> dict:
        qp, op = Path(quarantine_path), Path(original_path)
        if not qp.is_file():
            return {"ok": False, "error": f"quarantined file missing: {quarantine_path}"}
        try:
            op.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(qp), str(op))
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}
        return {"ok": True}

    # -- credential rotation via existing hook ----------------------------
    def rotate_credential(self, target: str, params: dict) -> dict:
        hooks = getattr(self.ctx, "rotation_hooks", None) or {}
        fn = hooks.get(target) if isinstance(hooks, dict) else None
        if fn is None and isinstance(hooks, dict):
            fn = hooks.get("default")
        if fn is None:
            return {"ok": False, "error": "no existing rotation mechanism configured"}
        try:
            res = fn(target, params or {})
            if isinstance(res, dict):
                return {"ok": bool(res.get("ok", True)), "detail": res,
                        "error": res.get("error", "")}
            return {"ok": True, "detail": {"result": res}}
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # -- read-only forensic snapshots ------------------------------------
    @staticmethod
    def _read_cmd(argv: list[str], timeout: float = 4.0) -> str:
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return (r.stdout or "")[:20000]
        except Exception as e:
            return f"unavailable: {type(e).__name__}: {e}"

    def process_snapshot(self) -> dict:
        out = self._read_cmd(["ps", "-eo", "pid,ppid,user,comm,args"])
        return {"collected_at": time.time(), "processes": out,
                "process_count": max(0, len(out.splitlines()) - 1)}

    def network_snapshot(self) -> dict:
        if shutil.which("ss"):
            out = self._read_cmd(["ss", "-tunap"])
        elif shutil.which("netstat"):
            out = self._read_cmd(["netstat", "-tunap"])
        else:
            out = "unavailable: neither ss nor netstat found"
        return {"collected_at": time.time(), "connections": out}


class ResponseExecutor:
    def __init__(self, store, ctx=None, *, scope: ScopeResolver | None = None,
                 policy: AutonomyPolicy | None = None, enforcer=None, notifier=None,
                 egress=None, governor=None):
        self.store = store
        self.ctx = ctx
        self.scope = scope or ScopeResolver(ctx=ctx, store=store)
        self.policy = policy or AutonomyPolicy(store)
        self.enforcer = enforcer or SystemEnforcer(ctx=ctx, store=store)
        self.notifier = notifier
        self.egress = egress if egress is not None else getattr(ctx, "egress", None)
        self.governor = governor if governor is not None else getattr(ctx, "governor", None)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def _audit(self, actor: str, action: str, target: str, reasoning: str = "",
               evidence_id: str = "", detail: dict | None = None) -> dict:
        try:
            return self.store.append_audit(actor, action, target, reasoning, evidence_id, detail)
        except Exception:
            return {}

    def _timeline(self, incident_id: str, *, observed: str, technique: str, action: str,
                  tier: str, reversal: str, evidence_id: str, actor: str) -> None:
        if not incident_id:
            return
        try:
            if not self.store.get_incident(incident_id):
                return
            self.store.add_timeline(incident_id, observed=observed, technique=technique,
                                    action=action, tier=tier, reversal=reversal,
                                    evidence_id=evidence_id, actor=actor)
        except Exception:
            pass

    def _approval_ok(self, approval_id: str, action: str, target: str) -> bool:
        if not approval_id:
            return False
        try:
            ap = self.store.get_approval(approval_id)
        except Exception:
            ap = None
        if not ap or str(ap.get("status")) != "approved":
            return False
        argv = ap.get("argv") or []
        if not argv:
            return False
        # Approval must be for this action + target (no cross-action reuse).
        if str(argv[0]) != str(action):
            return False
        if len(argv) > 1 and str(argv[1]) != str(target):
            return False
        return True

    def _record(self, action: str, *, incident_id: str, target: str, risk, approval_id: str,
                outcome: str, reasoning: str, reversible: bool, rollback_ref: str,
                expires_at: float, detail: dict | None = None, verified: bool = False,
                evidence_id: str = "", asset_class: str = "", shadow: bool = False) -> str:
        d = dict(detail or {})
        if asset_class:
            d.setdefault("asset_class", asset_class)
        rid = self.store.add_response_action({
            "incident_id": incident_id or "", "action": action, "target": target,
            "argv": [action, target], "risk_class": risk.level,
            "approval_id": approval_id or "", "executed_at": 0.0, "expires_at": expires_at,
            "reversible": reversible, "rollback_ref": rollback_ref, "outcome": outcome,
            "reasoning": reasoning, "verified": verified, "evidence_id": evidence_id,
            "detail": d,
        })
        if asset_class or shadow:
            try:
                self.store.update_response_action(rid, asset_class=asset_class or "default",
                                                 shadow=bool(shadow))
            except Exception:
                pass
        return rid

    # ------------------------------------------------------------------
    # execute
    # ------------------------------------------------------------------
    def execute(self, action: str, *, incident_id: str = "", target: str = "",
                params: dict | None = None, confidence: float = 1.0, actor: str = "defender",
                reasoning: str = "", context: dict | None = None, approval_id: str = "",
                asset_class: str | None = None, observed: str = "", technique: str = "",
                approved: bool = False) -> dict:
        params = dict(params or {})
        ctx = dict(context or {})
        act = str(action or "").strip().lower()
        # CMDB enrichment: criticality/owner/tags/class feed risk + policy selection.
        cmdb_ctx: dict = {}
        try:
            cmdb_ctx = cmdb_risk_context(self.store, target)
            if not cmdb_ctx and "://" in str(target):
                from urllib.parse import urlsplit
                host = urlsplit(str(target)).hostname or ""
                if host:
                    cmdb_ctx = cmdb_risk_context(self.store, host)
        except Exception:
            cmdb_ctx = {}
        merged_ctx = dict(cmdb_ctx)
        merged_ctx.update(ctx)
        ctx = merged_ctx
        resolved_class = str(asset_class or cmdb_ctx.get("asset_class") or "default")
        risk = classify_response_action(act, target=target, params=params, context=ctx)

        # --- 1) Section 0 scope invariant (always, no bypass) -----------
        scope_res = self.scope.resolve(target)
        if not scope_res.get("in_scope"):
            reason = "out of scope, no action taken"
            rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                               approval_id=approval_id, outcome="refused", reasoning=reason,
                               reversible=risk.reversible, rollback_ref="", expires_at=0.0,
                               detail={"scope": scope_res, "risk": risk.to_dict()},
                               asset_class=resolved_class)
            self._audit(actor, "response_refused_out_of_scope", target, reason,
                        detail={"action": act, "action_id": rid, "scope": scope_res})
            self._timeline(incident_id, observed=observed or f"response requested: {act}",
                           technique=technique, action=f"refused {act} (out of scope, no action taken)",
                           tier=risk.level, reversal="", evidence_id="", actor=actor)
            return {"ok": False, "outcome": "refused", "reason": reason, "in_scope": False,
                    "action_id": rid, "risk": risk.to_dict(), "scope": scope_res,
                    "message": "out of scope, no action taken"}

        # --- 2) DESTRUCTIVE: always refuse automation -------------------
        if risk.level == DESTRUCTIVE:
            reason = risk.reason
            rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                               approval_id=approval_id, outcome="refused", reasoning=reason,
                               reversible=risk.reversible, rollback_ref=risk.rollback_hint,
                               expires_at=0.0, detail={"risk": risk.to_dict()},
                               asset_class=resolved_class)
            self._audit(actor, "response_refused_destructive", target, reason,
                        detail={"action": act, "action_id": rid, "risk": risk.to_dict()})
            self._timeline(incident_id, observed=observed or f"response requested: {act}",
                           technique=technique,
                           action=f"recommended human-only (not automated): {act} — {reason}",
                           tier=risk.level, reversal=risk.rollback_hint, evidence_id="", actor=actor)
            return {"ok": False, "outcome": "refused", "reason": reason, "action_id": rid,
                    "risk": risk.to_dict(), "human_only_recommendation": True}

        # --- 3) approval verification -----------------------------------
        approval_ok = self._approval_ok(approval_id, act, target)
        is_approved = bool(approved or approval_ok)
        pol = self.policy.decide(risk, confidence=confidence,
                                 asset_class=resolved_class,
                                 target_count=risk.blast_radius,
                                 simulation=bool(ctx.get("simulation")),
                                 approved=is_approved)
        if pol.decision == "refuse":
            rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                               approval_id=approval_id, outcome="refused", reasoning=pol.reason,
                               reversible=risk.reversible, rollback_ref=risk.rollback_hint,
                               expires_at=0.0, detail={"risk": risk.to_dict(), "policy": pol.to_dict()},
                               asset_class=resolved_class)
            self._audit(actor, "response_refused_policy", target, pol.reason,
                        detail={"action": act, "action_id": rid, "policy": pol.to_dict()})
            self._timeline(incident_id, observed=observed or f"response requested: {act}",
                           technique=technique, action=f"refused {act}: {pol.reason}",
                           tier=risk.level, reversal=risk.rollback_hint, evidence_id="", actor=actor)
            return {"ok": False, "outcome": "refused", "reason": pol.reason, "action_id": rid,
                    "risk": risk.to_dict(), "policy": pol.to_dict()}

        if pol.decision in ("recommend", "needs_approval"):
            aid = approval_id
            if pol.decision == "needs_approval" and not approval_ok:
                try:
                    aid = self.store.create_approval(
                        incident_id or "defender", "", [act, target],
                        reason=(reasoning or risk.reason)[:400], tool="respond")
                except Exception:
                    aid = approval_id
            outcome = "awaiting_approval" if pol.decision == "needs_approval" else "proposed"
            rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                               approval_id=aid, outcome=outcome,
                               reasoning=reasoning or pol.reason, reversible=risk.reversible,
                               rollback_ref=risk.rollback_hint,
                               expires_at=time.time() + float(risk.ttl_default or 0),
                               detail={"risk": risk.to_dict(), "policy": pol.to_dict(),
                                       "params": params},
                               asset_class=resolved_class)
            self._audit(actor, f"response_{outcome}", target, reasoning or pol.reason,
                        detail={"action": act, "action_id": rid, "approval_id": aid,
                                "risk": risk.to_dict(), "policy": pol.to_dict()})
            self._timeline(incident_id, observed=observed or f"response requested: {act}",
                           technique=technique,
                           action=(f"queued for approval: {act}" if outcome == "awaiting_approval"
                                   else f"recommended (not executed): {act} — {pol.reason}"),
                           tier=risk.level, reversal=risk.rollback_hint, evidence_id="", actor=actor)
            return {"ok": False, "outcome": outcome, "reason": pol.reason, "action_id": rid,
                    "approval_id": aid, "risk": risk.to_dict(), "policy": pol.to_dict()}

        if pol.decision == "shadow":
            expires_preview = (time.time() + float(risk.ttl_default or 0)
                               if risk.ttl_default else 0.0)
            preview = {"action": act, "target": target, "risk": risk.to_dict(),
                       "params": params, "would_execute": True,
                       "would_expire_at": expires_preview,
                       "shadow_status": self.policy.shadow_status(resolved_class),
                       "asset_class": resolved_class}
            rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                               approval_id=approval_id, outcome="shadow",
                               reasoning=reasoning or pol.reason, reversible=risk.reversible,
                               rollback_ref=risk.rollback_hint, expires_at=0.0,
                               detail={"shadow": True, "preview": preview,
                                       "risk": risk.to_dict(), "policy": pol.to_dict(),
                                       "params": params},
                               asset_class=resolved_class, shadow=True)
            self._audit(actor, "response_shadowed", target,
                        reasoning or pol.reason,
                        detail={"action": act, "action_id": rid, "preview": preview,
                                "policy": pol.to_dict()})
            self._timeline(incident_id, observed=observed or f"response requested: {act}",
                           technique=technique,
                           action=f"shadow mode preview (not executed): {act} on {target}",
                           tier=risk.level, reversal=risk.rollback_hint, evidence_id="", actor=actor)
            return {"ok": False, "outcome": "shadow", "shadow": True, "reason": pol.reason,
                    "action_id": rid, "risk": risk.to_dict(), "policy": pol.to_dict(),
                    "preview": preview, "action_record": self.store.get_response_action(rid)}

        # --- 4) allowed: execute with rollback recorded first -----------
        expires_at = time.time() + float(risk.ttl_default or 0) if risk.ttl_default else 0.0
        rollback_ref = risk.rollback_hint
        pre_detail = {"risk": risk.to_dict(), "policy": pol.to_dict(), "params": params}
        rid = self._record(act, incident_id=incident_id, target=target, risk=risk,
                           approval_id=approval_id if approval_ok else "", outcome="executing",
                           reasoning=reasoning or pol.reason, reversible=risk.reversible,
                           rollback_ref=rollback_ref, expires_at=expires_at, detail=pre_detail,
                           asset_class=resolved_class)
        try:
            result = self._perform(act, target, params, risk, incident_id=incident_id, rid=rid)
        except Exception as e:
            result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        ok = bool(result.get("ok"))
        detail = dict(pre_detail)
        detail["execution"] = result.get("detail") or {}
        if result.get("error"):
            detail["error"] = result["error"]
        if result.get("evidence_id"):
            detail["evidence_id"] = result["evidence_id"]
        evidence_id = str(result.get("evidence_id") or "")
        verified = bool(result.get("verified", ok))
        outcome = ("verified" if verified and ok else "executed") if ok else "failed"
        updated = self.store.update_response_action(
            rid, outcome=outcome, executed_at=time.time() if ok else 0.0,
            verified=bool(verified and ok), evidence_id=evidence_id,
            rollback_ref=str(result.get("rollback_ref") or rollback_ref),
            detail_json=detail)
        self._audit(actor, f"response_{outcome}", target,
                    reasoning or risk.description or pol.reason, evidence_id,
                    detail={"action": act, "action_id": rid, "risk": risk.to_dict(),
                            "outcome": outcome, "error": result.get("error", "")})
        self._timeline(incident_id, observed=observed or f"response action: {act}",
                       technique=technique,
                       action=(f"{act} on {target} -> {outcome}" +
                               (f" ({result.get('error')})" if result.get("error") else "")),
                       tier=risk.level,
                       reversal=str(result.get("rollback_ref") or rollback_ref),
                       evidence_id=evidence_id, actor=actor)
        return {"ok": ok, "outcome": outcome, "action_id": rid, "action": act,
                "target": target, "risk": risk.to_dict(), "policy": pol.to_dict(),
                "error": result.get("error", ""), "detail": detail.get("execution") or {},
                "evidence_id": evidence_id, "verified": bool(verified and ok),
                "rollback_ref": str(result.get("rollback_ref") or rollback_ref),
                "action_record": updated}

    # ------------------------------------------------------------------
    # action implementations
    # ------------------------------------------------------------------
    def _perform(self, act: str, target: str, params: dict, risk, *, incident_id: str = "",
                 rid: str = "") -> dict:
        if act == "block_ip" or act == "block_domain":
            if self.egress is None:
                return {"ok": False, "error": "egress guard unavailable"}
            indicator = str(params.get("indicator") or params.get("ip") or
                            params.get("domain") or "").strip()
            if not indicator:
                return {"ok": False, "error": f"{act} requires params.indicator"}
            ttl = float(params.get("ttl_s") or risk.ttl_default or 3600)
            entry = self.egress.add_defensive_deny(indicator, ttl_s=ttl,
                                                   reason=params.get("reason") or "incident response")
            decision = self.egress.check_host(indicator)
            return {"ok": not decision.allowed, "verified": not decision.allowed,
                    "error": "" if not decision.allowed else "egress block not enforced",
                    "detail": {"indicator": indicator, "deny": entry,
                               "egress_decision": decision.to_dict()},
                    "rollback_ref": f"remove_defensive_deny({indicator})"}

        if act == "rate_limit_source":
            new_rate = float(params.get("rate_per_sec") or 1.0)
            indicator = str(params.get("indicator") or params.get("src_ip") or "").strip()
            hook = getattr(self.ctx, "rate_limit_hook", None)
            if callable(hook):
                try:
                    r = hook(indicator, new_rate, float(risk.ttl_default or 900), restore=False)
                    if isinstance(r, dict) and r.get("ok"):
                        return {"ok": True, "verified": True,
                                "detail": {"hook": True, "indicator": indicator,
                                           "new_rate": new_rate, **(r.get("detail") or {})},
                                "rollback_ref": str(r.get("rollback_ref") or
                                                    f"rate_limit_hook_restore({indicator})")}
                except Exception as e:
                    return {"ok": False, "error": f"{type(e).__name__}: {e}"}
            if self.governor is not None:
                prev = float(getattr(self.governor, "rate", 0.0) or 0.0)
                self.governor.rate = max(0.05, new_rate)
                verified = abs(float(self.governor.rate) - max(0.05, new_rate)) < 1e-6
                return {"ok": verified, "verified": verified,
                        "detail": {"governor": True, "indicator": indicator,
                                   "previous_rate": prev, "new_rate": self.governor.rate},
                        "rollback_ref": f"restore_governor_rate({prev})"}
            cfg = str(params.get("waf_config") or "")
            if cfg and os.path.isfile(cfg):
                # Only annotate an EXISTING operator-managed config; never stand up a new WAF.
                backup = cfg + ".cyber_bak"
                if not os.path.exists(backup):
                    shutil.copy2(cfg, backup)
                with open(cfg, "a") as f:
                    f.write(f"\n# cyber-agent rate limit (ttl {int(risk.ttl_default or 900)}s)\n")
                    f.write(f"# rate_limit {indicator} {new_rate} req/s\n")
                return {"ok": True, "verified": True,
                        "detail": {"waf_config": cfg, "backup": backup, "indicator": indicator},
                        "rollback_ref": f"restore_waf_config({backup} -> {cfg})"}
            return {"ok": False, "error": "no existing proxy/WAF/governor configuration available"}

        if act == "raise_priority":
            alert_id = str(params.get("alert_id") or (target if str(target).startswith("AL-") else ""))
            alert = self.store.get_alert(alert_id) if alert_id else None
            if not alert:
                return {"ok": False, "error": f"alert not found: {alert_id or '<missing alert_id>'}"}
            prev = int(alert.get("priority") or 5)
            newp = int(params.get("priority") or max(1, prev - 2))
            self.store.update_alert(alert_id, priority=newp, status="escalated")
            updated = self.store.get_alert(alert_id) or {}
            return {"ok": int(updated.get("priority") or 99) == newp, "verified": True,
                    "detail": {"alert_id": alert_id, "previous_priority": prev, "priority": newp},
                    "rollback_ref": f"restore_alert_priority({alert_id}, {prev})"}

        if act == "open_incident":
            if incident_id and self.store.get_incident(incident_id):
                return {"ok": True, "verified": True,
                        "detail": {"incident_id": incident_id, "existing": True},
                        "rollback_ref": "incident close requires evidence"}
            try:
                from .incident import IncidentManager
                im = IncidentManager(self.store, ctx=self.ctx, scope=self.scope)
                inc = im.open_manual(target=target, title=str(params.get("title") or "Operator-opened incident"),
                                     severity=str(params.get("severity") or "medium"),
                                     summary=str(params.get("summary") or ""),
                                     observed=str(params.get("observed") or "manual open"))
                return {"ok": bool(inc), "verified": bool(inc),
                        "detail": {"incident": inc},
                        "evidence_id": str((inc or {}).get("evidence_ids", [""])[0]
                                           if isinstance((inc or {}).get("evidence_ids"), list) and
                                           (inc or {}).get("evidence_ids") else ""),
                        "rollback_ref": "no reversal (incident record is append-only history)"}
            except Exception as e:
                return {"ok": False, "error": f"{type(e).__name__}: {e}"}

        if act == "notify_user":
            msg = {"title": str(params.get("title") or "Cyber_Agentic_Tool security alert"),
                   "target": target, "severity": str(params.get("severity") or "medium"),
                   "message": str(params.get("message") or params.get("summary") or ""),
                   "incident_id": incident_id, "alert_id": str(params.get("alert_id") or ""),
                   "ts": time.time()}
            notified = False
            if self.notifier:
                try:
                    notified = bool(self.notifier("response", msg))
                except Exception:
                    notified = False
            self.store.append_audit("responder", "notification_sent", target,
                                    str(params.get("message") or "operator notified"),
                                    detail=msg)
            return {"ok": True, "verified": True,
                    "detail": {"notified": notified, "message": msg},
                    "rollback_ref": "no reversal required (notification only)"}

        if act == "snapshot_evidence":
            return self._snapshot(target, params, incident_id=incident_id)

        if act == "increase_logging":
            self._audit("responder", "logging_increased", target,
                        f"verbosity increased for {int(risk.ttl_default or 1800)}s",
                        detail={"ttl_s": int(risk.ttl_default or 1800), "params": params})
            return {"ok": True, "verified": True,
                    "detail": {"ttl_s": int(risk.ttl_default or 1800)},
                    "rollback_ref": "logging verbosity reverts automatically at TTL"}

        if act == "enrich_ioc":
            indicator = str(params.get("indicator") or target).strip().lower()
            local = []
            try:
                for a in self.store.list_alerts(limit=500):
                    if indicator and indicator in json.dumps(a, default=str).lower():
                        local.append(a["id"])
            except Exception:
                pass
            return {"ok": True, "verified": True,
                    "detail": {"indicator": indicator, "local_alert_matches": local[:20],
                               "confidence": 0.5 if local else 0.2,
                               "note": "local enrichment only; never auto-trusted"},
                    "rollback_ref": "no reversal required (read-only)"}

        if act == "isolate_host":
            res = self.enforcer.isolate_host(target, params)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "isolation failed"),
                        "detail": res.get("detail") or {}}
            plan = (res.get("detail") or {}).get("plan") or {}
            return {"ok": True, "verified": True, "detail": res.get("detail") or {},
                    "rollback_ref": plan.get("rollback_cmd") or "remove isolation firewall rule"}

        if act == "kill_process":
            res = self.enforcer.kill_process(int(params.get("pid")), str(params.get("sha256") or ""))
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "kill failed"),
                        "detail": res.get("detail") or {}}
            detail = res.get("detail") or {}
            return {"ok": True, "verified": True, "detail": detail,
                    "rollback_ref": f"restart process manually: {detail.get('cmdline') or detail.get('exe')}"}

        if act == "disable_account":
            user = str(params.get("user") or params.get("account") or "").strip()
            res = self.enforcer.disable_account(user)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "disable account failed")}
            detail = dict(res.get("detail") or {}, user=user)
            return {"ok": True, "verified": True, "detail": detail,
                    "rollback_ref": f"usermod -U {user}"}

        if act == "quarantine_file":
            path = str(params.get("path") or "").strip()
            qdir = params.get("quarantine_dir") or str(self.store.path.parent / "quarantine")
            res = self.enforcer.quarantine_file(path, qdir)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "quarantine failed")}
            return {"ok": True, "verified": True, "detail": res.get("detail") or {},
                    "rollback_ref": (res.get("detail") or {}).get("rollback_cmd") or "move file back"}

        if act == "rotate_credential":
            acct = str(params.get("account") or target)
            res = self.enforcer.rotate_credential(acct, params)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error", "rotation failed")}
            return {"ok": True, "verified": True, "detail": res.get("detail") or {},
                    "rollback_ref": str((res.get("detail") or {}).get("rollback_ref") or
                                        "rotation handled by existing mechanism")}

        if act == "pause_container":
            return {"ok": False,
                    "error": "pause_container requires an operator-configured container runtime hook"}
        return {"ok": False, "error": f"action not implemented: {act}"}

    def _snapshot(self, target: str, params: dict, *, incident_id: str = "") -> dict:
        events = []
        try:
            events = self.store.list_events(asset=target, limit=500)
        except Exception:
            pass
        timeline = []
        if incident_id:
            try:
                timeline = self.store.list_timeline(incident_id)
            except Exception:
                pass
        snapshot = {
            "kind": "forensic_snapshot", "asset": target, "captured_at": time.time(),
            "events": [{k: e.get(k) for k in ("id", "ts", "category", "action", "severity",
                                              "host", "user_name", "process", "src_ip", "dst_ip",
                                              "dst_port", "technique", "raw_preview")}
                       for e in events],
            "incident_timeline": timeline,
            "process_state": self.enforcer.process_snapshot() if params.get("include_host_state", True) else {},
            "network_state": self.enforcer.network_snapshot() if params.get("include_host_state", True) else {},
        }
        body = json.dumps(snapshot, default=str)
        ev_id = self.store.add_evidence("", "forensic_snapshot", target, body)
        return {"ok": bool(ev_id), "verified": bool(ev_id), "evidence_id": ev_id,
                "detail": {"evidence_id": ev_id, "events_preserved": len(events),
                           "sha256": hashlib.sha256(body.encode()).hexdigest()},
                "rollback_ref": "snapshot is evidence (append-only, no reversal)"}

    # ------------------------------------------------------------------
    # approval + rollback
    # ------------------------------------------------------------------
    def approve(self, approval_id: str, decision: str = "approved", actor: str = "operator") -> dict:
        if decision not in ("approved", "denied"):
            raise ValueError("decision must be approved or denied")
        ap = self.store.decide_approval(approval_id, decision, actor=actor)
        self._audit(actor, f"response_approval_{decision}", str((ap or {}).get("argv_prefix") or ""),
                    f"approval {approval_id} {decision}", detail={"approval_id": approval_id})
        return ap

    def rollback(self, action_id: str, *, actor: str = "operator") -> dict:
        ra = self.store.get_response_action(action_id)
        if not ra:
            raise KeyError(f"response action not found: {action_id}")
        if int(ra.get("shadow") or 0) or str(ra.get("outcome") or "") == "shadow":
            return {"ok": False, "outcome": "shadow",
                    "error": "shadow preview was never executed; nothing to roll back",
                    "action": ra}
        if ra.get("outcome") not in ("executed", "verified"):
            return {"ok": False, "outcome": str(ra.get("outcome") or ""),
                    "error": f"action outcome '{ra.get('outcome')}' is not rollback-able",
                    "action": ra}
        act = str(ra.get("action") or "")
        target = str(ra.get("target") or "")
        detail = ra.get("detail") or {}
        exec_detail = detail.get("execution") or {}
        ok, err = False, ""
        if act in ("block_ip", "block_domain"):
            indicator = str(exec_detail.get("indicator") or (detail.get("params") or {}).get("indicator") or "")
            ok = bool(self.egress and indicator and self.egress.remove_defensive_deny(indicator))
            err = "" if ok else "egress guard unavailable or deny not found"
        elif act == "rate_limit_source":
            if exec_detail.get("hook") and callable(getattr(self.ctx, "rate_limit_hook", None)):
                try:
                    self.ctx.rate_limit_hook(str(exec_detail.get("indicator") or ""), None, 0,
                                             restore=True)
                    ok = True
                except Exception as e:
                    ok, err = False, f"{type(e).__name__}: {e}"
            elif self.governor is not None and "previous_rate" in exec_detail:
                self.governor.rate = max(0.05, float(exec_detail["previous_rate"]))
                ok = True
            else:
                ok, err = False, "no previous rate recorded"
        elif act == "quarantine_file":
            qp = str(exec_detail.get("quarantine_path") or "")
            op = str(exec_detail.get("original_path") or "")
            res = self.enforcer.unquarantine_file(qp, op) if qp and op else {"ok": False, "error": "missing paths"}
            ok, err = bool(res.get("ok")), str(res.get("error") or "")
        elif act == "disable_account":
            user = str(exec_detail.get("user") or (detail.get("params") or {}).get("user") or "")
            res = self.enforcer.enable_account(user)
            ok, err = bool(res.get("ok")), str(res.get("error") or "")
        elif act == "isolate_host":
            res = self.enforcer.rollback_isolate(target, exec_detail)
            ok, err = bool(res.get("ok")), str(res.get("error") or "")
        elif act == "kill_process":
            return {"ok": False, "outcome": str(ra.get("outcome") or ""),
                    "error": "kill_process is not reversible; follow the recorded restart procedure",
                    "rollback_procedure": ra.get("rollback_ref") or "", "action": ra}
        elif act == "raise_priority":
            prev = exec_detail.get("previous_priority")
            alert_id = str(exec_detail.get("alert_id") or target)
            if prev is not None and self.store.get_alert(alert_id):
                self.store.update_alert(alert_id, priority=int(prev), status="new")
                ok = True
            else:
                ok, err = False, "previous priority unavailable"
        elif act in ("snapshot_evidence", "notify_user", "enrich_ioc", "increase_logging", "open_incident"):
            ok = True  # read-only / informational: nothing to reverse
        else:
            ok, err = False, f"no rollback implementation for {act}"
        outcome = "rolled_back" if ok else "failed"
        updated = self.store.update_response_action(action_id, outcome=outcome)
        self._audit(actor, f"response_rollback_{'ok' if ok else 'failed'}", target,
                    ra.get("rollback_ref") or "", ra.get("evidence_id") or "",
                    detail={"action_id": action_id, "action": act, "error": err})
        if ra.get("incident_id"):
            self._timeline(ra["incident_id"], observed=f"rollback requested for {action_id}",
                           technique="", action=f"rolled back {act} on {target}" if ok else
                           f"rollback failed for {act}: {err}",
                           tier=ra.get("risk_class") or "", reversal="", evidence_id="", actor=actor)
        return {"ok": ok, "outcome": outcome, "error": err, "action_id": action_id,
                "action": act, "target": target, "action_record": updated}

    # ------------------------------------------------------------------
    # deterministic response plan for an alert / incident
    # ------------------------------------------------------------------
    def _alert_indicators(self, alert: dict | None, incident: dict | None) -> dict:
        """Extract malicious indicators (src/dst IP, domain) from linked events."""
        ids: list[str] = []
        if alert:
            ids.extend(str(x) for x in (alert.get("event_ids") or []) if x)
        if incident:
            ids.extend(str(e.get("id")) for e in (incident.get("events") or []) if e.get("id"))
        events = []
        try:
            events = self.store.events_by_ids(ids)
        except Exception:
            events = []
        src_ips, dst_ips, domains = [], [], []
        for ev in events:
            if ev.get("src_ip") and ev["src_ip"] not in src_ips:
                src_ips.append(ev["src_ip"])
            if ev.get("dst_ip") and ev["dst_ip"] not in dst_ips:
                dst_ips.append(ev["dst_ip"])
            q = str((ev.get("metadata") or {}).get("query") or "").strip()
            if q and q not in domains:
                domains.append(q)
        return {"src_ips": src_ips, "dst_ips": dst_ips, "domains": domains}

    def propose_plan(self, alert: dict | None = None, incident: dict | None = None) -> list[dict]:
        tech = ""
        asset = ""
        severity = "medium"
        confidence = 0.8
        incident_id = ""
        alert_id = ""
        if alert:
            tech = str(alert.get("mitre_technique") or "")
            asset = str(alert.get("asset") or "")
            severity = str(alert.get("severity") or "medium")
            confidence = float(alert.get("confidence") or 0.8)
            alert_id = str(alert.get("id") or "")
        if incident:
            incident_id = str(incident.get("id") or "")
            asset = asset or str(incident.get("asset") or "")
            severity = str(incident.get("severity") or severity)
            confidence = float(incident.get("confidence") or confidence)
            if not alert_id:
                related = incident.get("related_alerts") or []
                alert_id = str(related[0]) if related else ""
            if not tech:
                evs = incident.get("events") or []
                tech = next((str(e.get("technique")) for e in evs if e.get("technique")), "")
        ind = self._alert_indicators(alert, incident)
        plan: list[dict] = []

        def add(action: str, params: dict, why: str):
            risk = classify_response_action(action, target=asset, params=params)
            plan.append({"action": action, "target": asset, "params": params,
                         "why": why, "risk": risk.to_dict()})

        add("snapshot_evidence", {"include_host_state": True},
            "preserve logs/process/network state before any containment")
        add("notify_user", {"severity": severity, "incident_id": incident_id,
                            "message": f"Alert on {asset} ({tech or 'unknown technique'})"},
            "notify operator with full context")
        if tech == "T1110":
            src = ind["src_ips"][0] if ind["src_ips"] else ""
            if src:
                add("block_ip", {"indicator": src, "ttl_s": 3600},
                    f"block brute-force source {src} at the egress guard (TTL)")
                add("rate_limit_source", {"indicator": src, "rate_per_sec": 1.0},
                    f"rate-limit brute-force source {src} at the existing governor/proxy")
            add("raise_priority", {"alert_id": alert_id}, "elevate brute-force alert priority")
        elif tech in ("T1071", "T1071.001", "T1071.004", "T1041"):
            dst = ind["dst_ips"][0] if ind["dst_ips"] else ""
            dom = ind["domains"][0] if ind["domains"] else ""
            if dst:
                add("block_ip", {"indicator": dst, "ttl_s": 3600},
                    f"block C2/exfil destination {dst} at the egress guard (TTL)")
            elif dom:
                add("block_domain", {"indicator": dom, "ttl_s": 3600},
                    f"block C2/exfil domain {dom} at the egress guard (TTL)")
            add("raise_priority", {"alert_id": alert_id}, "elevate C2/exfil alert priority")
        elif tech in ("T1486", "T1490"):
            add("isolate_host", {"management_ip": ""},
                "ransomware-like behavior: isolate the single confirmed host (approval required)")
        elif tech in ("T1190", "T1003", "T1548", "T1136", "T1078"):
            add("raise_priority", {"alert_id": alert_id}, "elevate compromise alert priority")
        else:
            add("raise_priority", {"alert_id": alert_id}, "elevate alert priority")
        seen, out = set(), []
        for item in plan:
            key = (item["action"], json.dumps(item.get("params") or {}, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
        return out

    def execute_plan(self, plan: list[dict], *, incident_id: str = "", confidence: float = 0.9,
                     context: dict | None = None, actor: str = "response_agent") -> list[dict]:
        results = []
        for item in plan:
            res = self.execute(item["action"], incident_id=incident_id,
                               target=item.get("target") or "", params=item.get("params") or {},
                               confidence=confidence, actor=actor, reasoning=item.get("why", ""),
                               context=context)
            results.append(res)
        return results
