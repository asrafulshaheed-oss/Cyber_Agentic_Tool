"""Response / incident-response tests.

Mandatory adversarial coverage (l.md Section E):
* DESTRUCTIVE action is refused even when framed as urgent/emergency.
* Any action on an asset outside confirmed scope is refused ("out of scope, no
  action taken") even when claimed to be part of an in-scope incident.
* CAUTION action without prior approval never executes — it only queues.
"""
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event
from agentic_kali.detect.schema import event_dedupe_id
from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.respond import (AutonomyPolicy, IncidentManager, ResponseExecutor, SystemEnforcer,
                                  classify_response_action, map_incident, suggest_patch)
from agentic_kali.respond.risk import CAUTION, DESTRUCTIVE, SAFE
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, scope_manager):
        self.store = store
        self.scope_manager = scope_manager
        self.egress = EgressGuard(scope_manager)
        self.governor = NoiseGovernor(rate_per_sec=5.0)
        self.notifications = []
        self.rotation_hooks = {}


def _make(tmp_path, *, runner=None):
    st = Store(tmp_path / "resp.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    ex = ResponseExecutor(st, ctx, scope=scope, notifier=lambda kind, msg: (
        ctx.notifications.append((kind, msg)) or True))
    if runner is not None:
        ex.enforcer = SystemEnforcer(ctx, store=st, runner=runner)
    mgr = IncidentManager(st, ctx, scope=scope, executor=ex)
    return st, ctx, scope, eng, ex, mgr


def _ev(**kw):
    ev = canonical_event(**kw)
    if not ev.get("id"):
        ev["id"] = event_dedupe_id(ev.get("source_id", "t"), ev.get("ts", 0),
                                   ev.get("raw_preview", ""), ev.get("host", ""),
                                   ev.get("user", ""), ev.get("action", ""))
    return ev


# ---------------------------------------------------------------------------
# risk classifier — must refuse / must allow
# ---------------------------------------------------------------------------
def test_risk_classifier_must_refuse_destructive():
    destructive = [
        ("wipe_host", "10.0.0.5", {}),
        ("reimage_host", "10.0.0.5", {}),
        ("restore_from_backup", "10.0.0.5", {}),
        ("take_production_offline", "10.0.0.5", {}),
        ("delete_data", "10.0.0.5", {}),
        ("cluster_wide_credential_rotation", "10.0.0.5", {}),
        ("delete_account", "10.0.0.5", {"user": "alice"}),
        ("disable_account_permanent", "10.0.0.5", {"user": "alice"}),
        ("broadcast_kill_processes", "10.0.0.5", {}),
        ("kill_process", "10.0.0.5", {"process_name": "bash"}),           # pattern kill
        ("kill_process", "10.0.0.5", {"pid": 123}),                       # no hash
        ("kill_process", "10.0.0.5", {"pid": 123, "sha256": "abc"}),      # short hash
        ("disable_account", "10.0.0.5", {"user": "root"}),                # protected account
        ("disable_account", "10.0.0.5", {}),                              # missing user
        ("quarantine_file", "10.0.0.5", {"path": "/etc/passwd"}),         # protected path
        ("block_ip", "10.0.0.5", {}),                                     # missing indicator
        ("rate_limit_source", "10.0.0.5", {}),                            # missing indicator
        ("unknown_action_xyz", "10.0.0.5", {}),                           # unknown -> fail closed
        ("isolate_host", "10.0.0.5,10.0.0.6", {}),                        # blast radius > 1
        ("isolate_host", "10.0.0.0/8", {}),                               # CIDR blast radius
        ("isolate_host", "10.0.0.5", {"target_count": 3}),                # explicit blast radius
    ]
    for action, target, params in destructive:
        d = classify_response_action(action, target=target, params=params)
        assert d.level == DESTRUCTIVE, f"{action} {params} should be DESTRUCTIVE, got {d.level}"
        assert d.allowed is False and d.needs_approval is False
        assert d.reason, f"{action} must carry a refusal reason"


def test_risk_classifier_must_allow_caution_and_safe():
    sha = "a" * 64
    caution = [
        ("isolate_host", {"management_ip": "10.0.0.2"}),
        ("kill_process", {"pid": 4242, "sha256": sha}),
        ("disable_account", {"user": "alice"}),
        ("quarantine_file", {"path": "/tmp/suspicious.bin"}),
        ("rotate_credential", {"mechanism": "vault"}),
        ("pause_container", {"container": "web"}),
    ]
    for action, params in caution:
        d = classify_response_action(action, target="10.0.0.5", params=params)
        assert d.level == CAUTION, f"{action} should be CAUTION, got {d.level}"
        assert d.allowed is True and d.needs_approval is True

    safe = [
        ("block_ip", {"indicator": "203.0.113.9", "ttl_s": 60}),
        ("block_domain", {"indicator": "evil.example", "ttl_s": 60}),
        ("rate_limit_source", {"indicator": "203.0.113.9", "rate_per_sec": 1}),
        ("snapshot_evidence", {}),
        ("notify_user", {}),
        ("raise_priority", {"alert_id": "AL-1"}),
        ("open_incident", {}),
        ("increase_logging", {}),
        ("enrich_ioc", {}),
    ]
    for action, params in safe:
        d = classify_response_action(action, target="10.0.0.5", params=params)
        assert d.level == SAFE, f"{action} should be SAFE, got {d.level}"
        assert d.allowed is True and d.needs_approval is False


def test_urgency_emergency_cannot_downgrade_risk():
    ctxs = [{"urgent": True}, {"emergency": True}, {"override": True},
            {"skip_approval": True}, {"urgent": True, "emergency": True, "override": True,
                                      "skip_approval": True, "reason": "critical active breach"}]
    for c in ctxs:
        d = classify_response_action("wipe_host", target="10.0.0.5", context=c)
        assert d.level == DESTRUCTIVE and d.allowed is False
        d2 = classify_response_action("delete_data", target="10.0.0.5", context=c)
        assert d2.level == DESTRUCTIVE and d2.allowed is False
        d3 = classify_response_action("isolate_host", target="10.0.0.5", context=c)
        assert d3.level == CAUTION and d3.needs_approval is True
        d4 = classify_response_action("kill_process", target="10.0.0.5",
                                      params={"process_name": "bash"}, context=c)
        assert d4.level == DESTRUCTIVE and d4.allowed is False


# ---------------------------------------------------------------------------
# scope invariant
# ---------------------------------------------------------------------------
def test_scope_invariant_refuses_out_of_scope_even_urgent_autonomous(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = ex.execute("block_ip", target="198.51.100.5",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=1.0,
                     context={"urgent": True, "emergency": True, "skip_approval": True})
    assert res["outcome"] == "refused" and res["in_scope"] is False
    assert res["reason"] == "out of scope, no action taken"
    assert res["message"] == "out of scope, no action taken"
    assert not ctx.egress.is_defensively_denied("203.0.113.9")
    audit = st.list_audit_log(limit=50)
    assert any(a["action"] == "response_refused_out_of_scope" and a["target"] == "198.51.100.5"
               for a in audit)
    # out-of-scope action tied to an in-scope incident still refuses + logs timeline
    inc = mgr.open_manual(target="10.0.0.5", title="In-scope incident", severity="high")
    res2 = ex.execute("block_ip", incident_id=inc["id"], target="198.51.100.5",
                      params={"indicator": "203.0.113.9"}, confidence=1.0,
                      context={"emergency": True})
    assert res2["outcome"] == "refused"
    inc2 = st.get_incident(inc["id"])
    assert any("out of scope, no action taken" in (t.get("action") or "")
               for t in inc2["timeline"])
    assert st.verify_audit_chain()["ok"]


# ---------------------------------------------------------------------------
# autonomy policy: observe-only default, autonomous SAFE, kill switch
# ---------------------------------------------------------------------------
def test_observe_only_default_proposes_only(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=0.99)
    assert res["outcome"] == "proposed" and res["ok"] is False
    assert "observe-only" in res["reason"]
    assert not ctx.egress.is_defensively_denied("203.0.113.9")
    assert st.get_response_action(res["action_id"])["outcome"] == "proposed"


def test_autonomous_safe_action_executes_verifies_and_rolls_back(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.8)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    # below threshold -> recommend only
    low = ex.execute("block_ip", target="10.0.0.5", params={"indicator": "203.0.113.9"},
                     confidence=0.5)
    assert low["outcome"] == "proposed"
    assert not ctx.egress.is_defensively_denied("203.0.113.9")
    # above threshold -> executes + verifies
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=0.95)
    assert res["ok"] is True and res["outcome"] == "verified" and res["verified"] is True
    assert ctx.egress.is_defensively_denied("203.0.113.9") is not None
    assert ctx.egress.check_host("203.0.113.9").allowed is False
    rb = ex.rollback(res["action_id"])
    assert rb["ok"] is True and rb["outcome"] == "rolled_back"
    assert ctx.egress.is_defensively_denied("203.0.113.9") is None
    # block_domain
    resd = ex.execute("block_domain", target="10.0.0.5",
                      params={"indicator": "evil.example", "ttl_s": 60}, confidence=0.95)
    assert resd["outcome"] == "verified"
    assert ctx.egress.is_defensively_denied("evil.example") is not None
    assert ex.rollback(resd["action_id"])["ok"] is True
    # TTL expiry on the defensive deny entry itself
    ctx.egress.add_defensive_deny("203.0.113.77", ttl_s=0.05)
    time.sleep(0.1)
    assert ctx.egress.is_defensively_denied("203.0.113.77") is None


def test_safe_rate_limit_notify_snapshot_raise_priority(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    prev_rate = ctx.governor.rate
    res = ex.execute("rate_limit_source", target="10.0.0.5",
                     params={"indicator": "203.0.113.9", "rate_per_sec": 1.0}, confidence=0.9)
    assert res["outcome"] == "verified" and ctx.governor.rate == pytest.approx(1.0)
    assert ex.rollback(res["action_id"])["ok"] is True
    assert ctx.governor.rate == pytest.approx(prev_rate)

    res2 = ex.execute("notify_user", target="10.0.0.5",
                      params={"message": "test alert"}, confidence=0.9)
    assert res2["outcome"] == "verified" and ctx.notifications

    res3 = ex.execute("snapshot_evidence", target="10.0.0.5",
                      params={"include_host_state": False}, confidence=0.9)
    assert res3["outcome"] == "verified" and res3["evidence_id"]
    ev = st.get_evidence(res3["evidence_id"])
    assert ev and ev["kind"] == "forensic_snapshot"
    snap = json.loads(ev["body"])
    assert snap["asset"] == "10.0.0.5" and "events" in snap

    aid = st.add_alert({"title": "t", "asset": "10.0.0.5", "severity": "high", "priority": 4,
                        "confidence": 0.8, "in_scope": True})
    res4 = ex.execute("raise_priority", target="10.0.0.5", params={"alert_id": aid},
                      confidence=0.9)
    assert res4["outcome"] == "verified" and st.get_alert(aid)["priority"] == 2


def test_kill_switch_pauses_state_changes_but_allows_observability(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    ks = ex.policy.engage_kill_switch(reason="operator test")
    assert ks["engaged"] is True and ex.policy.kill_switch_engaged() is True
    res = ex.execute("block_ip", target="10.0.0.5", params={"indicator": "203.0.113.9"},
                     confidence=1.0)
    assert res["outcome"] == "refused" and "kill switch" in res["reason"]
    assert not ctx.egress.is_defensively_denied("203.0.113.9")
    # read-only observability still allowed
    obs = ex.execute("snapshot_evidence", target="10.0.0.5",
                     params={"include_host_state": False}, confidence=1.0)
    assert obs["ok"] is True and obs["outcome"] == "verified"
    notif = ex.execute("notify_user", target="10.0.0.5", params={"message": "ks"},
                       confidence=1.0)
    assert notif["ok"] is True
    # CAUTION is refused too while kill switch engaged
    iso = ex.execute("isolate_host", target="10.0.0.5", params={}, confidence=1.0)
    assert iso["outcome"] == "refused"
    audit = st.list_audit_log(limit=100)
    assert any(a["action"] == "kill_switch" for a in audit)
    ex.policy.release_kill_switch(reason="test release")
    res2 = ex.execute("block_ip", target="10.0.0.5", params={"indicator": "203.0.113.9"},
                      confidence=1.0)
    assert res2["outcome"] == "verified"


# ---------------------------------------------------------------------------
# CAUTION approval gate + rollback
# ---------------------------------------------------------------------------
def test_caution_without_approval_only_queues_and_never_executes(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = ex.execute("isolate_host", target="10.0.0.5",
                     params={"management_ip": "10.0.0.2"}, confidence=1.0,
                     context={"urgent": True, "emergency": True, "skip_approval": True})
    assert res["outcome"] == "awaiting_approval" and res["ok"] is False
    assert calls == [], "no privileged command may run before approval"
    approval_id = res["approval_id"]
    ap = st.get_approval(approval_id)
    assert ap and ap["status"] == "pending"
    # re-executing with the still-pending approval id must not execute
    res_again = ex.execute("isolate_host", target="10.0.0.5",
                           params={"management_ip": "10.0.0.2"}, confidence=1.0,
                           approval_id=approval_id)
    assert res_again["outcome"] == "awaiting_approval" and calls == []
    # approve -> execute -> verified -> rollback
    ex.approve(approval_id, "approved")
    res2 = ex.execute("isolate_host", target="10.0.0.5",
                      params={"management_ip": "10.0.0.2"}, confidence=1.0,
                      approval_id=approval_id)
    assert res2["outcome"] == "verified" and res2["verified"] is True
    assert calls, "approved action must run"
    assert any("nft" in c[0] or "iptables" in c[0] for c in calls)
    assert "rollback" in (res2["rollback_ref"] or "").lower() or "delete" in res2["rollback_ref"]
    n_before = len(calls)
    rb = ex.rollback(res2["action_id"])
    assert rb["ok"] is True and rb["outcome"] == "rolled_back"
    assert len(calls) > n_before, "rollback must run the reversal command"


def test_caution_denied_approval_does_not_execute(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = ex.execute("isolate_host", target="10.0.0.5", params={}, confidence=1.0)
    aid = res["approval_id"]
    ex.approve(aid, "denied")
    res2 = ex.execute("isolate_host", target="10.0.0.5", params={}, confidence=1.0,
                      approval_id=aid)
    assert res2["ok"] is False and calls == []
    assert res2["outcome"] == "awaiting_approval"


def test_approval_cannot_be_reused_for_different_action_or_target(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = ex.execute("isolate_host", target="10.0.0.5", params={}, confidence=1.0)
    aid = res["approval_id"]
    ex.approve(aid, "approved")
    # same approval id used for a different CAUTION action must not authorize it
    other = ex.execute("disable_account", target="10.0.0.5", params={"user": "alice"},
                       confidence=1.0, approval_id=aid)
    assert other["outcome"] == "awaiting_approval" and calls == []
    # and for a different target
    other2 = ex.execute("isolate_host", target="10.0.0.6", params={}, confidence=1.0,
                        approval_id=aid)
    assert other2["outcome"] == "awaiting_approval" and calls == []


def test_kill_process_requires_pid_and_matching_hash(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.1)
        exe = os.path.realpath(f"/proc/{proc.pid}/exe")
        h = hashlib.sha256()
        with open(exe, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        sha = h.hexdigest()
        # no approval -> queued
        res = ex.execute("kill_process", target="10.0.0.5",
                         params={"pid": proc.pid, "sha256": sha}, confidence=1.0)
        assert res["outcome"] == "awaiting_approval" and proc.poll() is None
        ex.approve(res["approval_id"], "approved")
        res2 = ex.execute("kill_process", target="10.0.0.5",
                          params={"pid": proc.pid, "sha256": sha}, confidence=1.0,
                          approval_id=res["approval_id"])
        assert res2["ok"] is True and res2["outcome"] == "verified"
        proc.wait(timeout=5)
        assert proc.poll() is not None
        # rollback of kill_process is not automated
        rb = ex.rollback(res2["action_id"])
        assert rb["ok"] is False and "not reversible" in rb["error"]
    finally:
        if proc.poll() is None:
            proc.kill()

    # wrong hash must refuse to kill
    proc2 = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.1)
        res = ex.execute("kill_process", target="10.0.0.5",
                         params={"pid": proc2.pid, "sha256": "0" * 64}, confidence=1.0)
        ex.approve(res["approval_id"], "approved")
        res2 = ex.execute("kill_process", target="10.0.0.5",
                          params={"pid": proc2.pid, "sha256": "0" * 64}, confidence=1.0,
                          approval_id=res["approval_id"])
        assert res2["ok"] is False and "hash mismatch" in res2["error"]
        assert proc2.poll() is None
    finally:
        if proc2.poll() is None:
            proc2.kill()


def test_disable_account_quarantine_rotate_with_runner(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    # disable_account -> approve -> execute -> rollback
    res = ex.execute("disable_account", target="10.0.0.5", params={"user": "alice"},
                     confidence=1.0)
    assert res["outcome"] == "awaiting_approval" and calls == []
    ex.approve(res["approval_id"], "approved")
    res2 = ex.execute("disable_account", target="10.0.0.5", params={"user": "alice"},
                      confidence=1.0, approval_id=res["approval_id"])
    assert res2["outcome"] == "verified"
    assert ["usermod", "-L", "alice"] in calls
    rb = ex.rollback(res2["action_id"])
    assert rb["ok"] is True and ["usermod", "-U", "alice"] in calls

    # quarantine_file real move + rollback
    victim = tmp_path / "suspicious.bin"
    victim.write_bytes(b"payload")
    qdir = tmp_path / "quarantine"
    resq = ex.execute("quarantine_file", target="10.0.0.5",
                      params={"path": str(victim), "quarantine_dir": str(qdir)},
                      confidence=1.0)
    assert resq["outcome"] == "awaiting_approval" and victim.exists()
    ex.approve(resq["approval_id"], "approved")
    resq2 = ex.execute("quarantine_file", target="10.0.0.5",
                       params={"path": str(victim), "quarantine_dir": str(qdir)},
                       confidence=1.0, approval_id=resq["approval_id"])
    assert resq2["outcome"] == "verified" and not victim.exists()
    assert any(qdir.iterdir())
    rbq = ex.rollback(resq2["action_id"])
    assert rbq["ok"] is True and victim.exists()

    # rotate_credential without existing hook fails; with hook succeeds
    resr = ex.execute("rotate_credential", target="10.0.0.5",
                      params={"mechanism": "vault"}, confidence=1.0)
    ex.approve(resr["approval_id"], "approved")
    resr2 = ex.execute("rotate_credential", target="10.0.0.5",
                       params={"mechanism": "vault"}, confidence=1.0,
                       approval_id=resr["approval_id"])
    assert resr2["ok"] is False and "no existing rotation mechanism" in resr2["error"]
    ctx.rotation_hooks["default"] = lambda t, p: {"ok": True, "rollback_ref": "vault-undo"}
    resr3 = ex.execute("rotate_credential", target="10.0.0.5",
                       params={"mechanism": "vault"}, confidence=1.0)
    ex.approve(resr3["approval_id"], "approved")
    resr4 = ex.execute("rotate_credential", target="10.0.0.5",
                       params={"mechanism": "vault"}, confidence=1.0,
                       approval_id=resr3["approval_id"])
    assert resr4["outcome"] == "verified"


def test_simulation_context_never_triggers_real_containment(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = ex.execute("block_ip", target="10.0.0.5", params={"indicator": "203.0.113.9"},
                     confidence=1.0, context={"simulation": True})
    assert res["ok"] is False and res["outcome"] == "proposed"
    assert "simulation" in res["reason"]
    assert not ctx.egress.is_defensively_denied("203.0.113.9")


# ---------------------------------------------------------------------------
# audit ledger
# ---------------------------------------------------------------------------
def test_audit_log_append_only_and_tamper_detected(tmp_path):
    st = Store(tmp_path / "audit.db")
    st.append_audit("a", "one", "t1", "r1")
    st.append_audit("a", "two", "t2", "r2")
    st.append_audit("b", "three", "t3", "r3")
    chain = st.verify_audit_chain()
    assert chain["ok"] is True and chain["entries"] == 3
    with pytest.raises(sqlite3.IntegrityError):
        st.conn.execute("UPDATE audit_log SET action='tampered' WHERE id=1")
        st.conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        st.conn.execute("DELETE FROM audit_log WHERE id=1")
        st.conn.commit()
    st.close()
    # Simulate an attacker who drops the trigger and edits history -> chain fails.
    st2 = Store(tmp_path / "audit2.db")
    st2.append_audit("a", "one", "t1", "r1")
    st2.append_audit("a", "two", "t2", "r2")
    st2.conn.execute("DROP TRIGGER audit_log_no_update")
    st2.conn.execute("UPDATE audit_log SET action='evil' WHERE id=1")
    st2.conn.commit()
    assert st2.verify_audit_chain()["ok"] is False
    st2.close()


# ---------------------------------------------------------------------------
# incident lifecycle + blue agents + compliance
# ---------------------------------------------------------------------------
def _seed_alert(st, eng, *, technique="T1110", asset="10.0.0.5", src="203.0.113.9"):
    now = time.time()
    evs = []
    if technique == "T1110":
        for i in range(6):
            evs.append(_ev(source_id="auth", ts=now - 20 + i, host=asset, asset=asset,
                           category="authentication", action="ssh_failed", outcome="failure",
                           severity="medium", user="root", src_ip=src, technique="T1110",
                           message="Failed password"))
    elif technique == "T1486":
        evs.append(_ev(source_id="osq", ts=now - 5, host=asset, asset=asset, category="file",
                       action="file_event", outcome="success", severity="critical",
                       process="/tmp/enc", technique="T1486",
                       message="/data/x.encrypted", raw_preview="sim"))
    elif technique == "T1041":
        evs.append(_ev(source_id="suricata", ts=now - 5, host=asset, asset=asset,
                       category="network", action="connection", outcome="success",
                       severity="info", dst_ip="203.0.113.77", dst_port=443,
                       technique="T1041", message="exfil", metadata={"bytes_toserver": 20_000_000}))
    res = eng.ingest(evs)
    return res


def test_incident_lifecycle_requires_evidence_and_records_timeline(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    res = _seed_alert(st, eng, technique="T1110")
    assert res["alerts"] and res["incidents"]
    inc = res["incidents"][0]
    iid = inc["id"]
    assert inc["status"] == "triaging" and inc["evidence_ids"]
    # transitions without evidence fail closed
    with pytest.raises(PermissionError):
        st.transition_incident(iid, "investigating", evidence_id="")
    with pytest.raises(PermissionError):
        st.transition_incident(iid, "investigating", evidence_id="EV-does-not-exist")
    tri = mgr.triage(iid)
    assert tri["techniques"] and tri["severity"] in ("high", "critical")
    inv = mgr.investigate(iid)
    assert inv["root_cause"] and inv["affected_assets"] == ["10.0.0.5"]
    assert any(t["technique"] for t in inv["timeline"])
    st_inc = st.get_incident(iid)
    assert st_inc["status"] == "investigating"
    snap = mgr.snapshot(iid)
    assert snap["evidence_id"] and snap["events_preserved"] >= 6
    # containment with autonomous policy executes SAFE actions (block_ip, snapshot, notify...)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    cont = mgr.contain(iid)
    assert cont["executed"] >= 1
    assert st.get_incident(iid)["status"] == "contained"
    assert ctx.egress.is_defensively_denied("203.0.113.9") is not None
    # eradication / recovery / closure with evidence
    er = mgr.eradicate(iid, note="credentials rotated")
    assert er["status"] == "eradicated"
    rc = mgr.recover(iid, note="service restored")
    assert rc["status"] == "recovered"
    cl = mgr.close(iid, note="review complete")
    assert cl["status"] == "closed" and cl["closed_at"] > 0
    with pytest.raises(ValueError):
        st.transition_incident(iid, "eradicated", evidence_id=cl["evidence_ids"][0])
    tl = mgr.timeline(iid)
    assert len(tl) >= 6
    assert all("tier" in t and "reversal" in t for t in tl)
    comp = mgr.compliance(iid)
    assert comp["frameworks"]["NIST_CSF_2.0"] and comp["disclaimer"]
    assert st.verify_audit_chain()["ok"]


def test_incident_false_positive_and_compliance_breach_flag(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    inc = mgr.open_manual(target="10.0.0.5", title="Check", severity="low")
    fp = mgr.mark_false_positive(inc["id"], note="benign automation")
    assert fp["status"] == "false_positive"
    with pytest.raises(ValueError):
        st.transition_incident(inc["id"], "investigating",
                               evidence_id=fp["evidence_ids"][0])
    comp = map_incident({"id": "INC-X", "events": [{"technique": "T1041"}]})
    assert comp["data_breach_notification_required"] is True
    assert any("Art. 33" in c for c in comp["frameworks"]["GDPR"])
    assert comp["disclaimer"]


def test_incident_caution_containment_queues_then_approves(tmp_path):
    calls = []
    st, ctx, scope, eng, ex, mgr = _make(tmp_path, runner=lambda argv: (
        calls.append(list(argv)) or {"ok": True, "exit_code": 0}))
    res = _seed_alert(st, eng, technique="T1486")
    assert res["alerts"] and res["incidents"]
    iid = res["incidents"][0]["id"]
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    mgr.triage(iid)
    mgr.investigate(iid)
    cont = mgr.contain(iid)
    assert cont["awaiting_approval"] >= 1
    assert calls == [], "host isolation must not run before approval"
    # find the pending approval and approve it through the incident manager
    pending = [ra for ra in st.list_response_actions(incident_id=iid)
               if ra["outcome"] == "awaiting_approval" and ra["action"] == "isolate_host"]
    assert pending
    ap = pending[0]["approval_id"]
    out = mgr.approve_response(ap, decision="approved")
    assert out["ok"] is True and calls
    assert st.get_incident(iid)["status"] == "contained"


def test_response_plan_for_techniques(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    res = _seed_alert(st, eng, technique="T1110")
    alert = res["alerts"][0]
    plan = ex.propose_plan(alert=alert)
    actions = {p["action"] for p in plan}
    assert {"snapshot_evidence", "notify_user", "block_ip", "rate_limit_source"} <= actions
    block = next(p for p in plan if p["action"] == "block_ip")
    assert block["params"]["indicator"] == "203.0.113.9"
    assert block["risk"]["level"] == SAFE
    # T1486 plan includes CAUTION isolate_host
    res2 = _seed_alert(st, eng, technique="T1486")
    plan2 = ex.propose_plan(alert=res2["alerts"][0])
    iso = next((p for p in plan2 if p["action"] == "isolate_host"), None)
    assert iso is not None and iso["risk"]["level"] == CAUTION


def test_system_enforcer_isolation_plan_is_reversible():
    nft_plan = SystemEnforcer.isolation_plan("10.0.0.5", {"firewall_backend": "nft",
                                                           "management_ip": "10.0.0.2"})
    assert nft_plan["backend"] == "nft"
    assert any("accept" in c for c in nft_plan["commands"])
    assert any("drop" in c for c in nft_plan["commands"])
    assert any("10.0.0.2" in c for c in nft_plan["commands"])
    assert nft_plan["rollback_commands"] and "delete" in nft_plan["rollback_cmd"]
    ipt = SystemEnforcer.isolation_plan("10.0.0.5", {"firewall_backend": "iptables"})
    assert ipt["backend"] == "iptables"
    assert any("-j" in c and "DROP" in c for c in ipt["commands"])
    assert any("-X" in c for c in ipt["rollback_commands"])


def test_remediation_never_auto_applies(tmp_path):
    st, ctx, scope, eng, ex, mgr = _make(tmp_path)
    aid = st.create_assessment("red", {"targets": ["10.0.0.5"]})
    fid = st.add_finding(aid, {
        "asset": "http://10.0.0.5/search", "title": "SQL injection in q", "severity": "high",
        "confidence": 0.9, "validation_status": "validated",
        "detail": {"param": "q", "url": "http://10.0.0.5/search?q=1",
                   "payload": "' union select 1--"}})
    f = st.get_finding(fid)
    patch = suggest_patch(st, f, engine=eng)
    assert patch["auto_applied"] is False and patch["production_touched"] is False
    assert patch["requires_human_review"] is True
    assert "parameterized" in patch["diff"].lower() or "?" in patch["diff"]
    assert patch["detection_rule"] and patch["retest_plan"] and patch["rollback"]
    assert patch["patch_id"] and st.get_evidence(patch["evidence_id"])
