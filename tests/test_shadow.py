"""Shadow-mode response governance tests.

Default posture: all state-changing response actions record a shadow preview
and never execute, even under an autonomous policy.  Live execution requires
an explicit bounded promote-to-live (TTL).  Also covers: TTL expiry, kill
switch precedence, hourly cap, rollback of shadow previews, promotion audit,
and set_policy preserving shadow/live state unless explicit.
"""
import time

import pytest

from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.respond import ResponseExecutor, classify_response_action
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


def _make(tmp_path):
    st = Store(tmp_path / "shadow.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    ex = ResponseExecutor(st, ctx, scope=None, notifier=lambda k, m: True)
    return st, ctx, ex


def test_default_policy_is_observe_only_and_shadow(tmp_path):
    st, ctx, ex = _make(tmp_path)
    pol = ex.policy.policy_for("default")
    assert pol["level"] == "observe_only"
    assert int(pol["shadow_mode"]) == 1
    status = ex.policy.shadow_status()
    assert status["shadow_mode"] is True and status["live"] is False
    assert status["hourly_cap"] == 10
    # observe-only posture proposes every response (existing behavior)
    snap = ex.execute("snapshot_evidence", target="10.0.0.5",
                      params={"include_host_state": False}, confidence=1.0)
    assert snap["outcome"] == "proposed"
    prop = ex.execute("block_ip", target="10.0.0.5",
                      params={"indicator": "203.0.113.9"}, confidence=0.99)
    assert prop["outcome"] == "proposed"
    # after promote, observability actions execute live (not state-changing)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    snap2 = ex.execute("snapshot_evidence", target="10.0.0.5",
                       params={"include_host_state": False}, confidence=1.0)
    assert snap2["ok"] is True and snap2["outcome"] == "verified"


def test_autonomous_action_is_shadowed_by_default_with_preview(tmp_path):
    st, ctx, ex = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    # policy update alone must NOT leave shadow mode
    assert ex.policy.shadow_status()["shadow_mode"] is True
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=0.95)
    assert res["ok"] is False and res["outcome"] == "shadow" and res["shadow"] is True
    assert res["policy"]["decision"] == "shadow"
    assert "shadow mode" in res["reason"]
    assert res["preview"]["would_execute"] is True
    assert res["preview"]["action"] == "block_ip"
    assert res["preview"]["target"] == "10.0.0.5"
    assert not ctx.egress.is_defensively_denied("203.0.113.9")
    ra = st.get_response_action(res["action_id"])
    assert ra["outcome"] == "shadow" and ra["shadow"] == 1
    assert ra["asset_class"] == "default"
    # append-only audit + timeline preview
    assert any(a["action"] == "response_shadowed" for a in st.list_audit_log(limit=50))
    inc_id = st.create_incident({"title": "shadow inc", "severity": "high",
                                 "asset": "10.0.0.5"})
    res2 = ex.execute("block_ip", incident_id=inc_id, target="10.0.0.5",
                      params={"indicator": "203.0.113.9"}, confidence=0.95)
    assert res2["outcome"] == "shadow"
    tl = st.list_timeline(inc_id)
    assert any("shadow mode preview" in t["action"] for t in tl)
    # rollback of a shadow preview is refused cleanly (nothing was executed)
    rb = ex.rollback(res["action_id"])
    assert rb["ok"] is False and "shadow" in rb["error"]
    assert st.verify_audit_chain()["ok"]


def test_promote_to_live_executes_and_enable_shadow_revokes(tmp_path):
    st, ctx, ex = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    with pytest.raises(ValueError):
        ex.policy.promote_to_live(ttl_seconds=0, reason="bad")
    with pytest.raises(ValueError):
        ex.policy.promote_to_live(ttl_seconds=-5)
    promo = ex.policy.promote_to_live(ttl_seconds=3600, reason="approved window",
                                      actor="alice")
    assert int(promo["shadow_mode"]) == 0 and promo["promoted_by"] == "alice"
    assert promo["promotion_expires_at"] > time.time()
    st_status = ex.policy.shadow_status()
    assert st_status["live"] is True and st_status["shadow_mode"] is False
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=0.95)
    assert res["ok"] is True and res["outcome"] == "verified"
    assert ctx.egress.is_defensively_denied("203.0.113.9") is not None
    ra = st.get_response_action(res["action_id"])
    assert ra["shadow"] == 0
    rb = ex.rollback(res["action_id"], actor="alice")
    assert rb["ok"] is True
    # set_policy without explicit shadow_mode preserves live state
    p2 = ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.6)
    assert int(p2["shadow_mode"]) == 0
    assert ex.policy.shadow_status()["live"] is True
    # operator revokes promotion -> shadow again immediately
    sh = ex.policy.enable_shadow_mode(reason="rollback window", actor="alice")
    assert int(sh["shadow_mode"]) == 1 and sh["promotion_expires_at"] == 0.0
    res2 = ex.execute("block_ip", target="10.0.0.5",
                      params={"indicator": "203.0.113.10"}, confidence=0.95)
    assert res2["outcome"] == "shadow"
    actions = [a["action"] for a in st.list_audit_log(limit=50)]
    assert "autonomy_policy_promoted" in actions
    assert "autonomy_policy_shadowed" in actions
    assert st.verify_audit_chain()["ok"]


def test_promotion_ttl_expiry_reverts_to_shadow(tmp_path):
    st, ctx, ex = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=0.05, reason="tiny window")
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9"}, confidence=0.95)
    assert res["outcome"] == "verified"
    time.sleep(0.08)
    stt = ex.policy.shadow_status()
    assert stt["expired"] is True and stt["shadow_mode"] is True and stt["live"] is False
    expired = ex.execute("block_ip", target="10.0.0.5",
                         params={"indicator": "203.0.113.10"}, confidence=0.95)
    assert expired["outcome"] == "shadow"
    assert "expired" in expired["reason"]
    assert not ctx.egress.is_defensively_denied("203.0.113.10")
    # direct decide(now=...) also honors expiry deterministically
    risk = classify_response_action("block_ip", target="10.0.0.5",
                                    params={"indicator": "203.0.113.11"})
    dec = ex.policy.decide(risk, confidence=0.95, now=time.time() + 10)
    assert dec.decision == "shadow" and dec.shadow_mode is True


def test_shadow_mode_does_not_bypass_kill_switch_or_scope(tmp_path):
    st, ctx, ex = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    ex.policy.engage_kill_switch(reason="test")
    res = ex.execute("block_ip", target="10.0.0.5",
                     params={"indicator": "203.0.113.9"}, confidence=1.0)
    assert res["outcome"] == "refused" and "kill switch" in res["reason"]
    ex.policy.release_kill_switch(reason="test")
    oos = ex.execute("block_ip", target="198.51.100.5",
                     params={"indicator": "203.0.113.9"}, confidence=1.0)
    assert oos["outcome"] == "refused" and oos["message"] == "out of scope, no action taken"
    assert not ctx.egress.is_defensively_denied("203.0.113.9")


def test_hourly_cap_queues_for_approval_and_operator_approval_can_proceed(tmp_path):
    st, ctx, ex = _make(tmp_path)
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5, hourly_cap=2)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="cap test")
    for i in range(2):
        r = ex.execute("block_ip", target="10.0.0.5",
                       params={"indicator": f"203.0.113.{20 + i}"}, confidence=0.95)
        assert r["outcome"] == "verified"
    third = ex.execute("block_ip", target="10.0.0.5",
                       params={"indicator": "203.0.113.30"}, confidence=0.95)
    assert third["outcome"] == "awaiting_approval"
    assert "hourly execution cap" in third["reason"]
    assert not ctx.egress.is_defensively_denied("203.0.113.30")
    assert third["approval_id"]
    ex.approve(third["approval_id"], "approved", actor="alice")
    fourth = ex.execute("block_ip", target="10.0.0.5",
                        params={"indicator": "203.0.113.30"}, confidence=0.95,
                        approval_id=third["approval_id"])
    assert fourth["ok"] is True and fourth["outcome"] == "verified"
    # cap is per asset class: another class has its own budget
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5,
                         asset_class="workstation", hourly_cap=1)
    ex.policy.promote_to_live(ttl_seconds=3600, asset_class="workstation", reason="ws")
    ws = ex.execute("block_ip", target="10.0.0.6",
                    params={"indicator": "203.0.113.40"}, confidence=0.95,
                    asset_class="workstation")
    assert ws["outcome"] == "verified"


def test_shadow_mode_invalid_level_and_missing_store():
    from agentic_kali.respond.policy import AutonomyPolicy
    p = AutonomyPolicy(None)
    assert p.policy_for()["shadow_mode"] == 1
    with pytest.raises(RuntimeError):
        p.promote_to_live(10)
    with pytest.raises(RuntimeError):
        p.enable_shadow_mode()
    st = Store(":memory:")
    ap = AutonomyPolicy(st)
    with pytest.raises(ValueError):
        ap.set_policy("bogus")
    with pytest.raises(ValueError):
        ap.set_policy("observe_only", hourly_cap=0)
