"""CMDB asset inventory tests: CRUD, alert priority boost, risk/response context."""
from pathlib import Path

import pytest

from agentic_kali.cmdb import criticality_priority_boost
from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, event_dedupe_id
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


def _env(tmp_path):
    st = Store(tmp_path / "cmdb.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    ex = ResponseExecutor(st, ctx, scope=scope,
                          notifier=lambda kind, msg: ctx.notifications.append((kind, msg)) or True)
    return st, ctx, scope, eng, ex


_RULE = """title: CMDB Test Signal
id: cmdb-test-rule-1
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: cmdb_marker
  condition: selection
"""


def test_cmdb_crud_validation_and_summary(tmp_path):
    st = Store(tmp_path / "crud.db")
    a = st.upsert_cmdb_asset("10.0.0.9", name="db-1", owner="alice", owner_team="data",
                             criticality=5, asset_class="database", environment="prod",
                             tags=["pii", "pci"], description="primary db")
    assert a["asset"] == "10.0.0.9" and a["criticality"] == 5
    assert a["asset_class"] == "database" and a["tags"] == ["pii", "pci"]
    assert a["owner"] == "alice" and a["owner_team"] == "data"
    # partial update preserves other fields
    b = st.upsert_cmdb_asset("10.0.0.9", criticality=4)
    assert b["criticality"] == 4 and b["owner"] == "alice" and b["asset_class"] == "database"
    with pytest.raises(ValueError):
        st.upsert_cmdb_asset("10.0.0.10", criticality=9)
    with pytest.raises(ValueError):
        st.upsert_cmdb_asset("", owner="x")
    st.upsert_cmdb_asset("10.0.0.10", criticality=2, asset_class="workstation",
                         environment="office", tags=["kiosk"])
    assert len(st.list_cmdb_assets()) == 2
    assert [x["asset"] for x in st.list_cmdb_assets(criticality=4)] == ["10.0.0.9"]
    assert [x["asset"] for x in st.list_cmdb_assets(asset_class="workstation")] == ["10.0.0.10"]
    assert [x["asset"] for x in st.list_cmdb_assets(tag="pci")] == ["10.0.0.9"]
    assert [x["asset"] for x in st.list_cmdb_assets(environment="office")] == ["10.0.0.10"]
    summ = st.cmdb_summary()
    assert summ["total"] == 2 and summ["critical_assets"] == 1
    assert summ["by_class"] == {"database": 1, "workstation": 1}
    assert criticality_priority_boost(5) == 2 and criticality_priority_boost(4) == 1
    assert criticality_priority_boost(3) == 0
    assert st.delete_cmdb_asset("10.0.0.10") is True
    assert st.delete_cmdb_asset("10.0.0.10") is False
    assert st.cmdb_summary()["total"] == 1
    assert any(a["action"] == "asset_upserted" for a in st.list_audit_log(limit=20))


def test_cmdb_criticality_raises_alert_priority_and_context(tmp_path):
    st, ctx, scope, eng, ex = _env(tmp_path)
    eng.add_rule(_RULE, source="operator")
    ev = canonical_event(ts=1000.0, source_id="t", host="10.0.0.9", asset="10.0.0.9",
                         category="process", action="cmdb_marker", outcome="success",
                         severity="medium", message="cmdb marker event")
    ev["id"] = event_dedupe_id("t", ev["ts"], "cmdb", "10.0.0.9", "", "cmdb_marker")
    res = eng.ingest([ev])
    assert res["alerts"]
    alert = res["alerts"][0]
    assert alert["priority"] == 2  # high severity base priority
    assert "asset_context" not in (alert.get("detail") or {})

    st.upsert_cmdb_asset("10.0.0.9", criticality=5, asset_class="database",
                         owner="alice", owner_team="data", tags=["pii"])
    ev2 = canonical_event(ts=1001.0, source_id="t", host="10.0.0.9", asset="10.0.0.9",
                          category="process", action="cmdb_marker", outcome="success",
                          severity="medium", message="second marker")
    ev2["id"] = event_dedupe_id("t", ev2["ts"], "cmdb2", "10.0.0.9", "", "cmdb_marker")
    res2 = eng.ingest([ev2])
    assert res2["alerts"]
    alert2 = res2["alerts"][0]
    assert alert2["priority"] == 1  # boosted by CMDB criticality=5
    actx = (alert2.get("detail") or {}).get("asset_context") or {}
    assert actx["criticality"] == 5 and actx["asset_class"] == "database"
    assert actx["owner"] == "alice" and actx["tags"] == ["pii"]


def test_cmdb_context_feeds_risk_and_asset_class_policy(tmp_path):
    st, ctx, scope, eng, ex = _env(tmp_path)
    # risk classification accepts explicit CMDB context and never lowers tier
    d = classify_response_action(
        "block_ip", target="10.0.0.9", params={"indicator": "203.0.113.9"},
        context={"asset_class": "database", "asset_criticality": 5,
                 "asset_owner": "alice", "asset_tags": ["pii"]})
    assert d.level == "SAFE" and d.allowed is True
    assert d.asset_class == "database" and d.asset_criticality == 5
    assert d.asset_owner == "alice" and d.asset_tags == ["pii"]
    assert "criticality 5" in d.description and "alice" in d.description
    dest = classify_response_action("wipe_host", target="10.0.0.9",
                                    context={"asset_criticality": 5, "asset_owner": "alice"})
    assert dest.level == "DESTRUCTIVE" and dest.allowed is False

    # CMDB asset_class selects the policy (only "database" is live-autonomous)
    st.upsert_cmdb_asset("10.0.0.9", criticality=4, asset_class="database",
                         owner="alice", tags=["pii"])
    ex.policy.set_policy("observe_only")
    ex.policy.set_policy("autonomous_low_risk", asset_class="database",
                         confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, asset_class="database", reason="cmdb test")
    res = ex.execute("block_ip", target="10.0.0.9",
                     params={"indicator": "203.0.113.9", "ttl_s": 60}, confidence=0.95)
    assert res["ok"] is True and res["outcome"] == "verified"
    assert res["risk"]["asset_class"] == "database"
    assert res["risk"]["asset_criticality"] == 4
    ra = st.get_response_action(res["action_id"])
    assert ra["asset_class"] == "database" and ra["shadow"] == 0
    assert ctx.egress.is_defensively_denied("203.0.113.9") is not None
    # default asset class stays observe-only -> proposed (no action)
    res2 = ex.execute("block_ip", target="10.0.0.8",
                      params={"indicator": "203.0.113.10"}, confidence=0.95)
    assert res2["outcome"] == "proposed"
    # DESTRUCTIVE remains refused even for a critical CMDB asset
    res3 = ex.execute("wipe_host", target="10.0.0.9", confidence=1.0)
    assert res3["outcome"] == "refused" and res3["risk"]["level"] == "DESTRUCTIVE"
