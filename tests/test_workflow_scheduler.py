"""Blue-team workflow scheduler tests: cron/interval, CRUD, tasks, retries."""
import time
from pathlib import Path

import pytest

from agentic_kali import workflow_scheduler as ws
from agentic_kali import decoys
from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, event_dedupe_id
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, scope_manager):
        self.store = store
        self.scope_manager = scope_manager


def _env(tmp_path):
    st = Store(tmp_path / "wf.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    return st, ctx, scope, eng


# ---------------------------------------------------------------------------
# cron parsing
# ---------------------------------------------------------------------------
def test_cron_parse_and_next_time():
    c = ws.parse_cron("*/5 * * * *")
    assert c["minute"] == {0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55}
    base = 1700000000.0  # 2023-11-14 22:13:20 UTC
    nxt = ws.next_cron_after("*/5 * * * *", base)
    assert nxt % 300 == 0 and nxt > base
    # specific minute/hour, daily
    nxt2 = ws.next_cron_after("30 2 * * *", base)
    from datetime import datetime, timezone
    dt2 = datetime.fromtimestamp(nxt2, tz=timezone.utc)
    assert (dt2.hour, dt2.minute) == (2, 30)
    # lists, ranges, steps, names
    c3 = ws.parse_cron("0,15 1-3 * jan,dec mon-fri")
    assert c3["minute"] == {0, 15} and c3["hour"] == {1, 2, 3}
    assert c3["month"] == {1, 12} and c3["dow"] == {1, 2, 3, 4, 5}
    assert ws.parse_cron("0 0 * * 7")["dow"] == {0}
    nxt3 = ws.next_cron_after("0 0 1 1 *", base)
    assert datetime.fromtimestamp(nxt3, tz=timezone.utc).month == 1
    # invalid expressions
    for bad in ("* * *", "60 * * * *", "* 24 * * *", "*/0 * * * *",
                "* * * * 8", "x * * * *", ""):
        with pytest.raises(ValueError):
            ws.parse_cron(bad)


def test_interval_schedule_validation():
    assert ws.validate_schedule("interval", "60", now=1000) == 1060.0
    for bad in ("0", "-5", "abc", ""):
        with pytest.raises(ValueError):
            ws.validate_schedule("interval", bad, now=1000)
    with pytest.raises(ValueError):
        ws.validate_schedule("weekly", "60", now=1000)
    with pytest.raises(ValueError):
        ws.validate_schedule("cron", "not a cron", now=1000)


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------
def test_workflow_crud_and_schedule_update(tmp_path):
    st = Store(tmp_path / "crud.db")
    wf = ws.create_workflow(st, "sweep every minute", "detect_sweep",
                            schedule_expr="60", params={"window_s": 120},
                            now=1000.0, actor="alice")
    assert wf["id"].startswith("WF-")
    assert wf["task"] == "detect_sweep" and wf["enabled"] is True
    assert wf["schedule_kind"] == "interval" and wf["schedule_expr"] == "60"
    assert wf["params"] == {"window_s": 120}
    assert wf["next_run"] == 1060.0 and wf["last_run"] == 0.0
    assert [w["id"] for w in ws.list_workflows(st)] == [wf["id"]]
    assert ws.list_workflows(st, enabled=False) == []

    upd = ws.update_workflow(st, wf["id"], schedule_expr="30", now=1100.0, actor="bob")
    assert upd["schedule_expr"] == "30" and upd["next_run"] == 1130.0
    # unchanged schedule does not rewrite next_run
    upd2 = ws.update_workflow(st, wf["id"], params={"window_s": 60}, now=1150.0)
    assert upd2["params"] == {"window_s": 60} and upd2["next_run"] == 1130.0
    # disabling clears next_run; re-enabling recomputes from now
    off = ws.update_workflow(st, wf["id"], enabled=False, now=1200.0)
    assert off["enabled"] is False and off["next_run"] == 0.0
    on = ws.update_workflow(st, wf["id"], enabled=True, now=1300.0)
    assert on["enabled"] is True and on["next_run"] == 1330.0
    # cron workflow
    cron_wf = ws.create_workflow(st, "daily", "decoy_check", schedule_kind="cron",
                                 schedule_expr="0 3 * * *", now=1700000000.0)
    assert cron_wf["schedule_kind"] == "cron"
    assert cron_wf["next_run"] > 1700000000.0

    with pytest.raises(ValueError):
        ws.create_workflow(st, "bad task", "nope")
    with pytest.raises(ValueError):
        ws.create_workflow(st, "bad sched", "decoy_check", schedule_kind="cron",
                           schedule_expr="bad")
    with pytest.raises(KeyError):
        ws.update_workflow(st, "WF-missing", name="x")
    with pytest.raises(KeyError):
        ws.run_workflow(st, "WF-missing")
    assert ws.delete_workflow(st, wf["id"]) is True
    assert ws.delete_workflow(st, wf["id"]) is False
    assert ws.get_workflow(st, wf["id"]) is None
    assert ws.get_workflow(st, cron_wf["id"]) is not None
    actions = [a["action"] for a in st.list_audit_log(limit=50)]
    assert "workflow_created" in actions and "workflow_updated" in actions
    assert "workflow_deleted" in actions
    assert st.verify_audit_chain()["ok"]


# ---------------------------------------------------------------------------
# run_due, retries, failure isolation
# ---------------------------------------------------------------------------
def test_run_due_retries_and_failure_isolation(tmp_path, monkeypatch):
    st = Store(tmp_path / "due.db")
    calls = {"flaky": 0}

    def flaky_task(store, params, engine, now):
        calls["flaky"] += 1
        if calls["flaky"] < 2:
            raise RuntimeError("transient failure")
        return {"ok": True, "attempt_seen": calls["flaky"]}

    def always_fail(store, params, engine, now):
        raise ValueError("permanent failure")

    monkeypatch.setitem(ws.TASKS, "test_flaky", flaky_task)
    monkeypatch.setitem(ws.TASKS, "test_fail", always_fail)
    assert "test_flaky" in ws.TASKS
    wf_flaky = ws.create_workflow(st, "flaky", "test_flaky", schedule_expr="60", now=1000.0)
    wf_future = ws.create_workflow(st, "future", "test_flaky", schedule_expr="600",
                                   now=1000.0)
    wf_disabled = ws.create_workflow(st, "disabled", "test_flaky", schedule_expr="10",
                                     enabled=False, now=1000.0)
    res = ws.run_due(st, now=1060.0, max_attempts=2)
    assert res["due"] == 1 and res["succeeded"] == 1 and res["failed_count"] == 0
    entry = res["ran"][0]
    assert entry["workflow_id"] == wf_flaky["id"] and entry["attempts"] == 2
    assert entry["result"] == {"ok": True, "attempt_seen": 2}
    runs = ws.workflow_runs(st, wf_flaky["id"])
    assert len(runs) == 1 and runs[0]["status"] == "success" and runs[0]["attempts"] == 2
    wf_after = ws.get_workflow(st, wf_flaky["id"])
    assert wf_after["last_run"] == 1060.0 and wf_after["next_run"] == 1120.0
    # future and disabled were not executed
    assert ws.workflow_runs(st, wf_future["id"]) == []
    assert ws.workflow_runs(st, wf_disabled["id"]) == []
    # nothing due at same time now
    assert ws.run_due(st, now=1060.0)["due"] == 0

    # failure isolation: a failing workflow does not stop another due one
    wf_fail = ws.create_workflow(st, "fail", "test_fail", schedule_expr="60", now=1060.0)
    wf_ok = ws.create_workflow(st, "ok", "test_flaky", schedule_expr="60", now=1060.0)
    res2 = ws.run_due(st, now=1120.0, max_attempts=2)
    assert res2["due"] == 3  # flaky (1060) + fail (1060) + ok (1060)
    assert res2["succeeded"] == 2 and res2["failed_count"] == 1
    failed = res2["failed"][0]
    assert failed["workflow_id"] == wf_fail["id"] and failed["attempts"] == 2
    assert "ValueError" in failed["error"] and "permanent failure" in failed["error"]
    runs_fail = ws.workflow_runs(st, wf_fail["id"])
    assert runs_fail[0]["status"] == "failed" and runs_fail[0]["attempts"] == 2
    assert ws.get_workflow(st, wf_ok["id"])["last_run"] == 1120.0
    # retry attempts audited
    actions = [a["action"] for a in st.list_audit_log(limit=200)]
    assert "workflow_attempt_failed" in actions
    assert "workflow_run_failed" in actions and "workflow_run_success" in actions
    assert "workflow_due_run" in actions
    stats = ws.workflow_stats(st, now=1120.0)
    assert stats["total"] == 5
    assert stats["enabled"] == 4
    assert stats["failed_runs"] == 1
    assert set(stats["by_task"]) == set(ws.TASK_NAMES)
    assert stats["runs"] == 4 and stats["runs_by_status"]["failed"] == 1
    assert st.verify_audit_chain()["ok"]


# ---------------------------------------------------------------------------
# built-in tasks
# ---------------------------------------------------------------------------
def test_task_detect_sweep_and_coverage_refresh(tmp_path):
    st, ctx, scope, eng = _env(tmp_path)
    rule = """title: WF Sweep Rule
id: wf-sweep-rule-1
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: wf_marker
  condition: selection
"""
    eng.add_rule(rule, source="operator")
    ev = canonical_event(ts=1000.0, source_id="wf", host="10.0.0.5", asset="10.0.0.5",
                         category="process", action="wf_marker", outcome="success",
                         severity="high", message="wf marker")
    ev["id"] = event_dedupe_id("wf", 1000.0, "wf-marker", "10.0.0.5", "", "wf_marker")
    eng.ingest([ev])
    wf = ws.create_workflow(st, "sweep", "detect_sweep", schedule_expr="60",
                            params={"window_s": 900}, now=990.0)
    run = ws.run_workflow(st, wf["id"], engine=eng, now=1050.0)
    assert run["status"] == "success" and run["attempts"] == 1
    assert run["result"]["events"] >= 1 and run["result"]["alerts"] >= 1
    # engine missing -> task failure captured, not raised
    run_no_engine = ws.run_workflow(st, wf["id"], engine=None, now=1060.0, max_attempts=1)
    assert run_no_engine["status"] == "failed" and run_no_engine["attempts"] == 1
    assert "requires a detection engine" in run_no_engine["error"]

    cov_wf = ws.create_workflow(st, "coverage", "coverage_refresh", schedule_expr="300",
                                now=1000.0)
    cov_run = ws.run_workflow(st, cov_wf["id"], engine=eng, now=1100.0)
    assert cov_run["status"] == "success"
    assert "summary" in cov_run["result"] and "techniques" in cov_run["result"]
    assert cov_run["result"]["summary"]["catalog_techniques"] >= 1


def test_task_decoy_check(tmp_path):
    st, ctx, scope, eng = _env(tmp_path)
    dep = decoys.deploy(st, seed="wf-decoy")
    hf = dep["files"][0]
    ev = canonical_event(ts=2000.0, source_id="src", host="10.0.0.5", asset="10.0.0.5",
                         category="file", action="file_open", outcome="success",
                         severity="low", user="dev", message=f"opened {hf['path']}")
    ev["id"] = "EV-wf-decoy-touch"
    eng.ingest([ev])
    wf = ws.create_workflow(st, "decoy watch", "decoy_check", schedule_expr="60",
                            now=2000.0)
    run = ws.run_workflow(st, wf["id"], engine=eng, now=2010.0)
    assert run["status"] == "success"
    assert run["result"]["touches"] == 1 and run["result"]["alerts"] >= 1
    assert run["result"]["alert_ids"]
    run2 = ws.run_workflow(st, wf["id"], engine=eng, now=2070.0)
    assert run2["result"]["touches"] == 0


def test_task_sla_escalate(tmp_path):
    st = Store(tmp_path / "sla_wf.db")
    now = time.time()
    inc_id = st.create_incident({"title": "overdue case", "severity": "high",
                                 "asset": "10.0.0.5", "sla_due": now - 60})
    wf = ws.create_workflow(st, "sla", "sla_escalate", schedule_expr="60", now=now)
    run = ws.run_workflow(st, wf["id"], now=now)
    assert run["status"] == "success"
    assert run["result"]["overdue"] >= 1
    assert run["result"]["escalated_count"] == 1
    assert inc_id in run["result"]["escalated"]
    inc = st.get_incident(inc_id)
    assert "sla_breached" in inc["tags"]
    assert inc["priority"] == 1  # high priority 2 -> 1
    assert any(c["kind"] == "escalation" for c in inc["comments"])
    # idempotent on second run
    run2 = ws.run_workflow(st, wf["id"], now=now + 60)
    assert run2["result"]["escalated_count"] == 0
    assert any(a["action"] == "case_sla_escalated"
               for a in st.list_audit_log(limit=50))


def test_task_purge_threat_intel(tmp_path):
    st = Store(tmp_path / "ti_wf.db")
    now = time.time()
    st.upsert_threat_indicator("203.0.113.1", "ip", "feed", expires_at=now + 3600)
    st.upsert_threat_indicator("203.0.113.2", "ip", "feed", expires_at=now - 10)
    st.upsert_threat_indicator("203.0.113.3", "ip", "feed", revoked=True)
    st.upsert_threat_indicator("203.0.113.4", "ip", "feed")
    wf = ws.create_workflow(st, "purge", "purge_threat_intel", schedule_expr="60",
                            now=now)
    run = ws.run_workflow(st, wf["id"], now=now)
    assert run["status"] == "success"
    assert run["result"]["purged"] == 2
    remaining = {r["value"] for r in st.list_threat_indicators(active_only=False)}
    assert remaining == {"203.0.113.1", "203.0.113.4"}
    # keep revoked but purge expired only
    st.upsert_threat_indicator("203.0.113.5", "ip", "feed", revoked=True)
    wf2 = ws.create_workflow(st, "purge expired only", "purge_threat_intel",
                             schedule_expr="60", params={"revoked": False},
                             now=now)
    st.upsert_threat_indicator("203.0.113.6", "ip", "feed", expires_at=now - 5)
    run2 = ws.run_workflow(st, wf2["id"], now=now)
    assert run2["result"]["purged"] == 1
    left = {r["value"] for r in st.list_threat_indicators(active_only=False)}
    assert "203.0.113.5" in left and "203.0.113.6" not in left
