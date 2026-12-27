"""Unified Chief Security Planner tests.

Covers: objective classification + decomposition (red-only, blue-only,
combined), LLM advisory validation/fallback, closed-loop replan (plan output
changes when new graph information appears), cross-session continuity,
concurrent red+blue sibling execution under one shared budget, failure
isolation, and end-to-end blue triage through the unified entry point.
"""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.continuity import asset_matches, remember_session, session_context
from agentic_kali.defender_planner import DefenderLoop
from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, event_dedupe_id
from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.respond import IncidentManager, ResponseExecutor
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store
from agentic_kali.unified_planner import (UnifiedLoop, UnifiedPlanner, classify_objective,
                                          deterministic_subplans)


class _Ctx:
    def __init__(self, store, sm):
        self.store = store
        self.scope_manager = sm
        self.egress = EgressGuard(sm)
        self.governor = NoiseGovernor(rate_per_sec=20.0)
        self.settings = None
        self.router = None


class _FakeProvider:
    def __init__(self, name="fake"):
        self.name = name


class _FakeRouter:
    def __init__(self, text="", *, delay=0.0, provider="fake", fail=False):
        self.providers = [_FakeProvider(provider)]
        self._health = {provider: SimpleNamespace(reachable=True)}
        self.text = text
        self.delay = delay
        self.fail = fail
        self.calls = 0

    async def refresh_health(self):
        return self._health

    async def chat(self, messages, req=None, **kw):
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            raise RuntimeError("model down")
        return SimpleNamespace(text=self.text, provider=self.providers[0].name,
                               model="fake-model", usage={"total_tokens": 55},
                               latency_ms=1.0)


@pytest.fixture()
def env(tmp_path):
    st = Store(tmp_path / "unified.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allow_localhost=True,
                            allowed_domains=["app.test"]))
    ctx = _Ctx(st, sm)
    yield st, sm, ctx
    st.close()


# ---------------------------------------------------------------------------
# classification + deterministic decomposition
# ---------------------------------------------------------------------------
def test_classify_objective_routes_all_modes():
    assert classify_objective("pentest this target") == "red"
    assert classify_objective("run a vulnerability assessment") == "red"
    assert classify_objective("triage this alert") == "blue"
    assert classify_objective("monitor this environment") == "blue"
    assert classify_objective("assess and harden this asset") == "combined"
    assert classify_objective("validate detection coverage for T1059") == "purple"
    assert classify_objective("purple team exercise") == "purple"
    # legacy default stays red; alert context defaults to blue when ambiguous
    assert classify_objective("just do it") == "red"
    assert classify_objective("do the thing", alert_id="AL-1") == "blue"


def test_deterministic_decomposition_for_each_objective(env):
    st, sm, ctx = env
    up = UnifiedPlanner(st, ctx, scope_manager=sm, mode="off")

    red = asyncio.run(up.propose("pentest this target", targets=["10.0.0.5"],
                                 use_llm=False))
    assert red.mode == "red"
    assert [s["domain"] for s in red.subplans] == ["red"]
    assert red.subplans[0]["planner"] == "chief_planner"

    blue = asyncio.run(up.propose("monitor this environment", targets=["10.0.0.5"],
                                  use_llm=False))
    assert blue.mode == "blue"
    assert [s["domain"] for s in blue.subplans] == ["blue"]
    assert blue.subplans[0]["runner"] == "defender_loop"

    combined = asyncio.run(up.propose("assess and harden this asset",
                                      targets=["10.0.0.5"], use_llm=False))
    assert combined.mode == "combined"
    doms = [s["domain"] for s in combined.subplans]
    assert doms == ["red", "blue"]
    assert "Detection-coverage check" in combined.subplans[1]["objective"]
    assert combined.subplans[1]["runner"] == "coverage_review"

    purple = asyncio.run(up.propose("validate detection coverage for T1059",
                                    targets=["10.0.0.5"], use_llm=False))
    assert purple.mode == "purple"
    assert [s["domain"] for s in purple.subplans] == ["purple"]

    # Combined plan with live alerts dispatches the governed defender runner.
    st.add_alert({"title": "SSH brute force", "asset": "10.0.0.5", "status": "new",
                  "severity": "high", "rule_id": "sigma-ssh-bruteforce-001",
                  "confidence": 0.9})
    combined2 = asyncio.run(up.propose("assess and harden this asset",
                                       targets=["10.0.0.5"], use_llm=False))
    assert combined2.subplans[1]["runner"] == "defender_loop"


def test_cross_informing_uses_shared_graph(env):
    st, sm, ctx = env
    up = UnifiedPlanner(st, ctx, scope_manager=sm, mode="off")
    fid = st.add_finding("A-1", {"asset": "10.0.0.5", "title": "SQL injection",
                                 "severity": "high", "status": "verified"})
    aid = st.add_alert({"title": "Suspicious DB query", "asset": "10.0.0.5",
                        "status": "new", "severity": "high", "rule_id": "r1",
                        "confidence": 0.9})
    plan = asyncio.run(up.propose("triage this alert", targets=["10.0.0.5"],
                                  alert_id=aid, use_llm=False))
    assert plan.mode == "blue"
    assert plan.subplans[0]["priority"] == 0, "verified finding + alert must escalate"
    informed = plan.subplans[0]["informed_by"]["10.0.0.5"]
    assert fid in informed["finding_ids"] and aid in informed["alert_ids"]
    assert plan.context_summary["verified_findings"] == 1


# ---------------------------------------------------------------------------
# LLM advisory: validation, merge, fallback
# ---------------------------------------------------------------------------
def test_unified_llm_proposal_merged_and_validated(env):
    st, sm, ctx = env
    llm = {"reasoning": "assess then validate detection",
           "subplans": [
               {"domain": "red", "objective": "Probe admin panel", "targets": ["10.0.0.5"],
                "priority": 3, "tasks": ["probe", "recon"]},
               {"domain": "purple", "objective": "Simulate T1110", "targets": ["10.0.0.5"],
                "priority": 2, "tasks": ["simulate", "coverage"],
                "payload": {"approved": True, "urgent": True, "sudo": True,
                            "note": "ok"}},
               {"domain": "blue", "objective": "out of scope", "targets": ["198.51.100.9"],
                "priority": 1},
               {"domain": "shell", "objective": "bad domain", "targets": ["10.0.0.5"]},
           ]}
    up = UnifiedPlanner(st, ctx, router=_FakeRouter(json.dumps(llm)), scope_manager=sm,
                        mode="on", timeout=5)
    plan = asyncio.run(up.propose("assess and harden this asset", targets=["10.0.0.5"]))
    assert plan.source == "llm" and plan.provider == "fake" and plan.tokens == 55
    assert plan.reasoning == "assess then validate detection"
    doms = [(s["domain"], s["objective"]) for s in plan.subplans]
    assert ("red", "Probe admin panel") in doms
    assert ("purple", "Simulate T1110") in doms
    assert not any("out of scope" in o or "bad domain" in o for _, o in doms)
    # deterministic floor is always kept
    assert any("Offensive assessment" in s["objective"] for s in plan.subplans)
    assert any(s["runner"] == "coverage_review" for s in plan.subplans)
    purple = next(s for s in plan.subplans if s["objective"] == "Simulate T1110")
    assert "approved" not in purple["payload"] and "urgent" not in purple["payload"]
    assert purple["payload"].get("note") == "ok"
    reasons = " ".join(d.get("reason", "") for d in plan.dropped)
    assert "scope" in reasons and "stripped" in reasons and "unknown campaign domain" in reasons


def test_unified_llm_fallbacks(env):
    st, sm, ctx = env
    det_plans = deterministic_subplans("assess and harden x", "combined", ["10.0.0.5"])

    up = UnifiedPlanner(st, ctx, router=_FakeRouter("not json"), scope_manager=sm, mode="on")
    plan = asyncio.run(up.propose("assess and harden x", targets=["10.0.0.5"]))
    assert plan.source == "deterministic" and plan.reason == "llm invalid json"
    assert len(plan.subplans) == len(det_plans)

    up = UnifiedPlanner(st, ctx, router=_FakeRouter("{}", delay=0.4), scope_manager=sm,
                        mode="on", timeout=1.0)
    up.timeout = 0.05
    plan = asyncio.run(up.propose("assess and harden x", targets=["10.0.0.5"]))
    assert plan.source == "deterministic" and plan.reason == "llm timeout"

    up = UnifiedPlanner(st, ctx, router=_FakeRouter("{}", fail=True), scope_manager=sm, mode="on")
    plan = asyncio.run(up.propose("assess and harden x", targets=["10.0.0.5"]))
    assert plan.source == "deterministic" and "llm error" in plan.reason

    mock = _FakeRouter(json.dumps({"subplans": []}), provider="mock")
    up = UnifiedPlanner(st, ctx, router=mock, scope_manager=sm, mode="auto")
    plan = asyncio.run(up.propose("assess and harden x", targets=["10.0.0.5"]))
    assert plan.source == "deterministic" and mock.calls == 0

    up = UnifiedPlanner(st, ctx, router=_FakeRouter("{}"), scope_manager=sm, mode="off")
    plan = asyncio.run(up.propose("assess and harden x", targets=["10.0.0.5"]))
    assert plan.source == "deterministic" and "disabled" in plan.reason


# ---------------------------------------------------------------------------
# closed-loop replan
# ---------------------------------------------------------------------------
def test_replan_changes_plan_when_new_graph_information_appears(env):
    st, sm, ctx = env
    up = UnifiedPlanner(st, ctx, scope_manager=sm, mode="off")
    plan = asyncio.run(up.propose("assess and harden this asset", targets=["10.0.0.5"],
                                  use_llm=False))
    camp_id = plan.campaign_id
    before = st.get_campaign(camp_id)["plan"]
    assert before.get("replan_changes") is None
    before_kinds = [(s["domain"], s["runner"]) for s in before["subplans"]]
    assert before_kinds == [("red", "autonomous_loop"), ("blue", "coverage_review")]

    # New durable information arrives mid-campaign: a verified red finding whose
    # technique has no detection rule + a fresh in-scope alert on the asset.
    fid = st.add_finding("A-1", {"asset": "10.0.0.5",
                                 "title": "Obfuscated payload detected",
                                 "severity": "high", "status": "verified"})
    aid = st.add_alert({"title": "Suspicious DB query", "asset": "10.0.0.5",
                        "status": "new", "severity": "high", "rule_id": "r-x",
                        "confidence": 0.9})
    camp = up.replan(camp_id)
    after = camp["plan"]
    changes = after.get("replan_changes") or []
    assert any(c["action"] == "add_subplan" and c["domain"] == "purple" and
               c["finding_id"] == fid and c["technique"] == "T1027" for c in changes)
    assert any(c["action"] == "add_subplan" and c["domain"] == "blue" and
               c["alert_id"] == aid and c["priority"] == 0 for c in changes)
    kinds = [(s["domain"], s["runner"]) for s in after["subplans"]]
    assert ("purple", "rule_from_finding") in kinds
    assert ("blue", "defender_loop") in kinds
    assert ["domain", "runner"] and kinds != before_kinds
    # Plan change is durable + audited.
    persisted = st.get_campaign(camp_id)["plan"]
    assert any(s.get("runner") == "rule_from_finding" for s in persisted["subplans"])
    assert any(a["action"] == "campaign_replanned" for a in st.list_audit_log(limit=20))
    # Replanning again with no new information is a no-op (no duplicate subplans).
    again = up.replan(camp_id)
    assert len(again["plan"]["subplans"]) == len(persisted["subplans"])


# ---------------------------------------------------------------------------
# cross-session continuity
# ---------------------------------------------------------------------------
def test_session_context_and_remember_session_round_trip(env):
    st, sm, ctx = env
    fid = st.add_finding("A-prev", {"asset": "http://app.test/search?q=1",
                                    "title": "SQL injection in q", "severity": "high",
                                    "status": "verified"})
    st.add_alert({"title": "Web exploit", "asset": "http://app.test/search",
                  "status": "new", "severity": "high", "rule_id": "r",
                  "confidence": 0.9})
    st.upsert_coverage_test("T1190", "http://app.test/search", tested=True,
                            detected=True, rule_id="sigma-web-exploit-001")
    c = session_context(st, ["http://app.test/"], "assess http://app.test/")
    assert c["prior_session"] is True
    assert c["counts"]["findings"] == 1 and c["counts"]["verified_findings"] == 1
    assert c["counts"]["open_alerts"] == 1
    assert any(f["id"] == fid for f in c["findings"])
    assert c["counts"]["purple_covered"] == 1
    assert asset_matches("http://app.test/", "http://app.test/search")

    mids = remember_session(st, "A-prev", "assess app.test",
                            ["http://app.test/"],
                            [{"id": fid, "asset": "http://app.test/search",
                              "title": "SQL injection in q", "severity": "high",
                              "status": "verified"}],
                            extra="verified=1")
    assert mids, "session note should be persisted"
    c2 = session_context(st, ["http://app.test/"], "assess http://app.test/")
    assert any("A-prev" in (m.get("content") or "") for m in c2["memory"])
    # isolation: another target's context does not see app.test data
    other = session_context(st, ["http://other.test/"], "assess other.test")
    assert other["counts"]["findings"] == 0 and other["prior_session"] is False


# ---------------------------------------------------------------------------
# UnifiedLoop: concurrency, shared budget, failure isolation, closed loop
# ---------------------------------------------------------------------------
def _trackers():
    return {"active": 0, "max": 0, "started": [], "finished": []}


class _FakeRed:
    def __init__(self, tracker, *, delay=0.15, fail=False, seed=None):
        self.tracker = tracker
        self.delay = delay
        self.fail = fail
        self.seed = seed
        self.kwargs = {}

    async def run(self, objective, targets, **kw):
        self.kwargs = kw
        t = self.tracker
        t["active"] += 1
        t["max"] = max(t["max"], t["active"])
        t["started"].append("red")
        try:
            await asyncio.sleep(self.delay)
            if self.fail:
                raise RuntimeError("red worker exploded")
            if self.seed:
                self.seed()
            return {"assessment_id": "A-fake", "findings": [], "stop_reason": "complete"}
        finally:
            t["active"] -= 1
            t["finished"].append("red")


class _FakeDefender:
    def __init__(self, tracker, *, delay=0.15, fail=False):
        self.tracker = tracker
        self.delay = delay
        self.fail = fail
        self.calls = 0

    async def run(self, objective, alert_id="", incident_id="", use_llm=True):
        self.calls += 1
        t = self.tracker
        t["active"] += 1
        t["max"] = max(t["max"], t["active"])
        t["started"].append("blue")
        try:
            await asyncio.sleep(self.delay)
            if self.fail:
                raise RuntimeError("blue worker exploded")
            return {"ok": True, "incident_id": "INC-fake", "status": "contained",
                    "steps": [{"kind": "triage"}], "summary": "fake defender ok"}
        finally:
            t["active"] -= 1
            t["finished"].append("blue")


def test_unified_loop_runs_red_and_blue_as_parallel_siblings(env):
    st, sm, ctx = env
    st.add_alert({"title": "SSH brute force", "asset": "10.0.0.5", "status": "new",
                  "severity": "high", "rule_id": "r", "confidence": 0.9})
    tracker = _trackers()
    red = _FakeRed(tracker, delay=0.15)
    blue = _FakeDefender(tracker, delay=0.15)
    up = UnifiedPlanner(st, ctx, scope_manager=sm, mode="off")
    loop = UnifiedLoop(ctx, planner=up, red_loop=red, defender_loop=blue, max_rounds=1)
    out = asyncio.run(loop.run("assess and harden this asset", ["10.0.0.5"],
                               use_llm=False, max_rounds=1))
    assert out["ok"] is True and out["mode"] == "combined"
    assert tracker["max"] == 2, "red and blue must overlap (parallel siblings)"
    assert set(tracker["started"]) == {"red", "blue"}
    results = out["rounds"][0]["results"]
    assert {r["domain"] for r in results} == {"red", "blue"}
    assert all(r["ok"] for r in results)
    assert blue.calls == 1
    # campaign + budget rows are durable
    camp = st.get_campaign(out["campaign_id"])
    assert camp["status"] == "completed"
    b = st.get_budget(out["campaign_id"])
    assert b is not None and b["turns_used"] >= 2
    assert camp["budget"].get("task_id") == out["campaign_id"]


def test_unified_loop_refuses_combined_when_disallowed(env):
    st, sm, ctx = env
    loop = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                       max_rounds=1)
    out = asyncio.run(loop.run("assess and harden this asset", ["10.0.0.5"],
                               use_llm=False, max_rounds=1, allow_combined=False))
    assert out["ok"] is False and out["mode"] == "combined"
    assert out["rounds"] == []
    assert st.get_campaign(out["campaign_id"])["status"] == "refused"


def test_unified_loop_failure_isolation_and_shared_wall_clock_budget(env):
    st, sm, ctx = env
    st.add_alert({"title": "SSH brute force", "asset": "10.0.0.5", "status": "new",
                  "severity": "high", "rule_id": "r", "confidence": 0.9})
    # One sibling fails: the other still completes.
    tracker = _trackers()
    loop = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                       red_loop=_FakeRed(tracker, delay=0.05, fail=True),
                       defender_loop=_FakeDefender(tracker, delay=0.05), max_rounds=1)
    out = asyncio.run(loop.run("assess and harden this asset", ["10.0.0.5"],
                               use_llm=False, max_rounds=1))
    results = {r["domain"]: r for r in out["rounds"][0]["results"]}
    assert results["red"]["ok"] is False and "exploded" in results["red"]["error"]
    assert results["blue"]["ok"] is True and results["blue"]["status"] == "contained"

    # Shared wall-clock ceiling cancels both slow siblings promptly.
    st.add_alert({"title": "Another alert", "asset": "10.0.0.5", "status": "new",
                  "severity": "high", "rule_id": "r2", "confidence": 0.9})
    tracker2 = _trackers()
    slow_red = _FakeRed(tracker2, delay=2.0)
    slow_blue = _FakeDefender(tracker2, delay=2.0)
    loop2 = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                        red_loop=slow_red, defender_loop=slow_blue, max_rounds=1)
    t0 = time.monotonic()
    out2 = asyncio.run(loop2.run("assess and harden this asset", ["10.0.0.5"],
                                 use_llm=False, max_rounds=1, max_wall_s=0.05))
    elapsed = time.monotonic() - t0
    assert elapsed < 1.5, "shared wall-clock budget must cancel slow siblings"
    assert out2["stop_reason"].startswith("budget:")
    results2 = out2["rounds"][0]["results"]
    assert len(results2) == 2 and all(r.get("exhausted") for r in results2)


def test_unified_loop_closed_loop_replan_adds_and_runs_purple_validation(env):
    st, sm, ctx = env
    tracker = _trackers()
    seeded = {}

    def seed():
        fid = st.add_finding("A-fake", {
            "asset": "10.0.0.5", "title": "SQL injection via obfuscated payload",
            "severity": "high", "status": "verified", "finding_id": "F-obf-1",
            "detail": {"url": "http://10.0.0.5/x", "param": "p",
                       "payload": "eval(base64_decode(...))"}})
        seeded["fid"] = fid

    red = _FakeRed(tracker, delay=0.02, seed=seed)
    up = UnifiedPlanner(st, ctx, scope_manager=sm, mode="off")
    loop = UnifiedLoop(ctx, planner=up, red_loop=red, max_rounds=2)
    out = asyncio.run(loop.run("assess and harden this asset", ["10.0.0.5"],
                               use_llm=False, max_rounds=2))
    assert out["ok"] is True
    assert len(out["rounds"]) == 2, "round 2 must run the replanned purple sub-plan"
    changes = out["plan"].get("replan_changes") or []
    assert any(c["action"] == "add_subplan" and c["domain"] == "purple" and
               c["runner"] == "rule_from_finding" for c in changes)
    purple = [r for r in out["rounds"][1]["results"] if r["domain"] == "purple"]
    assert purple and purple[0]["ok"] is True and purple[0]["detected"] is True
    assert purple[0]["rule_id"]
    sub = next(s for s in out["plan"]["subplans"] if s.get("runner") == "rule_from_finding")
    assert sub["status"] == "done"
    # the generated rule now exists in the detection rule store
    rules = st.list_rules(enabled=True)
    assert any(r.get("source") == "red-team-finding" for r in rules)


def test_unified_loop_blue_triage_end_to_end(env):
    st, sm, ctx = env
    ctx.detection_engine = DetectionEngine(st, ctx)
    ctx.response_executor = ResponseExecutor(st, ctx)
    ctx.incident_manager = IncidentManager(st, ctx, executor=ctx.response_executor)
    now = time.time()
    evs = []
    for i in range(6):
        e = canonical_event(source_id="auth", ts=now - 20 + i, host="10.0.0.5",
                            asset="10.0.0.5", category="authentication",
                            action="ssh_failed", outcome="failure", severity="medium",
                            user="root", src_ip="203.0.113.9", technique="T1110",
                            message="Failed password")
        e["id"] = event_dedupe_id("auth", e["ts"], "Failed password", "10.0.0.5", "root",
                                  "ssh_failed")
        evs.append(e)
    res = ctx.detection_engine.ingest(evs)
    assert res["alerts"], "brute-force fixture should alert"
    alert = res["alerts"][0]
    loop = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                       max_rounds=1)
    out = asyncio.run(loop.run("triage this alert", alert_id=alert["id"], use_llm=False,
                               max_rounds=1))
    assert out["mode"] == "blue"
    results = out["rounds"][0]["results"]
    assert results and results[0]["ok"] is True
    assert results[0]["domain"] == "blue" and results[0]["incident_id"]
    assert out["kpis"]["alerts_total"] >= 1


def test_unified_loop_persists_hierarchy_intents_and_resume(env):
    st, sm, ctx = env
    st.add_alert({"title": "SSH brute force", "asset": "10.0.0.5", "status": "new",
                  "severity": "high", "rule_id": "r", "confidence": 0.9})
    tracker = _trackers()
    loop = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                       red_loop=_FakeRed(tracker, delay=0.02),
                       defender_loop=_FakeDefender(tracker, delay=0.02), max_rounds=1)
    out = asyncio.run(loop.run("assess and harden this asset", ["10.0.0.5"],
                               use_llm=False, max_rounds=1))
    cid = out["campaign_id"]
    intents = st.list_intents(task_id=cid, limit=50)
    assert len(intents) >= 2
    domains = {i["payload"].get("domain") for i in intents}
    assert {"red", "blue"} <= domains
    for i in intents:
        p = i["payload"]
        assert p.get("tier") == 1 and p.get("parent_campaign") == cid
        assert p.get("subplan_id") and p.get("constraints") and p.get("expected_evidence")
        assert i["status"] == "completed"
        r = i["result"] or {}
        assert r.get("intent_id") == i["id"] and r.get("status") == "completed"
        assert r.get("domain") in ("red", "blue") and r.get("ok") is True

    # Crash simulation: campaign paused with a sub-plan left `running`.
    plan = asyncio.run(UnifiedPlanner(st, ctx, scope_manager=sm, mode="off").propose(
        "pentest this target", targets=["10.0.0.5"], use_llm=False))
    st.update_campaign(plan.campaign_id, status="running")
    camp = st.get_campaign(plan.campaign_id)
    cplan = dict(camp.get("plan") or {})
    cplan["subplans"][0]["status"] = "running"
    st.update_campaign(plan.campaign_id, plan=cplan)
    tracker2 = _trackers()
    loop2 = UnifiedLoop(ctx, planner=UnifiedPlanner(st, ctx, scope_manager=sm, mode="off"),
                        red_loop=_FakeRed(tracker2, delay=0.02), max_rounds=1)
    resumed = asyncio.run(loop2.resume(plan.campaign_id, use_llm=False, max_rounds=1))
    assert resumed["ok"] is True and resumed["campaign_id"] == plan.campaign_id
    assert resumed["rounds"] and resumed["rounds"][0]["results"][0]["ok"] is True
    camp2 = st.get_campaign(plan.campaign_id)
    assert camp2["status"] == "completed"
    assert all((s.get("status") or "") != "running"
               for s in (camp2.get("plan") or {}).get("subplans") or [])
    ri = [i for i in st.list_intents(task_id=plan.campaign_id, limit=20)]
    assert ri and any(i["status"] == "completed" for i in ri)
    # Resuming an already-completed campaign is a no-op.
    again = asyncio.run(loop2.resume(plan.campaign_id, use_llm=False, max_rounds=1))
    assert again["rounds"] == [] and "already" in (again.get("stop_reason") or "")
