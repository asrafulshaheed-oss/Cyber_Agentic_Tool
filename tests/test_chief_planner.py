"""LLM Chief Planner tests: validation, scope/privilege safety, fallback, wiring."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.chief_planner import (ChiefPlanner, PlannerDecision, validate_intents)
from agentic_kali.planner_loop import AutonomousLoop, WakeSnapshot, planner_task_id
from agentic_kali.security import Scope, ScopeManager


def _snap(target="http://127.0.0.1:9/", findings=None, **kw):
    base = dict(
        assessment_id="A-test", task_id="P-A-test", objective="find vulns",
        targets=[target], graph={"nodes": [], "edges": []}, todolist=[],
        intents=[], traces=[], findings=findings or [], budget={"max_tokens": 1000},
        approvals=[], evidence_count=0, completed_hypotheses=0,
        coverage={}, assets=[])
    base.update(kw)
    return WakeSnapshot(**base)


class _FakeProvider:
    def __init__(self, name="fake"):
        self.name = name


class _FakeRouter:
    def __init__(self, text="", *, delay=0.0, provider="fake", fail=False, health=None):
        self.providers = [_FakeProvider(provider)]
        self._health = health if health is not None else {
            provider: SimpleNamespace(reachable=True)}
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
                               model="fake-model", usage={"total_tokens": 77}, latency_ms=1.0)


def _scope_mgr():
    return ScopeManager(Scope(allow_localhost=True, allowed_domains=["app.example"]))


def test_validate_intents_rejects_out_of_scope_unknown_and_bypass_keys():
    snap = _snap(findings=[{"id": "F-1", "title": "XSS", "status": "suspected"}])
    sm = _scope_mgr()
    proposed = [
        {"kind": "recon", "target": "http://127.0.0.1:9/", "objective": "ok", "priority": 1},
        {"kind": "recon", "target": "https://evil.example/", "objective": "expand scope"},
        {"kind": "made_up", "target": "http://127.0.0.1:9/"},
        {"kind": "probe", "target": "http://127.0.0.1:9/admin",
         "objective": "try admin", "priority": 99,
         "payload": {"argv": ["rm", "-rf", "/"], "approved": True, "sudo": True,
                     "bypass_scope": True, "requires_approval": True,
                     "step_id": "llm:probe:admin"}},
        {"kind": "verify", "target": "http://127.0.0.1:9/",
         "payload": {"finding_id": "F-does-not-exist"}},
        {"kind": "verify", "target": "http://127.0.0.1:9/",
         "payload": {"finding_id": "F-1", "step_id": "verify:F-1"}},
    ]
    valid, dropped = validate_intents(proposed, snap, sm, max_intents=10)
    kinds = [(v["kind"], v["target"]) for v in valid]
    assert ("recon", "http://127.0.0.1:9/") in kinds
    assert all(t != "https://evil.example/" for _, t in kinds)
    assert all(k != "made_up" for k, _ in kinds)
    assert not any(v["kind"] == "verify" and
                   (v["payload"].get("finding_id") == "F-does-not-exist") for v in valid)
    assert any(v["kind"] == "verify" and v["payload"].get("finding_id") == "F-1" for v in valid)
    probe = [v for v in valid if v["kind"] == "probe"][0]
    assert probe["priority"] == 9  # clamped
    assert probe["source"] == "llm"
    for bad in ("approved", "sudo", "bypass_scope"):
        assert bad not in probe["payload"]
    assert probe["payload"].get("requires_approval") is True
    reasons = " ".join(d["reason"] for d in dropped)
    assert "scope" in reasons and "unknown intent kind" in reasons
    # cap enforced
    many = [{"kind": "probe", "target": "http://127.0.0.1:9/",
             "payload": {"step_id": f"s{i}"}} for i in range(20)]
    v2, d2 = validate_intents(many, snap, sm, max_intents=3)
    assert len(v2) == 3 and any("max_intents" in x["reason"] for x in d2)


def test_chief_planner_merges_validated_llm_proposals_with_deterministic_floor():
    snap = _snap()
    sm = _scope_mgr()
    det = [{"kind": "recon", "target": "http://127.0.0.1:9/", "objective": "Recon",
            "priority": 1, "payload": {"step_id": "recon:http://127.0.0.1:9/"}}]
    llm = {"reasoning": "probe the login endpoint",
           "intents": [
               {"kind": "probe", "target": "http://127.0.0.1:9/login",
                "objective": "Check login form", "priority": 3,
                "payload": {"step_id": "llm:probe:login"}},
               {"kind": "recon", "target": "https://evil.example/",
                "objective": "out of scope", "priority": 1},
           ]}
    router = _FakeRouter(json.dumps(llm))
    cp = ChiefPlanner(router, scope_manager=sm, mode="on", timeout=5)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "llm" and dec.provider == "fake" and dec.tokens == 77
    kinds = [i["kind"] for i in dec.intents]
    assert "recon" in kinds and "probe" in kinds
    assert all(i.get("target") != "https://evil.example/" for i in dec.intents)
    assert any("scope" in d["reason"] for d in dec.dropped)
    assert dec.reasoning == "probe the login endpoint"


def test_chief_planner_falls_back_on_invalid_json_timeout_error_and_mock_only():
    snap = _snap()
    sm = _scope_mgr()
    det = [{"kind": "recon", "target": "http://127.0.0.1:9/", "objective": "Recon",
            "priority": 1, "payload": {"step_id": "recon:x"}}]

    cp = ChiefPlanner(_FakeRouter("not json at all"), scope_manager=sm, mode="on", timeout=5)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic" and dec.reason == "llm invalid json"
    assert dec.intents == det

    cp = ChiefPlanner(_FakeRouter(json.dumps({"intents": [{"kind": "recon",
                       "target": "http://127.0.0.1:9/"}]}), delay=2.0),
                      scope_manager=sm, mode="on", timeout=1.0)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic" and dec.reason == "llm timeout"

    cp = ChiefPlanner(_FakeRouter(fail=True), scope_manager=sm, mode="on", timeout=5)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic" and "llm error" in dec.reason

    mock_router = _FakeRouter(json.dumps({"intents": []}), provider="mock")
    cp = ChiefPlanner(mock_router, scope_manager=sm, mode="auto", timeout=5)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic" and "llm unavailable" in dec.reason
    assert mock_router.calls == 0

    cp = ChiefPlanner(_FakeRouter(json.dumps({"intents": []})), scope_manager=sm, mode="off")
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic" and "disabled" in dec.reason


def test_chief_planner_never_overrides_deterministic_conclusion():
    snap = _snap()
    det = [{"kind": "conclude", "target": "", "objective": "proved",
            "priority": 9, "payload": {"step_id": "conclude", "proved": True}}]
    router = _FakeRouter(json.dumps({"intents": [{"kind": "probe",
                                                   "target": "http://127.0.0.1:9/"}]}))
    cp = ChiefPlanner(router, scope_manager=_scope_mgr(), mode="on", timeout=5)
    dec = asyncio.run(cp.propose(snap, det))
    assert dec.source == "deterministic"
    assert [i["kind"] for i in dec.intents] == ["conclude"]
    assert router.calls == 0


def test_planner_async_records_llm_trace_budget_and_rejections(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "cp.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
    target = "http://127.0.0.1:9/"
    aid = ctx.store.create_assessment("objective", {"targets": [target]})
    ptid = planner_task_id(aid)
    ctx.store.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "objective",
                             "status": "running", "payload": {}, "attempts": 0})
    ctx.store.create_budget(ptid, aid, max_turns=10, max_tool_calls=10, max_requests=50)
    loop = AutonomousLoop(ctx, max_parallel=4, max_wakeups=4)
    loop._ensure_todo(aid, ptid, "objective", [target])
    # Seed a recon trace so deterministic planner has no mandatory recon left.
    loop._record_intent_trace(
        aid, ptid, {"id": "seed", "kind": "recon", "target": target,
                    "objective": "seeded recon", "payload": {}},
        "ok", {"intent_id": "seed", "intent_kind": "recon", "ok": True,
               "finding_id": "", "worker_trace": "", "error": "", "technique": ""})
    llm = {"reasoning": "fuzz hidden endpoint",
           "intents": [
               {"kind": "probe", "target": target + "admin", "objective": "probe admin",
                "priority": 4, "payload": {"step_id": "llm:probe:admin"}},
               {"kind": "recon", "target": "https://evil.example/", "objective": "bad"},
           ]}
    loop._chief_planner = ChiefPlanner(_FakeRouter(json.dumps(llm)),
                                       scope_manager=ctx.scope_manager, mode="on", timeout=5)
    snap = loop._snapshot(aid, ptid, "objective", [target])
    events = []
    loop.on_event = lambda ev, msg: events.append((ev, msg))
    specs = asyncio.run(loop._plan_async(snap, 0, aid=aid, ptid=ptid))
    assert any(s["kind"] == "probe" and s["target"] == target + "admin" for s in specs)
    assert all(s.get("target") != "https://evil.example/" for s in specs)
    traces = [t for t in ctx.store.list_traces(aid, limit=50) if t["kind"] == "planner"]
    assert traces and traces[0]["tool"] == "llm_chief_planner"
    meta = traces[0]["meta"]
    assert meta["source"] == "llm" and meta["provider"] == "fake"
    assert any(d["reason"].startswith("scope") for d in meta["dropped"])
    assert ctx.store.get_budget(ptid)["tokens_used"] == 77
    assert any(ev == "planner_llm" for ev, _ in events)
    assert any(ev == "planner_llm_rejected" for ev, _ in events)
    ctx.store.close()
