"""Parallel multi-agent planner tests: hypothesis fan-out, failure isolation,
immediate shared graph write-back, aggregate budget ceilings, worker timeout,
and rung-5 tool substitution."""
import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.planner_loop import (INTENT_KINDS, TECHNIQUES, AutonomousLoop,
                                       planner_task_id)
from agentic_kali.tool_resolver import ToolResolver


def _offline_ctx(tmp_path, monkeypatch, db_name="parallel.db"):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / db_name))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope
    ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
    ctx.settings.scan_rate = 60.0
    ctx.settings.web_timeout = 5
    ctx.settings.web_budget = 40
    ctx.settings.max_pages = 8
    return ctx


def _seed_planner(store, objective, targets, *, bootstrapped=True):
    aid = store.create_assessment(objective, {"targets": list(targets)})
    ptid = planner_task_id(aid)
    store.put_task(aid, {
        "task_id": ptid, "agent_type": "planner", "objective": objective, "status": "paused",
        "payload": {"planner": True, "objective": objective, "targets": list(targets),
                    "bootstrapped": bootstrapped, "wakeups": 0, "no_progress": 0, "last_sig": ""},
        "attempts": 0, "goal": objective})
    return aid, ptid


def _seed_recon_trace(loop, aid, ptid, target):
    return loop._record_intent_trace(
        aid, ptid, {"id": "seed-recon", "kind": "recon", "target": target,
                    "objective": "seeded recon", "payload": {}},
        "ok", {"intent_id": "seed-recon", "intent_kind": "recon", "ok": True,
               "finding_id": "", "worker_trace": "", "error": "", "technique": ""},
        preview=f"seeded recon trace {target}")


async def _empty_candidates(m, q):
    return []


def test_hypothesis_fanout_decomposes_param_into_parallel_technique_workers(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "fanout.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    url = target + "search"
    loop = AutonomousLoop(ctx, max_parallel=5, max_wakeups=8, max_no_progress=2)
    aid, ptid = _seed_planner(store, "find injection points on this target", [target])
    loop._ensure_todo(aid, ptid, "find injection points on this target", [target])
    _seed_recon_trace(loop, aid, ptid, target)
    # A discovered parameter with no finding yet (from recon graph).
    store.ensure_node(aid, "param", f"{url}#q", target=target, data={"method": "GET"})
    snap = loop._snapshot(aid, ptid, "find injection points on this target", [target])
    specs = loop._plan(snap, 0)
    assert all(s["kind"] in INTENT_KINDS for s in specs)
    exploits = [s for s in specs if s["kind"] == "exploit_attempt"]
    assert len(exploits) == len(TECHNIQUES), specs
    techs = {s["payload"]["technique"] for s in exploits}
    assert techs == set(TECHNIQUES)
    assert all(s["target"] == url and s["payload"]["param"] == "q" for s in exploits)
    assert len({s["payload"]["step_id"] for s in exploits}) == len(TECHNIQUES)
    # Each hypothesis is its own typed intent (independent branch).
    ids = [store.add_intent(ptid, aid, s["kind"], s["target"], s["objective"],
                            payload=s["payload"], priority=s["priority"]) for s in exploits]
    assert all(ids)
    snap2 = loop._snapshot(aid, ptid, "find injection points on this target", [target])
    assert not [s for s in loop._plan(snap2, 0) if s["kind"] == "exploit_attempt"]
    store.close()


def test_hypothesis_fanout_skips_param_that_already_has_a_finding(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "fanout2.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    url = target + "search"
    loop = AutonomousLoop(ctx, max_parallel=4, max_wakeups=8, max_no_progress=2)
    aid, ptid = _seed_planner(store, "objective", [target])
    loop._ensure_todo(aid, ptid, "objective", [target])
    _seed_recon_trace(loop, aid, ptid, target)
    store.ensure_node(aid, "param", f"{url}#q", target=target, data={"method": "GET"})
    fid = store.add_finding(aid, {
        "asset": url, "title": "Reflected XSS in q", "severity": "high", "confidence": 0.95,
        "validation_status": "potential", "detail": {"param": "q", "url": f"{url}?q=1"}})
    snap = loop._snapshot(aid, ptid, "objective", [target])
    specs = loop._plan(snap, 0)
    assert not [s for s in specs if s["kind"] == "exploit_attempt"]
    assert any(s["kind"] == "verify" and (s["payload"] or {}).get("finding_id") == fid
               for s in specs)
    store.close()


def test_parallel_failure_isolation_marks_only_failed_worker_exhausted(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "iso.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=8, max_no_progress=2)
    aid, ptid = _seed_planner(store, "isolation", [target])
    loop._ensure_todo(aid, ptid, "isolation", [target])
    _seed_recon_trace(loop, aid, ptid, target)
    store.create_budget(ptid, aid, max_turns=8, max_tool_calls=10, max_requests=30)
    good_id = store.add_intent(ptid, aid, "probe", target, "echo ok",
                               payload={"argv": ["echo", "parallel-ok"], "step_id": "probe:good"},
                               priority=0)
    bad_id = store.add_intent(ptid, aid, "probe", target, "missing binary",
                              payload={"argv": ["definitely-missing-binary-xyz"],
                                       "step_id": "probe:bad"}, priority=0)
    asyncio.run(loop.resume(aid, no_bootstrap=True))
    good = store.get_intent(good_id)
    bad = store.get_intent(bad_id)
    assert good["status"] == "completed", (good["status"], good.get("error"))
    assert "parallel-ok" in json.dumps(good.get("result") or {})
    assert bad["status"] == "exhausted", (bad["status"], bad.get("error"))
    assert bad.get("error")
    # failed worker's todo is failed; sibling todo is done
    todo = {t["step_id"]: t["status"] for t in store.list_todo(ptid)}
    assert todo.get("probe:good") == "done"
    assert todo.get("probe:bad") == "failed"
    store.close()


def test_shared_graph_writeback_is_immediate_for_concurrent_siblings(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "shared.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=6, max_no_progress=2)
    aid, ptid = _seed_planner(store, "shared graph", [target])
    store.create_budget(ptid, aid, max_turns=6, max_tool_calls=6, max_requests=20)
    i_fast = store.add_intent(ptid, aid, "exploit_attempt", target, "fast discovery",
                              payload={"tag": "fast", "step_id": "exploit:fast"}, priority=0)
    i_slow = store.add_intent(ptid, aid, "probe", target, "slow consumer",
                              payload={"tag": "slow", "step_id": "probe:slow"}, priority=0)
    fast_it, slow_it = store.get_intent(i_fast), store.get_intent(i_slow)
    saw = {"value": False}

    async def fake_exec(intent, aid_, ptid_, objective):
        tag = (intent.get("payload") or {}).get("tag")
        if tag == "fast":
            await asyncio.sleep(0.02)
            return {"ok": True, "requests": 0,
                    "pages": [{"url": "http://127.0.0.1:9/fast-discovered", "status": 200}]}
        # Slow sibling only finishes after the fast sibling's discovery is
        # already visible in the shared SQLite graph (write-back happens on
        # first completion, not after the whole batch).
        deadline = time.time() + 2.0
        while time.time() < deadline:
            g = store.graph(aid)
            if any(n.get("kind") == "endpoint" and
                   "fast-discovered" in str(n.get("node_key")) for n in g["nodes"]):
                saw["value"] = True
                break
            await asyncio.sleep(0.01)
        return {"ok": True, "requests": 0}

    loop._execute_intent = fake_exec
    asyncio.run(loop._run_batch([fast_it, slow_it], aid, ptid, "shared graph"))
    assert saw["value"] is True, "sibling did not see graph write-back while still running"
    assert store.get_intent(i_fast)["status"] == "completed"
    assert store.get_intent(i_slow)["status"] == "completed"
    store.close()


def test_global_budget_ceiling_across_parallel_workers(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "budget.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=5, max_wakeups=6, max_no_progress=2)
    aid, ptid = _seed_planner(store, "budget ceiling", [target])
    store.create_budget(ptid, aid, max_turns=10, max_tool_calls=2, max_requests=20)
    ids = [store.add_intent(ptid, aid, "probe", target, f"worker {i}",
                            payload={"tag": i, "step_id": f"probe:{i}"}, priority=0)
           for i in range(5)]
    executed = []

    async def fake_exec(intent, aid_, ptid_, objective):
        executed.append((intent.get("payload") or {}).get("tag"))
        await asyncio.sleep(0.05)
        return {"ok": True, "requests": 0}

    loop._execute_intent = fake_exec
    intents = [store.get_intent(i) for i in ids]
    asyncio.run(loop._run_batch(intents, aid, ptid, "budget ceiling"))
    assert len(executed) == 2, executed
    rows = [store.get_intent(i) for i in ids]
    completed = [r for r in rows if r["status"] == "completed"]
    exhausted = [r for r in rows if r["status"] == "exhausted"]
    assert len(completed) == 2 and len(exhausted) == 3
    assert all("budget exhausted" in (r.get("error") or "") for r in exhausted)
    assert store.get_budget(ptid)["tool_calls_used"] == 2
    store.close()


def test_wall_clock_budget_cancels_running_siblings_as_exhausted(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "wall.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=6, max_no_progress=2)
    aid, ptid = _seed_planner(store, "wall budget", [target])
    store.create_budget(ptid, aid, max_turns=10, max_tool_calls=10, max_requests=20,
                        max_wall_s=0.25)
    i1 = store.add_intent(ptid, aid, "probe", target, "slow 1",
                          payload={"tag": 1, "step_id": "probe:1"}, priority=0)
    i2 = store.add_intent(ptid, aid, "probe", target, "slow 2",
                          payload={"tag": 2, "step_id": "probe:2"}, priority=0)

    async def fake_exec(intent, aid_, ptid_, objective):
        await asyncio.sleep(5)
        return {"ok": True, "requests": 0}

    loop._execute_intent = fake_exec
    t0 = time.time()
    asyncio.run(loop._run_batch([store.get_intent(i1), store.get_intent(i2)],
                                aid, ptid, "wall budget"))
    assert time.time() - t0 < 2.5
    for i in (i1, i2):
        row = store.get_intent(i)
        assert row["status"] == "exhausted"
        assert "wall-clock" in (row.get("error") or "")
    store.close()


def test_per_worker_timeout_isolated_from_sibling(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "timeout.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=6, max_no_progress=2,
                          worker_timeout=0.2)
    aid, ptid = _seed_planner(store, "worker timeout", [target])
    store.create_budget(ptid, aid, max_turns=10, max_tool_calls=10, max_requests=20)
    slow_id = store.add_intent(ptid, aid, "probe", target, "hangs",
                               payload={"tag": "slow", "step_id": "probe:slow"}, priority=0)
    fast_id = store.add_intent(ptid, aid, "probe", target, "quick",
                               payload={"tag": "fast", "step_id": "probe:fast"}, priority=0)

    async def fake_exec(intent, aid_, ptid_, objective):
        if (intent.get("payload") or {}).get("tag") == "slow":
            await asyncio.sleep(5)
        return {"ok": True, "requests": 0}

    loop._execute_intent = fake_exec
    asyncio.run(loop._run_batch([store.get_intent(slow_id), store.get_intent(fast_id)],
                                aid, ptid, "worker timeout"))
    slow = store.get_intent(slow_id)
    fast = store.get_intent(fast_id)
    assert slow["status"] == "exhausted" and "worker timeout" in (slow.get("error") or "")
    assert fast["status"] == "completed"
    store.close()


def test_missing_tool_falls_back_to_capability_alternative_and_planner_substitutes(
        tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "alt.db")
    store = ctx.store
    target = "http://127.0.0.1:9/search"
    events = []
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=6, max_no_progress=2,
                          on_event=lambda ev, msg: events.append((ev, msg)))
    aid, ptid = _seed_planner(store, "xss check", [target])
    store.create_budget(ptid, aid, max_turns=10, max_tool_calls=10, max_requests=20)
    # Deterministic resolver: no PATH/sbin/portable/package candidate -> rung 5.
    loop._resolver = lambda: ToolResolver(which=lambda n: None, sbin_dirs=(),
                                          package_searcher=_empty_candidates,
                                          tool_manager=None, store=store)

    async def fake_probe(aid_, ptid_, url, param, method, techniques, extra_params=None):
        return []

    loop._probe_param = fake_probe
    iid = store.add_intent(
        ptid, aid, "exploit_attempt", target,
        "XSS hypothesis via dalfox",
        payload={"target": target, "url": target, "param": "q", "method": "GET",
                 "technique": "xss", "techniques": ["xss"], "tool": "dalfox",
                 "capability": "xss", "step_id": f"exploit:{target}#q:xss"}, priority=0)
    it = store.get_intent(iid)
    res = asyncio.run(loop._run_intent_guarded(it, aid, ptid, "xss check"))
    assert res["ok"] is True
    assert res["resolution"]["rung"] == 5
    assert res["resolution"]["alternative_tool"] == "python_websec_probe_xss"
    assert res["alternative"]["alternative_technique"]
    assert res["substituted"] is True
    assert any(ev == "tool_alternative" for ev, _ in events)

    # Planner-side substitution path: seek_alternative(capability, missing_tool)
    sid = store.add_intent(
        ptid, aid, "seek_alternative", target, "substitute missing tool",
        payload={"step_id": f"seek:{target}", "target": target, "capability": "xss",
                 "missing_tool": "dalfox", "param": "q"}, priority=6)
    sit = store.get_intent(sid)
    sres = asyncio.run(loop._intent_seek_alternative(sit, aid, ptid, "xss check"))
    assert sres["ok"] and sres["alternative"]["alternative_tool"] == "python_websec_probe_xss"
    loop._write_back(aid, ptid, "xss check", sit, sres)
    queued = store.list_intents(ptid, status="queued", limit=50)
    subs = [q for q in queued if q["kind"] == "exploit_attempt"
            and (q.get("payload") or {}).get("substituted_for") == "dalfox"]
    assert subs, queued
    assert subs[0]["payload"]["tool"] == "manual"
    assert subs[0]["payload"]["technique"] == "xss"
    store.close()
