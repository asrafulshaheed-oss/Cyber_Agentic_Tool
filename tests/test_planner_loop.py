"""Closed-loop planner tests: typed intents, graph/todo write-back, trace
dedupe, budgets, approvals, exhaustion, local HTTP integration, crash/resume."""
import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.planner_loop import (INTENT_KINDS, AutonomousLoop, WakeSnapshot,
                                       planner_task_id, graph_from_store)
from agentic_kali.store import Store


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class _BenignLab(BaseHTTPRequestHandler):
    """Static site with hardening headers: no findings expected."""
    server_version = "Static"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        hdrs = {
            "Content-Security-Policy": "default-src 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "X-Frame-Options": "DENY",
        }
        if path == "/":
            self._send(200, "<html><head><title>Benign</title></head><body><p>Hello</p></body></html>", headers=hdrs)
        else:
            self._send(404, "<html><body>not found</body></html>", headers=hdrs)


class _VulnLab(BaseHTTPRequestHandler):
    """Minimal local vulnerable app: raw reflected q on /search + no security headers."""
    delay = 0.0
    hits = 0

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        cls = type(self)
        cls.hits += 1
        if cls.delay:
            time.sleep(cls.delay)
        p = urlsplit(self.path)
        q = parse_qs(p.query)
        if p.path == "/":
            self._send(200, "<html><head><title>Vuln Lab</title></head><body>"
                           "<form method='get' action='/search'><input name='q'></form>"
                           "<a href='/search?q=hello'>search</a></body></html>")
        elif p.path == "/search":
            v = q.get("q", [""])[0]
            self._send(200, f"<html><body><h1>Results</h1><p>No results for {v}</p></body></html>")
        else:
            self._send(404, "<html><body>not found</body></html>")


def _serve(handler, *, delay=0.0):
    handler.delay = delay
    handler.hits = 0
    srv = _QuietServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _offline_ctx(tmp_path, monkeypatch, db_name="planner.db"):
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


def test_snapshot_typed_intents_graph_trace_dedupe_and_budget(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch)
    store = ctx.store
    target = "http://127.0.0.1:9/"
    loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=6, max_no_progress=2)
    aid, ptid = _seed_planner(store, "unit objective", [target])
    loop._ensure_todo(aid, ptid, "unit objective", [target])
    store.create_budget(ptid, aid, max_turns=6, max_tool_calls=6, max_requests=5)

    snap = loop._snapshot(aid, ptid, "unit objective", [target])
    assert isinstance(snap, WakeSnapshot)
    d = snap.to_dict()
    assert d["assessment_id"] == aid and d["targets"] == [target]
    assert d["graph_stats"] == {"nodes": 0, "edges": 0}
    steps = {t["step_id"] for t in snap.todolist}
    assert f"recon:{target}" in steps and f"seek:{target}" in steps and "conclude" in steps
    assert d["budget"]["max_requests"] == 5

    specs = loop._plan(snap, 0)
    assert specs and all(s["kind"] in INTENT_KINDS for s in specs)
    assert [s["kind"] for s in specs] == ["recon"]
    first_spec = specs[0]
    fid = store.add_finding(aid, {
        "asset": f"{target}search", "title": "Reflected XSS in q", "severity": "high",
        "confidence": 0.95, "validation_status": "validated",
        "detail": {"param": "q", "url": f"{target}search?q=1", "payload": "<script>alert(1)</script>"}})
    loop._graph_write_back(aid, {"kind": "recon", "target": target, "payload": {}},
                           {"url": target, "pages": [{"url": f"{target}search", "status": 200, "title": "Results"}],
                            "finding_ids": [fid]})
    g = store.graph(aid)
    kinds = {n["kind"] for n in g["nodes"]}
    rels = {e["relation"] for e in g["edges"]}
    assert {"target", "endpoint", "param", "finding"} <= kinds
    assert {"discovers", "has_parameter", "has_finding"} <= rels
    assert store.list_assets(target)
    assert any(e["relation"] == "has_finding" for e in store.asset_edges(target))
    # Rebuilt legacy TaskGraph view stays consumable by reports/UI.
    tg = graph_from_store(store, aid)
    assert ptid in tg.tasks

    sig_before = loop._progress_signature(snap)
    snap2 = loop._snapshot(aid, ptid, "unit objective", [target])
    assert loop._progress_signature(snap2) != sig_before

    # Trace index consultation: intent trace suppresses duplicate recon intent.
    tid = _seed_recon_trace(loop, aid, ptid, target)
    assert store.get_trace(tid)["kind"] == "intent"
    assert loop._intent_attempted(aid, "recon", target) is True
    assert loop._intent_attempted(aid, "verify", target, finding_id=fid) is False
    loop._record_intent_trace(
        aid, ptid, {"id": "I-verify", "kind": "verify", "target": f"{target}search",
                    "objective": "verify", "payload": {"finding_id": fid}},
        "ok", {"intent_id": "I-verify", "intent_kind": "verify", "ok": True,
               "finding_id": fid, "worker_trace": "", "error": "", "technique": ""},
        preview="verify trace")
    assert loop._intent_attempted(aid, "verify", "", finding_id=fid) is True
    assert loop._intent_attempted(aid, "verify", "", finding_id="F-other") is False
    snap3 = loop._snapshot(aid, ptid, "unit objective", [target])
    loop._sync_todo(snap3)
    todo = {t["step_id"]: t["status"] for t in store.list_todo(ptid)}
    assert todo[f"recon:{target}"] == "done"
    assert all(s["kind"] in INTENT_KINDS for s in loop._plan(snap3, 0))

    # Budget accounting on an executed intent (tool calls + responses).
    res = asyncio.run(loop._run_intent_guarded(
        {"id": "I-conclude", "kind": "conclude", "target": "",
         "payload": {"step_id": "conclude", "proved": False, "reason": "unit"}},
        aid, ptid, "unit objective"))
    assert res["ok"] and res["concluded"] is True
    b = store.get_budget(ptid)
    assert b["tool_calls_used"] == 1
    assert b["turns_used"] == 0
    store.increment_budget(ptid, turns=6)
    exhausted, why = store.budget_exhausted(ptid)
    assert exhausted and "turn" in why
    store.close()


def test_planner_integration_vuln_lab_proved_lifecycle_and_report(tmp_path, monkeypatch):
    srv, base = _serve(_VulnLab)
    try:
        ctx = _offline_ctx(tmp_path, monkeypatch)
        events = []
        loop = AutonomousLoop(ctx, max_parallel=4, max_wakeups=12, max_no_progress=3,
                              on_event=lambda ev, msg: events.append((ev, msg)))
        res = asyncio.run(loop.run("find vulnerabilities in the local lab", [base + "/"]))
        aid = res["assessment_id"]
        assert res["stop_reason"].startswith("proved"), res["stop_reason"]
        findings = res["findings"]
        assert findings, "expected the seeded XSS/headers finding"
        assert any(f["severity"] == "high" and "XSS" in f["title"] for f in findings)
        # Lifecycle advanced through confirmed -> verified -> retested/still_present.
        assert all(f["status"] in ("still_present", "fixed", "regressed") for f in findings), \
            [(f["title"], f["status"]) for f in findings]
        assert all(f["verified"] for f in findings)
        for f in findings:
            assert f["evidence_links"] and f["trace_ids"]
        # Report defaults to verified findings with evidence + trace references.
        rep = res["report"]
        assert len(rep["findings"]) == len(findings)
        assert rep["lifecycle_counts"].get("still_present") or rep["lifecycle_counts"].get("fixed")
        assert rep["excluded_suspected"] == 0
        from agentic_kali.reporting import to_markdown, to_bounty
        md = to_markdown(rep)
        assert "Lifecycle:" in md and "Evidence IDs:" in md and "Trace IDs:" in md
        assert "verified findings only" in md
        assert "Evidence IDs:" in to_bounty(rep)
        # Intents came only from the typed vocabulary; verification/retest ran.
        kinds = [i["kind"] for i in res["intents"]]
        assert set(kinds) <= set(INTENT_KINDS)
        assert "recon" in kinds and "verify" in kinds and "retest" in kinds and "conclude" in kinds
        # Durable todo + graph edges.
        todo = {t["step_id"]: t["status"] for t in res["todo"]}
        assert all(v in ("done", "failed") for k, v in todo.items()
                   if k.startswith(("recon:", "verify:", "retest:")))
        graph = ctx.store.graph(aid)
        assert any(e["relation"] == "has_finding" for e in graph["edges"])
        assert any(e["relation"] == "proven_by" for e in graph["edges"])
        # Raw evidence blobs re-hash clean.
        ver = ctx.traffic.verify_evidence(aid)
        assert ver["checked"] > 0 and ver["failed"] == 0, ver
        # Budget bounded and persisted; planner task row + traces durable.
        budget = ctx.store.get_budget(planner_task_id(aid))
        assert budget["turns_used"] > 0 and budget["requests_used"] > 0
        prow = ctx.store.get_task(planner_task_id(aid))
        assert prow and prow["status"] == "completed"
        assert any(tr["kind"] == "intent" for tr in ctx.store.list_traces(aid, limit=200))
        assert ctx.store.get_assessment(aid)["status"] == "complete"
        assert res["model_summary"] and "verified finding" in res["model_summary"]
        assert any(ev == "planner_wake" for ev, _ in events)
        ctx.store.close()
    finally:
        srv.shutdown()


def test_planner_exhaustion_after_no_progress_on_benign_site(tmp_path, monkeypatch):
    srv, base = _serve(_BenignLab)
    try:
        ctx = _offline_ctx(tmp_path, monkeypatch)
        loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=12, max_no_progress=2)
        res = asyncio.run(loop.run("assess benign site", [base + "/"]))
        aid = res["assessment_id"]
        assert res["stop_reason"].startswith("exhausted"), res["stop_reason"]
        assert res["findings"] == []
        rep = res["report"]
        assert rep["findings"] == [] and rep["excluded_suspected"] == 0
        kinds = [i["kind"] for i in res["intents"]]
        assert set(kinds) <= set(INTENT_KINDS)
        assert "recon" in kinds and "seek_alternative" in kinds and "conclude" in kinds
        assert "verify" not in kinds and "retest" not in kinds
        conclude = [i for i in res["intents"] if i["kind"] == "conclude"][-1]
        assert conclude["status"] == "completed"
        result = conclude["result"]
        assert result["proved"] is False and "exhausted" in result["reason"]
        # No-progress counter persisted across wakes.
        prow = ctx.store.get_task(planner_task_id(aid))
        payload = json.loads(prow["payload_json"])
        assert payload["no_progress"] >= 2
        assert res["budget"]["turns_used"] <= 12
        ctx.store.close()
    finally:
        srv.shutdown()


def _approval_setup(tmp_path, monkeypatch, srv, base):
    ctx = _offline_ctx(tmp_path, monkeypatch, db_name="approval.db")
    store = ctx.store
    target = base + "/"
    loop = AutonomousLoop(ctx, max_parallel=1, max_wakeups=12, max_no_progress=2)
    aid, ptid = _seed_planner(store, "approval flow", [target], bootstrapped=True)
    _seed_recon_trace(loop, aid, ptid, target)
    iid = store.add_intent(
        ptid, aid, "probe", target, "Run manual approved probe",
        payload={"argv": ["echo", "approved-ok"], "requires_approval": True,
                 "target": target, "step_id": "probe:manual"}, priority=0)
    assert iid
    return ctx, loop, aid, ptid, target, iid


def test_planner_approval_parks_then_resumes_approved_argv(tmp_path, monkeypatch):
    srv, base = _serve(_BenignLab)
    try:
        ctx, loop, aid, ptid, target, iid = _approval_setup(tmp_path, monkeypatch, srv, base)
        res1 = asyncio.run(loop.resume(aid, no_bootstrap=True))
        assert res1["stop_reason"] == "awaiting_approval", res1["stop_reason"]
        it = ctx.store.get_intent(iid)
        assert it["status"] == "awaiting_approval"
        aps = ctx.store.list_approvals(task_id=ptid)
        assert len(aps) == 1 and aps[0]["status"] == "pending"
        assert aps[0]["argv"] == ["echo", "approved-ok"]
        assert aps[0]["tool"] == "echo"
        # Nothing executed while parked.
        assert not any(tr["kind"] == "tool" and "approved-ok" in json.dumps(tr.get("argv"))
                       for tr in ctx.store.list_traces(aid, limit=200))
        ctx.store.decide_approval(aps[0]["id"], "approved", actor="tester")
        res2 = asyncio.run(loop.resume(aid, no_bootstrap=True))
        it2 = ctx.store.get_intent(iid)
        assert it2["status"] == "completed", (it2["status"], it2.get("error"))
        result = it2["result"]
        assert result["exit_code"] == 0
        assert "approved-ok" in result.get("summary", "")
        assert ctx.store.get_approval(aps[0]["id"])["used_count"] >= 1
        assert res2["stop_reason"].startswith("exhausted"), res2["stop_reason"]
        ctx.store.close()
    finally:
        srv.shutdown()


def test_planner_approval_denied_blocks_tool(tmp_path, monkeypatch):
    srv, base = _serve(_BenignLab)
    try:
        ctx, loop, aid, ptid, target, iid = _approval_setup(tmp_path, monkeypatch, srv, base)
        res1 = asyncio.run(loop.resume(aid, no_bootstrap=True))
        assert res1["stop_reason"] == "awaiting_approval"
        ap = ctx.store.list_approvals(task_id=ptid)[0]
        ctx.store.decide_approval(ap["id"], "denied", actor="tester")
        res2 = asyncio.run(loop.resume(aid, no_bootstrap=True))
        it = ctx.store.get_intent(iid)
        assert it["status"] == "denied", it["status"]
        assert "approval denied" in (it.get("error") or "")
        assert not any(tr["kind"] == "tool" and "approved-ok" in json.dumps(tr.get("argv"))
                       for tr in ctx.store.list_traces(aid, limit=200))
        assert any(tr["kind"] == "intent" and tr["status"] in ("denied", "error")
                   and (tr.get("meta") or {}).get("intent_id") == iid
                   and (tr.get("meta") or {}).get("ok") is False
                   for tr in ctx.store.list_traces(aid, limit=300))
        assert res2["stop_reason"].startswith("exhausted"), res2["stop_reason"]
        ctx.store.close()
    finally:
        srv.shutdown()


def test_planner_resume_after_process_kill(tmp_path, monkeypatch):
    srv, base = _serve(_VulnLab, delay=1.5)
    try:
        db_path = tmp_path / "crash.db"
        env = os.environ.copy()
        env.update({
            "AGENTIC_KALI_OFFLINE": "1",
            "AGENTIC_KALI_DATA_DIR": str(tmp_path),
            "AGENTIC_KALI_DB": str(db_path),
            "AGENTIC_KALI_WORKSPACE": str(tmp_path),
            "PYTHONUNBUFFERED": "1",
        })
        target = base + "/"
        seed_store = Store(db_path)
        aid, ptid = _seed_planner(seed_store, "crash resume", [target], bootstrapped=True)
        seed_store.close()

        child_code = (
            "import asyncio, sys, os\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from pathlib import Path\n"
            "from agentic_kali.cli import build_runtime\n"
            "from agentic_kali.config import Settings\n"
            "from agentic_kali.security import Scope\n"
            "from agentic_kali.planner_loop import AutonomousLoop\n"
            "ctx = build_runtime(Settings(project_root=Path(os.environ['AGENTIC_KALI_WORKSPACE'])), "
            "Scope(allow_localhost=True))\n"
            "ctx.settings.scan_rate = 60.0\n"
            "ctx.settings.web_timeout = 5\n"
            "ctx.settings.web_budget = 40\n"
            "loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=12, max_no_progress=2)\n"
            f"asyncio.run(loop.resume({aid!r}, no_bootstrap=True))\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", child_code], cwd=str(ROOT), env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        probe_store = Store(db_path)
        try:
            ran = None
            deadline = time.time() + 25
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                running = probe_store.list_intents(ptid, status="running")
                if running and _VulnLab.hits >= 1:
                    ran = running[0]
                    break
                time.sleep(0.05)
            assert ran is not None, f"child never started recon (exit={proc.poll()})"
            assert ran["kind"] == "recon"
            proc.kill()
            proc.wait(timeout=10)
            # The killed process leaves the intent `running` in durable SQLite state.
            still = probe_store.list_intents(ptid, status="running")
            assert any(i["id"] == ran["id"] for i in still)
            assert probe_store.get_task(planner_task_id(aid))["status"] == "running"
        finally:
            probe_store.close()

        # Parent resumes on the same durable state (faster target after kill).
        _VulnLab.delay = 0.0
        ctx = _offline_ctx(tmp_path, monkeypatch, db_name="crash.db")
        loop = AutonomousLoop(ctx, max_parallel=2, max_wakeups=12, max_no_progress=2)
        res = asyncio.run(loop.resume(aid, no_bootstrap=True))
        assert res["stop_reason"].startswith("proved"), (res["stop_reason"], res.get("budget"))
        assert res["findings"] and all(f["status"] in ("still_present", "fixed") for f in res["findings"])
        # The crashed recon intent was requeued and completed (attempts >= 2 is not
        # required because it is the same durable intent row).
        recon_intents = [i for i in res["intents"] if i["kind"] == "recon"]
        assert len(recon_intents) == 1
        assert recon_intents[0]["status"] == "completed"
        assert recon_intents[0]["id"] == ran["id"]
        assert ctx.store.get_assessment(aid)["status"] == "complete"
        ctx.store.close()
    finally:
        srv.shutdown()


def test_report_defaults_to_verified_with_opt_in_suspected():
    from agentic_kali.reporting import build_report, to_markdown
    aid = "A-rep"
    findings = [
        {"asset": "http://x/a", "title": "Verified XSS", "severity": "high", "confidence": 0.9,
         "validation_status": "validated", "status": "verified", "evidence_ids": ["EV-1"],
         "trace_ids": ["T-1"], "detail": {}},
        {"asset": "http://x/b", "title": "Retested SQLi", "severity": "critical", "confidence": 0.95,
         "validation_status": "validated", "status": "still_present", "retest_state": "still_present",
         "evidence_ids": ["EV-2"], "trace_ids": ["T-2"], "detail": {}},
        {"asset": "http://x/c", "title": "Suspected thing", "severity": "medium", "confidence": 0.4,
         "validation_status": "potential", "status": "suspected", "detail": {}},
        {"asset": "http://x/d", "title": "Confirmed unverified", "severity": "low", "confidence": 0.6,
         "validation_status": "validated", "status": "confirmed", "detail": {}},
    ]
    rep = build_report({"id": aid, "objective": "o", "status": "complete"}, findings, [], [])
    titles = {f["title"] for f in rep["findings"]}
    assert titles == {"Verified XSS", "Retested SQLi"}
    assert rep["excluded_suspected"] == 2 and rep["total_findings_considered"] == 4
    md = to_markdown(rep)
    assert "verified findings only" in md and "unverified row(s) excluded" in md
    assert "Suspected thing" not in md
    assert "Lifecycle:** verified" in md and "retest: still_present" in md
    rep_all = build_report({"id": aid, "objective": "o", "status": "complete"}, findings, [], [],
                           include_suspected=True)
    assert len(rep_all["findings"]) == 4 and rep_all["excluded_suspected"] == 0
    rep_all2 = build_report({"id": aid, "objective": "o", "status": "complete"}, findings, [], [],
                            include_all=True)
    assert len(rep_all2["findings"]) == 4


def test_anchor_linked_prior_proofs_avoid_duplicate_work_across_assessments(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch)
    store = ctx.store
    target = "http://127.0.0.1:9/"
    # Prior assessment A1: anchor-linked finding + discovered param + successful attempt.
    loop1 = AutonomousLoop(ctx, max_parallel=2, max_wakeups=4)
    aid1, ptid1 = _seed_planner(store, "prior", [target])
    loop1._ensure_todo(aid1, ptid1, "prior", [target])
    store.create_budget(ptid1, aid1, max_turns=6, max_tool_calls=6, max_requests=5)
    fid = store.add_finding(aid1, {
        "asset": f"{target}search", "title": "SQL injection in q", "severity": "high",
        "status": "verified", "validation_status": "validated",
        "detail": {"param": "q", "url": f"{target}search?q=1", "payload": "'"}})
    loop1._graph_write_back(aid1, {"kind": "recon", "target": target, "payload": {}},
                            {"url": target,
                             "pages": [{"url": f"{target}search", "status": 200, "title": "Results"}],
                             "finding_ids": [fid]})
    loop1._record_intent_trace(
        aid1, ptid1,
        {"id": "I-prior", "kind": "exploit_attempt", "target": f"{target}search",
         "objective": "prior sqli", "payload": {"param": "q", "technique": "sqli"}},
        "ok", {"intent_id": "I-prior", "intent_kind": "exploit_attempt", "ok": True,
               "finding_id": "", "worker_trace": "", "error": "", "technique": "sqli",
               "param": "q"}, preview="prior exploit attempt")
    ac = store.asset_context(target)
    assert any(f["id"] == fid for f in ac["proved_findings"])
    assert any(tp["param"] == "q" for tp in ac["tested_params"])
    assert any(pa["technique"] == "sqli" and pa["param"] == "q" for pa in ac["prior_attempts"])

    # Follow-up assessment A2 sees the anchor-linked prior proofs in its snapshot
    # and does not duplicate the already-proven (url, param, technique) combo.
    loop2 = AutonomousLoop(ctx, max_parallel=2, max_wakeups=4)
    aid2, ptid2 = _seed_planner(store, "follow-up", [target])
    loop2._ensure_todo(aid2, ptid2, "follow-up", [target])
    store.create_budget(ptid2, aid2, max_turns=6, max_tool_calls=6, max_requests=5)
    snap = loop2._snapshot(aid2, ptid2, "follow-up", [target])
    pp = snap.prior_proofs[0]
    assert any(f["id"] == fid for f in pp["proved_findings"])
    assert any(a["technique"] == "sqli" and a["param"] == "q" for a in pp["prior_attempts"])
    assert snap.to_dict()["prior_proofs"][0]["proved_findings"] == 1
    loop2._record_intent_trace(
        aid2, ptid2,
        {"id": "I-recon2", "kind": "recon", "target": target, "objective": "recon",
         "payload": {}}, "ok",
        {"intent_id": "I-recon2", "intent_kind": "recon", "ok": True, "finding_id": "",
         "worker_trace": "", "error": "", "technique": ""}, preview="recon")
    snap2 = loop2._snapshot(aid2, ptid2, "follow-up", [target])
    specs = loop2._plan(snap2, 0)
    ex = [s for s in specs if s["kind"] == "exploit_attempt"
          and (s.get("payload") or {}).get("param") == "q"]
    assert ex, "other techniques for the prior param must still be proposed"
    assert all((s.get("payload") or {}).get("technique") != "sqli" for s in ex), \
        "already-proven (url,param,technique) must not be duplicated across assessments"
    # Continuity view exposes the same anchor-linked prior proofs.
    from agentic_kali.continuity import session_context
    sc = session_context(store, [target], "follow-up")
    assert sc["prior_proofs"] and sc["counts"]["prior_proved_findings"] >= 1
    assert sc["counts"]["prior_attempts"] >= 1
    store.close()
