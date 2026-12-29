"""Browser GUI (ARTEX-style webui) integration tests — offline, localhost only."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _seed_db(db_path: Path) -> str:
    from agentic_kali.store import Store
    st = Store(db_path)
    aid = st.create_assessment("seed assessment", {"targets": ["http://example.test"]})
    ev = st.add_evidence(aid, "websec-proof", "http://example.test/search", "payload reflected raw")
    st.add_finding(aid, {
        "asset": "http://example.test/search", "title": "Reflected XSS in q", "severity": "high",
        "confidence": 0.95, "validation_status": "validated", "category": "xss",
        "cwe": "CWE-79", "owasp": "A03:2021 Injection", "explanation": "Input is echoed unescaped",
        "impact": "Scripts run in victim browser", "remediation": "Encode output and add CSP",
        "detail": {"param": "q", "payload": "<svg/onload=alert(1)>", "evidence": "payload reflected raw",
                   "url": "http://example.test/search?q=x"}, "evidence_reference": ev, "source_tool": "websec"})
    st.add_evidence(aid, "summary", "executive",
                    json.dumps({"summary": "Seed summary for GUI", "next_steps": ["Fix XSS"]}))
    st.put_task(aid, {"task_id": "t1", "agent_type": "web", "objective": "web assessment",
                      "status": "completed", "payload": {},
                      "result": {"statistics": {"http_requests": 12, "pages_crawled": 2,
                                                "injection_points": 1, "elapsed_s": 3.2, "crawl_s": 0.5,
                                                "llm_plan": {"provider": "token_harbor", "model": "m",
                                                             "latency_ms": 1000, "tokens": 50}},
                                 "findings": []}, "attempts": 1})
    st.set_assessment_status(aid, "complete")
    sid = st.create_session("Seeded conversation")
    st.add_message(sid, "user", "find bugs in http://example.test")
    st.add_message(sid, "assistant", "Done. Assessment " + aid)
    st.set_session_meta(sid, "assessment_ids", [aid])
    st.set_session_meta(sid, "last_assessment_id", aid)
    st.close()
    return aid


def _req(base, method, path, body=None, header=True):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if header:
        headers["X-Requested-With"] = "agentic-kali"
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read()
            ct = r.headers.get("Content-Type", "")
            return r.status, (json.loads(raw) if "json" in ct else raw.decode())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode(errors="replace")


@pytest.fixture()
def gui_server(tmp_path):
    port = _free_port()
    db = tmp_path / "webui.db"
    aid = _seed_db(db)
    (tmp_path / ".env").write_text("SECRET_KEY=topsecret\n")
    (tmp_path / "notes.txt").write_text("hello workspace\n")
    env = dict(os.environ)
    env.update({"AGENTIC_KALI_OFFLINE": "1", "AGENTIC_KALI_DATA_DIR": str(tmp_path),
                "AGENTIC_KALI_DB": str(db), "AGENTIC_KALI_WORKSPACE": str(tmp_path),
                "PYTHONUNBUFFERED": "1"})
    proc = subprocess.Popen([sys.executable, str(ROOT / "cyber-agent.py"), "gui", "--foreground",
                             "--no-open", "--port", str(port)], cwd=str(ROOT), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                code, data = _req(base, "GET", "/health")
                if code == 200 and data.get("ok"):
                    break
            except Exception:
                pass
            if proc.poll() is not None:
                pytest.fail("GUI server exited early")
            time.sleep(0.25)
        else:
            pytest.fail("GUI server did not become ready")
        yield base, aid, tmp_path, env
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()


def test_gui_static_state_and_security_headers(gui_server):
    base, aid, tmp_path, _ = gui_server
    code, html = _req(base, "GET", "/")
    assert code == 200 and "CYBER" in html and "/static/app.js" in html
    code, css = _req(base, "GET", "/static/app.css")
    assert code == 200 and "--accent" in css
    code, js = _req(base, "GET", "/static/app.js")
    assert code == 200 and "sendMessage" in js and "renderMarkdown" in js
    code, st = _req(base, "GET", "/api/state")
    assert code == 200 and st["permission"] == "auto"
    assert st["models"]["providers"][0]["name"] == "mock"   # offline mode
    assert any(a["id"] == aid for a in st["assessments"])
    # CSRF protection on mutations
    code, err = _req(base, "POST", "/api/chat", {"text": "hi"}, header=False)
    assert code == 403


def test_gui_chat_job_sessions_and_rename(gui_server):
    base, aid, tmp_path, _ = gui_server
    code, res = _req(base, "POST", "/api/chat", {"session_id": None, "text": "which tools are missing?"})
    assert code == 200 and res["job_id"]
    job = None
    for _ in range(80):
        code, job = _req(base, "GET", "/api/jobs/" + res["job_id"])
        if job["status"] != "running":
            break
        time.sleep(0.2)
    assert job and job["status"] == "done", job
    assert "Missing" in job["reply"] and "Installed" in job["reply"]
    sid = job["session_id"]
    assert sid and sid.startswith("ses_")
    code, sess = _req(base, "GET", "/api/sessions/" + sid)
    assert code == 200 and len(sess["messages"]) == 2
    code, out = _req(base, "POST", f"/api/sessions/{sid}/rename", {"title": "Renamed from GUI"})
    assert code == 200 and out["ok"]
    code, out = _req(base, "DELETE", f"/api/sessions/{sid}")
    assert code == 200 and out["ok"]
    code, _ = _req(base, "GET", "/api/sessions/" + sid)
    assert code == 404
    # empty prompt rejected
    code, err = _req(base, "POST", "/api/chat", {"text": "   "})
    assert code == 400


def test_gui_findings_assessment_report_and_stats(gui_server):
    base, aid, tmp_path, _ = gui_server
    code, data = _req(base, "GET", "/api/findings")
    assert code == 200 and data["total"] == 1 and data["counts"]["high"] == 1
    f = data["findings"][0]
    assert f["assessment_id"] == aid and f["title"] == "Reflected XSS in q"
    assert f["remediation"] == "Encode output and add CSP"
    code, detail = _req(base, "GET", "/api/assessments/" + aid)
    assert code == 200 and detail["summary"] == "Seed summary for GUI"
    assert "Encode output" in detail["report_md"] and "Reflected XSS in q" in detail["report_html"]
    assert detail["tasks"] and detail["tasks"][0]["agent_type"] == "web"
    assert detail["metrics"] and detail["metrics"][0]["http_requests"] == 12
    code, rep = _req(base, "GET", f"/api/report/{aid}?format=html")
    assert code == 200 and "Seed summary for GUI" in rep and "Reflected XSS" in rep
    code, rep = _req(base, "GET", f"/api/report/{aid}?format=json")
    assert code == 200 and rep["id"] == aid and "markdown" in rep
    code, st = _req(base, "GET", "/api/stats")
    assert code == 200 and st["store"]["findings"] == 1 and "by_model" in st["usage"]


def test_gui_models_effort_permission_validation(gui_server):
    base, aid, tmp_path, _ = gui_server
    code, data = _req(base, "GET", "/api/models")
    assert code == 200 and any(p["name"] == "mock" for p in data["providers"])
    assert "search" in data and data["effort_options"] == ["off", "low", "medium", "high", "xhigh", "max"]
    code, out = _req(base, "POST", "/api/effort", {"effort": "max"})
    assert code == 200 and out["effort"] == "max"
    code, err = _req(base, "POST", "/api/effort", {"effort": "bogus"})
    assert code == 400
    code, out = _req(base, "POST", "/api/permission", {"permission": "ask"})
    assert code == 200 and out["permission"] == "ask"
    code, err = _req(base, "POST", "/api/permission", {"permission": "root"})
    assert code == 400
    code, err = _req(base, "POST", "/api/models/connect", {"url": "ftp://invalid"})
    assert code == 400
    code, err = _req(base, "POST", "/api/models/prefer", {"name": "does-not-exist"})
    assert code == 400


def test_gui_workspace_shell_guards(gui_server):
    base, aid, tmp_path, env = gui_server
    code, doc = _req(base, "GET", "/api/workspace?path=")
    assert code == 200 and doc["type"] == "directory"
    assert "notes.txt" in doc["entries"] and ".env" not in doc["entries"]
    code, err = _req(base, "GET", "/api/workspace?path=.env")
    assert code == 400
    code, err = _req(base, "GET", "/api/workspace?path=../x")
    assert code == 400
    code, doc = _req(base, "GET", "/api/workspace?path=notes.txt")
    assert code == 200 and doc["type"] == "file"
    code, out = _req(base, "POST", "/api/workspace/write", {"path": "newfile.txt", "content": "saved from gui\n"})
    assert code == 200 and out["bytes"] == len("saved from gui\n")
    assert (tmp_path / "newfile.txt").read_text() == "saved from gui\n"
    code, err = _req(base, "POST", "/api/workspace/write", {"path": "../escape.txt", "content": "no"})
    assert code == 400
    # shell requires non-ask permission and blocks root/destructive commands
    _req(base, "POST", "/api/permission", {"permission": "auto"})
    code, out = _req(base, "POST", "/api/shell", {"command": "echo gui_shell_ok"})
    assert code == 200 and "gui_shell_ok" in out["output"] and out["exit_code"] == 0
    code, err = _req(base, "POST", "/api/shell", {"command": "sudo id"})
    assert code == 403
    code, err = _req(base, "POST", "/api/shell", {"command": "rm -rf /"})
    assert code == 403
    _req(base, "POST", "/api/permission", {"permission": "ask"})
    code, err = _req(base, "POST", "/api/shell", {"command": "echo nope"})
    assert code == 403


def test_cli_default_command_background_launcher(monkeypatch, tmp_path):
    import agentic_kali.webui as webui
    import agentic_kali.cli as cli
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "g.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    called = {}

    def fake_serve(**kw):
        called.update(kw)

    monkeypatch.setattr(webui, "serve_webui", fake_serve)
    # foreground path calls serve_webui directly (blocking mode)
    assert cli.main(["gui", "--foreground", "--no-open", "--port", "8899",
                     "--allow-domain", "example.com", "--effort", "max"]) == 0
    assert called.get("open_browser") is False and int(called["port"]) == 8899
    assert called.get("default_targets") == ["http://example.com"] and called.get("effort") == "max"
    called.clear()
    assert cli.main(["tui", "--foreground", "--no-open", "--port", "8898"]) == 0
    assert called.get("open_browser") is False and int(called["port"]) == 8898

    # default (no args) and tui without --foreground use the detached background launcher
    launched = {}

    def fake_launch(a):
        launched["args"] = a
        return 0

    monkeypatch.setattr(cli, "_launch_gui_background", fake_launch)
    assert cli.main([]) == 0
    assert launched["args"].cmd == "gui" and launched["args"].foreground is False
    launched.clear()
    assert cli.main(["tui", "--no-open"]) == 0
    assert launched["args"].cmd == "tui" and int(launched["args"].port) == 8787
    # --stop is handled before argparse requires a subcommand
    stopped = {}

    def fake_stop(settings):
        stopped["called"] = True
        return {"stopped": False, "message": "No GUI server is running."}

    monkeypatch.setattr(webui, "stop_webui", fake_stop)
    assert cli.main(["--stop"]) == 0 and stopped.get("called")


def test_background_gui_start_already_running_and_stop(tmp_path):
    """Real lifecycle: `cyber-agent.py gui` returns the terminal, `--stop` stops it."""
    import urllib.request
    base_port = _free_port()
    db = tmp_path / "bg.db"
    env = dict(os.environ)
    env.update({"AGENTIC_KALI_OFFLINE": "1", "AGENTIC_KALI_DATA_DIR": str(tmp_path),
                "AGENTIC_KALI_DB": str(db), "AGENTIC_KALI_WORKSPACE": str(tmp_path),
                "PYTHONUNBUFFERED": "1"})
    entry = str(ROOT / "cyber-agent.py")
    state_path = tmp_path / "webui.json"

    def health(url):
        try:
            with urllib.request.urlopen(url.rstrip("/") + "/health", timeout=1.0) as r:
                return r.status == 200
        except Exception:
            return False

    try:
        t0 = time.time()
        start = subprocess.run([sys.executable, entry, "gui", "--no-open", "--port", str(base_port)],
                               cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30)
        elapsed = time.time() - t0
        assert start.returncode == 0, start.stderr + start.stdout
        assert "python3 cyber-agent.py --stop" in start.stdout
        assert "background" in start.stdout.lower()
        assert elapsed < 15, f"launcher blocked too long: {elapsed:.1f}s"
        state = json.loads(state_path.read_text())
        url = state["url"]
        assert health(url), "background GUI did not become healthy"
        assert state["pid"] > 0
        # second start detects the running server instead of spawning a duplicate
        dup = subprocess.run([sys.executable, entry, "gui", "--no-open", "--port", str(base_port)],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=20)
        assert dup.returncode == 0 and "already running" in dup.stdout.lower()
        assert json.loads(state_path.read_text())["pid"] == state["pid"]
        # stop it
        stop = subprocess.run([sys.executable, entry, "--stop"], cwd=str(ROOT), env=env,
                              capture_output=True, text=True, timeout=15)
        assert stop.returncode == 0 and "Stopped" in stop.stdout, stop.stdout + stop.stderr
        deadline = time.time() + 5
        while time.time() < deadline and health(url):
            time.sleep(0.15)
        assert not health(url)
        assert not state_path.exists()
        # the compatibility shim also accepts --stop
        stop2 = subprocess.run([sys.executable, str(ROOT / "main.py"), "--stop"], cwd=str(ROOT),
                               env=env, capture_output=True, text=True, timeout=15)
        assert stop2.returncode == 0 and "No GUI server" in stop2.stdout
    finally:
        try:
            if state_path.exists():
                pid = int(json.loads(state_path.read_text()).get("pid") or 0)
                if pid:
                    os.kill(pid, 15)
        except Exception:
            pass


def _poll_job(base, job_id):
    job = None
    for _ in range(100):
        code, job = _req(base, "GET", "/api/jobs/" + job_id)
        if code == 200 and job.get("status") != "running":
            return job
        time.sleep(0.15)
    return job


def test_gui_history_persisted_and_delete_cascade(gui_server):
    base, aid, tmp_path, env = gui_server
    code, data = _req(base, "GET", "/api/sessions")
    assert code == 200 and len(data["sessions"]) == 1
    sess = data["sessions"][0]
    assert sess["title"] == "Seeded conversation" and sess["messages"] == 2
    assert sess["finding_count"] == 1 and sess["assessment_ids"] == [aid]
    code, detail = _req(base, "GET", "/api/sessions/" + sess["id"])
    assert detail["assessment_ids"] == [aid] and detail["finding_count"] == 1
    assert detail["assessments"][0]["id"] == aid and detail["assessments"][0]["findings"] == 1
    # deleting the conversation also removes its linked findings/report
    code, out = _req(base, "DELETE", "/api/sessions/" + sess["id"])
    assert code == 200 and out["deleted_findings"] == 1
    code, f = _req(base, "GET", "/api/findings")
    assert f["total"] == 0
    code, a = _req(base, "GET", "/api/assessments")
    assert a["assessments"] == []
    # clear all history endpoint still works (and is non-destructive when empty)
    code, out = _req(base, "POST", "/api/history/clear", {})
    assert code == 200 and out["ok"] is True and "deleted" in out


def test_gui_slash_connect_models_effort_and_disconnect(gui_server):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    base, aid, tmp_path, env = gui_server

    class FakeHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            if self.path == "/v1/models":
                body = json.dumps({"object": "list", "data": [{
                    "id": "Test-Colab-Model", "context_length": 131072,
                    "supported_parameters": ["reasoning_effort"],
                    "reasoning": {"efforts": ["low", "mid", "high", "xhigh", "max"], "can_disable": True}}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            else:
                self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        provider_url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        code, res = _req(base, "POST", "/api/chat", {"text": f"/connect {provider_url} mycolab --api-key supersecret-xyz"})
        job = _poll_job(base, res["job_id"])
        assert job["status"] == "done", job
        assert "Connected mycolab" in job["reply"] and "Test-Colab-Model" in job["reply"], job["reply"]
        sid = job["session_id"]
        assert sid
        # secret never persists in messages or replies
        code, detail = _req(base, "GET", "/api/sessions/" + sid)
        blob = json.dumps(detail)
        assert "supersecret-xyz" not in blob and "[REDACTED]" in blob
        reg_path = tmp_path / "model_servers.json"
        assert reg_path.is_file()
        reg = json.loads(reg_path.read_text())["servers"]
        assert any(x["name"] == "mycolab" and x["api_key"] == "supersecret-xyz"
                   and x["effort"] == "max" for x in reg)  # strongest advertised tier

        # models view + state reflect the newly connected server via service hooks
        code, st = _req(base, "GET", "/api/state")
        assert any(p["name"] == "mycolab" and p["reachable"] for p in st["models"]["providers"])
        assert st["models"]["preferred"] == "mycolab"

        code, res = _req(base, "POST", "/api/chat", {"session_id": sid, "text": "/effort low"})
        job = _poll_job(base, res["job_id"])
        assert "set to low" in job["reply"]
        code, st = _req(base, "GET", "/api/state")
        assert st["effort"] == "low"

        code, res = _req(base, "POST", "/api/chat", {"session_id": sid, "text": "/models mycolab"})
        job = _poll_job(base, res["job_id"])
        assert "Pinned preferred model: mycolab" in job["reply"]

        code, res = _req(base, "POST", "/api/chat", {"session_id": sid, "text": "/disconnect mycolab"})
        job = _poll_job(base, res["job_id"])
        assert "Removed model server: mycolab" in job["reply"]
        code, st = _req(base, "GET", "/api/state")
        assert not any(p["name"] == "mycolab" for p in st["models"]["providers"])
    finally:
        srv.shutdown()


def test_gui_autonomy_traces_traffic_evidence_tools_and_extensions(gui_server):
    """New autonomy surfaces: planner state, graph/todolist/intents/budget, traces,
    traffic viewer, evidence replay (JSON+HTML), approvals, portable tool manager,
    skills/memory extensions, and mutation guards."""
    from agentic_kali.store import Store
    from agentic_kali.traffic import TrafficStore

    base, aid, tmp_path, _ = gui_server
    db = tmp_path / "webui.db"
    skills = tmp_path / "skills"
    skills.mkdir()
    (skills / "headers.md").write_text(
        "---\nname: Header Review\ndescription: missing CSP and security header checks\n"
        "tools: [curl]\ntriggers: [headers, csp]\n---\nCheck security headers.\n", encoding="utf-8")

    st = Store(db)
    fid = st.finding_records(aid)[0]["id"]
    ptid = "P-" + aid
    st.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "plan",
                      "status": "running", "payload": {"planner": True, "wakeups": 2,
                                                       "no_progress": 0,
                                                       "stop_reason": ""}, "attempts": 0})
    n1 = st.ensure_node(aid, "target", "http://example.test/", target="http://example.test/")
    n2 = st.ensure_node(aid, "endpoint", "/search", target="http://example.test/")
    st.add_graph_edge(aid, n1, n2, "has_endpoint")
    st.set_todo_item(ptid, "seek:http://example.test/", "Search for findings", status="done", order=1)
    st.set_todo_item(ptid, "verify:" + fid, "Verify finding", status="pending", order=2)
    st.create_budget(ptid, aid, max_turns=10, max_tool_calls=50, max_requests=100, max_tokens=5000)
    st.add_intent(ptid, aid, "recon", "http://example.test/", "recon target")
    ap_id = st.create_approval(ptid, aid, ["nmap", "-sV", "127.0.0.1"], reason="needs approval",
                               tool="nmap")
    st.put_memory("project", "csp-note", "missing CSP header observed")

    traffic = TrafficStore(st, tmp_path / "blobs")
    ex_id = traffic.record(assessment_id=aid, method="GET",
                           url="http://example.test/search?q=%3Csvg%2Fonload%3Dalert(1)%3E",
                           req_headers={"Authorization": "Bearer supersecret-token",
                                        "Cookie": "sid=secretcookie"},
                           req_body="q=<svg/onload=alert(1)>", status=200,
                           resp_headers={"Content-Type": "text/html", "Set-Cookie": "sid=abc"},
                           resp_body="<html>reflected: <svg/onload=alert(1)></html>")
    ev_id = traffic.evidence_from_exchange(ex_id, finding_id=fid)
    st.bind_finding_evidence(fid, ev_id, role="proof")
    st.close()

    # planner list + per-assessment state
    code, plist = _req(base, "GET", "/api/planner")
    assert code == 200 and any(a["id"] == aid for a in plist["planner"])
    code, ps = _req(base, "GET", "/api/planner/" + aid)
    assert code == 200
    assert ps["budget"]["max_turns"] == 10 and ps["budget"]["turns_used"] == 0
    assert len(ps["graph"]["nodes"]) == 2 and len(ps["graph"]["edges"]) == 1
    assert {t["step_id"] for t in ps["todo"]} >= {"seek:http://example.test/", "verify:" + fid}
    assert ps["intents"] and ps["intents"][0]["kind"] == "recon"
    assert any(ap["id"] == ap_id for ap in ps["approvals"])
    assert ps["traffic_count"] >= 1
    code, ps2 = _req(base, "GET", "/api/assessments/" + aid + "/planner")
    assert code == 200 and ps2["assessment"]["id"] == aid
    code, err = _req(base, "GET", "/api/planner/does-not-exist")
    assert code == 404

    # traces (list + search) and traffic (list + detail with masked secrets)
    code, tr = _req(base, "GET", "/api/traces?assessment=" + aid)
    assert code == 200 and tr["traces"]
    code, trq = _req(base, "GET", "/api/traces?query=example.test&limit=10")
    assert code == 200 and any("example.test" in (t.get("target") or "") for t in trq["traces"])
    code, tf = _req(base, "GET", "/api/traffic?assessment=" + aid)
    assert code == 200 and any(x["id"] == ex_id for x in tf["exchanges"])
    code, det = _req(base, "GET", "/api/traffic/" + ex_id)
    assert code == 200 and det["status"] == 200
    assert "reflected" in det["resp_body"]
    blob = json.dumps(det)
    assert "supersecret-token" not in blob and "secretcookie" not in blob
    code, err = _req(base, "GET", "/api/traffic/X-nope")
    assert code == 404

    # evidence replay JSON + HTML page (human verifiable, secrets masked)
    code, ev = _req(base, "GET", f"/api/findings/{fid}/evidence")
    assert code == 200
    assert ev["evidence"] and any(e["id"] == ev_id for e in ev["evidence"])
    assert ev["exchanges"] and ev["exchanges"][0]["id"] == ex_id
    assert "reflected" in ev["exchanges"][0]["resp_body"]
    code, html = _req(base, "GET", f"/findings/{fid}/evidence")
    assert code == 200 and "Reflected XSS in q" in html and ex_id in html
    assert "reflected" in html and "supersecret-token" not in html
    code, err = _req(base, "GET", "/api/findings/EV-nope/evidence")
    assert code == 404

    # approvals: decide once, then reject re-decision
    code, dec = _req(base, "POST", "/api/approvals/decide", {"id": ap_id, "decision": "approved"})
    assert code == 200 and dec["status"] == "approved" and dec["decided_by"] == "gui"
    code, err = _req(base, "POST", "/api/approvals/decide", {"id": ap_id, "decision": "denied"})
    assert code == 400
    code, err = _req(base, "POST", "/api/approvals/decide", {"id": ap_id, "decision": "maybe"})
    assert code == 400

    # portable tool manager: list/search; install requires explicit approval + pin
    code, pt = _req(base, "GET", "/api/tools/portable")
    assert code == 200 and pt["tools"] and pt["manifest_sha256"]
    assert any(t["name"] == "nuclei" for t in pt["tools"])
    code, ptq = _req(base, "GET", "/api/tools/portable?query=nuclei")
    assert code == 200 and all("nuclei" in (t["name"] + t["description"]).lower() for t in ptq["tools"])
    code, err = _req(base, "POST", "/api/tools/install", {"name": "nuclei"})
    assert code == 403
    code, res = _req(base, "POST", "/api/tools/install", {"name": "nuclei", "approved": True})
    assert code == 200 and res.get("status") != "installed"

    # capability map + read-only package search + resolution ladder endpoints
    code, caps = _req(base, "GET", "/api/tools/capabilities")
    assert code == 200 and len(caps["capabilities"]) >= 15
    assert caps["capabilities"]["port_scan"]["primary"] == "nmap"
    code, ps = _req(base, "GET", "/api/tools/package-search?q=nmap")
    assert code == 200 and ps["query"] == "nmap" and isinstance(ps.get("candidates"), list)
    code, lad = _req(base, "POST", "/api/tools/resolve", {"name": "sh"})
    assert code == 200 and lad["status"] == "resolved" and lad["rung"] == 1
    assert lad["sandbox"] is True and lad["attempts"][0]["rung"] == 1
    code, err = _req(base, "POST", "/api/tools/resolve", {"name": "sh"}, header=False)
    assert code == 403
    code, err = _req(base, "POST", "/api/tools/resolve", {"name": ""})
    assert code == 400

    # extensions: skills + memory + plugins state; memory add/compact
    code, ext = _req(base, "GET", "/api/extensions")
    assert code == 200 and any(s["name"] == "Header Review" for s in ext["skills"])
    assert any(m.get("mem_key") == "csp-note" for m in ext["memory"])
    assert ext["plugins_enabled"] is False
    code, added = _req(base, "POST", "/api/memory", {"text": "new note from GUI",
                                                     "scope": "project", "key": "gui-note"})
    assert code == 200 and added["ok"]
    code, err = _req(base, "POST", "/api/memory", {"text": "   "})
    assert code == 400
    code, ext2 = _req(base, "GET", "/api/extensions")
    assert any(m.get("mem_key") == "gui-note" for m in ext2["memory"])
    code, comp = _req(base, "POST", "/api/memory/compact", {"keep_per_scope": 100})
    assert code == 200 and "removed" in comp

    # new mutation routes still enforce the CSRF header
    code, err = _req(base, "POST", "/api/approvals/decide", {"id": ap_id, "decision": "denied"},
                     header=False)
    assert code == 403
    code, err = _req(base, "POST", "/api/memory", {"text": "csrf"}, header=False)
    assert code == 403


def test_gui_soc_blue_team_surfaces(gui_server):
    """SOC / blue-team surfaces: SIEM ingest -> alerts -> incident board ->
    defensive loop -> governed response execute/rollback -> kill switch ->
    purple simulation -> rules -> coverage -> audit chain -> CSRF guards."""
    base, aid, tmp_path, _ = gui_server
    code, html = _req(base, "GET", "/")
    assert code == 200 and "view-soc" in html and "SOC / Blue Team" in html

    code, ov = _req(base, "GET", "/api/soc/overview")
    assert code == 200 and "alerts" in ov and "telemetry" in ov
    assert ov["rules"] >= 14 and ov["kill_switch"] is False
    assert ov["audit_chain"]["ok"] is True

    code, rules = _req(base, "GET", "/api/soc/rules")
    assert code == 200 and len(rules["rules"]) >= 14

    # CSRF guard on SOC mutations
    code, _ = _req(base, "POST", "/api/soc/ingest", {"text": "x"}, header=False)
    assert code == 403

    # out-of-scope telemetry is surfaced and never alerted
    code, oos = _req(base, "POST", "/api/soc/ingest", {
        "kind": "auth", "source": "auth-gui",
        "lines": ["Jan  1 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"],
        "host": "198.51.100.9"})
    assert code == 200 and oos["in_scope"] == 0 and oos["alerts"] == []
    assert len(oos["out_of_scope"]) == 1
    assert oos["out_of_scope"][0]["message"] == "out of scope, no action taken"

    # in-scope brute force -> alert + incident
    lines = [f"Jan  1 10:00:{i:02d} local sshd[1]: Failed password for root from "
             f"203.0.113.9 port {40000 + i} ssh2" for i in range(6)]
    code, ing = _req(base, "POST", "/api/soc/ingest", {
        "kind": "auth", "source": "auth-gui", "lines": lines, "host": "127.0.0.1"})
    assert code == 200 and ing["in_scope"] == 6
    assert ing["alerts"] and ing["incidents"]
    alert_id = ing["alerts"][0]["id"]
    inc_id = ing["incidents"][0]["id"]

    code, alerts = _req(base, "GET", "/api/soc/alerts")
    assert code == 200 and any(a["id"] == alert_id for a in alerts["alerts"])
    code, incidents = _req(base, "GET", "/api/soc/incidents")
    assert code == 200 and any(i["id"] == inc_id for i in incidents["incidents"])
    code, inc = _req(base, "GET", "/api/soc/incidents/" + inc_id)
    assert code == 200 and inc["timeline"] and inc["compliance"]["frameworks"]

    # defensive planner loop on the alert (deterministic; observe-only default)
    code, def_res = _req(base, "POST", "/api/soc/defend",
                         {"alert_id": alert_id, "no_llm": True, "max_turns": 6})
    assert code == 200 and def_res["ok"] is True
    assert any(s["kind"] in ("investigate", "snapshot", "contain") for s in def_res["steps"])

    # response plan for the alert
    code, plan = _req(base, "GET", "/api/soc/response/plan?alert=" + alert_id)
    assert code == 200 and any(p["action"] == "snapshot_evidence" for p in plan["plan"])

    # policy: autonomous_low_risk -> SAFE block executes + verifies -> rollback
    code, pol = _req(base, "POST", "/api/soc/policy",
                     {"level": "autonomous_low_risk", "confidence_threshold": 0.5})
    assert code == 200 and pol["policy"]["level"] == "autonomous_low_risk"
    # shadow mode is the default -> preview only until an explicit live promotion
    code, exec_shadow = _req(base, "POST", "/api/soc/response/execute", {
        "action": "block_ip", "target": "127.0.0.1", "incident_id": inc_id,
        "params": {"indicator": "203.0.113.9", "ttl_s": 60}, "confidence": 0.95})
    assert code == 200 and exec_shadow["outcome"] == "shadow"
    code, promo = _req(base, "POST", "/api/soc/shadow",
                       {"action": "promote", "ttl_seconds": 600, "reason": "test"})
    assert code == 200 and promo["shadow"]["live"] is True
    code, exec_res = _req(base, "POST", "/api/soc/response/execute", {
        "action": "block_ip", "target": "127.0.0.1", "incident_id": inc_id,
        "params": {"indicator": "203.0.113.9", "ttl_s": 60}, "confidence": 0.95})
    assert code == 200 and exec_res["outcome"] == "verified" and exec_res["verified"] is True
    action_id = exec_res["action_id"]
    code, rb = _req(base, "POST", "/api/soc/response/rollback", {"action_id": action_id})
    assert code == 200 and rb["outcome"] == "rolled_back"

    # CAUTION action without approval only queues
    code, iso = _req(base, "POST", "/api/soc/response/execute", {
        "action": "isolate_host", "target": "127.0.0.1", "incident_id": inc_id,
        "params": {}, "confidence": 0.99})
    assert code == 200 and iso["outcome"] == "awaiting_approval" and iso["approval_id"]
    code, deny = _req(base, "POST", "/api/soc/response/approve",
                      {"approval_id": iso["approval_id"], "decision": "denied"})
    assert code == 200 and deny["decision"] == "denied"

    # kill switch on/off
    code, ks = _req(base, "POST", "/api/soc/killswitch", {"engaged": True})
    assert code == 200 and ks["engaged"] is True
    code, ov2 = _req(base, "GET", "/api/soc/overview")
    assert ov2["kill_switch"] is True
    code, ks2 = _req(base, "POST", "/api/soc/killswitch", {"engaged": False})
    assert code == 200 and ks2["engaged"] is False

    # purple-team simulation + coverage
    code, sim = _req(base, "POST", "/api/soc/purple/simulate",
                     {"technique": "T1110", "asset": "127.0.0.1"})
    assert code == 200 and sim["detected"] is True
    code, cov = _req(base, "GET", "/api/soc/coverage")
    assert code == 200 and cov["summary"]["purple_tests"] >= 1

    # rule add + toggle
    yaml_text = ("title: GUI Test Rule\nid: gui-test-rule\nlevel: low\nlogsource:\n"
                 "  category: authentication\ndetection:\n  selection:\n"
                 "    category: authentication\n    action: gui_marker\n"
                 "  condition: selection\ntags:\n  - attack.t1078\n")
    code, added = _req(base, "POST", "/api/soc/rules", {"text": yaml_text})
    assert code == 200 and added["rule_id"] == "gui-test-rule"
    code, tog = _req(base, "POST", "/api/soc/rules",
                     {"rule_id": "gui-test-rule", "enabled": False})
    assert code == 200 and tog["updated"] is True and tog["enabled"] is False

    # audit ledger intact + entries present
    code, audit = _req(base, "GET", "/api/soc/audit?limit=100")
    assert code == 200 and audit["chain"]["ok"] is True
    actions = {e["action"] for e in audit["entries"]}
    assert {"alert_created", "response_verified", "response_rolled_back",
            "kill_switch"} & actions

    # ---- unified planner campaigns + blue-team KPIs ----------------------
    assert "Unified planner campaigns" in html and "soc-kpis" in html
    code, kpis = _req(base, "GET", "/api/soc/kpis")
    assert code == 200
    assert kpis["alerts_total"] >= 1 and kpis["incidents_total"] >= 1
    assert "mttd" in kpis and "mttr_by_tier" in kpis
    assert kpis["rule_totals"]["purple_tests"] >= 1
    assert "red_to_blue_feedback" in kpis

    code, _ = _req(base, "POST", "/api/campaigns/plan",
                   {"objective": "monitor this environment", "targets": "127.0.0.1"},
                   header=False)
    assert code == 403, "campaign mutation routes enforce CSRF"

    code, plan = _req(base, "POST", "/api/campaigns/plan", {
        "objective": "assess and harden this asset", "targets": "127.0.0.1",
        "no_llm": True})
    assert code == 200 and plan["mode"] == "combined" and plan["campaign_id"]
    doms = [s["domain"] for s in plan["subplans"]]
    assert "red" in doms and "blue" in doms
    camp_id = plan["campaign_id"]

    code, replan = _req(base, "POST", "/api/campaigns/replan", {"campaign_id": camp_id})
    assert code == 200 and "plan" in replan

    code, camps = _req(base, "GET", "/api/campaigns")
    assert code == 200 and any(c["id"] == camp_id for c in camps["campaigns"])
    code, shown = _req(base, "GET", "/api/campaigns/" + camp_id)
    assert code == 200 and shown["id"] == camp_id and shown["mode"] == "combined"

    code, ran = _req(base, "POST", "/api/campaigns/run", {
        "objective": "triage this alert", "alert_id": alert_id, "no_llm": True,
        "max_rounds": 1})
    assert code == 200 and ran["ok"] is True and ran["mode"] == "blue"
    assert ran["rounds"] and ran["rounds"][0]["results"]
    assert ran["rounds"][0]["results"][0]["domain"] == "blue"
    assert ran["kpis"]["alerts_total"] >= 1


def test_gui_soc_operations_surfaces(gui_server):
    """Ingestion health/tail, dead letters, export, decoys, CMDB, workflows,
    integration allowlist, threat intel and behavior rules are exposed and
    default-deny / fail-closed where required."""
    base, aid, tmp_path, _ = gui_server

    code, h = _req(base, "GET", "/api/soc/ingest/health")
    assert code == 200 and "health" in h and "lag" in h

    log = tmp_path / "events.jsonl"
    log.write_text(json.dumps({"EventID": 4625, "Computer": "dc01",
                               "TargetUserName": "admin", "IpAddress": "203.0.113.9"}) + "\n"
                   + "not-json-syslog-garbage" + "\n")
    code, tail = _req(base, "POST", "/api/soc/ingest/tail",
                      {"path": str(log), "kind": "windows", "source_id": "gui-src"})
    assert code == 200 and tail["events"] == 1 and tail["lines"] == 2

    code, dl = _req(base, "GET", "/api/soc/ingest/dead-letters?source=gui-src")
    assert code == 200  # dead letters listing always succeeds

    code, exp = _req(base, "POST", "/api/soc/export", {"format": "sigma"})
    assert code == 200 and exp["format"] == "sigma" and exp["count"] >= 10

    # Local API path confinement: no arbitrary file read (tail) or write (export).
    code, _ = _req(base, "POST", "/api/soc/ingest/tail", {"path": "/etc/passwd"})
    assert code == 403
    code, _ = _req(base, "POST", "/api/soc/export",
                   {"format": "sigma", "out_dir": "/tmp/cyber-export-escape"})
    assert code == 403
    code, exp2 = _req(base, "POST", "/api/soc/export",
                      {"format": "sigma", "out_dir": "exports/sigma"})
    assert code == 200 and exp2["written"]

    code, dec = _req(base, "POST", "/api/soc/decoys", {"action": "deploy", "n_files": 2})
    assert code == 200 and dec["summary"]["total"] >= 2
    code, dec_list = _req(base, "GET", "/api/soc/decoys")
    assert code == 200 and len(dec_list["decoys"]) >= 2
    code, removed = _req(base, "POST", "/api/soc/decoys", {"action": "remove"})
    assert code == 200 and removed["summary"]["total"] == 0

    code, asset = _req(base, "POST", "/api/soc/assets", {
        "asset": "10.0.0.5", "criticality": 5, "owner": "sec",
        "asset_class": "database", "tags": ["prod"]})
    assert code == 200 and asset["asset"]["criticality"] == 5
    code, assets = _req(base, "GET", "/api/soc/assets")
    assert code == 200 and any(a["asset"] == "10.0.0.5" for a in assets["assets"])

    code, wf = _req(base, "POST", "/api/soc/workflows", {
        "action": "create", "name": "sweep", "task": "detect_sweep",
        "schedule_kind": "interval", "schedule_expr": "60"})
    assert code == 200 and wf["workflow"]["task"] == "detect_sweep"
    wid = wf["workflow"]["id"]
    code, run = _req(base, "POST", "/api/soc/workflows",
                     {"action": "run", "workflow_id": wid})
    assert code == 200 and run["run"]["status"] == "success"

    code, bad_int = _req(base, "POST", "/api/soc/workflows",
                         {"action": "create", "name": "bad", "task": "nope"})
    assert code == 400

    code, reg = _req(base, "POST", "/api/soc/integrations", {
        "action": "register", "system": "mock", "host": "api.example.com",
        "capabilities": ["notify"], "direction": "egress"})
    assert code == 200 and reg["system"]["system"] == "mock"
    code, allowed = _req(base, "POST", "/api/soc/integrations", {
        "action": "authorize", "system": "mock", "capability": "notify",
        "host": "api.example.com"})
    assert code == 200 and allowed["decision"]["allowed"] is True
    code, denied = _req(base, "POST", "/api/soc/integrations", {
        "action": "authorize", "system": "unknown-sys", "capability": "notify"})
    assert code == 200 and denied["decision"]["allowed"] is False

    code, imp = _req(base, "POST", "/api/soc/intel", {
        "action": "import", "source": "feed1", "payload": "1.2.3.4\nexample-bad.com\n"})
    assert code == 200 and imp["counts"]["added"] == 2
    code, intel = _req(base, "GET", "/api/soc/intel?source=feed1")
    assert code == 200 and len(intel["indicators"]) == 2

    code, beh = _req(base, "GET", "/api/soc/behaviors")
    assert code == 200 and beh["count"] >= 1


def test_gui_chat_attachments_and_busy_controls(gui_server):
    import base64
    base, aid, tmp_path, _ = gui_server
    code, html = _req(base, "GET", "/")
    assert code == 200 and 'id="file-input"' in html and 'id="busy-queue"' in html
    assert 'id="drop-overlay"' in html and 'id="busy-now"' in html and 'id="queued-bar"' in html
    code, js = _req(base, "GET", "/static/app.js")
    assert "addFiles" in js and "interruptAndSend" in js and "maybeSendQueued" in js
    raw = base64.b64encode(b"hello attachment body").decode()
    code, res = _req(base, "POST", "/api/chat", {
        "text": "summarize the attached notes",
        "attachments": [{"name": "notes2.txt", "type": "text/plain", "size": 21, "data": raw}],
    })
    assert code == 200 and res.get("job_id"), res
    job = _poll_job(base, res["job_id"])
    assert job["status"] == "done", job
    saved = list((tmp_path / "uploads").glob("*_notes2.txt"))
    assert saved and saved[0].read_text() == "hello attachment body"
    code, detail = _req(base, "GET", "/api/sessions/" + job["session_id"])
    blob = json.dumps(detail)
    assert "hello attachment body" in blob and "notes2.txt" in blob
    # invalid attachment is rejected with 400 (not a 500)
    code, err = _req(base, "POST", "/api/chat", {
        "text": "bad", "attachments": [{"name": "bad.bin", "data": "!!!!"}]})
    assert code == 400


def test_gui_model_change_auto_compacts_sessions_and_all_agents(gui_server):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    base, aid, tmp_path, _ = gui_server

    class FakeHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            if self.path == "/v1/models":
                body = json.dumps({"object": "list", "data": [{
                    "id": "New-Model", "context_length": 131072,
                    "supported_parameters": ["reasoning_effort"],
                    "reasoning": {"efforts": ["low", "mid", "high", "xhigh", "max"]}}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            else:
                self.send_response(404); self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Build a conversation with several turns (slash commands need no LLM).
        code, res = _req(base, "POST", "/api/chat", {"text": "/help"})
        job = _poll_job(base, res["job_id"])
        assert job["status"] == "done"
        sid = job["session_id"]
        for _ in range(3):
            code, res = _req(base, "POST", "/api/chat", {"session_id": sid, "text": "/help"})
            job = _poll_job(base, res["job_id"])
            assert job["status"] == "done"
        code, detail = _req(base, "GET", "/api/sessions/" + sid)
        before = len(detail["messages"])
        assert before >= 6

        # Switching/connecting a model triggers handoff compaction for all sessions.
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
        code, conn = _req(base, "POST", "/api/models/connect",
                          {"url": url, "name": "handoff-model", "api_key": "k"})
        assert code == 200 and conn["ok"]
        assert conn["handoff"]["applied"] is True
        assert conn["handoff"]["to"]["provider"] == "handoff-model"
        assert conn["handoff"]["to"]["model"] == "New-Model"
        assert any(x["session_id"] == sid for x in conn["handoff"]["sessions"])
        code, detail = _req(base, "GET", "/api/sessions/" + sid)
        msgs = detail["messages"]
        assert len(msgs) < before
        assert "Model handoff summary" in msgs[0]["content"]

        # Switching preferred back to mock also compacts + publishes a new brief.
        code, pref = _req(base, "POST", "/api/models/prefer", {"name": "mock"})
        assert code == 200 and pref["handoff"]["applied"] is True
        assert pref["handoff"]["to"]["provider"] == "mock"
        code, m = _req(base, "GET", "/api/models?force=1")
        assert m["last_handoff"]["applied"] is True
        assert m["last_handoff"]["to"]["provider"] == "mock"
        code, detail = _req(base, "GET", "/api/sessions/" + sid)
        assert "Model handoff summary" in detail["messages"][0]["content"]

        # The same session keeps working after the switch (new model active).
        code, res = _req(base, "POST", "/api/chat", {"session_id": sid, "text": "/help"})
        job = _poll_job(base, res["job_id"])
        assert job["status"] == "done" and "Talk normally" in job["reply"]
    finally:
        srv.shutdown()
