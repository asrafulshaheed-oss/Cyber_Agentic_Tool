"""Tests for Token Harbor gateway features, WebSec engine (local vulnerable lab),
sessions/compaction/permissions, file tools, reporting and CLI parsing.

No external network is used: a local ThreadingHTTPServer provides both a fake
OpenAI-compatible provider (key fallback + reasoning_effort) and a deliberately
vulnerable lab site for the web assessment engine.
"""
import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# fake OpenAI-compatible provider: first key 429, second key succeeds
# ---------------------------------------------------------------------------
class _FakeLLM(BaseHTTPRequestHandler):
    seen_bodies = []
    seen_auth = []
    require_key = "good-key"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/models":
            self._json(200, {"object": "list", "data": [{
                "id": "deepseek-v4.1-flash:free", "context_length": 1048576,
                "supported_parameters": ["max_tokens", "reasoning_effort"],
                "reasoning": {"efforts": ["low", "medium", "high", "xhigh"], "can_disable": True},
            }]})
        else:
            self.send_response(404); self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n)
        auth = self.headers.get("Authorization", "")
        _FakeLLM.seen_auth.append(auth)
        if auth != f"Bearer {_FakeLLM.require_key}":
            self._json(429, {"error": {"message": "free tier quota reached"}})
            return
        body = json.loads(raw.decode() or "{}")
        _FakeLLM.seen_bodies.append(body)
        self._json(200, {"choices": [{"message": {"role": "assistant", "content": "PONG",
                                                  "reasoning_content": "thinking"}}],
                         "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}})


def test_gateway_effort_and_key_fallback(monkeypatch):
    _FakeLLM.seen_bodies = []
    _FakeLLM.seen_auth = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeLLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from agentic_kali.models_gateway import OpenAICompatProvider, RouteRequest, ModelRouter
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1"

        async def main():
            p = OpenAICompatProvider("th", url, api_key="bad-key",
                                     fallback_keys=["good-key"], model="deepseek-v4.1-flash:free",
                                     effort="xhigh")
            assert "bad-key" not in repr(p) and "good-key" not in repr(p)
            caps = await p.health()
            assert caps.reachable and caps.context_window == 1048576
            assert "xhigh" in caps.efforts and "off" in caps.efforts
            r = await p.chat([{"role": "user", "content": "ping"}], max_tokens=50)
            assert r.text == "PONG" and r.reasoning == "thinking"
            assert _FakeLLM.seen_auth[0] == "Bearer bad-key"
            assert _FakeLLM.seen_auth[-1] == "Bearer good-key"
            body = _FakeLLM.seen_bodies[-1]
            assert body["reasoning_effort"] == "xhigh"
            # per-call override (max is a first-class tier now) and off omits the parameter
            await p.chat([{"role": "user", "content": "ping"}], effort="max")
            assert _FakeLLM.seen_bodies[-1]["reasoning_effort"] == "max"
            await p.chat([{"role": "user", "content": "ping"}], effort="off")
            assert "reasoning_effort" not in _FakeLLM.seen_bodies[-1]
            # router applies effort_override and records persisted usage
            router = ModelRouter([p])
            await router.refresh_health()
            router.effort_override = "low"
            r2 = await router.chat([{"role": "user", "content": "ping"}],
                                   req=RouteRequest(complexity="complex", purpose="test"))
            assert r2.provider == "th" and _FakeLLM.seen_bodies[-1]["reasoning_effort"] == "low"
            assert router.metrics["th"]["calls"] == 1
        asyncio.run(main())
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# local deliberately vulnerable lab for the WebSec engine
# ---------------------------------------------------------------------------
class _Lab(BaseHTTPRequestHandler):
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
        import urllib.parse
        p = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(p.query)
        path = p.path
        if path == "/":
            self._send(200, """
              <html><title>Vuln Lab</title>
              <form method="get" action="/search"><input name="q"></form>
              <form method="post" action="/doLogin"><input name="uid"><input name="passw" type="password"></form>
              <a href="/search?q=apple">search</a><a href="/go?next=/home">go</a>
              <a href="/read?file=readme.txt">read</a><a href="/attr?q=x">attr</a>
              <a href="/safeattr?q=x">safeattr</a><a href="/comment?q=x">comment</a>
              <a href="/scriptjs?q=x">script</a><a href="/api/search?q=apple">api search</a>
              <script src="/app.js"></script></html>""")
        elif path == "/app.js":
            self._send(200, 'const api="/api/login"; const users="/api/Users";', "application/javascript")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /ftp/\n", "text/plain")
        elif path == "/search":
            v = q.get("q", [""])[0]
            self._send(200, f"<html><body><h1>Results</h1><p>No results for {v}</p></body></html>")
        elif path == "/attr":
            v = q.get("q", [""])[0]
            self._send(200, f'<html><body><div title="{v}">x</div></body></html>')
        elif path == "/safeattr":
            import html as _h
            v = _h.escape(q.get("q", [""])[0])
            self._send(200, f'<html><body><div title="{v}">safe</div></body></html>')
        elif path == "/comment":
            v = q.get("q", [""])[0]
            self._send(200, f"<html><body><!-- {v} --></body></html>")
        elif path == "/scriptjs":
            v = q.get("q", [""])[0]
            self._send(200, f"<html><body><script>var x = '{v}';</script></body></html>")
        elif path == "/go":
            self._send(302, "", headers={"Location": q.get("next", ["/"])[0]})
        elif path == "/read":
            f = q.get("file", [""])[0]
            if "etc/passwd" in f:
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            else:
                self._send(200, "readme", "text/plain")
        elif path == "/api/search":
            v = q.get("q", [""])[0]
            if v.endswith("'"):
                self._send(200, "You have an error in your SQL syntax near ''", "text/plain")
            else:
                self._send(200, '{"results": []}', "application/json")
        elif path == "/api/Users":
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer tok_abcdefghijklmnopqrstuvwxyz":
                self._send(200, json.dumps({"data": [
                    {"id": 1, "email": "admin@lab.test", "password": "hash_secret", "role": "admin"},
                    {"id": 2, "email": "bob@lab.test", "password": "hash2", "role": "customer"}]}),
                    "application/json")
            else:
                self._send(401, "<html>Unauthorized</html>")
        elif path == "/.env":
            self._send(200, "DB_PASSWORD=labsecret\nAPI_KEY=labkey123\n", "text/plain")
        elif path == "/ftp/":
            self._send(200, "<html><head><title>listing directory /ftp/</title></head><body>"
                            "<a href='secret.md'>secret.md</a><a href='notes.txt'>notes.txt</a></body></html>")
        elif path == "/ftp/secret.md":
            self._send(200, "# Secret\nThis document is confidential!\n", "text/plain")
        elif path == "/ftp/notes.txt":
            self._send(200, "notes", "text/plain")
        else:
            self._send(404, "<html>not found</html>")

    def do_POST(self):
        import urllib.parse
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode() if n else ""
        if self.path == "/doLogin":
            form = urllib.parse.parse_qs(raw)
            uid = form.get("uid", [""])[0]
            if "' OR '1'='1' -- " in uid:
                self._send(302, "", headers={"Location": "/dashboard",
                                             "Set-Cookie": "session=abc123456789; HttpOnly"})
            else:
                self._send(200, "<html>Invalid credentials</html>")
        elif self.path == "/api/login":
            try:
                data = json.loads(raw or "{}")
            except Exception:
                data = {}
            email = str(data.get("email") or "")
            if "' OR 1=1--" in email:
                self._send(200, json.dumps({"authentication": {
                    "token": "tok_abcdefghijklmnopqrstuvwxyz", "umail": "admin@lab.test"}}),
                    "application/json")
            else:
                self._send(401, "Invalid email or password.")
        else:
            self._send(404, "")


def test_websec_engine_finds_and_exploits_local_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from agentic_kali.config import Settings
        from agentic_kali.models_gateway import MockProvider, ModelRouter
        from agentic_kali.security import Scope, ScopeManager
        from agentic_kali.websec_engine import WebSecEngine

        class Ctx:
            pass

        ctx = Ctx()
        ctx.settings = Settings(project_root=tmp_path)
        ctx.settings.web_timeout = 5
        ctx.settings.scan_rate = 60
        ctx.settings.max_pages = 8
        ctx.settings.max_points = 16
        ctx.settings.web_budget = 30
        ctx.scope_manager = ScopeManager(Scope(allow_localhost=True))
        ctx.router = ModelRouter([MockProvider()])

        async def main():
            res = await WebSecEngine(ctx).run(f"http://127.0.0.1:{port}/", "A-lab")
            return res
        res = asyncio.run(main())
        by_cat = {}
        for f in res["findings"]:
            by_cat.setdefault(f["category"], []).append(f)
        titles = " | ".join(f["title"] for f in res["findings"])
        # --- XSS (true positives in body, attribute, comment, script) ---
        xss_assets = " ".join(f["asset"] for f in by_cat.get("xss", []))
        for p in ("/search", "/attr", "/comment", "/scriptjs"):
            assert p in xss_assets, f"missed XSS on {p}: {xss_assets}\n{titles}"
        # false positive guard: HTML-escaped reflection must NOT be reported as XSS
        assert "/safeattr" not in xss_assets, f"false positive XSS on /safeattr: {xss_assets}"
        # --- SQLi: error-based API + form auth bypass + JSON API chain ---
        sqli_titles = " | ".join(f["title"] for f in by_cat.get("sqli", []))
        assert "error-based" in sqli_titles
        auth_bypass = by_cat.get("sqli_auth_bypass", [])
        assert any("login form" in f["title"] for f in auth_bypass)
        assert any("JSON login API" in f["title"] for f in auth_bypass)
        # token must never be written into finding/evidence proof
        for f in by_cat.get("sqli_auth_bypass", []):
            assert "tok_abcdefghijklmnopqrstuvwxyz" not in json.dumps(f)
        api = by_cat.get("api_exposure", [])
        assert any("Broken access control" in f["title"] for f in api)
        for f in api:
            blob = json.dumps(f)
            assert "admin@lab.test" not in blob and "hash_secret" not in blob
        # --- open redirect, path traversal, dir listing, .env, headers ---
        assert by_cat.get("open_redirect"), titles
        assert by_cat.get("path_traversal"), titles
        assert any("Directory listing" in f["title"] and f["severity"] == "high"
                   for f in by_cat.get("dir_listing", [])), titles
        assert any(".env" in f["title"] for f in by_cat.get("exposed_files", [])), titles
        assert by_cat.get("headers") and by_cat.get("clickjacking")
        # stats are present and bounded
        st = res["stats"]
        assert st["http_requests"] > 10 and st["injection_points"] > 0
        assert st["llm_plan"]["error"]  # mock provider -> deterministic fallback recorded
        # --- specialist sub-agent swarm worked in parallel on different jobs ---
        sw = st["swarm"]
        names = {a["name"] for a in sw["agents"]}
        for want in ("passive-auditor", "llm-planner", "xss-agent-1", "sqli-agent",
                     "auth-bypass-agent", "redirect-agent", "traversal-agent",
                     "api-exposure-agent", "csrf-agent", "llm-analyst"):
            assert want in names, f"missing sub-agent {want}: {sorted(names)}"
        assert sw["total_agents"] >= 10 and sw["failed"] == 0
        assert sw["phases"]["active"]["max_concurrent"] >= 2
        assert all(a["job"] and a["role"] and a["status"] == "completed" for a in sw["agents"])
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# store dedupe / sessions / usage, chat permissions & compaction
# ---------------------------------------------------------------------------
def test_store_sessions_meta_usage_and_finding_dedupe(tmp_path):
    from agentic_kali.store import Store
    st = Store(tmp_path / "s.db")
    aid = st.create_assessment("lab", {"targets": ["x"]})
    f = {"asset": "http://x/search", "title": "Reflected XSS", "severity": "high",
         "confidence": 0.9, "detail": {"param": "q"}}
    id1 = st.add_finding(aid, f)
    id2 = st.add_finding(aid, dict(f, confidence=0.95))
    assert id1 == id2 and len(st.list_findings(aid)) == 1
    assert st.list_findings(aid)[0]["confidence"] == 0.95
    sid = st.create_session("First chat")
    st.add_message(sid, "user", "hi")
    st.add_message(sid, "assistant", "hello")
    assert st.list_sessions()[0]["messages"] == 2
    st.set_session_meta(sid, "confirmed_targets", ["http://x"])
    assert st.get_session_meta(sid, "confirmed_targets") == ["http://x"]
    assert st.rename_session(sid, "Renamed") and st.get_session(sid)["title"] == "Renamed"
    st.add_usage("token_harbor", "deepseek-v4.1-flash:free",
                 {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}, 1200.0, "web-plan")
    st.add_usage("token_harbor", "deepseek-v4.1-flash:free",
                 {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}, 1800.0, "web-analysis")
    u = st.usage_summary()
    assert u["total_tokens"] == 45
    key = "token_harbor/deepseek-v4.1-flash:free"
    assert u["by_model"][key]["calls"] == 2 and u["by_model"][key]["avg_latency_ms"] == 1500.0
    assert st.delete_session(sid) and st.get_session(sid) is None
    st.close()


def test_chat_permission_ask_persistence_and_compaction(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "c.db"))
    from agentic_kali.chat import ChatSession
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope

    class FakeOrch:
        def __init__(self, ctx):
            self.ctx = ctx
        async def run_assessment(self, objective, targets):
            aid = self.ctx.store.create_assessment(objective, {"targets": targets})
            return {"assessment_id": aid, "tasks": [], "findings": [], "report": {}}

    async def main():
        ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
        st = ChatSession(ctx, orchestrator_factory=lambda: FakeOrch(ctx), emit=lambda *a: None)
        st.permission = "ask"
        r = await st.handle("scan 127.0.0.1")
        assert "Permission mode is 'ask'" in r and st.last_assessment_id == ""
        r = await st.handle("yes")
        assert "Done. Assessment" in r and st.last_assessment_id
        sid = st.session_id
        assert sid and ctx.store.get_session(sid)["messages"]
        # resume in a new session object restores history + last assessment id
        st2 = ChatSession(ctx, emit=lambda *a: None, session_id=sid)
        assert st2.last_assessment_id == st.last_assessment_id
        assert len(st2.history) == len(st.history) >= 4
        # permission persists
        st2.permission = "ask"; st2._persist_meta()
        st3 = ChatSession(ctx, emit=lambda *a: None, session_id=sid)
        assert st3.permission == "ask"
        # compaction: force with small synthetic history, keeps recent 4 and writes checkpoint
        r_todo = await st3.handle("/todo fix the login form")
        assert "To-do 1 added" in r_todo
        todos = ctx.store.get_session_meta(sid, "todos", [])
        assert todos and todos[0]["text"] == "fix the login form"
        r_done = await st3.handle("/todo done 1")
        assert "[x]" in r_done
        assert ctx.store.get_session_meta(sid, "todos")[0]["done"] is True
        st3.history = [{"role": "user", "content": "x" * 500},
                       {"role": "assistant", "content": "y" * 500}] * 5
        msg = await st3.compact(force=True)
        assert "Compacted" in msg and len(st3.history) == 5
        assert "Conversation summary" in st3.history[0]["content"]
        cdir = tmp_path / "compactions"
        assert cdir.exists() and list(cdir.glob("*.json"))
        ctx.store.close()
    asyncio.run(main())


def test_write_edit_file_tools_confined(tmp_path):
    from agentic_kali.search_tools import WorkspaceError, edit_file, write_file
    res = write_file(tmp_path, "sub/hello.txt", "hello world\n")
    assert res["created"] and res["bytes"] == 12
    e = edit_file(tmp_path, "sub/hello.txt", "world", "there")
    assert e["replacements"] == 1
    assert (tmp_path / "sub/hello.txt").read_text() == "hello there\n"
    with pytest.raises(ValueError):
        edit_file(tmp_path, "sub/hello.txt", "missing", "x")
    with pytest.raises(WorkspaceError):
        write_file(tmp_path, "../escape.txt", "no")
    with pytest.raises(WorkspaceError):
        write_file(tmp_path, ".", "no")


def test_ddg_redirect_url_decoded(monkeypatch):
    import agentic_kali.research as R
    html = (b'<a rel="nofollow" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fdocs%3Fa%3D1" '
            b'class="result-link">Docs</a>')
    async def fake_backoff(url, headers, timeout, cap, retries=2):
        return 200, html, {}
    monkeypatch.setattr(R, "_get_with_backoff", fake_backoff)
    async def main():
        p = next(x for x in R.default_search_providers() if x.id == "duckduckgo")
        out = await p.execute("docs", 3, 10)
        assert out and out[0].url == "https://example.org/docs?a=1"
        assert out[0].source_domain == "example.org"
    asyncio.run(main())


def test_report_contains_summary_evidence_and_fixes():
    from agentic_kali.reporting import build_report, to_html, to_markdown
    aid = "A-1"
    findings = [{"asset": "http://x/search", "title": "Reflected XSS in q", "severity": "high",
                 "confidence": 0.95, "validation_status": "validated", "category": "xss",
                 "cwe": "CWE-79", "owasp": "A03", "explanation": "Input echoed unescaped",
                 "impact": "Script runs in victim browser",
                 "remediation": "Encode output and add CSP",
                 "detail": {"param": "q", "payload": "<svg/onload=alert(1)>",
                            "evidence": "GET /search?q=... -> payload unescaped", "url": "http://x/search?q=..."}}]
    evidence = [{"kind": "summary", "body": json.dumps({"summary": "Plain summary", "next_steps": ["Fix XSS"]})}]
    tasks = [{"id": "t1", "agent_type": "web", "status": "completed", "objective": "web",
              "result_json": json.dumps({"statistics": {"http_requests": 20, "elapsed_s": 3.5,
                            "llm_plan": {"provider": "token_harbor", "model": "m", "latency_ms": 1000, "tokens": 50}}})}]
    rep = build_report({"id": aid, "objective": "find bugs", "status": "complete"}, findings, evidence, tasks)
    md = to_markdown(rep)
    assert "Plain summary" in md and "Encode output" in md and "Evidence (from the target)" in md
    assert "Payload used" in md and "Scan Metrics" in md and "token_harbor" in md
    html = to_html(rep)
    assert "Plain summary" in html and "Reflected XSS" in html


def test_cli_parser_new_commands():
    from agentic_kali.cli import build_parser
    p = build_parser()
    a = p.parse_args(["run", "find bugs", "--quiet", "--allow-domain", "example.com", "--effort", "max"])
    assert a.cmd == "run" and a.quiet and a.effort == "max" and a.allow_domain == ["example.com"]
    a2 = p.parse_args(["session", "list"])
    assert a2.session_cmd == "list"
    a3 = p.parse_args(["stats", "--json"])
    assert a3.json is True
    a4 = p.parse_args(["model", "rm", "colab-1"])
    assert a4.model_cmd == "rm" and a4.target == "colab-1"
    a5 = p.parse_args(["assess", "--objective", "x", "--target", "https://example.com", "--effort", "xhigh"])
    assert a5.effort == "xhigh"
