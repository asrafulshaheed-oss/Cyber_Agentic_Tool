"""Tests: chat slash commands (/connect, /models, /effort, /thinking, search providers),
history persistence + cascade delete, and the heterogeneous sub-agent swarm runner."""
import asyncio
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class _FakeProvider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/v1/models":
            body = json.dumps({"object": "list", "data": [{
                "id": "Test-Colab-Model", "context_length": 131072,
                "supported_parameters": ["reasoning_effort"],
                "reasoning": {"efforts": ["low", "high", "xhigh"], "can_disable": True},
                "architecture": {"input_modalities": ["text", "image"]},
            }]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        body = json.dumps({"choices": [{"message": {"content": "MOCK_OK"}}],
                           "usage": {"total_tokens": 3}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def fake_provider():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeProvider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/v1"
    finally:
        srv.shutdown()


def test_chat_slash_connect_key_redaction_and_models(tmp_path, monkeypatch, fake_provider):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "slash.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    from agentic_kali.chat import ChatSession
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope

    async def main():
        ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
        s = ChatSession(ctx, emit=lambda *a: None)
        r = await s.handle(f"/connect {fake_provider} mycolab --api-key supersecret-123")
        assert "Connected mycolab" in r and "Test-Colab-Model" in r, r
        assert "supersecret-123" not in r
        # Secret is never persisted in session history/messages.
        assert "supersecret-123" not in json.dumps(s.history)
        sid = s.session_id
        store_msgs = json.dumps(ctx.store.get_session(sid)["messages"])
        assert "supersecret-123" not in store_msgs and "[REDACTED]" in store_msgs
        reg_path = tmp_path / "model_servers.json"
        assert reg_path.is_file() and stat.S_IMODE(os.stat(reg_path).st_mode) == 0o600
        saved = json.loads(reg_path.read_text())["servers"]
        assert any(x["name"] == "mycolab" and x["api_key"] == "supersecret-123" and
                   x["model"] == "Test-Colab-Model" for x in saved)

        r = await s.handle("/models")
        assert "mycolab" in r and "Test-Colab-Model" in r and "131072" in r
        r = await s.handle("/models mycolab")
        assert "Pinned preferred model: mycolab" in r
        assert ctx.router.preferred == "mycolab"
        r = await s.handle("/servers")
        assert "mycolab" in r
        r = await s.handle("/disconnect mycolab")
        assert "Removed model server: mycolab" in r
        assert not any(x["name"] == "mycolab" for x in json.loads(reg_path.read_text())["servers"])
        r = await s.handle("/disconnect nope")
        assert "not a manually connected server" in r

        # Effort / thinking / search provider slash commands
        r = await s.handle("/effort low")
        assert "low" in r and ctx.router.effort_override == "low"
        r = await s.handle("/thinking off")
        assert "off" in r and ctx.router.effort_override == "off"
        r = await s.handle("/thinking on")
        assert "xhigh" in r and ctx.router.effort_override == "xhigh"
        r = await s.handle("/searchproviders")
        assert "exa" in r and "duckduckgo" in r
        r = await s.handle("/searchprovider bogus")
        assert "Unknown provider" in r
        r = await s.handle("/searchprovider duckduckgo")
        assert "duckduckgo" in r
        r = await s.handle("/help")
        assert "/connect" in r and "/thinking" in r and "/models" in r
        ctx.store.close()
    asyncio.run(main())


def test_store_delete_session_cascades_and_clear_history(tmp_path):
    from agentic_kali.store import Store
    st = Store(tmp_path / "h.db")
    aid = st.create_assessment("find bugs", {"targets": ["http://x"]})
    ev = st.add_evidence(aid, "websec-proof", "http://x", "proof")
    st.add_finding(aid, {"asset": "http://x", "title": "XSS", "severity": "high",
                         "confidence": 0.9, "detail": {"param": "q"}, "evidence_reference": ev})
    st.put_task(aid, {"task_id": "t1", "agent_type": "web", "objective": "web", "status": "completed",
                      "payload": {}, "result": {}})
    sid = st.create_session("first chat")
    st.add_message(sid, "user", "find bugs in http://x")
    st.add_message(sid, "assistant", "Done")
    st.set_session_meta(sid, "assessment_ids", [aid])
    st.set_session_meta(sid, "last_assessment_id", aid)
    assert st.delete_session(sid)
    assert st.get_session(sid) is None
    assert st.list_findings(aid) == [] and st.list_evidence(aid) == [] and st.list_tasks(aid) == []
    assert st.get_assessment(aid) is None

    aid2 = st.create_assessment("second", {})
    st.add_finding(aid2, {"asset": "http://y", "title": "SQLi", "severity": "high",
                          "confidence": 0.9, "detail": {"param": "id"}})
    sid2 = st.create_session("second chat")
    st.add_message(sid2, "user", "hi")
    counts = st.clear_history()
    assert counts["sessions"] == 1 and counts["assessments"] == 1 and counts["findings"] == 1
    assert st.list_sessions() == [] and st.list_assessments() == [] and st.counts()["findings"] == 0
    st.close()


def test_swarm_runner_parallel_heterogeneous_jobs_and_fault_isolation():
    from agentic_kali.swarm import SwarmAgent, SwarmRunner

    async def main():
        def make(name, sleep_s, fail=False):
            async def run():
                await asyncio.sleep(sleep_s)
                if fail:
                    raise RuntimeError("tool blew up")
                return {"findings": [{"title": name}], "requests": 2}
            return SwarmAgent(name, f"{name} specialist", f"job for {name}", run, phase="active")

        agents = [make("a", 0.20), make("b", 0.30), make("c", 0.05, fail=True),
                  make("d", 0.15), make("e", 0.10)]
        t0 = asyncio.get_running_loop().time()
        out = await SwarmRunner(width=4).run(agents)
        wall = asyncio.get_running_loop().time() - t0
        assert out["completed"] == 4 and out["failed"] == 1
        assert out["max_concurrent"] >= 2
        assert out["width"] == 4 and wall < 0.55  # parallel, not 0.8s serial sum
        assert out["speedup"] > 1.3
        assert len(out["findings"]) == 4
        rec_c = next(a for a in out["agents"] if a["name"] == "c")
        assert rec_c["status"] == "failed" and "tool blew up" in rec_c["error"]

        # width=1 runs strictly sequentially
        out1 = await SwarmRunner(width=1).run([make("x", 0.05), make("y", 0.05)])
        assert out1["max_concurrent"] == 1 and out1["speedup"] <= 1.05
    asyncio.run(main())


class _ToolFakeProvider(BaseHTTPRequestHandler):
    requests_seen = []

    def log_message(self, *a):
        pass

    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/models":
            self._json({"object": "list", "data": [{"id": "Tool-Model", "context_length": 131072,
                        "supported_parameters": ["tools", "reasoning_effort"],
                        "reasoning": {"efforts": ["low", "high", "xhigh"]}}]})
        else:
            self.send_response(404); self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        _ToolFakeProvider.requests_seen.append(body)
        msgs = body.get("messages") or []
        has_tool_result = any(m.get("role") == "tool" for m in msgs)
        if body.get("tools") and not has_tool_result:
            self._json({"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "get_findings", "arguments": "{}"}}]}}],
                "usage": {"total_tokens": 20}})
            return
        if body.get("tools"):
            content = "CHAT_TOOL_FINAL: it is a reflected XSS."
        else:
            content = "NATURAL_SCAN_REPLY: I checked it and found things worth looking at."
        self._json({"choices": [{"message": {"role": "assistant", "content": content}}],
                    "usage": {"total_tokens": 15}})


def test_followup_questions_are_normal_chat_not_scans(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "conv.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    from agentic_kali.chat import ChatSession, wants_scan
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope

    assert wants_scan("find vulnerabilities or bugs for https://public-firing-range.appspot.com/")
    assert wants_scan("scan 127.0.0.1")
    assert not wants_scan("bro, you find that vulnerability? explain the vulnerability")
    assert not wants_scan("Explain the top finding in simple terms")
    assert not wants_scan("How can I exploit the top finding in this authorized lab?")
    assert not wants_scan("How do I fix it?")
    assert not wants_scan("what did you find?")

    async def main():
        ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
        aid = ctx.store.create_assessment("find bugs", {"targets": ["http://lab"]})
        ev = ctx.store.add_evidence(aid, "websec-proof", "http://lab/search", "payload reflected raw")
        ctx.store.add_finding(aid, {
            "asset": "http://lab/search", "title": "Reflected XSS in parameter 'q'", "severity": "high",
            "confidence": 0.95, "validation_status": "validated", "category": "xss",
            "cwe": "CWE-79", "owasp": "A03:2021 Injection",
            "explanation": "The q parameter is echoed into the page without escaping.",
            "impact": "An attacker can run JavaScript in a victim's browser.",
            "remediation": "Encode output and add a Content-Security-Policy.",
            "detail": {"param": "q", "payload": "<svg/onload=alert(1)>",
                       "evidence": "payload reflected raw", "url": "http://lab/search?q=x"},
            "evidence_reference": ev, "source_tool": "websec"})
        calls = {"n": 0}

        class FakeOrch:
            def __init__(self, c): self.ctx = c
            async def run_assessment(self, objective, targets):
                calls["n"] += 1
                return {"assessment_id": aid, "tasks": [], "findings": [], "report": {}}

        s = ChatSession(ctx, orchestrator_factory=lambda: FakeOrch(ctx), emit=lambda *a: None)
        s.assessment_ids = [aid]
        r = await s.handle("bro, you find that vulnerability? explain the vulnerability")
        assert calls["n"] == 0, "follow-up question must NOT trigger a scan"
        assert "which target" not in r.lower()
        assert "Reflected XSS" in r and "without escaping" in r and "payload reflected raw" in r
        r = await s.handle("How can I exploit it in this authorized lab?")
        assert calls["n"] == 0 and "<svg/onload=alert(1)>" in r and "http://lab/search" in r
        r = await s.handle("How do I fix it?")
        assert calls["n"] == 0 and "Content-Security-Policy" in r
        # pending confirmation can be cancelled naturally
        r = await s.handle("scan http://example.com/")
        assert "Before I scan" in r
        r = await s.handle("no, cancel")
        assert "cancelled" in r.lower() and not s.pending_targets
        ctx.store.close()
    asyncio.run(main())


def test_conversational_tool_loop_and_natural_scan_reply(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    _ToolFakeProvider.requests_seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ToolFakeProvider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from agentic_kali.chat import ChatSession
        from agentic_kali.cli import build_runtime
        from agentic_kali.config import Settings
        from agentic_kali.models_gateway import ModelRouter, OpenAICompatProvider
        from agentic_kali.security import Scope

        async def main():
            ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
            aid = ctx.store.create_assessment("find bugs", {"targets": ["http://lab"]})
            ctx.store.add_finding(aid, {
                "asset": "http://lab/search", "title": "Reflected XSS", "severity": "high",
                "confidence": 0.9, "validation_status": "validated", "category": "xss",
                "explanation": "Unescaped reflection", "impact": "Script runs", "remediation": "Encode",
                "detail": {"param": "q", "payload": "<svg/onload=alert(1)>", "evidence": "raw"}})
            url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            ctx.router = ModelRouter([OpenAICompatProvider("fake", url, model="Tool-Model")])
            await ctx.router.refresh_health()
            scan_calls = {"n": 0}

            class FakeOrch:
                def __init__(self, c): self.ctx = c
                async def run_assessment(self, objective, targets):
                    scan_calls["n"] += 1
                    return {"assessment_id": aid, "tasks": [{"id": "t1"}], "findings": [{
                        "title": "Reflected XSS", "severity": "high", "asset": "http://lab/search",
                        "error": ""}], "model_summary": "XSS found"}

            s = ChatSession(ctx, orchestrator_factory=lambda: FakeOrch(ctx), emit=lambda *a: None)
            s.assessment_ids = [aid]
            # conversational follow-up → LLM calls get_findings tool, passes result back, final answer
            r = await s.handle("Explain the top finding in simple terms")
            assert r == "CHAT_TOOL_FINAL: it is a reflected XSS."
            assert len(_ToolFakeProvider.requests_seen) >= 2
            first = _ToolFakeProvider.requests_seen[0]
            tools = first.get("tools") or []
            names = {t["function"]["name"] for t in tools}
            for want in ("get_findings", "get_report", "http_probe", "run_assessment",
                         "websearch", "webfetch", "run_shell", "read_file"):
                assert want in names
            second = _ToolFakeProvider.requests_seen[1]
            tool_msgs = [m for m in second["messages"] if m.get("role") == "tool"]
            assert tool_msgs and "Reflected XSS" in tool_msgs[0]["content"]
            assert scan_calls["n"] == 0  # a question never triggers a scan
            # actual scan request → orchestrator runs, then LLM writes a natural reply (not the rigid template)
            r = await s.handle("scan 127.0.0.1")
            assert scan_calls["n"] == 1
            assert r.startswith("NATURAL_SCAN_REPLY")
            assert aid in r and "Done. Assessment" not in r
            assert "finding(s) saved" in r
            ctx.store.close()
        asyncio.run(main())
    finally:
        srv.shutdown()
