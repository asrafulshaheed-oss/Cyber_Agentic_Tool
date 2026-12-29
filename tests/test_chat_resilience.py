"""Chat-agent resilience: tool-loop budgets, final wrap-up, explicit errors,
truncated tool arguments, tool-call id normalisation, per-call timeouts,
finish_reason parsing, streaming idle timeouts and the WebUI job watchdog.

Regression coverage for the "agent stops mid-task with a Model note" and
"model looks stuck / silently falls back to offline" bugs.
"""
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.chat import ChatSession
from agentic_kali.cli import build_runtime
from agentic_kali.config import Settings
from agentic_kali.models_gateway import (
    ChatResult,
    ModelCapabilities,
    ModelRouter,
    OpenAICompatProvider,
    Provider,
)
from agentic_kali.security import Scope

os.environ.setdefault("AGENTIC_KALI_OFFLINE", "1")


def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "chat_resilience.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    return build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))


class FakeRouter:
    """Scripted router: each chat() call pops the next ChatResult or raises it."""

    def __init__(self, responses, *, errors=None):
        self.responses = list(responses)
        self.calls = []
        self.providers = [SimpleNamespace(name="fake")]
        self._errors = errors or {}

    async def chat(self, messages, **kw):
        self.calls.append({"messages": [dict(m) for m in messages], "kw": dict(kw)})
        if not self.responses:
            raise AssertionError("FakeRouter: no scripted response left")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def last_errors(self):
        return dict(self._errors)


class SlowRouter(FakeRouter):
    async def chat(self, messages, **kw):
        self.calls.append({"messages": messages, "kw": kw})
        await asyncio.sleep(3.0)


def _tool_call(name="get_findings", args="{}", cid="c1"):
    return {"id": cid, "type": "function",
            "function": {"name": name, "arguments": args}}


def _tool_result(name="get_findings", args="{}", cid="c1", text="working"):
    return ChatResult(text=text, provider="fake", model="m",
                      tool_calls=[_tool_call(name, args, cid)], finish_reason="tool_calls")


def _final(text="FINAL ANSWER", **kw):
    return ChatResult(text=text, provider="fake", model="m", finish_reason="stop", **kw)


def _session(ctx, activities=None):
    s = ChatSession(ctx, emit=lambda *a: None)
    if activities is not None:
        s.activity_sink = lambda rec: activities.append(rec)
    return s


# ---------------------------------------------------------------------------
# tool-loop budget + wrap-up
# ---------------------------------------------------------------------------
def test_tool_loop_continues_past_five_rounds(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        router = FakeRouter([_tool_result(cid=f"c{i}", text=f"step {i}") for i in range(7)]
                            + [_final("FINAL ANSWER")])
        ctx.router = router
        acts = []
        s = _session(ctx, acts)
        out = await s._chat_with_tools("explain the issue")
        assert out == "FINAL ANSWER"
        assert len(router.calls) == 8  # 7 tool rounds + final answer (old cap was 5)
        assert all(c["kw"].get("tools") for c in router.calls[:7])
        assert any(a["kind"] == "message" for a in acts)
        ctx.store.close()
    asyncio.run(main())


def test_budget_exhaustion_forces_final_tool_free_wrapup(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        router = FakeRouter([_tool_result(cid="a", text="note one"),
                             _tool_result(cid="b", text="Let me chase both."),
                             _final("WRAPPED FINAL")])
        ctx.router = router
        acts = []
        s = _session(ctx, acts)
        out = await s._chat_with_tools("explain", max_rounds=2)
        assert out == "WRAPPED FINAL"
        assert len(router.calls) == 3
        assert router.calls[0]["kw"].get("tools") and router.calls[1]["kw"].get("tools")
        assert router.calls[2]["kw"].get("tools") is None
        last_msg = router.calls[2]["messages"][-1]
        assert last_msg["role"] == "user" and "budget reached" in last_msg["content"].lower()
        assert any(a["title"] == "Wrapping up" for a in acts)
        ctx.store.close()
    asyncio.run(main())


def test_budget_exhaustion_without_wrapup_never_returns_bare_note(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        note = "Two useful facts just landed. Let me chase both."
        router = FakeRouter([_tool_result(cid="a", text="working"),
                             _tool_result(cid="b", text=note),
                             RuntimeError("wrap-up failed")])
        ctx.router = router
        s = _session(ctx)
        out = await s._chat_with_tools("explain", max_rounds=2)
        assert note in out
        assert "step budget reached" in out.lower()
        assert out != note  # never silently return the mid-task note as the answer
        ctx.store.close()
    asyncio.run(main())


# ---------------------------------------------------------------------------
# explicit errors instead of silent offline fallback
# ---------------------------------------------------------------------------
def test_real_model_failure_reports_error_instead_of_offline_answer(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        ctx.router = FakeRouter([RuntimeError(
            "all providers failed; last error: request timed out")])
        s = _session(ctx)
        out = await s._chat_with_tools("explain")
        assert "model call failed" in out.lower()
        assert "request timed out" in out
        # Configured real provider fell back to the offline mock -> explicit error too.
        ctx.router = FakeRouter([ChatResult(text="MOCK_OK: x", provider="mock",
                                            model="mock-1.7b")],
                                errors={"fake": "HTTP 503: overloaded"})
        out = await s._chat_with_tools("explain")
        assert "model call failed" in out.lower() and "503" in out
        ctx.store.close()
    asyncio.run(main())


def test_mock_only_offline_mode_still_uses_offline_answer(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        assert [p.name for p in ctx.router.providers] == ["mock"]
        s = _session(ctx)
        assert await s._chat_with_tools("hello") is None
        reply = await s.handle("hello there")
        assert "I'm here and ready to help" in reply
        ctx.store.close()
    asyncio.run(main())


# ---------------------------------------------------------------------------
# truncated / malformed tool calls + id normalisation
# ---------------------------------------------------------------------------
def test_truncated_tool_arguments_are_reported_not_executed(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        truncated = ChatResult(
            text="calling a tool", provider="fake", model="m", finish_reason="length",
            tool_calls=[_tool_call("run_assessment", '{"targets": ["127.0.0.1"', "c1")])
        router = FakeRouter([truncated, _final("Recovered")])
        ctx.router = router
        s = _session(ctx)
        executed = []
        orig = s._execute_tool

        async def spy(name, args):
            executed.append((name, args))
            return await orig(name, args)

        s._execute_tool = spy
        out = await s._chat_with_tools("x")
        assert out == "Recovered"
        assert executed == []  # never call a tool with silently empty args
        tool_msg = [m for m in router.calls[1]["messages"] if m["role"] == "tool"][0]
        assert "invalid tool arguments JSON" in tool_msg["content"]
        ctx.store.close()
    asyncio.run(main())


def test_tool_call_ids_normalized_when_provider_omits_them(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        first = ChatResult(text="", provider="fake", model="m", tool_calls=[
            {"type": "function", "function": {"name": "get_findings", "arguments": "{}"}}])
        router = FakeRouter([first, _final("ok")])
        ctx.router = router
        s = _session(ctx)
        out = await s._chat_with_tools("x")
        assert out == "ok"
        msgs = router.calls[1]["messages"]
        assistant = [m for m in msgs if m["role"] == "assistant" and m.get("tool_calls")][0]
        tool_msg = [m for m in msgs if m["role"] == "tool"][0]
        cid = assistant["tool_calls"][0]["id"]
        assert cid and cid == tool_msg["tool_call_id"]
        ctx.store.close()
    asyncio.run(main())


# ---------------------------------------------------------------------------
# empty / truncated replies + per-call timeout
# ---------------------------------------------------------------------------
def test_empty_and_truncated_replies_are_explicit(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        s = _session(ctx)
        ctx.router = FakeRouter([ChatResult(text="", provider="fake", model="m",
                                            finish_reason="length")])
        out = await s._chat_with_tools("x")
        assert "empty reply" in out.lower() and "output limit" in out.lower()

        ctx.router = FakeRouter([ChatResult(text="partial answer", provider="fake",
                                            model="m", finish_reason="length")])
        out = await s._chat_with_tools("x")
        assert out.startswith("partial answer") and "cut off" in out.lower()

        ctx.router = FakeRouter([ChatResult(text="", provider="fake", model="m",
                                            finish_reason="stop")])
        out = await s._chat_with_tools("x")
        assert "empty reply" in out.lower()
        ctx.store.close()
    asyncio.run(main())


def test_chat_call_timeout_is_reported(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        ctx.settings.chat_call_timeout = 0.2  # clamped to 0.5s by _chat_limits
        ctx.router = SlowRouter([])
        s = _session(ctx)
        t0 = time.monotonic()
        out = await s._chat_with_tools("x")
        assert "timed out" in out.lower()
        assert time.monotonic() - t0 < 2.0
        ctx.store.close()
    asyncio.run(main())


# ---------------------------------------------------------------------------
# gateway: finish_reason parsing + streaming idle timeout
# ---------------------------------------------------------------------------
def test_finish_reason_and_content_parsing():
    p = OpenAICompatProvider("x", "http://127.0.0.1:1/v1", api_key="k", model="m")
    r = p._parse_openai({
        "choices": [{"message": {
            "content": [{"type": "text", "text": "hello "}, {"type": "text", "text": "world"}],
            "reasoning_content": "thinking"}, "finish_reason": "length"}],
        "usage": {}}, "m", 1.0)
    assert r.text == "hello \nworld" and r.reasoning == "thinking"
    assert r.finish_reason == "length"

    ra = p._parse_anthropic({"content": [{"type": "text", "text": "hi"}],
                             "stop_reason": "max_tokens", "usage": {}}, "m", 1.0)
    assert ra.finish_reason == "length"

    rr = p._parse_responses({
        "output": [{"type": "message", "content": [{"type": "output_text", "text": "x"}]}],
        "status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"},
        "usage": {}}, "m", 1.0)
    assert rr.finish_reason == "length" and rr.text == "x"


def test_stream_idle_timeout_after_partial_reply(monkeypatch):
    import agentic_kali.models_gateway as MG

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def __iter__(self):
            yield b'data: {"choices":[{"delta":{"content":"partial"}}]}\n'
            time.sleep(0.8)
            yield b'data: [DONE]\n'

    monkeypatch.setattr(MG, "_open", lambda req, timeout, proxy="": FakeResp())
    p = MG.OpenAICompatProvider("t", "http://127.0.0.1:1/v1", api_key="k",
                                model="m", timeout=0.25)
    chunks = []
    elapsed = {}

    async def run():
        t0 = time.monotonic()
        try:
            async for ch in p.chat_stream([{"role": "user", "content": "hi"}]):
                chunks.append(ch)
        finally:
            elapsed["s"] = time.monotonic() - t0

    with pytest.raises(RuntimeError, match="stalled|interrupted"):
        asyncio.run(run())
    assert chunks == ["partial"]
    assert elapsed["s"] < 0.7  # timed out ~idle timeout, not after the 0.8s stall


def test_router_chat_stream_raises_midstream_error():
    class P(Provider):
        name = "p"

        async def health(self):
            return ModelCapabilities(reachable=True)

        async def chat_stream(self, messages, **kw):
            yield "part"
            raise RuntimeError("stream stalled")

    r = ModelRouter([P()])

    async def run():
        out = []
        async for c in r.chat_stream([{"role": "user", "content": "x"}]):
            out.append(c)
        return out

    with pytest.raises(RuntimeError, match="interrupted after partial reply"):
        asyncio.run(run())


# ---------------------------------------------------------------------------
# WebUI job watchdog: a hung turn must not wedge the session lock
# ---------------------------------------------------------------------------
def test_webui_job_timeout_releases_session_lock():
    from agentic_kali.webui import WebUIService

    class HangChat:
        session_id = ""
        last_assessment_id = ""

        async def handle(self, text):
            await asyncio.sleep(5.0)
            return "late"

    async def main():
        svc = WebUIService.__new__(WebUIService)
        svc.jobs = {}
        svc.sessions = {}
        svc.settings = SimpleNamespace(chat_job_timeout=0.15)
        chat = HangChat()
        lock = asyncio.Lock()
        entry = {"ctx": None, "session": chat, "lock": lock}

        async def fake_entry(session_id):
            return entry

        svc._entry = fake_entry
        job = {"id": "job_t", "session_id": "", "status": "running", "events": [],
               "activity": [], "reply": "", "error": "", "assessment_id": "",
               "created": time.time(), "finished": 0.0}
        await svc._run_job(job, None, "hi")
        assert job["status"] == "error"
        assert "job timeout" in job["error"].lower()
        assert job["finished"] > 0
        assert not lock.locked()  # the session is usable again

    asyncio.run(main())


def test_per_call_timeout_is_passed_to_provider_and_failover_is_surfaced(tmp_path, monkeypatch):
    """The chat call budget must bound the HTTP transport too (not the shorter
    model_timeout), and an answer from a non-preferred provider is never silent."""
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        ctx.settings.chat_call_timeout = 42.0
        router = FakeRouter([ChatResult(text="answer from backup", provider="backup", model="m2",
                                        finish_reason="stop")])
        router.preferred = "server-1"
        ctx.router = router
        s = _session(ctx)
        out = await s.handle("hello there")
        assert "answer from backup" in out
        assert router.calls[0]["kw"].get("timeout") == 42.0
        assert "Model failover" in out and "server-1" in out and "backup" in out
        ctx.store.close()
    asyncio.run(main())


def test_provider_chat_honours_per_request_timeout(monkeypatch):
    import agentic_kali.models_gateway as MG

    seen = {}

    def fake_http(method, url, body, headers, timeout, proxy=""):
        seen["timeout"] = timeout
        return {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {}}

    monkeypatch.setattr(MG, "_http", fake_http)

    async def main():
        p = OpenAICompatProvider("x", "http://127.0.0.1:1/v1", api_key="k", model="m", timeout=90.0)
        p._resolve_model = lambda: asyncio.sleep(0, result="m")  # no /models round-trip
        r = await p.chat([{"role": "user", "content": "hi"}], timeout=150.0)
        assert r.text == "ok" and seen["timeout"] == 150.0
        await p.chat([{"role": "user", "content": "hi"}])
        assert seen["timeout"] == 90.0  # falls back to the provider's own timeout
    asyncio.run(main())


def test_stream_event_parsers_exclude_reasoning_deltas():
    """Chain-of-thought deltas must never be concatenated into the streamed reply."""
    p = OpenAICompatProvider("x", "http://127.0.0.1:1/v1", api_key="k", model="m")
    assert p._openai_event_text({"choices": [{"delta": {"reasoning_content": "secret thoughts"}}]}) == []
    assert p._openai_event_text({"choices": [{"delta": {"content": "answer"}}]}) == ["answer"]
    assert p._anthropic_event_text({"type": "content_block_delta",
                                   "delta": {"type": "thinking_delta", "thinking": "t"}}) == []
    assert p._anthropic_event_text({"type": "content_block_delta",
                                    "delta": {"type": "text_delta", "text": "a"}}) == ["a"]
    assert p._responses_event_text({"type": "response.reasoning_summary_text.delta", "delta": "r"}) == []
    assert p._responses_event_text({"type": "response.reasoning_text.delta", "delta": "r"}) == []
    assert p._responses_event_text({"type": "response.output_text.delta", "delta": "a"}) == ["a"]


def test_pick_model_entry_prefers_free_model_when_none_configured():
    entries = [
        {"id": "claude-opus-5.5", "context_length": 1000000,
         "pricing": {"input_usd_per_1m": 4, "output_usd_per_1m": 20}},
        {"id": "deepseek-v4.1-flash:free", "context_length": 1048576,
         "pricing": {"input_usd_per_1m": 0, "output_usd_per_1m": 0}},
    ]
    p = OpenAICompatProvider("th", "https://tokenharbor.ai/v1", api_key="k", model="")
    assert p._pick_model_entry(entries)["id"] == "deepseek-v4.1-flash:free"
    # An explicitly configured model still wins.
    p2 = OpenAICompatProvider("th", "https://tokenharbor.ai/v1", api_key="k",
                              model="claude-opus-5.5")
    assert p2._pick_model_entry(entries)["id"] == "claude-opus-5.5"
    # Zero pricing without a :free suffix is also recognised.
    entries2 = [{"id": "paid", "pricing": {"input_usd_per_1m": 1}},
                {"id": "zero", "pricing": {"input_usd_per_1m": 0, "output_usd_per_1m": 0}}]
    assert p._pick_model_entry(entries2)["id"] == "zero"
    # No pricing metadata -> first entry (unchanged behaviour).
    assert p._pick_model_entry([{"id": "a"}, {"id": "b"}])["id"] == "a"
