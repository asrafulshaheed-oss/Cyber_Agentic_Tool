"""Effort auto-max (Colab/API/local), 85% context auto-compaction for all agents,
profile effort propagation, and WebUI cancel support."""
import asyncio
import base64
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.context_budget import (
    compact_messages,
    estimate_messages_tokens,
    estimate_text_tokens,
)
from agentic_kali.llm_profiles import (
    best_effort,
    clamp_effort,
    cycle_effort,
    normalize_effort,
    ordered_efforts,
    validate_profile,
)
from agentic_kali.models_gateway import (
    ChatResult,
    ModelCapabilities,
    ModelRouter,
    OpenAICompatProvider,
    Provider,
)


# ---------------------------------------------------------------------------
# effort helpers + auto-max default
# ---------------------------------------------------------------------------
def test_effort_levels_and_best_effort_selection():
    assert normalize_effort("max") == "max"
    assert normalize_effort("maximum") == "max"
    assert normalize_effort("mid") == "medium"
    # Colab tiers: max > xhigh > high > medium > low > off
    assert best_effort(["low", "mid", "high", "xhigh", "max"]) == "max"
    assert best_effort(["low", "mid", "high", "xhigh"]) == "xhigh"
    assert best_effort(["low", "mid", "high"]) == "high"
    assert best_effort(["low", "medium", "high", "off"]) == "high"
    assert best_effort([], fallback="xhigh") == "xhigh"
    # Clamp a chosen level to the strongest tier the model supports.
    assert clamp_effort("max", ["low", "medium", "high", "xhigh"]) == "xhigh"
    assert clamp_effort("max", ["low", "medium", "high", "xhigh", "max"]) == "max"
    assert clamp_effort("low", ["low", "high"]) == "low"
    assert clamp_effort("medium", ["low", "high"]) == "low"
    assert clamp_effort("off", ["low", "high"]) == "off"
    # Cycling order is canonical.
    assert ordered_efforts(["low", "high", "xhigh"]) == ["off", "low", "high", "xhigh"]
    assert cycle_effort("xhigh", ["low", "high", "xhigh"]) == "off"
    assert cycle_effort("off", ["low", "high", "xhigh"], step=-1) == "xhigh"


def test_provider_resolves_effort_from_capabilities():
    p = OpenAICompatProvider("colab", "http://127.0.0.1:9/v1")
    assert p.resolved_effort() == ""
    p.caps = ModelCapabilities(efforts=["low", "mid", "high", "xhigh", "max"], reachable=True)
    assert p.resolved_effort() == "max"
    body = p._body([{"role": "user", "content": "hi"}], temperature=0.1,
                   max_tokens=10, effort=None)
    assert body["reasoning_effort"] == "max"
    p.caps = ModelCapabilities(efforts=["low", "mid", "high", "xhigh"], reachable=True)
    assert p.resolved_effort() == "xhigh"
    p.caps = ModelCapabilities(efforts=["low", "mid", "high"], reachable=True)
    assert p.resolved_effort() == "high"
    # Explicit configuration wins over auto-max.
    p2 = OpenAICompatProvider("x", "http://127.0.0.1:9/v1", effort="low")
    p2.caps = ModelCapabilities(efforts=["low", "high", "max"], reachable=True)
    assert p2.resolved_effort() == "low"


def test_profile_to_provider_carries_effort_and_context_hint():
    prof = validate_profile({
        "name": "local-max", "format": "openai", "model": "m",
        "base_url": "http://127.0.0.1:11434/v1", "reasoning_effort": "max",
        "context_window_k": 64,
    })
    assert prof.reasoning_effort == "max"
    p = prof.to_provider()
    assert p.effort == "max"
    assert p.context_window_hint == 64 * 1024


class _ColabStub(BaseHTTPRequestHandler):
    efforts = ["low", "mid", "high", "xhigh", "max"]
    seen = []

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
                "id": "Colab-Model", "context_length": 131072,
                "supported_parameters": ["reasoning_effort"],
                "reasoning": {"efforts": list(self.efforts)},
            }]})
        else:
            self.send_response(404); self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n).decode() or "{}")
        _ColabStub.seen.append(body)
        self._json(200, {"choices": [{"message": {"role": "assistant", "content": "ok"}}],
                         "usage": {"total_tokens": 3}})


def test_colab_connect_defaults_to_strongest_advertised_effort():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ColabStub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
    try:
        async def main():
            for tiers, expected in (
                (["low", "mid", "high", "xhigh", "max"], "max"),
                (["low", "mid", "high", "xhigh"], "xhigh"),
                (["low", "mid", "high"], "high"),
            ):
                _ColabStub.efforts = tiers
                _ColabStub.seen = []
                p = OpenAICompatProvider("colab", url, model="Colab-Model")
                caps = await p.health()
                assert caps.reachable
                assert p.resolved_effort() == expected
                await p.chat([{"role": "user", "content": "ping"}], max_tokens=20)
                assert _ColabStub.seen[-1]["reasoning_effort"] == expected
        asyncio.run(main())
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# router: per-provider auto effort + global override clamp + 85% compaction
# ---------------------------------------------------------------------------
class RecordingProvider(Provider):
    def __init__(self, name="fake", window=1000, efforts=None):
        self.name = name
        self.window = window
        self.efforts = list(efforts or ["low", "medium", "high", "xhigh", "max"])
        self.calls = []

    def resolved_effort(self):
        return best_effort(self.efforts)

    async def health(self):
        return ModelCapabilities(model="fake-model", context_window=self.window,
                                 efforts=list(self.efforts), reachable=True)

    async def chat(self, messages, **kw):
        self.calls.append({"messages": [dict(m) for m in messages], "kw": dict(kw)})
        return ChatResult(text="ok", provider=self.name, model="fake-model",
                          usage={"total_tokens": 5})


def test_router_auto_effort_and_override_clamp():
    async def main():
        p = RecordingProvider(efforts=["low", "medium", "high", "xhigh"])
        router = ModelRouter([p])
        await router.refresh_health()
        await router.chat([{"role": "user", "content": "hi"}])
        assert p.calls[-1]["kw"]["effort"] == "xhigh"  # auto: strongest tier
        # user selects max on an xhigh-only model: clamped to xhigh (no API 400)
        router.effort_override = "max"
        await router.chat([{"role": "user", "content": "hi"}])
        assert p.calls[-1]["kw"]["effort"] == "xhigh"
        # model advertises max: max is sent verbatim
        p.efforts = ["low", "medium", "high", "xhigh", "max"]
        router._health[p.name].efforts = list(p.efforts)
        await router.chat([{"role": "user", "content": "hi"}])
        assert p.calls[-1]["kw"]["effort"] == "max"
        assert router.best_available_effort() == "max"
    asyncio.run(main())


def test_router_auto_compacts_at_85_percent_for_every_agent():
    async def main():
        p = RecordingProvider(window=1000, efforts=["low", "high", "max"])
        router = ModelRouter([p])
        await router.refresh_health()
        # ~750 tokens < 85% of 1000 -> untouched
        small = [{"role": "user", "content": "x" * 3000}]
        await router.chat(small)
        assert router.compactions == 0
        assert "Auto-compacted" not in p.calls[-1]["messages"][0]["content"]
        assert p.calls[-1]["kw"]["effort"] == "max"
        # ~1500 tokens > 85% -> summarized/shrunk before hitting the provider
        big = [{"role": "system", "content": "sys"},
               {"role": "user", "content": "A" * 2000},
               {"role": "assistant", "content": "B" * 2000},
               {"role": "user", "content": "C" * 2000}]
        before_chars = sum(len(m["content"]) for m in big)
        await router.chat(big)
        assert router.compactions == 1
        sent = p.calls[-1]["messages"]
        assert any("Auto-compacted" in (m.get("content") or "") for m in sent)
        assert sum(len(m.get("content") or "") for m in sent) < before_chars
        assert router.last_compaction["threshold"] == 0.85
        assert router.last_compaction["context_window"] == 1000
        # original caller list is never mutated
        assert sum(len(m["content"]) for m in big) == before_chars
    asyncio.run(main())


def test_token_estimate_counts_non_ascii_conservatively():
    ascii_tokens = estimate_text_tokens("a" * 400)
    cjk_tokens = estimate_text_tokens("测试" * 100)  # 200 non-ASCII chars
    assert ascii_tokens == 100
    assert cjk_tokens >= 200  # never under-estimate CJK/emoji prompts


def test_compact_messages_threshold_tool_pairs_and_giant_message():
    # below 85% -> unchanged
    msgs = [{"role": "user", "content": "x" * 1000}]
    out, info = compact_messages(msgs, context_window=1000)
    assert not info["compacted"] and out == msgs
    # tool-call / tool-result pairs are never orphaned
    msgs = [{"role": "system", "content": "sys"}]
    for _ in range(20):
        msgs.append({"role": "user", "content": "u" * 500})
        msgs.append({"role": "assistant", "content": "a" * 500})
    msgs.append({"role": "assistant", "content": "", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "scan", "arguments": "{}"}}]})
    msgs.append({"role": "tool", "tool_call_id": "c1", "name": "scan", "content": "r" * 800})
    out, info = compact_messages(msgs, context_window=1000, threshold=0.85)
    assert info["compacted"]
    non_sys = [m for m in out if m["role"] != "system"]
    assert non_sys and non_sys[0]["role"] != "tool"
    if any(m.get("tool_calls") for m in out):
        assert any(m["role"] == "tool" and m.get("tool_call_id") == "c1" for m in out)
    # tiny keep budget with a huge final tool result still keeps the assistant call
    tiny = [{"role": "system", "content": "sys"},
            {"role": "user", "content": "u" * 400},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c9", "type": "function", "function": {"name": "scan", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c9", "name": "scan", "content": "r" * 20000}]
    out, info = compact_messages(tiny, context_window=1000, threshold=0.85)
    assert info["compacted"]
    calls = [m for m in out if m.get("tool_calls")]
    tools = [m for m in out if m.get("role") == "tool"]
    assert calls and tools and tools[0].get("tool_call_id") == "c9"
    # malformed history with only an orphaned tool result: drop it, never send it
    orphan = [{"role": "system", "content": "sys"},
              {"role": "tool", "tool_call_id": "ghost", "content": "z" * 5000}]
    out, info = compact_messages(orphan, context_window=1000, threshold=0.85)
    assert info["compacted"]
    assert not any(m.get("role") == "tool" for m in out)
    # a single giant message is shrunk (head+tail preserved)
    huge = [{"role": "system", "content": "sys"},
            {"role": "user", "content": "START" + "X" * 20000 + "END"}]
    out, info = compact_messages(huge, context_window=1000)
    assert info["compacted"] and info["after_tokens"] < 1000
    text = out[-1]["content"]
    assert text.startswith("START") and text.endswith("END")
    assert "trimmed for context budget" in text


# ---------------------------------------------------------------------------
# ChatSession: token-based 85% compaction + full-context history
# ---------------------------------------------------------------------------
class _FakeRouter:
    def __init__(self, window=1000, reply="SUMMARY"):
        self._health = {"fake": ModelCapabilities(model="m", context_window=window,
                                                  efforts=["high", "max"], reachable=True)}
        self.providers = [SimpleNamespace(name="fake", caps=self._health["fake"])]
        self.preferred = "fake"
        self.active_profile = ""
        self.reply = reply
        self.calls = []

    async def chat(self, messages, **kw):
        self.calls.append({"messages": [dict(m) for m in messages], "kw": dict(kw)})
        return ChatResult(text=self.reply, provider="fake", model="m", usage={"total_tokens": 5})

    def last_errors(self):
        return {}


def test_chat_session_85_percent_compaction_and_full_history(tmp_path, monkeypatch):
    from agentic_kali.chat import ChatSession
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope
    from agentic_kali.cli import build_runtime

    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "ctx.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))

    async def main():
        router = _FakeRouter(window=1000)
        ctx.router = router
        s = ChatSession(ctx, emit=lambda *a: None)
        # 8 messages x ~500 chars => ~1000 tokens >= 85% of 1000
        s.history = []
        for i in range(4):
            s.history.append({"role": "user", "content": f"u{i} " + "x" * 500})
            s.history.append({"role": "assistant", "content": f"a{i} " + "y" * 500})
        assert s.context_window() == 1000
        assert s.should_compact()
        msg = await s.compact(force=False)
        assert "Compacted" in msg
        assert len(s.history) < 8
        assert "SUMMARY" in s.history[0]["content"]
        assert list((tmp_path / "compactions").glob("*.json"))
        built = s.build_context_messages("SYS")
        assert built[0]["role"] == "system" and built[1]["role"] == "system"
        assert "SUMMARY" in built[1]["content"] and built[2]["role"] == "user"
        # Large context: full history is used (no fixed 16-message cut)
        router._health["fake"].context_window = 1_000_000
        router.providers[0].caps = router._health["fake"]
        s.history = []
        for i in range(30):
            s.history.append({"role": "user" if i % 2 == 0 else "assistant",
                              "content": f"message {i} " + "z" * 40})
        assert not s.should_compact()
        assert len(s.context_messages("system prompt")) == 30
        router.calls.clear()
        reply = await s._chat_with_tools("hello")
        assert reply == "SUMMARY"
        sent = router.calls[0]["messages"]
        assert len(sent) == 31  # system + all 30 history messages
        assert "message 0" in sent[1]["content"]
    asyncio.run(main())


# ---------------------------------------------------------------------------
# WebUI: cancel running job (option 2) + attachment persistence
# ---------------------------------------------------------------------------
def test_webui_cancel_chat_interrupts_running_job():
    from agentic_kali.webui import WebUIService

    class SlowChat:
        session_id = ""
        last_assessment_id = ""

        async def handle(self, text):
            await asyncio.sleep(5.0)
            return "late"

    async def main():
        svc = WebUIService.__new__(WebUIService)
        svc.jobs = {}
        svc.sessions = {}
        svc._job_tasks = {}
        svc.settings = SimpleNamespace(chat_job_timeout=30, data_dir=Path("/tmp"))
        chat = SlowChat()
        lock = asyncio.Lock()
        entry = {"ctx": None, "session": chat, "lock": lock}

        async def fake_entry(session_id):
            return entry

        svc._entry = fake_entry
        res = await svc._start_chat(None, "slow task")
        job_id = res["job_id"]
        await asyncio.sleep(0.05)
        out = svc.cancel_chat(job_id=job_id)
        assert out["ok"] and out["cancelled"]
        for _ in range(50):
            if not lock.locked() and svc.jobs[job_id]["status"] == "cancelled":
                break
            await asyncio.sleep(0.02)
        assert svc.jobs[job_id]["status"] == "cancelled"
        assert svc.jobs[job_id]["error"] == "Interrupted by user"
        assert not lock.locked()
    asyncio.run(main())


def test_attachment_augmented_text_inlines_text_and_notes_binary(tmp_path):
    from agentic_kali.webui import WebUIService
    svc = WebUIService.__new__(WebUIService)
    svc.settings = SimpleNamespace(data_dir=tmp_path)
    text = base64.b64encode(b"hello attachment body").decode()
    saved = svc._save_chat_attachments([
        {"name": "../evil/../notes.txt", "type": "text/plain", "data": text},
        {"name": "image.png", "type": "image/png", "data": base64.b64encode(b"\x89PNG\r\n").decode()},
    ])
    assert len(saved) == 2
    assert all(f["name"] in ("notes.txt", "image.png") for f in saved)
    assert all(Path(f["path"]).parent == tmp_path / "uploads" for f in saved)
    augmented = svc._attachment_augmented_text("check these", saved)
    assert "hello attachment body" in augmented and "notes.txt" in augmented
    assert "image.png" in augmented and "not inlined" in augmented
    # limits / bad input
    for bad in (
        [{"name": "empty.txt", "data": ""}],
        [{"name": "bad.txt", "data": "!!!not-base64!!!"}],
        [{"name": f"f{i}.txt", "data": text} for i in range(9)],
    ):
        try:
            svc._save_chat_attachments(bad)
            raise AssertionError("expected ValueError")
        except ValueError:
            pass


def test_should_compact_uses_85pct_of_advertised_window_not_char_fallback(tmp_path, monkeypatch):
    """Regression: a 229k-token model must not be compacted at the 16k-char
    (~4k-token) fallback; the char fallback applies only when no window is known."""
    from agentic_kali.chat import ChatSession
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope
    from agentic_kali.cli import build_runtime

    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "ctx2.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))

    async def main():
        router = _FakeRouter(window=229376)
        ctx.router = router
        s = ChatSession(ctx, emit=lambda *a: None)
        s.history = []
        for i in range(6):
            s.history.append({"role": "user", "content": f"u{i} " + "x" * 4000})
            s.history.append({"role": "assistant", "content": f"a{i} " + "y" * 4000})
        assert s.history_chars() > 16000          # far above the legacy char fallback
        assert s.history_tokens() < int(229376 * 0.85)
        assert not s.should_compact()             # must not compact at ~4k tokens
        # Unknown window (model advertises none) -> conservative char fallback applies.
        router._health["fake"].context_window = 0
        assert s._advertised_context_window() == 0
        assert s.should_compact()
    asyncio.run(main())


def test_preferred_model_persists_across_router_rebuild(tmp_path, monkeypatch):
    from agentic_kali.model_registry import (ModelRegistry, ModelServer, load_preferred_model,
                                             save_preferred_model)
    from agentic_kali.models_gateway import build_router
    from agentic_kali.config import Settings

    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "pref.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    reg = ModelRegistry(tmp_path)
    reg.add(ModelServer(name="srv-a", base_url="http://127.0.0.1:9/v1"))
    reg.add(ModelServer(name="srv-b", base_url="http://127.0.0.1:8/v1"))
    save_preferred_model(tmp_path, "srv-b")
    assert load_preferred_model(tmp_path) == "srv-b"
    s = Settings(project_root=tmp_path)
    assert build_router(s).preferred == "srv-b"
    # A stale pin for a removed provider is ignored instead of breaking routing.
    save_preferred_model(tmp_path, "gone")
    assert build_router(s).preferred == ""
    save_preferred_model(tmp_path, "")
    assert build_router(s).preferred == ""
