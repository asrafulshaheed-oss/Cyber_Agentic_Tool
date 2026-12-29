"""Model-change handoff: auto compaction/summarization + brief injection for
every agent/planner/sub-agent, and dynamic router resolution in planners."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.chat import ChatSession
from agentic_kali.cli import build_runtime
from agentic_kali.config import Settings
from agentic_kali.model_handoff import (
    MARKER,
    build_handoff_brief,
    build_workspace_brief,
    load_global_brief,
    save_global_brief,
    summarize_history,
)
from agentic_kali.models_gateway import (
    ChatResult,
    ModelCapabilities,
    ModelRouter,
    Provider,
)
from agentic_kali.security import Scope
from agentic_kali.store import Store


class _RecordingProvider(Provider):
    def __init__(self, name="fake", window=100000, model="m-new"):
        self.name = name
        self.window = window
        self.model = model
        self.calls = []

    async def health(self):
        return ModelCapabilities(model=self.model, context_window=self.window,
                                 efforts=["high", "max"], reachable=True)

    async def chat(self, messages, **kw):
        self.calls.append({"messages": [dict(m) for m in messages], "kw": dict(kw)})
        return ChatResult(text="ok", provider=self.name, model=self.model,
                          usage={"total_tokens": 5})


class _FakeRouter:
    """Minimal router stand-in for ChatSession handoff tests."""

    def __init__(self, model="m-new"):
        self._health = {"fake": ModelCapabilities(model=model, context_window=100000,
                                                  efforts=["high", "max"], reachable=True)}
        self.providers = [SimpleNamespace(name="fake", caps=self._health["fake"])]
        self.preferred = "fake"
        self.active_profile = ""
        self.handoff_brief = ""
        self.handoff_meta = {}
        self.calls = []

    def model_identity(self):
        return {"provider": "fake", "model": self._health["fake"].model, "base_url": ""}

    async def chat(self, messages, **kw):
        self.calls.append({"messages": [dict(m) for m in messages], "kw": dict(kw)})
        return ChatResult(text="SUMMARY", provider="fake", model="m-new")


def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "handoff.db"))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    return build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))


def test_handoff_brief_contains_switch_session_and_workspace_context(tmp_path):
    store = Store(tmp_path / "brief.db")
    aid = store.create_assessment("Assess https://lab.example/app", {"targets": ["https://lab.example/app"]})
    store.add_finding(aid, {"asset": "https://lab.example/app/search", "title": "Reflected XSS in q",
                            "severity": "high", "confidence": 0.9, "validation_status": "validated"})
    brief = build_handoff_brief(
        store,
        from_identity={"provider": "colab", "model": "old-model"},
        to_identity={"provider": "token_harbor", "model": "new-model"},
        session_summary="User asked to test https://lab.example/app and found XSS.",
        session_meta={"targets": ["https://lab.example/app"],
                      "last_assessment_id": aid, "last_objective": "Assess app",
                      "assessment_ids": [aid], "permission": "auto",
                      "todos": [{"text": "verify fix", "done": False}]},
        reason="preferred model pinned to token_harbor",
    )
    assert brief.startswith(MARKER)
    assert "colab · old-model" in brief and "token_harbor · new-model" in brief
    assert "preferred model pinned" in brief
    assert "Session confirmed targets: https://lab.example/app" in brief
    assert "Last assessment: " + aid in brief
    assert "verify fix" in brief
    assert "Reflected XSS in q" in brief
    assert "Conversation summary" in brief and "found XSS" in brief
    assert len(brief) <= 6000
    ws = build_workspace_brief(store)
    assert aid in ws and "Reflected XSS in q" in ws
    hist_summary = summarize_history([{"role": "user", "content": "scan https://a.example/x"},
                                      {"role": "assistant", "content": "found issue"}])
    assert "https://a.example/x" in hist_summary and "found issue" in hist_summary
    store.close()


def test_router_injects_handoff_brief_once_and_skips_compaction_summarizer():
    async def main():
        p = _RecordingProvider(window=100000)
        router = ModelRouter([p])
        await router.refresh_health()
        brief = (MARKER + " — generated test]\nActive model changed: old -> new.\n"
                 "Session context:\n- targets: https://lab.example")
        router.handoff_brief = brief
        msgs = [{"role": "system", "content": "BASE SYSTEM"},
                {"role": "user", "content": "continue"}]
        await router.chat(msgs)
        sent = p.calls[-1]["messages"]
        assert sent[0]["role"] == "system"
        assert sent[0]["content"].startswith(MARKER)
        assert "BASE SYSTEM" in sent[0]["content"] and "https://lab.example" in sent[0]["content"]
        assert sent[1] == {"role": "user", "content": "continue"}
        # Passing already-injected messages again must not duplicate the brief.
        await router.chat(sent)
        again = p.calls[-1]["messages"]
        assert sum(1 for m in again if MARKER in str(m.get("content") or "")) == 1
        assert again[0]["content"].count(MARKER) == 1
        # No system prompt: brief becomes the leading system message.
        await router.chat([{"role": "user", "content": "hi"}])
        assert p.calls[-1]["messages"][0]["role"] == "system"
        assert MARKER in p.calls[-1]["messages"][0]["content"]
        # Compaction-summary calls (`_no_compact=True`) skip the brief.
        await router.chat([{"role": "user", "content": "summarize"}], _no_compact=True)
        assert p.calls[-1]["messages"] == [{"role": "user", "content": "summarize"}]
    asyncio.run(main())


def test_chat_session_compact_for_handoff_summarizes_persists_and_sets_brief(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    router = _FakeRouter()
    ctx.router = router
    s = ChatSession(ctx, emit=lambda *a: None)
    sid = ctx.store.create_session("handoff test")
    s.session_id = sid
    s.confirmed_targets = ["https://lab.example/app"]
    s.last_assessment_id = "A-123456"
    s.last_objective = "Assess app"
    s.assessment_ids = ["A-123456"]
    s.history = []
    for i in range(4):
        s.history.append({"role": "user", "content": f"question {i} about https://lab.example/app"})
        s.history.append({"role": "assistant", "content": f"answer {i} " + "x" * 400})
    for m in s.history:
        ctx.store.add_message(sid, m["role"], m["content"])
    old = {"provider": "colab", "model": "old-model"}
    new = {"provider": "token_harbor", "model": "new-model"}
    info = s.compact_for_handoff(old, new, reason="preferred model pinned", save_global=True)
    assert info["messages_before"] == 8 and info["messages_after"] == 3  # summary + last 2
    assert info["chars_after"] < info["chars_before"]
    assert s.history[0]["role"] == "assistant"
    assert "Model handoff summary" in s.history[0]["content"]
    assert "https://lab.example/app" in s.history[0]["content"]
    assert Path(info["checkpoint"]).is_file()
    assert MARKER in router.handoff_brief
    assert "colab · old-model" in router.handoff_brief
    assert "token_harbor · new-model" in router.handoff_brief
    assert "https://lab.example/app" in router.handoff_brief
    # Persisted transcript matches the compacted history (reload stays compacted).
    persisted = ctx.store.get_session(sid)["messages"]
    assert len(persisted) == 3 and "Model handoff summary" in persisted[0]["content"]
    meta = ctx.store.session_meta_all(sid)
    assert meta.get("model_handoff", {}).get("reason") == "preferred model pinned"
    assert float(meta.get("model_handoff_ts") or 0) > 0
    # Global brief persisted for other/new runtimes.
    gtext, gmeta = load_global_brief(ctx.store)
    assert gtext and MARKER in gtext and gmeta.get("to", {}).get("model") == "new-model"
    ctx.store.close()


def test_chat_session_load_applies_global_handoff_once(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, monkeypatch)
    sid = ctx.store.create_session("closed session")
    for i in range(3):
        ctx.store.add_message(sid, "user", f"u{i} https://lab.example/{i}")
        ctx.store.add_message(sid, "assistant", f"a{i} " + "y" * 500)
    old = {"provider": "old", "model": "m-old"}
    new = {"provider": "new", "model": "m-new"}
    brief = build_handoff_brief(ctx.store, from_identity=old, to_identity=new,
                                reason="model changed while session was closed")
    save_global_brief(ctx.store, brief, {"from": old, "to": new, "ts": time.time(),
                                         "reason": "model changed while session was closed"})
    ctx.router = _FakeRouter("m-new")
    s = ChatSession(ctx, emit=lambda *a: None, session_id=sid)
    assert s.history and "Model handoff summary" in s.history[0]["content"]
    assert len(s.history) <= 3
    assert float(ctx.store.session_meta_all(sid).get("model_handoff_ts") or 0) > 0
    # Loading again does not compact a second time.
    n = len(s.history)
    ctx.router = _FakeRouter("m-new")
    s2 = ChatSession(ctx, emit=lambda *a: None, session_id=sid)
    assert len(s2.history) == n
    ctx.store.close()


def test_planners_follow_new_router_after_model_switch(tmp_path):
    from agentic_kali.chief_planner import ChiefPlanner
    from agentic_kali.defender_planner import DefenderPlanner
    from agentic_kali.unified_planner import UnifiedPlanner

    store = Store(tmp_path / "planners.db")
    settings = SimpleNamespace(llm_planner="auto", llm_planner_timeout=20.0,
                               llm_planner_max_intents=6, llm_planner_max_tokens=3000)
    old_router = SimpleNamespace(name="old")
    new_router = SimpleNamespace(name="new")
    ctx = SimpleNamespace(router=old_router, settings=settings, scope_manager=None, store=store)
    chief = ChiefPlanner.from_context(ctx)
    unified = UnifiedPlanner.from_context(store, ctx)
    defender = DefenderPlanner.from_context(store, ctx)
    assert chief._active_router() is old_router
    assert unified._active_router() is old_router
    assert defender._active_router() is old_router
    ctx.router = new_router  # what a model switch does on every ctx/router
    assert chief._active_router() is new_router
    assert unified._active_router() is new_router
    assert defender._active_router() is new_router
    store.close()
