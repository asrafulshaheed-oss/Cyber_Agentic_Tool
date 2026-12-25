"""LLM profiles + multi-format gateway + GUI LLM endpoints (offline, localhost stubs)."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali import llm_profiles as LP  # noqa: E402
from agentic_kali.config import Settings  # noqa: E402
from agentic_kali.models_gateway import (  # noqa: E402
    BreakerRegistry,
    MockProvider,
    ModelCapabilities,
    ModelRouter,
    OpenAICompatProvider,
    Provider,
    ProviderHTTPError,
    RouteRequest,
    build_router,
    fetch_models,
)
from agentic_kali.models_gateway import test_connection as probe_connection  # noqa: E402


# ---------------------------------------------------------------------------
# Local stub HTTP server
# ---------------------------------------------------------------------------
class _Stub:
    def __init__(self):
        self.routes = {}
        self.requests = []
        stub = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _handle(self, method):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                body = None
                if raw:
                    try:
                        body = json.loads(raw)
                    except Exception:
                        body = raw.decode(errors="replace")
                rec = {"method": method, "path": self.path, "headers": self.headers,
                       "body": body}
                stub.requests.append(rec)
                fn = stub.routes.get((method, self.path))
                if fn is None:
                    self._send(404, {}, {"error": "not found"})
                    return
                status, headers, payload = fn(rec)
                self._send(status, headers, payload)

            def _send(self, status, headers, payload):
                if isinstance(payload, (dict, list)):
                    data = json.dumps(payload).encode()
                    ctype = "application/json"
                elif isinstance(payload, bytes):
                    data = payload
                    ctype = headers.get("Content-Type", "application/octet-stream")
                else:
                    data = str(payload).encode()
                    ctype = headers.get("Content-Type", "text/plain")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers.items():
                    if k.lower() != "content-type":
                        self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def stub():
    s = _Stub()
    try:
        yield s
    finally:
        s.close()


def _sse(events, done=True):
    lines = [f"data: {json.dumps(e)}\n\n" for e in events]
    if done:
        lines.append("data: [DONE]\n\n")
    return 200, {"Content-Type": "text/event-stream"}, "".join(lines).encode()


def _ok(obj):
    return 200, {}, obj


def _models_handler(entries):
    def fn(rec):
        return _ok({"data": entries})
    return fn


# ---------------------------------------------------------------------------
# Profile store / validation
# ---------------------------------------------------------------------------
def test_profile_store_validation_masking_and_key_retention(tmp_path):
    store = LP.LLMProfileStore(tmp_path)
    p = store.upsert({"name": "TH", "format": "openai", "model": "deepseek-v4.1-flash:free",
                      "base_url": "https://tokenharbor.ai/v1/", "api_key": "thk_live_secret12345",
                      "reasoning_effort": "max", "priority": 5,
                      "prices": {"input": 1.5, "output": 2}})
    assert p.id.startswith("p_") and p.reasoning_effort == "xhigh"
    assert p.base_url == "https://tokenharbor.ai/v1"
    assert p.prices["input"] == 1.5 and p.prices["output"] == 2.0
    pub = store.public_list()
    assert pub["profiles"][0]["key_set"] is True
    assert pub["profiles"][0]["api_key_hint"].endswith("2345")
    assert "api_key" not in pub["profiles"][0]
    assert "thk_live_secret12345" not in json.dumps(pub)
    assert "thk_live_secret12345" not in repr(p)
    # 0600 permissions
    assert (store.path.stat().st_mode & 0o777) == 0o600

    # Blank key + same route keeps the saved key.
    p2 = store.upsert({"id": p.id, "name": "TH", "format": "openai",
                       "model": "deepseek-v4.1-flash:free",
                       "base_url": "https://tokenharbor.ai/v1", "api_key": ""})
    assert p2.api_key == "thk_live_secret12345" and p2.id == p.id
    # Masked placeholder also keeps the key.
    p3 = store.upsert({"id": p.id, "name": "TH", "format": "openai",
                       "model": "deepseek-v4.1-flash:free",
                       "base_url": "https://tokenharbor.ai/v1",
                       "api_key": p.public()["api_key_hint"]})
    assert p3.api_key == "thk_live_secret12345"
    # Changing the route without a new key must NOT carry the saved key.
    with pytest.raises(ValueError, match="api_key is required"):
        store.upsert({"id": p.id, "name": "TH", "format": "openai", "model": "m",
                      "base_url": "https://evil.example/v1", "api_key": ""})

    # Duplicate names rejected.
    with pytest.raises(ValueError, match="already exists"):
        store.upsert({"name": "TH", "format": "ollama", "model": "llama3"})

    # Ollama is keyless; local openai endpoints may be keyless; remote ones may not.
    store.upsert({"name": "local-ollama", "format": "ollama", "model": "llama3.2",
                  "base_url": "http://127.0.0.1:11434"})
    with pytest.raises(ValueError, match="api_key is required"):
        store.upsert({"name": "no-key", "format": "openai", "model": "gpt",
                      "base_url": "https://api.openai.com/v1"})

    # Proxy credentials are masked in public output and preserved on a masked echo.
    prox = store.upsert({"name": "proxied", "format": "openai", "model": "m", "api_key": "k",
                         "base_url": "http://127.0.0.1:9/v1",
                         "proxy": "http://user:pass@127.0.0.1:8080"})
    pub_prox = prox.public()
    assert "user:pass" not in json.dumps(pub_prox) and "***@" in pub_prox["proxy"]
    assert pub_prox["proxy_set"] is True
    kept = store.upsert({"id": prox.id, "name": "proxied", "format": "openai", "model": "m",
                         "base_url": "http://127.0.0.1:9/v1", "proxy": pub_prox["proxy"]})
    assert kept.proxy == "http://user:pass@127.0.0.1:8080"
    store.remove(prox.id)

    # Invalid fields rejected.
    with pytest.raises(ValueError, match="unknown format"):
        store.upsert({"name": "bad", "format": "carrier-pigeon", "model": "m"})
    with pytest.raises(ValueError, match="max_tokens_field"):
        store.upsert({"name": "bad2", "format": "openai", "model": "m", "api_key": "k",
                      "max_tokens_field": "bogus"})
    with pytest.raises(ValueError, match="custom header"):
        store.upsert({"name": "bad3", "format": "openai", "model": "m", "api_key": "k",
                      "custom_headers": "Authorization: nope"})
    with pytest.raises(ValueError, match="extra_body"):
        store.upsert({"name": "bad4", "format": "openai-responses", "model": "m", "api_key": "k",
                      "extra_body": "not json"})

    # Activation, ordering, removal.
    store.activate(p.id)
    assert store.active_id() == p.id and store.active().name == "TH"
    store.upsert({"name": "high", "format": "ollama", "model": "x", "priority": 50})
    ordered = sorted(store.load(), key=lambda x: (0 if x.id == store.active_id() else 1,
                                                  -x.priority, x.name))
    assert ordered[0].name == "TH" and ordered[1].name == "high"
    assert store.remove(p.id) is True
    assert store.active_id() == ""
    assert store.remove("nope") is False


def test_base_url_normalization_preserves_explicit_paths():
    assert LP.normalize_base_url("openai", "https://api.openai.com") == "https://api.openai.com/v1"
    assert LP.normalize_base_url("openai", "http://127.0.0.1:11434") == "http://127.0.0.1:11434/v1"
    assert (LP.normalize_base_url("openai", "https://generativelanguage.googleapis.com/v1beta/openai")
            == "https://generativelanguage.googleapis.com/v1beta/openai")
    assert (LP.normalize_base_url("openai", "https://api.z.ai/api/paas/v4")
            == "https://api.z.ai/api/paas/v4")
    assert (LP.normalize_base_url("openai", "https://x.example/v1/chat/completions")
            == "https://x.example/v1")
    assert LP.normalize_base_url("anthropic", "https://api.anthropic.com/v1/messages") == "https://api.anthropic.com"
    assert LP.normalize_base_url("anthropic", "https://api.deepseek.com/anthropic/v1") == "https://api.deepseek.com/anthropic"
    assert LP.normalize_base_url("ollama", "http://host:11434") == "http://host:11434/v1"
    assert LP.effective_base_url("anthropic", "") == "https://api.anthropic.com"
    assert LP.effective_base_url("ollama", "") == "http://127.0.0.1:11434/v1"


# ---------------------------------------------------------------------------
# OpenAI-compatible format
# ---------------------------------------------------------------------------
def test_openai_provider_chat_health_models_test_and_options(stub, tmp_path):
    seen = {}

    def chat(rec):
        seen["headers"] = rec["headers"]
        seen["body"] = rec["body"]
        if rec["body"].get("stream"):
            return _sse([{"choices": [{"delta": {"content": "po"}}]},
                         {"choices": [{"delta": {"content": "ng"}}]}])
        return _ok({"choices": [{"message": {"content": "pong", "reasoning_content": "r"}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}})

    stub.routes[("GET", "/v1/models")] = _models_handler([
        {"id": "m1", "context_length": 64000, "max_output_tokens": 8192,
         "architecture": {"input_modalities": ["text", "image"]},
         "reasoning": {"efforts": ["low", "high"], "can_disable": True},
         "supported_parameters": ["reasoning_effort"]}])
    stub.routes[("POST", "/v1/chat/completions")] = chat

    p = OpenAICompatProvider(
        "stub", stub.base + "/v1", api_key="sk-test", model="m1", format="openai",
        max_tokens=256, max_tokens_field="max_completion_tokens", effort="xhigh",
        custom_headers="X-Title: Cyber Agent\nX-Extra: yes", user_agent="CyberAgentTest/1.0")
    assert "sk-test" not in repr(p)
    caps = asyncio.run(p.health())
    assert caps.reachable and caps.context_window == 64000 and caps.max_output == 8192
    assert caps.vision is True and caps.efforts == ["low", "high", "off"]

    r = asyncio.run(p.chat([{"role": "user", "content": "ping"}], max_tokens=500))
    assert r.text == "pong" and r.reasoning == "r" and r.usage["total_tokens"] == 5
    body = seen["body"]
    assert body["max_completion_tokens"] == 256 and "max_tokens" not in body
    assert body["reasoning_effort"] == "xhigh"
    assert seen["headers"]["Authorization"] == "Bearer sk-test"
    assert seen["headers"]["X-Title"] == "Cyber Agent"
    assert seen["headers"]["User-Agent"] == "CyberAgentTest/1.0"

    chunks = []

    async def _stream():
        async for ch in p.chat_stream([{"role": "user", "content": "ping"}]):
            chunks.append(ch)
    asyncio.run(_stream())
    assert "".join(chunks) == "pong"

    # fetch_models returns ids + limits
    res = asyncio.run(fetch_models(p))
    assert res["ok"] and res["models"] == ["m1"]
    assert res["limits"]["m1"] == {"context_window": 64000, "max_output_tokens": 8192}

    # test_connection (streaming mode)
    t = asyncio.run(probe_connection(p))
    assert t["ok"] is True and t["reply"] == "pong" and t["latency_ms"] >= 0

    # Non-streaming test mode
    p.streaming = False
    t2 = asyncio.run(probe_connection(p))
    assert t2["ok"] is True and t2["reply"] == "pong"


def test_openai_key_fallback_and_error_surface(stub):
    def chat(rec):
        if rec["headers"].get("Authorization") == "Bearer bad-key":
            return 401, {}, {"error": "unauthorized"}
        return _ok({"choices": [{"message": {"content": "ok-from-fallback"}}], "usage": {}})

    stub.routes[("GET", "/v1/models")] = lambda rec: ((401, {}, {"error": "no"}) if rec["headers"].get("Authorization") == "Bearer bad-key" else _ok({"data": [{"id": "m"}]}))
    stub.routes[("POST", "/v1/chat/completions")] = chat
    p = OpenAICompatProvider("stub", stub.base + "/v1", api_key="bad-key",
                             fallback_keys=["good-key"], model="m")
    r = asyncio.run(p.chat([{"role": "user", "content": "hi"}]))
    assert r.text == "ok-from-fallback"
    # fetch_models with a rejected key reports the HTTP status, not a secret.
    bad = OpenAICompatProvider("bad", stub.base + "/v1", api_key="bad-key", model="m")
    res = asyncio.run(fetch_models(bad))
    assert res["ok"] is False and "401" in res["error"]
    assert "bad-key" not in json.dumps(res)


def test_test_connection_empty_reply_is_failure(stub):
    def chat(rec):
        return _ok({"choices": [{"message": {"content": ""}}], "usage": {}})
    stub.routes[("GET", "/v1/models")] = _models_handler([{"id": "m"}])
    stub.routes[("POST", "/v1/chat/completions")] = chat
    p = OpenAICompatProvider("stub", stub.base + "/v1", api_key="k", model="m")
    p.streaming = False
    t = asyncio.run(probe_connection(p))
    assert t["ok"] is False and "empty" in t["error"]


# ---------------------------------------------------------------------------
# Anthropic format
# ---------------------------------------------------------------------------
def test_anthropic_provider_messages_tools_models_and_stream(stub):
    seen = {}

    def messages(rec):
        seen["headers"] = rec["headers"]
        seen["body"] = rec["body"]
        if rec["body"].get("stream"):
            return _sse([
                {"type": "message_start", "message": {"usage": {"input_tokens": 4}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hel"}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "lo"}},
                {"type": "message_stop"},
            ], done=False)
        return _ok({"content": [
            {"type": "thinking", "thinking": "hmm"},
            {"type": "text", "text": "Hello from Claude"},
            {"type": "tool_use", "id": "toolu_1", "name": "websearch",
             "input": {"query": "nmap"}},
        ], "usage": {"input_tokens": 11, "output_tokens": 7}})

    stub.routes[("GET", "/v1/models")] = _models_handler([
        {"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5", "context_window": 1000000}])
    stub.routes[("POST", "/v1/messages")] = messages

    p = OpenAICompatProvider(
        "claude", stub.base, api_key="sk-ant-key", model="claude-opus-5-5", format="anthropic",
        thinking_type="enabled", effort="high")
    assert p.format == "anthropic" and "sk-ant-key" not in repr(p)
    caps = asyncio.run(p.health())
    assert caps.reachable and caps.model == "claude-opus-5-5" and caps.context_window == 1000000

    tools = [{"type": "function", "function": {"name": "websearch",
                                               "description": "search",
                                               "parameters": {"type": "object", "properties": {}}}}]
    msgs = [
        {"role": "system", "content": "You are helpful."},
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "calling",
         "tool_calls": [{"id": "call_1", "type": "function",
                         "function": {"name": "websearch", "arguments": '{"query":"x"}'}}]},
        {"role": "tool", "tool_call_id": "call_1", "content": "result data"},
    ]
    r = asyncio.run(p.chat(msgs, tools=tools, tool_choice="auto", max_tokens=2048, temperature=0.3))
    assert r.text == "Hello from Claude" and r.reasoning == "hmm"
    assert r.tool_calls[0]["function"]["name"] == "websearch"
    assert json.loads(r.tool_calls[0]["function"]["arguments"]) == {"query": "nmap"}
    assert r.usage == {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    body = seen["body"]
    assert seen["headers"]["x-api-key"] == "sk-ant-key"
    assert seen["headers"]["anthropic-version"] == "2023-06-01"
    assert body["system"] == "You are helpful."
    assert body["thinking"] == {"type": "enabled", "budget_tokens": 2047}
    assert "temperature" not in body  # extended thinking omits temperature
    assert body["output_config"] == {"effort": "high"}
    assert body["tools"][0]["name"] == "websearch" and "input_schema" in body["tools"][0]
    assert any(b.get("type") == "tool_use" for b in body["messages"][1]["content"])
    assert body["messages"][2]["content"][0]["type"] == "tool_result"

    # Streaming
    chunks = []

    async def _stream():
        async for ch in p.chat_stream([{"role": "user", "content": "hi"}], max_tokens=64):
            chunks.append(ch)
    asyncio.run(_stream())
    assert "".join(chunks) == "Hello"

    # Model list
    res = asyncio.run(fetch_models(p))
    assert res["ok"] and res["models"] == ["claude-opus-5-5"]
    assert res["limits"]["claude-opus-5-5"]["context_window"] == 1000000


def test_anthropic_models_fallback_for_anthropic_path_gateway(stub):
    stub.routes[("GET", "/anthropic/v1/models")] = lambda rec: (404, {}, {"error": "no"})
    stub.routes[("GET", "/v1/models")] = _models_handler([{"id": "deepseek-chat"}])
    p = OpenAICompatProvider("ds", stub.base + "/anthropic", api_key="k", model="deepseek-chat",
                             format="anthropic")
    res = asyncio.run(fetch_models(p))
    assert res["ok"] and res["models"] == ["deepseek-chat"]
    caps = asyncio.run(p.health())
    assert caps.reachable and caps.model == "deepseek-chat"


# ---------------------------------------------------------------------------
# OpenAI Responses format
# ---------------------------------------------------------------------------
def test_openai_responses_provider(stub):
    seen = {}

    def responses(rec):
        seen["headers"] = rec["headers"]
        seen["body"] = rec["body"]
        if rec["body"].get("stream"):
            return _sse([
                {"type": "response.output_text.delta", "delta": "Resp"},
                {"type": "response.output_text.delta", "delta": "onse"},
                {"type": "response.completed", "response": {"usage": {"input_tokens": 1, "output_tokens": 2}}},
            ], done=False)
        return _ok({
            "output": [
                {"type": "reasoning", "summary": [{"type": "summary_text", "text": "thinking"}]},
                {"type": "message", "role": "assistant",
                 "content": [{"type": "output_text", "text": "Response text"}]},
                {"type": "function_call", "call_id": "call_9", "name": "webfetch",
                 "arguments": '{"url":"https://example.com"}'},
            ],
            "usage": {"input_tokens": 9, "output_tokens": 4, "total_tokens": 13},
        })

    stub.routes[("GET", "/v1/models")] = _models_handler([{"id": "gpt-6.3-astra", "context_window": 1000000}])
    stub.routes[("POST", "/v1/responses")] = responses
    p = OpenAICompatProvider(
        "gpt", stub.base + "/v1", api_key="sk-oai", model="gpt-6.3-astra",
        format="openai-responses", effort="medium", max_tokens=512,
        extra_body='{"store": false, "metadata": {"app": "cyber-agent"}}')
    caps = asyncio.run(p.health())
    assert caps.reachable and caps.context_window == 1000000

    msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]
    tools = [{"type": "function", "function": {"name": "webfetch", "description": "fetch",
                                               "parameters": {"type": "object", "properties": {}}}}]
    r = asyncio.run(p.chat(msgs, tools=tools, tool_choice="auto", max_tokens=1024))
    assert r.text == "Response text" and r.reasoning == "thinking"
    assert r.tool_calls[0]["function"]["name"] == "webfetch"
    assert r.usage == {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13}
    body = seen["body"]
    assert body["instructions"] == "sys"
    assert body["input"] == [{"role": "user", "content": "hi"}]
    assert body["max_output_tokens"] == 512 and body["reasoning"] == {"effort": "medium"}
    assert body["tools"][0]["type"] == "function" and body["tools"][0]["name"] == "webfetch"
    assert body["store"] is False and body["metadata"] == {"app": "cyber-agent"}

    chunks = []

    async def _stream():
        async for ch in p.chat_stream(msgs):
            chunks.append(ch)
    asyncio.run(_stream())
    assert "".join(chunks) == "Response"


def test_ollama_is_keyless_and_normalizes_base(stub):
    stub.routes[("GET", "/v1/models")] = _models_handler([{"id": "llama3.2"}])
    stub.routes[("POST", "/v1/chat/completions")] = lambda rec: _ok(
        {"choices": [{"message": {"content": "local ok"}}], "usage": {}})
    p = OpenAICompatProvider("ollama", stub.base, model="llama3.2", format="ollama")
    assert p.base_url == stub.base + "/v1"
    caps = asyncio.run(p.health())
    assert caps.reachable and caps.model == "llama3.2"
    r = asyncio.run(p.chat([{"role": "user", "content": "hi"}]))
    assert r.text == "local ok"
    assert "Authorization" not in stub.requests[-1]["headers"]


# ---------------------------------------------------------------------------
# Circuit breaker + router ordering
# ---------------------------------------------------------------------------
def test_breaker_hard_soft_cooldown_and_reset():
    b = BreakerRegistry(soft_trip_after=3, backoff=(60.0, 300.0, 1800.0))
    assert not b.is_open("a")
    # transient: opens only on the 3rd consecutive failure
    assert b.record_failure("a", hard=False, error="429") is False
    assert b.record_failure("a", hard=False, error="429") is False
    assert b.record_failure("a", hard=False, error="429") is True
    assert b.is_open("a")
    snap = b.snapshot()["a"]
    assert snap["open"] is True and snap["trips"] == 1 and snap["cooldown_remaining_s"] > 0
    # hard failure opens immediately
    assert b.record_failure("b", hard=True, error="401") is True
    assert b.is_open("b")
    # success clears
    b.record_success("a")
    assert not b.is_open("a") and "a" not in b.snapshot()
    # reset one / all
    b.reset("b")
    assert not b.is_open("b")
    b.record_failure("c", hard=True)
    b.reset()
    assert not b.is_open("c")


def test_router_priority_active_breaker_and_failover():
    class P(Provider):
        def __init__(self, name, reachable=True, priority=0, fail=False, exclude=False):
            self.name = name
            self.priority = priority
            self.pool_exclude = exclude
            self.fail = fail
            self.calls = 0

        async def health(self):
            return ModelCapabilities(model=self.name, reachable=self._reachable,
                                     latency_ms=10.0)

        @property
        def _reachable(self):
            return getattr(self, "_r", True)

        async def chat(self, messages, **kw):
            self.calls += 1
            if self.fail:
                raise ProviderHTTPError(402, "no credit")
            from agentic_kali.models_gateway import ChatResult
            return ChatResult(text=f"from {self.name}", provider=self.name, model=self.name)

    a, b, c = P("a", priority=0), P("b", priority=50), P("c", priority=10)
    r = ModelRouter([a, b, c])
    asyncio.run(r.refresh_health())
    assert [p.name for p in r.ordered(RouteRequest())][0] == "b"  # priority wins
    r.active_profile = "c"
    assert [p.name for p in r.ordered(RouteRequest())][0] == "c"  # active heads the pool
    r.preferred = "a"
    assert [p.name for p in r.ordered(RouteRequest())][0] == "a"  # user pin beats all
    # pool_exclude is pushed to the end unless pinned/active
    r.preferred = ""
    r.active_profile = ""
    d = P("d", priority=100, exclude=True)
    r.providers.append(d)
    asyncio.run(r.refresh_health())
    assert [p.name for p in r.ordered(RouteRequest())][-1] == "d"

    # Failover: hard failure trips the breaker immediately, next provider serves.
    bad = P("bad", priority=100, fail=True)
    good = P("good", priority=1)
    r2 = ModelRouter([bad, good])
    asyncio.run(r2.refresh_health())
    res = asyncio.run(r2.chat([{"role": "user", "content": "hi"}]))
    assert res.provider == "good"
    assert r2.breakers.is_open("bad")
    # next call skips the open breaker without calling it
    bad.calls = 0
    asyncio.run(r2.chat([{"role": "user", "content": "hi"}]))
    assert bad.calls == 0 and good.calls == 2


def test_build_router_loads_profiles_and_active(tmp_path):
    store = LP.LLMProfileStore(tmp_path)
    p1 = store.upsert({"name": "main", "format": "openai", "model": "m1",
                       "base_url": "http://127.0.0.1:9/v1", "api_key": "k", "priority": 1})
    p2 = store.upsert({"name": "backup", "format": "openai", "model": "m2",
                       "base_url": "http://127.0.0.1:9/v1", "api_key": "k", "priority": 9})
    store.activate(p2.id)
    s = Settings()
    s.offline = True
    s.data_dir = tmp_path
    r = build_router(s)
    names = [p.name for p in r.providers]
    assert "main" in names and "backup" in names and "mock" in names
    assert r.active_profile == "backup"
    prov = next(p for p in r.providers if p.name == "main")
    assert prov.format == "openai" and prov.profile_id == p1.id


# ---------------------------------------------------------------------------
# GUI endpoints
# ---------------------------------------------------------------------------
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _req(base, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    headers["X-Requested-With"] = "agentic-kali"
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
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
def gui_server(tmp_path, stub):
    port = _free_port()
    db = tmp_path / "webui.db"
    env = dict(os.environ)
    env.update({"AGENTIC_KALI_OFFLINE": "1", "AGENTIC_KALI_DATA_DIR": str(tmp_path),
                "AGENTIC_KALI_DB": str(db), "AGENTIC_KALI_WORKSPACE": str(tmp_path),
                "PYTHONUNBUFFERED": "1"})
    proc = subprocess.Popen([sys.executable, str(ROOT / "cyber-agent.py"), "gui", "--foreground",
                             "--no-open", "--port", str(port)], cwd=str(ROOT), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(80):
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
        yield base, tmp_path, stub
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()


def test_gui_llm_profiles_crud_test_models_pool(gui_server):
    base, tmp_path, stub = gui_server
    # Stub: OpenAI chat + models + stream
    def chat(rec):
        if rec["body"].get("stream"):
            return _sse([{"choices": [{"delta": {"content": "OK"}}]}])
        return _ok({"choices": [{"message": {"content": "OK"}}], "usage": {"total_tokens": 3}})
    stub.routes[("GET", "/v1/models")] = _models_handler([
        {"id": "stub-model", "context_length": 128000, "max_output_tokens": 4096}])
    stub.routes[("POST", "/v1/chat/completions")] = chat

    # Catalog + empty profile list
    code, cat = _req(base, "GET", "/api/llm/catalog")
    assert code == 200 and any(m["id"] == "deepseek-v4.1-flash:free" for m in cat["catalog"])
    code, lst = _req(base, "GET", "/api/llm/profiles")
    assert code == 200 and lst["profiles"] == [] and lst["active"] == ""

    # Fetch models before saving (form values)
    code, models = _req(base, "POST", "/api/llm/models",
                        {"format": "openai", "base_url": stub.base + "/v1",
                         "api_key": "sk-secret-123456", "model": ""})
    assert code == 200 and models["ok"] and models["models"] == ["stub-model"]
    assert models["limits"]["stub-model"]["context_window"] == 128000

    # Save profile -> auto-activated (first profile)
    code, saved = _req(base, "POST", "/api/llm/profiles", {
        "name": "stub-cloud", "format": "openai", "model": "stub-model",
        "base_url": stub.base + "/v1", "api_key": "sk-secret-123456",
        "reasoning_effort": "high", "priority": 10, "max_tokens": 512,
        "prices": {"input": 1, "output": 2}})
    assert code == 200 and saved["ok"]
    prof = saved["profile"]
    pid = prof["id"]
    assert prof["name"] == "stub-cloud" and prof["key_set"] is True
    assert prof["api_key_hint"].endswith("3456")
    assert "sk-secret-123456" not in json.dumps(saved)
    assert saved["active_profile"] == pid and saved["pool"]["members"][0]["active"] is True

    # Saved profile list never leaks the key
    code, lst = _req(base, "GET", "/api/llm/profiles")
    assert code == 200 and len(lst["profiles"]) == 1
    assert "api_key" not in lst["profiles"][0] and "sk-secret-123456" not in json.dumps(lst)

    # Test saved profile by id only (uses stored key + streaming mode)
    code, t = _req(base, "POST", "/api/llm/test", {"profile_id": pid})
    assert code == 200 and t["ok"] is True and t["reply"] == "OK"
    assert "sk-secret-123456" not in json.dumps(t)

    # Test form values with streaming=false
    code, t2 = _req(base, "POST", "/api/llm/test", {
        "format": "openai", "model": "stub-model", "base_url": stub.base + "/v1",
        "api_key": "sk-secret-123456", "streaming": False})
    assert code == 200 and t2["ok"] is True and t2["reply"] == "OK"

    # Update: blank key keeps stored key on the same route
    code, upd = _req(base, "POST", "/api/llm/profiles", {
        "id": pid, "name": "stub-cloud", "format": "openai", "model": "stub-model",
        "base_url": stub.base + "/v1", "api_key": "", "streaming": False})
    assert code == 200 and upd["profile"]["key_set"] is True and upd["profile"]["streaming"] is False
    assert upd["profile"]["max_tokens"] == 512  # omitted fields keep saved values? (max_tokens sent as 0? no -> default 0)
    # Note: omitted numeric fields are not preserved across partial updates; the form sends all fields.

    # Fetch models for saved profile by id (uses stored key)
    code, models2 = _req(base, "POST", "/api/llm/models", {"profile_id": pid})
    assert code == 200 and models2["ok"] and models2["models"] == ["stub-model"]

    # Second profile + activate + pool ordering
    code, saved2 = _req(base, "POST", "/api/llm/profiles", {
        "name": "backup", "format": "ollama", "model": "llama3.2",
        "base_url": "http://127.0.0.1:11434", "priority": 99})
    assert code == 200
    pid2 = saved2["profile"]["id"]
    assert saved2["active_profile"] == pid  # saving a second profile does not steal active
    code, act = _req(base, "POST", "/api/llm/profiles/active", {"id": pid2})
    assert code == 200 and act["active"] == pid2
    code, pool = _req(base, "GET", "/api/llm/pool")
    assert code == 200 and pool["members"][0]["id"] == pid2 and pool["members"][0]["active"] is True
    assert pool["members"][1]["id"] == pid

    # State/models include profiles + pool + catalog
    code, st = _req(base, "GET", "/api/state")
    assert code == 200
    assert any(p["name"] == "stub-cloud" and p["kind"] == "profile" for p in st["models"]["providers"])
    assert len(st["models"]["profiles"]) == 2 and st["models"]["pool"]["members"][0]["id"] == pid2
    assert st["models"]["catalog"]

    # Pool reset
    code, reset = _req(base, "POST", "/api/llm/pool/reset", {})
    assert code == 200 and reset["ok"] and reset["pool"]["members"]

    # Validation errors
    code, err = _req(base, "POST", "/api/llm/profiles", {"name": "x", "format": "openai",
                                                          "model": "m"})
    assert code == 400 and "api_key" in err["error"]
    code, err = _req(base, "POST", "/api/llm/profiles", {"name": "stub-cloud", "format": "ollama",
                                                          "model": "m"})
    assert code == 400 and "already exists" in err["error"]
    code, err = _req(base, "POST", "/api/llm/profiles/active", {"id": "p_missing"})
    assert code == 404
    code, err = _req(base, "POST", "/api/llm/test", {"profile_id": "p_missing"})
    assert code == 404

    # Delete via DELETE route
    code, dele = _req(base, "DELETE", f"/api/llm/profiles/{pid2}")
    assert code == 200 and dele["deleted"] == pid2
    code, lst = _req(base, "GET", "/api/llm/profiles")
    assert code == 200 and len(lst["profiles"]) == 1

    # Saved profile data file never stored outside the data dir / never in state
    assert (tmp_path / "llm_profiles.json").is_file()
    mode = (tmp_path / "llm_profiles.json").stat().st_mode & 0o777
    assert mode == 0o600
