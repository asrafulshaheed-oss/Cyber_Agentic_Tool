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


def test_env_provider_overrides_edit_disable_restore(tmp_path, monkeypatch):
    from agentic_kali.provider_overrides import EnvProviderStore
    monkeypatch.setenv("TOKEN_HARBOR_BASE_URL", "https://tokenharbor.ai/v1")
    monkeypatch.setenv("TOKEN_HARBOR_API_KEY", "env-key-1234")
    monkeypatch.setenv("TOKEN_HARBOR_API_KEY_FALLBACK", "fb-key-5678")
    monkeypatch.setenv("TOKEN_HARBOR_MODEL", "m-env")
    monkeypatch.setenv("TOKEN_HARBOR_EFFORT", "xhigh")
    s = Settings()
    s.data_dir = tmp_path
    specs = {x["name"]: x for x in s.provider_envs()}
    assert "token_harbor" in specs
    th = specs["token_harbor"]
    assert th["env_name"] == "token_harbor" and th["api_key"] == "env-key-1234"
    assert th["fallback_keys"] == ["fb-key-5678"] and th["model"] == "m-env"

    store = EnvProviderStore(tmp_path)
    store.update("token_harbor", {"name": "my-th", "base_url": "http://127.0.0.1:9/v1",
                                  "model": "m-new", "effort": "low",
                                  "api_key": "override-key-9999"})
    assert (store.path.stat().st_mode & 0o777) == 0o600
    specs2 = {x["name"]: x for x in s.provider_envs()}
    assert "token_harbor" not in specs2 and "my-th" in specs2
    th2 = specs2["my-th"]
    assert th2["env_name"] == "token_harbor"
    assert th2["base_url"] == "http://127.0.0.1:9/v1" and th2["model"] == "m-new"
    assert th2["effort"] == "low" and th2["api_key"] == "override-key-9999"
    assert "fb-key-5678" in th2["fallback_keys"]  # env keys still available as fallbacks

    store.disable("token_harbor")
    assert store.hidden() == ["token_harbor"]
    assert "my-th" not in {x["name"] for x in s.provider_envs()}
    assert store.restore() == ["token_harbor"]
    assert store.hidden() == [] and "my-th" in {x["name"] for x in s.provider_envs()}
    store.drop("token_harbor")
    assert "token_harbor" in {x["name"] for x in s.provider_envs()}


def test_model_registry_update_keeps_or_drops_key_by_route(tmp_path):
    from agentic_kali.model_registry import ModelRegistry, ModelServer
    reg = ModelRegistry(tmp_path)
    reg.add(ModelServer(name="srv", base_url="http://127.0.0.1:9/v1", model="m",
                        api_key="sk-old-1234", effort="low"))
    assert reg.load()[0].effort == "low"
    # Same base URL + blank key keeps the key; other fields update.
    upd = reg.update("srv", {"name": "srv2", "model": "m2", "effort": "high", "api_key": ""})
    assert upd.name == "srv2" and upd.model == "m2" and upd.effort == "high"
    assert upd.api_key == "sk-old-1234"
    # New base URL + blank key drops the key (never sent to a new host).
    upd2 = reg.update("srv2", {"base_url": "https://other.example/v1", "api_key": ""})
    assert upd2.base_url == "https://other.example/v1" and upd2.api_key == ""
    with pytest.raises(ValueError, match="reserved"):
        reg.update("srv2", {"name": "mock"})
    with pytest.raises(KeyError):
        reg.update("nope", {"name": "x"})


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


@pytest.fixture()
def gui_server_env(tmp_path, stub):
    """GUI in online mode with a Token Harbor env provider pointing at the local stub."""
    port = _free_port()
    db = tmp_path / "webui.db"
    env = dict(os.environ)
    env.update({
        "AGENTIC_KALI_OFFLINE": "0", "AGENTIC_KALI_DATA_DIR": str(tmp_path),
        "AGENTIC_KALI_DB": str(db), "AGENTIC_KALI_WORKSPACE": str(tmp_path),
        "PYTHONUNBUFFERED": "1",
        "TOKEN_HARBOR_BASE_URL": stub.base + "/v1",
        "TOKEN_HARBOR_API_KEY": "sk-env-secret-1234",
        "TOKEN_HARBOR_API_KEY_FALLBACK": "",
        "TOKEN_HARBOR_API_KEY_2": "",
        "TOKEN_HARBOR_MODEL": "stub-model-a",
        "TOKEN_HARBOR_EFFORT": "high",
        "MODEL_DEFAULT_PROVIDER": "token_harbor",
    })
    for k in ("OPENROUTER_API_KEY", "OPENAI_API_KEY", "COLAB_MODEL_URL", "LOCAL_MODEL_URL",
              "LMSTUDIO_URL"):
        env[k] = ""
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


def test_gui_env_and_registry_provider_edit_delete_restore(gui_server_env):
    base, tmp_path, stub = gui_server_env

    def models(rec):
        auth = rec["headers"].get("Authorization") or ""
        if auth == "Bearer sk-env-secret-1234" or auth == "Bearer sk-new-secret-5678" or auth == "Bearer sk-quick-1111" or auth == "Bearer sk-quick-2222" or not auth:
            return _ok({"data": [{"id": "stub-model-a", "context_length": 128000,
                                  "max_output_tokens": 4096,
                                  "supported_parameters": ["reasoning_effort"]},
                                 {"id": "stub-model-b", "context_length": 64000}]})
        return 401, {}, {"error": "bad key"}

    stub.routes[("GET", "/v1/models")] = models
    stub.routes[("GET", "/props")] = lambda rec: _ok({"model_alias": "stub-model-a"})
    stub.routes[("POST", "/v1/chat/completions")] = lambda rec: (
        _sse([{"choices": [{"delta": {"content": "OK"}}]}]) if rec["body"].get("stream")
        else _ok({"choices": [{"message": {"content": "OK"}}], "usage": {}}))

    # 1) env provider appears in Connected servers & environment providers, key masked
    code, st = _req(base, "GET", "/api/state")
    assert code == 200
    th = next(p for p in st["models"]["providers"] if p["name"] == "token_harbor")
    assert th["kind"] == "env" and th["provider_id"] == "token_harbor" and th["editable"] is True
    assert th["key_set"] is True and th["api_key_hint"].endswith("1234")
    assert th["base_url"] == stub.base + "/v1" and th["model"] == "stub-model-a"
    assert th["effort"] == "high"
    assert "sk-env-secret-1234" not in json.dumps(st)
    assert st["models"]["hidden_env_providers"] == []

    # 2) edit name/model/effort, blank key keeps the env key on the same route
    code, upd = _req(base, "POST", "/api/providers/update", {
        "kind": "env", "provider_id": "token_harbor", "name": "my-th",
        "base_url": stub.base + "/v1", "model": "stub-model-b", "api_key": "", "effort": "low"})
    assert code == 200 and upd["ok"]
    prov = upd["provider"]
    assert prov["name"] == "my-th" and prov["provider_id"] == "token_harbor"
    assert prov["model"] == "stub-model-b" and prov["effort"] == "low"
    assert prov["key_set"] is True and prov["api_key_hint"].endswith("1234")
    assert "my-th" in [p["name"] for p in upd["models"]["providers"]]
    assert "token_harbor" not in [p["name"] for p in upd["models"]["providers"]]
    assert (tmp_path / "env_providers.json").stat().st_mode & 0o777 == 0o600
    assert "sk-env-secret-1234" not in (tmp_path / "env_providers.json").read_text()
    assert "sk-env-secret-1234" not in json.dumps(upd)

    # 3) change API key -> stored in override, used on the wire, never returned
    code, upd2 = _req(base, "POST", "/api/providers/update", {
        "kind": "env", "provider_id": "token_harbor", "name": "my-th",
        "base_url": stub.base + "/v1", "model": "stub-model-b",
        "api_key": "sk-new-secret-5678", "effort": "low"})
    assert code == 200 and upd2["provider"]["api_key_hint"].endswith("5678")
    assert "sk-new-secret-5678" not in json.dumps(upd2)
    assert "sk-new-secret-5678" in (tmp_path / "env_providers.json").read_text()
    model_calls = [r for r in stub.requests if r["method"] == "GET" and r["path"] == "/v1/models"]
    assert model_calls[-1]["headers"].get("Authorization") == "Bearer sk-new-secret-5678"

    # 4) changing a cloud base URL without a key is refused
    code, err = _req(base, "POST", "/api/providers/update", {
        "kind": "env", "provider_id": "token_harbor", "name": "my-th",
        "base_url": "https://other.example/v1", "model": "stub-model-b", "api_key": "",
        "effort": "low"})
    assert code == 400 and "api_key is required" in err["error"]

    # 5) name collisions and reserved names
    code, err = _req(base, "POST", "/api/providers/update", {
        "kind": "env", "provider_id": "token_harbor", "name": "mock",
        "base_url": stub.base + "/v1", "model": "stub-model-b", "effort": "low"})
    assert code == 400 and "reserved" in err["error"]
    code, err = _req(base, "POST", "/api/llm/profiles", {
        "name": "my-th", "format": "ollama", "model": "m"})
    assert code == 400 and "already used by an environment provider" in err["error"]

    # 6) delete env provider -> hidden, disappears from models, restorable
    code, dele = _req(base, "POST", "/api/providers/delete", {
        "kind": "env", "provider_id": "token_harbor", "name": "my-th"})
    assert code == 200 and dele["deleted"] == "my-th"
    assert "my-th" not in [p["name"] for p in dele["models"]["providers"]]
    assert dele["models"]["hidden_env_providers"] == ["token_harbor"]
    code, rest = _req(base, "POST", "/api/providers/restore", {})
    assert code == 200 and rest["restored"] == ["token_harbor"]
    assert "my-th" in [p["name"] for p in rest["models"]["providers"]]
    assert rest["models"]["hidden_env_providers"] == []

    # 7) registry server (quick connect): edit name/base/model/key/effort + delete
    code, conn = _req(base, "POST", "/api/models/connect", {
        "url": stub.base + "/v1", "name": "quick", "api_key": "sk-quick-1111"})
    assert code == 200 and conn["ok"]
    q = next(p for p in conn["models"]["providers"] if p["name"] == "quick")
    assert q["kind"] == "registry" and q["editable"] is True and q["api_key_hint"].endswith("1111")

    code, rupd = _req(base, "POST", "/api/providers/update", {
        "kind": "registry", "provider_id": "quick", "name": "quick2",
        "base_url": stub.base + "/v1", "model": "stub-model-a",
        "api_key": "sk-quick-2222", "effort": "medium"})
    assert code == 200 and rupd["provider"]["name"] == "quick2"
    assert rupd["provider"]["api_key_hint"].endswith("2222")
    assert rupd["provider"]["effort"] == "medium"
    assert "quick2" in [p["name"] for p in rupd["models"]["providers"]]
    assert "quick" not in [p["name"] for p in rupd["models"]["providers"]]
    saved = json.loads((tmp_path / "model_servers.json").read_text())["servers"]
    assert any(s["name"] == "quick2" and s["api_key"] == "sk-quick-2222" and s["effort"] == "medium"
               for s in saved)
    assert "sk-quick-2222" not in json.dumps(rupd)

    # registry route change without key refused
    code, err = _req(base, "POST", "/api/providers/update", {
        "kind": "registry", "provider_id": "quick2", "name": "quick2",
        "base_url": "https://other.example/v1", "model": "stub-model-a", "api_key": "",
        "effort": "medium"})
    assert code == 400 and "api_key is required" in err["error"]
    # profile cannot reuse registry name
    code, err = _req(base, "POST", "/api/llm/profiles", {
        "name": "quick2", "format": "ollama", "model": "m"})
    assert code == 400 and "already used by a connected server" in err["error"]
    # delete registry server via provider endpoint
    code, rdel = _req(base, "POST", "/api/providers/delete", {
        "kind": "registry", "provider_id": "quick2", "name": "quick2"})
    assert code == 200 and "quick2" not in [p["name"] for p in rdel["models"]["providers"]]
    # mock cannot be deleted or edited
    code, err = _req(base, "POST", "/api/providers/delete", {"kind": "mock", "name": "mock"})
    assert code == 400 and "cannot be removed" in err["error"]
    code, err = _req(base, "POST", "/api/providers/update", {"kind": "mock", "name": "mock"})
    assert code == 400 and "cannot be edited" in err["error"]


def test_gui_activated_profile_becomes_preferred_and_selectable(gui_server):
    """A profile saved/activated from the GUI must show up as the selected model.

    Regression: save_profile/activate_profile rebuilt the router with the *old*
    preferred name, so the GUI selector kept pointing at the previous model and
    the newly connected profile looked like it could not be selected.
    """
    base, tmp_path, stub = gui_server

    stub.routes[("GET", "/v1/models")] = lambda rec: _ok(
        {"data": [{"id": "stub-model-a", "context_length": 128000},
                  {"id": "stub-model-b", "context_length": 64000}]})
    stub.routes[("GET", "/props")] = lambda rec: _ok({"model_alias": "stub-model-a"})
    stub.routes[("POST", "/v1/chat/completions")] = lambda rec: (
        _sse([{"choices": [{"delta": {"content": "OK"}}]}]) if rec["body"].get("stream")
        else _ok({"choices": [{"message": {"content": "OK"}}], "usage": {}}))

    # A first profile, activated — becomes preferred.
    code, r1 = _req(base, "POST", "/api/llm/profiles", {
        "name": "alpha", "format": "openai", "model": "stub-model-a",
        "base_url": stub.base + "/v1", "api_key": "sk-alpha-1111", "activate": True})
    assert code == 200 and r1["ok"]
    assert r1["active_profile"] == r1["profile"]["id"]

    code, m = _req(base, "GET", "/api/models?force=1")
    assert code == 200
    assert m["preferred"] == "alpha", "activated profile should be pinned as preferred"
    alpha = next(p for p in m["providers"] if p["name"] == "alpha")
    assert alpha["preferred"] is True
    assert alpha["active_profile"] is True
    assert alpha["kind"] == "profile"
    # The GUI selector lists every provider, so the profile must be present.
    assert "alpha" in [p["name"] for p in m["providers"]]

    # A second profile activated later takes over the selection.
    code, r2 = _req(base, "POST", "/api/llm/profiles", {
        "name": "beta", "format": "openai", "model": "stub-model-b",
        "base_url": stub.base + "/v1", "api_key": "sk-beta-2222", "activate": True})
    assert code == 200 and r2["ok"]

    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == "beta"
    beta = next(p for p in m["providers"] if p["name"] == "beta")
    assert beta["preferred"] is True and beta["active_profile"] is True
    assert next(p for p in m["providers"] if p["name"] == "alpha")["preferred"] is False

    # Explicit activation of an existing profile also re-pins it.
    code, act = _req(base, "POST", "/api/llm/profiles/active", {"id": r1["profile"]["id"]})
    assert code == 200 and act["ok"]
    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == "alpha"
    assert next(p for p in m["providers"] if p["name"] == "alpha")["preferred"] is True

    # A manual pin via /api/models/prefer still wins over the active profile.
    code, pref = _req(base, "POST", "/api/models/prefer", {"name": "mock"})
    assert code == 200 and pref["preferred"] == "mock"
    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == "mock"


def test_gui_profile_rename_and_delete_keep_preferred_in_sync(gui_server):
    """Renaming a pinned profile updates the pin; deleting it clears the stale pin."""
    base, tmp_path, stub = gui_server
    stub.routes[("GET", "/v1/models")] = lambda rec: _ok(
        {"data": [{"id": "stub-model-a", "context_length": 128000}]})
    stub.routes[("GET", "/props")] = lambda rec: _ok({"model_alias": "stub-model-a"})

    code, r = _req(base, "POST", "/api/llm/profiles", {
        "name": "orig", "format": "openai", "model": "stub-model-a",
        "base_url": stub.base + "/v1", "api_key": "sk-orig-1111", "activate": True})
    assert code == 200 and r["ok"]
    pid = r["profile"]["id"]

    # Rename the pinned profile via edit -> preferred follows the new name.
    code, upd = _req(base, "POST", "/api/llm/profiles", {
        "id": pid, "name": "renamed", "format": "openai", "model": "stub-model-a",
        "base_url": stub.base + "/v1", "api_key": ""})
    assert code == 200 and upd["profile"]["name"] == "renamed"
    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == "renamed"
    assert next(p for p in m["providers"] if p["name"] == "renamed")["preferred"] is True
    assert not any(p["name"] == "orig" for p in m["providers"])

    # Deleting the pinned profile clears the stale pin.
    code, dele = _req(base, "POST", "/api/llm/profiles/delete", {"id": pid})
    assert code == 200 and dele["ok"]
    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == ""
    assert not any(p["preferred"] for p in m["providers"])


def test_gui_quick_connect_model_is_preferred_and_selectable(gui_server):
    """A server connected from the GUI quick-connect form is pinned + selectable."""
    base, tmp_path, stub = gui_server

    stub.routes[("GET", "/v1/models")] = lambda rec: _ok(
        {"data": [{"id": "stub-model-a", "context_length": 128000}]})
    stub.routes[("GET", "/props")] = lambda rec: _ok({"model_alias": "stub-model-a"})
    stub.routes[("POST", "/v1/chat/completions")] = lambda rec: (
        _sse([{"choices": [{"delta": {"content": "OK"}}]}]) if rec["body"].get("stream")
        else _ok({"choices": [{"message": {"content": "OK"}}], "usage": {}}))

    code, conn = _req(base, "POST", "/api/models/connect", {
        "url": stub.base + "/v1", "name": "quick-model", "api_key": "sk-quick-3333"})
    assert code == 200 and conn["ok"]
    assert conn["models"]["preferred"] == "quick-model"
    q = next(p for p in conn["models"]["providers"] if p["name"] == "quick-model")
    assert q["preferred"] is True
    assert q["kind"] == "registry" and q["editable"] is True

    code, m = _req(base, "GET", "/api/models?force=1")
    assert m["preferred"] == "quick-model"
    assert "quick-model" in [p["name"] for p in m["providers"]]


def test_gui_static_assets_ship_markdown_renderer(gui_server):
    """The GUI bundle must ship the markdown renderer with table/hr support.

    Regression: the chat bubble used a minimal renderer that left GFM tables
    and horizontal rules visible as raw markdown noise.
    """
    base, tmp_path, stub = gui_server
    code, html = _req(base, "GET", "/static/app.js")
    assert code == 200
    js = html if isinstance(html, str) else html.decode()
    assert "renderMdChunk" in js
    assert "renderTable" in js
    assert "md-table-wrap" in js
    assert "<hr>" in js
    assert "md-code-lang" in js
    # The old renderer had no table support at all.
    assert "isTableSep" in js


def test_gui_profile_cards_show_use_this_model_until_selected(gui_server):
    """Profile cards expose a 'Use this model' button left of Test unless the
    profile is both active and preferred (the model actually in use). Selecting
    another model in the top-bar selector must bring the button back."""
    base, tmp_path, stub = gui_server
    code, html = _req(base, "GET", "/static/app.js")
    assert code == 200
    js = html if isinstance(html, str) else html.decode()
    assert '★ Use this model' in js
    assert 'data-profile-activate="${esc(p.id)}"' in js
    # Button hidden only when active AND pinned preferred (not merely active).
    assert "const usingThis = !!(p.active && prov && prov.preferred);" in js
    assert "p.active ? '' : `<button" not in js
    assert '${usingThis ? \'\' : `<button class="btn btn-sm" data-profile-activate' in js
    # Button order: Use this model appears before the Test button.
    act_pos = js.index('data-profile-activate="${esc(p.id)}"')
    test_pos = js.index('data-profile-test="${esc(p.id)}"')
    assert act_pos < test_pos



def test_gui_job_activity_exposes_reasoning_and_tool_calls(gui_server_env):
    """The GUI job must expose structured activity: model reasoning and tool
    call/result steps, so the collapsible + / - UI can show what the model did."""
    base, tmp_path, stub = gui_server_env

    stub.routes[("GET", "/v1/models")] = lambda rec: _ok(
        {"data": [{"id": "stub-model-a", "context_length": 128000}]})

    def chat(rec):
        body = rec["body"]
        msgs = body.get("messages") or []
        has_tool = any(m.get("role") == "tool" for m in msgs)
        if body.get("tools") and not has_tool:
            return _ok({"choices": [{"message": {
                "role": "assistant", "content": "",
                "reasoning_content": "Let me inspect the stored findings first.",
                "tool_calls": [{"id": "call_1", "type": "function",
                                "function": {"name": "get_findings",
                                             "arguments": "{\"include_evidence\": true}"}}],
            }}], "usage": {"total_tokens": 20}})
        return _ok({"choices": [{"message": {"role": "assistant",
                                            "content": "Final answer from stub."}}],
                     "usage": {"total_tokens": 10}})

    stub.routes[("POST", "/v1/chat/completions")] = chat

    code, res = _req(base, "POST", "/api/chat", {"text": "hello there"})
    assert code == 200 and res.get("job_id")
    job = {}
    for _ in range(120):
        code, job = _req(base, "GET", f"/api/jobs/{res['job_id']}")
        if job.get("status") != "running":
            break
        time.sleep(0.1)
    assert job.get("status") == "done", job
    act = job.get("activity") or []
    reasoning = [a for a in act if a.get("kind") == "reasoning"]
    assert reasoning and "inspect the stored findings" in reasoning[0]["detail"]
    tool = [a for a in act if a.get("kind") == "tool"]
    assert tool and "get_findings" in tool[0]["title"]
    assert "include_evidence" in tool[0]["detail"]
    result = [a for a in act if a.get("kind") == "result"]
    assert result and "get_findings" in result[0]["title"]
    # Legacy string events still exist for CLI/back-compat consumers.
    assert any("Tool call: get_findings" in str(e) for e in (job.get("events") or []))


def test_gui_activity_ui_has_collapsible_plus_minus_toggles(gui_server):
    """The chat activity list renders each reasoning/tool step collapsed with a
    + toggle that expands to - and collapses again."""
    base, tmp_path, stub = gui_server
    code, html = _req(base, "GET", "/static/app.js")
    assert code == 200
    js = html if isinstance(html, str) else html.decode()
    assert "normalizeActivity" in js
    assert "renderActivityList" in js
    assert "bindActivityToggles" in js
    assert "data-act-toggle" in js
    assert "act-toggle" in js
    assert "act-body" in js
    assert "willOpen ? '−' : '+'" in js
    code, css = _req(base, "GET", "/static/app.css")
    assert code == 200
    css = css if isinstance(css, str) else css.decode()
    assert ".act-toggle" in css and ".act-body" in css
