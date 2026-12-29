"""Hybrid model gateway: local / cloud / Colab, env- or profile-configured.

Wire formats (per profile, ARTEX-style):
  openai            POST {base}/chat/completions  (LM Studio, llama.cpp, Ollama
                    /v1, OpenRouter, Token Harbor, OpenAI, gateways)
  openai-responses  POST {base}/responses         (OpenAI Responses API)
  anthropic         POST {base}/v1/messages       (Anthropic Messages API)
  ollama            keyless local server; speaks openai on the wire

Probe contract: GET /models (+ /props on llama.cpp) detects model id, context
window, max output, vision, effort levels. ``test_connection`` sends a real
minimal completion using the profile's own streaming mode / thinking / effort /
max-token field so a passing test matches production behaviour. ``fetch_models``
lists models from the format's model-list endpoint.

Failover: providers are probed in parallel; routing picks the first healthy
provider that meets a task's needs, else the next. Multiple API keys per
provider are tried in order on auth/quota errors (401/402/403/429). A shared
circuit breaker skips providers that just failed (hard failures open at once;
transient failures open after 3 in a row; cooldown 60s -> 5min -> 30min) and
lets them recover automatically. MockProvider makes the whole system testable
offline and is never chosen while a real provider is healthy. Secrets come from
env/profiles, are never logged/returned.
"""
from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.request import Request, urlopen

from .llm_profiles import (
    best_effort,
    clamp_effort,
    effective_base_url,
    normalize_base_url,
    normalize_effort,
    normalize_format,
    parse_custom_headers,
    parse_extra_body,
)
from .context_budget import (
    DEFAULT_COMPACT_THRESHOLD,
    DEFAULT_CONTEXT_FALLBACK,
    compact_messages,
    context_window_of,
    estimate_messages_tokens,
)

_KEY_RETRY_STATUS = {401, 402, 403, 429}
_HARD_STATUS = {400, 401, 402, 403, 404, 422}


def _is_hard_error(exc: Exception) -> bool:
    if isinstance(exc, ProviderHTTPError):
        return exc.status in _HARD_STATUS
    return False


def _format_error(exc: Exception) -> str:
    if isinstance(exc, ProviderHTTPError):
        return f"HTTP {exc.status}: {str(exc).split(': ', 1)[-1][:200]}"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ConnectionRefusedError):
            return "connection refused — is the server running at that URL/port?"
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return "connection timed out"
        if isinstance(reason, socket.gaierror):
            return f"DNS lookup failed: {reason}"
        if isinstance(reason, ssl.SSLError):
            return f"TLS error: {reason}"
        return f"connection failed: {reason}"[:200]
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "request timed out"
    return f"{type(exc).__name__}: {str(exc)[:200]}"


@dataclass
class ModelCapabilities:
    model: str = ""
    context_window: int = 0
    max_output: int = 0
    vision: bool = False
    efforts: list[str] = field(default_factory=list)
    reachable: bool = False
    latency_ms: float = 0.0
    error: str = ""


@dataclass
class ChatResult:
    text: str
    provider: str
    model: str
    usage: dict = field(default_factory=dict)
    latency_ms: float = 0.0
    reasoning: str = ""
    tool_calls: list = field(default_factory=list)
    finish_reason: str = ""


class ProviderHTTPError(RuntimeError):
    """HTTP error with status only; response body truncated (no secrets)."""

    def __init__(self, status: int, detail: str = ""):
        self.status = status
        super().__init__(f"HTTP {status}: {detail[:300]}")


class Provider:
    name = "base"
    format = "openai"
    model = ""
    priority = 0
    pool_exclude = False
    streaming = True
    provider_kind = ""  # profile | registry | env | mock (set by build_router)
    provider_id = ""    # profile id / registry name / env provider id

    async def health(self) -> ModelCapabilities:
        raise NotImplementedError

    async def chat(self, messages: list[dict], *, temperature: float = 0.2,
                   max_tokens: int = 1024, **kw) -> ChatResult:
        raise NotImplementedError

    async def chat_stream(self, messages, **kw):
        """Yield text chunks. Default: whole reply once (non-streaming providers)."""
        r = await self.chat(messages, **kw)
        yield r.text


class MockProvider(Provider):
    """Deterministic offline provider. No network, no keys."""
    name = "mock"
    provider_kind = "mock"
    provider_id = "mock"

    def __init__(self, model: str = "mock-1.7b"):
        self.model = model
        self.calls = 0

    async def health(self) -> ModelCapabilities:
        return ModelCapabilities(model=self.model, context_window=32768, max_output=4096,
                                 vision=False, efforts=["off", "low", "medium", "high", "xhigh"],
                                 reachable=True)

    async def chat(self, messages, *, temperature=0.2, max_tokens=1024, **kw) -> ChatResult:
        self.calls += 1
        last = messages[-1]["content"] if messages else ""
        if not isinstance(last, str):
            last = json.dumps(last, default=str)
        # Structured-output friendly: if caller asks for JSON, return JSON.
        if "JSON" in last.upper():
            text = json.dumps({"summary": "mock analysis of: " + last[:120],
                               "confidence": 0.5, "findings": []})
        else:
            text = f"MOCK_OK: {last[:400]}"
        return ChatResult(text=text, provider=self.name, model=self.model,
                          usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})


def _open(req: Request, timeout: float, proxy: str = ""):
    if proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        return opener.open(req, timeout=timeout)
    return urlopen(req, timeout=timeout)  # noqa: S310 - operator-configured endpoints only


def _http(method: str, url: str, body: dict | None, headers: dict, timeout: float,
          proxy: str = "") -> dict:
    """Blocking HTTP via stdlib only; always called in a thread. O(response)."""
    data = json.dumps(body).encode() if body is not None else None
    req = Request(url, data=data, method=method,
                  headers={"Content-Type": "application/json", **headers})
    try:
        with _open(req, timeout, proxy) as r:
            raw = r.read(8 * 1024 * 1024)
            return json.loads(raw.decode(errors="replace") or "{}")
    except urllib.error.HTTPError as e:
        try:
            detail = e.read(600).decode(errors="replace")
        except Exception:
            detail = ""
        # Never echo authorization headers; response bodies from providers are capped.
        raise ProviderHTTPError(e.code, detail) from None


def _text_of(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict):
                # Never treat chain-of-thought/thinking blocks as visible answer text.
                if str(b.get("type") or "") in ("reasoning", "thinking", "reasoning_text",
                                                "reasoning_content", "redacted_thinking"):
                    continue
                parts.append(str(b.get("text") or b.get("content") or ""))
            elif isinstance(b, str):
                parts.append(b)
        return "\n".join(p for p in parts if p)
    return json.dumps(content, default=str)


class OpenAICompatProvider(Provider):
    """Generic adapter for OpenAI-compatible, OpenAI Responses, Anthropic and
    Ollama endpoints.

    Supports ordered API-key fallback on quota/auth errors, per-call
    reasoning_effort, thinking on/off, output-cap field selection, extra body
    (Responses), custom headers, proxy and request timeout. Keys never appear
    in repr/logs.
    """

    def __init__(self, name: str, base_url: str, api_key: str | None = None,
                 model: str = "", timeout: float = 60.0,
                 fallback_keys: list[str] | None = None, effort: str = "",
                 *, format: str = "openai", thinking_type: str = "",
                 max_tokens: int = 0, max_tokens_field: str = "",
                 request_timeout: int = 0, extra_body: str = "",
                 custom_headers: str = "", user_agent: str = "",
                 proxy: str = "", profile_id: str = "", priority: int = 0,
                 streaming: bool = True, pool_exclude: bool = False,
                 context_window_hint: int = 0):
        self.name = name
        self.format = normalize_format(format)
        self.wire_format = "openai" if self.format == "ollama" else self.format
        self.base_url = (normalize_base_url(self.format, base_url)
                         if base_url else effective_base_url(self.format, ""))
        self._api_key = api_key  # never repr/logged
        self._fallback_keys = [k for k in (fallback_keys or []) if k and k != api_key]
        self.model = model
        self.timeout = timeout
        if request_timeout and int(request_timeout) > 0:
            self.timeout = float(request_timeout)
        elif int(request_timeout or 0) < 0:
            self.timeout = 3600.0
        self.effort = normalize_effort(effort)
        self.thinking_type = (thinking_type or "").strip().lower()
        self.max_tokens = int(max_tokens or 0)
        self.max_tokens_field = (max_tokens_field or "").strip() if self.format == "openai" else ""
        self.extra_body: dict = {}
        if self.wire_format == "openai-responses" and extra_body:
            try:
                self.extra_body = parse_extra_body(extra_body)
            except Exception:
                self.extra_body = {}
        self.custom_headers: dict = {}
        if custom_headers:
            try:
                self.custom_headers = parse_custom_headers(custom_headers)
            except Exception:
                self.custom_headers = {}
        self.user_agent = (user_agent or "").strip()
        self.proxy = (proxy or "").strip()
        self.profile_id = profile_id
        self.priority = int(priority or 0)
        self.streaming = bool(streaming)
        self.pool_exclude = bool(pool_exclude)
        self.context_window_hint = max(0, int(context_window_hint or 0))
        self.caps: ModelCapabilities | None = None  # last probed capabilities
        self._active_key_idx = 0

    def resolved_effort(self) -> str:
        """Default effort: explicit config wins, else the strongest tier the
        model/server advertises (Colab/API/local), else provider default."""
        if self.effort:
            return self.effort
        caps = self.caps
        if caps is not None and caps.efforts:
            return best_effort(caps.efforts)
        return ""

    def __repr__(self) -> str:  # secret-free
        return (f"OpenAICompatProvider(name={self.name!r}, format={self.format!r}, "
                f"base_url={self.base_url!r}, model={self.model!r})")

    def _keys(self) -> list[str | None]:
        keys: list[str | None] = [self._api_key] + list(self._fallback_keys)
        seen, out = set(), []
        for k in keys:
            if k not in seen:
                seen.add(k)
                out.append(k)
        return out or [None]

    def _headers(self, key: str | None = None) -> dict:
        h = dict(self.custom_headers)
        if self.wire_format == "anthropic":
            k = key if key is not None else self._keys()[0]
            if k:
                h["x-api-key"] = k
            h.setdefault("anthropic-version", "2023-06-01")
        else:
            k = key if key is not None else self._keys()[0]
            if k:
                h["Authorization"] = f"Bearer {k}"
        if self.user_agent:
            h["User-Agent"] = self.user_agent
        return h

    def _with_key_retry(self, fn, headers_fn=None):
        """Run fn(headers) trying primary then fallback keys on auth/quota errors."""
        keys = self._keys()
        make_headers = headers_fn or self._headers
        start = min(self._active_key_idx, len(keys) - 1)
        order = list(range(start, len(keys))) + list(range(0, start))
        last: Exception | None = None
        for pos, idx in enumerate(order):
            try:
                out = fn(make_headers(keys[idx]))
                self._active_key_idx = idx
                return out
            except ProviderHTTPError as e:
                last = e
                if e.status in _KEY_RETRY_STATUS and pos + 1 < len(order):
                    self._active_key_idx = order[pos + 1]
                    continue
                raise
            except urllib.error.URLError as e:
                last = e
                # Network failures are endpoint-level, not key-level.
                raise
        raise last or RuntimeError("no API keys available")

    @staticmethod
    def _models_list(payload) -> list[dict]:
        if isinstance(payload, list):
            return [m for m in payload if isinstance(m, dict)]
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, list):
                return [m for m in data if isinstance(m, dict)]
            models = payload.get("models")
            if isinstance(models, list):
                return [m for m in models if isinstance(m, dict)]
        return []

    @staticmethod
    def _is_free_entry(entry: dict) -> bool:
        """True when the catalog entry is a free model (zero pricing or :free)."""
        mid = str(entry.get("id") or "")
        if mid.endswith(":free") or ":free/" in mid:
            return True
        pr = entry.get("pricing")
        if isinstance(pr, dict) and pr:
            vals = [v for v in pr.values() if v is not None]
            if vals:
                try:
                    return all(float(v) == 0 for v in vals)
                except (TypeError, ValueError):
                    return False
        return False

    def _pick_model_entry(self, entries: list[dict]) -> dict:
        if not entries:
            return {}
        want = self.model.strip()
        if want:
            for e in entries:
                if e.get("id") == want:
                    return e
            base = want.split(":", 1)[0]
            for e in entries:
                mid = str(e.get("id") or "")
                if mid.split(":", 1)[0] == base:
                    return e
        # No explicit model configured (or it is not listed): prefer a free model
        # so a connected API account without a paid plan is not auto-pinned to the
        # catalog's first (often paid) entry and fail with HTTP 402.
        for e in entries:
            if self._is_free_entry(e):
                return e
        return entries[0]

    async def _call(self, fn):
        return await asyncio.to_thread(fn)

    # -- health ------------------------------------------------------------
    def _models_url(self) -> str:
        if self.wire_format == "anthropic":
            return self.base_url + "/v1/models"
        return self.base_url + "/models"

    def _bearer_headers(self, key: str | None) -> dict:
        h = dict(self.custom_headers)
        if key:
            h["Authorization"] = f"Bearer {key}"
        if self.user_agent:
            h["User-Agent"] = self.user_agent
        return h

    async def health(self) -> ModelCapabilities:
        t0 = time.monotonic()
        caps = ModelCapabilities(model=self.model)
        try:
            candidates: list[tuple[str, object]] = [(self._models_url(), None)]
            if self.wire_format == "anthropic" and self.base_url.endswith("/anthropic"):
                root = self.base_url[: -len("/anthropic")].rstrip("/")
                candidates += [(root + "/models", self._bearer_headers),
                               (root + "/v1/models", self._bearer_headers)]
            payload = None
            last_err: Exception | None = None
            for url, hfn in candidates:
                try:
                    payload = await self._call(lambda u=url, f=hfn: self._with_key_retry(
                        lambda h: _http("GET", u, None, h, min(self.timeout, 15), self.proxy), f))
                    break
                except ProviderHTTPError as e:
                    last_err = e
                    if e.status not in (404, 405) or (url, hfn) == candidates[-1]:
                        raise
            if payload is None:
                raise last_err or RuntimeError("no model list")
            entries = self._models_list(payload)
            entry = self._pick_model_entry(entries)
            if entry:
                caps.model = self.model or str(entry.get("id") or "")
                caps.context_window = int(entry.get("context_window") or entry.get("context_length") or 0)
                caps.max_output = int(entry.get("max_output_tokens") or 0)
                top = entry.get("top_provider") or {}
                if isinstance(top, dict):
                    caps.max_output = caps.max_output or int(top.get("max_completion_tokens") or 0)
                meta = entry.get("meta") or {}
                caps.context_window = caps.context_window or int(meta.get("n_ctx") or 0)
                mods = (entry.get("architecture") or {}).get("input_modalities") or []
                caps.vision = "image" in mods
                rsn = entry.get("reasoning") or {}
                efforts = rsn.get("efforts") or rsn.get("supported_efforts") or []
                if efforts:
                    caps.efforts = [str(x) for x in efforts]
                    if rsn.get("can_disable"):
                        caps.efforts = list(caps.efforts) + ["off"]
                if "reasoning_effort" not in (entry.get("supported_parameters") or []):
                    caps.efforts = []
            if not caps.model and entries:
                caps.model = str(entries[0].get("id") or "")
            if self.wire_format in ("openai", "ollama") and (
                    (not caps.context_window) or (not caps.efforts and
                                                  "supported_parameters" not in (entry or {}))):
                try:  # llama.cpp /props (Colab notebooks expose this)
                    props = await self._call(lambda: self._with_key_retry(
                        lambda h: _http("GET", f"{self.base_url.removesuffix('/v1')}/props", None, h,
                                        min(self.timeout, 8), self.proxy)))
                    caps.model = caps.model or props.get("model_alias", "")
                    gen = props.get("default_generation_settings") or {}
                    caps.context_window = caps.context_window or int(gen.get("n_ctx") or 0)
                    caps.max_output = caps.max_output or int((props.get("ui_settings") or {}).get("max_tokens") or 0)
                    caps.vision = caps.vision or bool((props.get("modalities") or {}).get("vision"))
                    if not caps.efforts:
                        caps.efforts = ((props.get("chat_template_caps") or {})
                                        .get("reasoning_effort_levels") or [])
                except Exception:
                    pass
            caps.reachable = bool(entries or caps.model)
            if not entries and not caps.model and self.model:
                # Some non-standard servers omit /models but chat still works.
                caps.model = self.model
                caps.reachable = True
        except ProviderHTTPError as e:
            caps.error = _format_error(e)
        except Exception as e:  # dead tunnel / expired Colab URL lands here
            caps.error = _format_error(e)
        caps.latency_ms = round((time.monotonic() - t0) * 1000, 1)
        self.caps = caps
        return caps

    # -- request building --------------------------------------------------
    def _cap(self, max_tokens: int) -> int:
        n = int(max_tokens or 0)
        if self.max_tokens > 0:
            n = min(n, self.max_tokens) if n > 0 else self.max_tokens
        return n

    def _body(self, messages, *, temperature, max_tokens, effort, stream=False,
              tools=None, tool_choice=None) -> dict:
        body = {"model": self.model, "messages": messages, "temperature": temperature,
                "max_tokens": max_tokens}
        if self.max_tokens_field == "max_completion_tokens":
            body.pop("max_tokens", None)
            body["max_completion_tokens"] = max_tokens
        chosen = normalize_effort(effort) if effort is not None else self.resolved_effort()
        if chosen and chosen != "off":
            body["reasoning_effort"] = chosen
        if tools:
            body["tools"] = tools
            if tool_choice:
                body["tool_choice"] = tool_choice
        if stream:
            body["stream"] = True
        return body

    def _anthropic_body(self, messages, *, temperature, max_tokens, effort, stream=False,
                        tools=None, tool_choice=None) -> dict:
        system_parts: list[str] = []
        out: list[dict] = []

        def add(role: str, content):
            if out and out[-1]["role"] == role:
                prev = out[-1]["content"]
                if isinstance(prev, str) and isinstance(content, str):
                    out[-1]["content"] = (prev + "\n\n" + content) if prev and content else (prev or content)
                else:
                    pl = prev if isinstance(prev, list) else ([{"type": "text", "text": prev}] if prev else [])
                    cl = content if isinstance(content, list) else ([{"type": "text", "text": content}] if content else [])
                    out[-1]["content"] = pl + cl
            else:
                out.append({"role": role, "content": content})

        for m in messages or []:
            role = m.get("role")
            content = m.get("content")
            if role == "system":
                txt = _text_of(content)
                if txt:
                    system_parts.append(txt)
                continue
            if role == "tool":
                block = {"type": "tool_result",
                         "tool_use_id": m.get("tool_call_id") or "",
                         "content": _text_of(content)}
                if out and out[-1]["role"] == "user":
                    prev = out[-1]["content"]
                    pl = prev if isinstance(prev, list) else ([{"type": "text", "text": prev}] if prev else [])
                    pl.append(block)
                    out[-1]["content"] = pl
                else:
                    out.append({"role": "user", "content": [block]})
                continue
            if role == "assistant":
                blocks = []
                txt = _text_of(content)
                if txt:
                    blocks.append({"type": "text", "text": txt})
                for call in m.get("tool_calls") or []:
                    fn = (call or {}).get("function") or {}
                    try:
                        args = json.loads(fn.get("arguments") or "{}")
                    except Exception:
                        args = {}
                    if not isinstance(args, dict):
                        args = {}
                    blocks.append({"type": "tool_use", "id": call.get("id") or "",
                                   "name": fn.get("name") or "", "input": args})
                if blocks:
                    add("assistant", blocks)
                continue
            add("user", _text_of(content))

        cap = self._cap(max_tokens) or 4096
        body: dict = {"model": self.model, "max_tokens": cap, "messages": out}
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        thinking_enabled = self.thinking_type == "enabled" and cap > 2
        if thinking_enabled:
            budget = min(2048, max(1, cap - 1))
            body["thinking"] = {"type": "enabled", "budget_tokens": budget}
        elif self.thinking_type == "disabled":
            body["thinking"] = {"type": "disabled"}
        if not thinking_enabled:
            body["temperature"] = temperature
        chosen = normalize_effort(effort) if effort is not None else self.resolved_effort()
        if chosen and chosen != "off":
            body["output_config"] = {"effort": chosen}
        if tools:
            atools = []
            for t in tools:
                if isinstance(t, dict) and t.get("type") == "function":
                    fn = t.get("function") or {}
                    atools.append({"name": fn.get("name") or "",
                                   "description": fn.get("description") or "",
                                   "input_schema": fn.get("parameters") or
                                   {"type": "object", "properties": {}}})
            if atools:
                body["tools"] = atools
                if tool_choice == "required":
                    body["tool_choice"] = {"type": "any"}
                elif tool_choice in ("auto", None):
                    body["tool_choice"] = {"type": "auto"}
        if stream:
            body["stream"] = True
        return body

    def _responses_body(self, messages, *, temperature, max_tokens, effort, stream=False,
                        tools=None, tool_choice=None) -> dict:
        instructions: list[str] = []
        items: list[dict] = []
        for m in messages or []:
            role = m.get("role")
            content = m.get("content")
            if role == "system":
                txt = _text_of(content)
                if txt:
                    instructions.append(txt)
                continue
            if role == "tool":
                items.append({"type": "function_call_output",
                              "call_id": m.get("tool_call_id") or "",
                              "output": _text_of(content)})
                continue
            if role == "assistant":
                txt = _text_of(content)
                if txt:
                    items.append({"role": "assistant", "content": txt})
                for call in m.get("tool_calls") or []:
                    fn = (call or {}).get("function") or {}
                    items.append({"type": "function_call", "call_id": call.get("id") or "",
                                  "name": fn.get("name") or "",
                                  "arguments": fn.get("arguments") or "{}"})
                continue
            items.append({"role": "user", "content": _text_of(content)})

        cap = self._cap(max_tokens)
        body: dict = dict(self.extra_body or {})
        body.update({"model": self.model, "input": items})
        if instructions:
            body["instructions"] = "\n\n".join(instructions)
        if cap > 0:
            body["max_output_tokens"] = cap
        body["temperature"] = temperature
        chosen = normalize_effort(effort) if effort is not None else self.resolved_effort()
        if chosen and chosen != "off":
            body["reasoning"] = {"effort": chosen}
        if tools:
            rtools = []
            for t in tools:
                if isinstance(t, dict) and t.get("type") == "function":
                    fn = t.get("function") or {}
                    rtools.append({"type": "function", "name": fn.get("name") or "",
                                   "description": fn.get("description") or "",
                                   "parameters": fn.get("parameters") or
                                   {"type": "object", "properties": {}}})
            if rtools:
                body["tools"] = rtools
                if tool_choice:
                    body["tool_choice"] = tool_choice
        if stream:
            body["stream"] = True
        return body

    async def _resolve_model(self) -> str:
        model = self.model
        if not model:
            caps = await self.health()
            model = caps.model
            if not model:
                raise RuntimeError(f"provider {self.name}: no model discovered and none configured")
            self.model = model
        return model

    def _endpoint(self) -> str:
        if self.wire_format == "anthropic":
            return self.base_url + "/v1/messages"
        if self.wire_format == "openai-responses":
            return self.base_url + "/responses"
        return self.base_url + "/chat/completions"

    # -- non-streaming chat ------------------------------------------------
    async def chat(self, messages, *, temperature=0.2, max_tokens=1024,
                   effort: str | None = None, tools=None, tool_choice=None,
                   timeout: float | None = None, **kw) -> ChatResult:
        t0 = time.monotonic()
        model = await self._resolve_model()
        if self.wire_format == "anthropic":
            body = self._anthropic_body(messages, temperature=temperature, max_tokens=max_tokens,
                                        effort=effort, tools=tools, tool_choice=tool_choice)
        elif self.wire_format == "openai-responses":
            body = self._responses_body(messages, temperature=temperature, max_tokens=max_tokens,
                                        effort=effort, tools=tools, tool_choice=tool_choice)
        else:
            body = self._body(messages, temperature=temperature, max_tokens=self._cap(max_tokens) or max_tokens,
                              effort=effort, tools=tools, tool_choice=tool_choice)
        body["model"] = model
        # Per-request timeout override: lets the caller's call budget (e.g. the
        # chat tool loop's chat_call_timeout) bound the transport too, instead of
        # the shorter model_timeout cutting a slow reasoning call and triggering
        # an unexpected provider failover.
        req_timeout = float(timeout) if timeout and float(timeout) > 0 else self.timeout
        resp = await self._call(lambda: self._with_key_retry(
            lambda h: _http("POST", self._endpoint(), body, h, req_timeout, self.proxy)))
        latency = round((time.monotonic() - t0) * 1000, 1)
        if self.wire_format == "anthropic":
            return self._parse_anthropic(resp, model, latency)
        if self.wire_format == "openai-responses":
            return self._parse_responses(resp, model, latency)
        return self._parse_openai(resp, model, latency)

    def _parse_openai(self, resp: dict, model: str, latency: float) -> ChatResult:
        choice = (resp.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = _text_of(msg.get("content"))
        reasoning = _text_of(msg.get("reasoning_content") or msg.get("reasoning") or "")
        tool_calls = msg.get("tool_calls") or []
        if not isinstance(tool_calls, list):
            tool_calls = []
        return ChatResult(text=text, provider=self.name, model=model,
                          usage=resp.get("usage") or {}, latency_ms=latency,
                          reasoning=reasoning or "", tool_calls=tool_calls,
                          finish_reason=str(choice.get("finish_reason") or ""))

    def _parse_anthropic(self, resp: dict, model: str, latency: float) -> ChatResult:
        texts, reasoning, tool_calls = [], [], []
        for b in resp.get("content") or []:
            if not isinstance(b, dict):
                continue
            t = b.get("type")
            if t == "text":
                texts.append(str(b.get("text") or ""))
            elif t == "thinking":
                reasoning.append(str(b.get("thinking") or ""))
            elif t == "tool_use":
                tool_calls.append({"id": b.get("id") or "", "type": "function",
                                   "function": {"name": b.get("name") or "",
                                                "arguments": json.dumps(b.get("input") or {})}})
        usage = resp.get("usage") or {}
        prompt = int(usage.get("input_tokens") or 0)
        completion = int(usage.get("output_tokens") or 0)
        stop = str(resp.get("stop_reason") or "")
        finish = "length" if stop == "max_tokens" else stop
        return ChatResult(text="".join(texts), provider=self.name, model=model,
                          usage={"prompt_tokens": prompt, "completion_tokens": completion,
                                 "total_tokens": prompt + completion},
                          latency_ms=latency, reasoning="".join(reasoning),
                          tool_calls=tool_calls, finish_reason=finish)

    def _parse_responses(self, resp: dict, model: str, latency: float) -> ChatResult:
        texts, reasoning, tool_calls = [], [], []
        for item in resp.get("output") or []:
            if not isinstance(item, dict):
                continue
            it = item.get("type")
            if it == "message":
                for c in item.get("content") or []:
                    if isinstance(c, dict) and c.get("type") in ("output_text", "text"):
                        texts.append(str(c.get("text") or ""))
            elif it == "reasoning":
                for c in item.get("summary") or []:
                    if isinstance(c, dict):
                        reasoning.append(str(c.get("text") or ""))
                for c in item.get("content") or []:
                    if isinstance(c, dict):
                        reasoning.append(str(c.get("text") or ""))
            elif it == "function_call":
                tool_calls.append({"id": item.get("call_id") or item.get("id") or "",
                                   "type": "function",
                                   "function": {"name": item.get("name") or "",
                                                "arguments": item.get("arguments") or "{}"}})
        text = "".join(texts) or str(resp.get("output_text") or "")
        usage = resp.get("usage") or {}
        prompt = int(usage.get("input_tokens") or 0)
        completion = int(usage.get("output_tokens") or 0)
        finish = str(resp.get("status") or "")
        if finish == "incomplete":
            reason = str((resp.get("incomplete_details") or {}).get("reason") or "")
            finish = "length" if reason == "max_output_tokens" else (reason or "incomplete")
        return ChatResult(text=text, provider=self.name, model=model,
                          usage={"prompt_tokens": prompt, "completion_tokens": completion,
                                 "total_tokens": int(usage.get("total_tokens") or prompt + completion)},
                          latency_ms=latency, reasoning="".join(reasoning),
                          tool_calls=tool_calls, finish_reason=finish)

    # -- streaming ---------------------------------------------------------
    @staticmethod
    def _openai_event_text(chunk: dict) -> list[str]:
        delta = ((chunk.get("choices") or [{}])[0].get("delta") or {})
        # Only the visible answer text: reasoning_content deltas are chain-of-
        # thought and must not be concatenated into the streamed reply (matches
        # the non-streaming _parse_openai, which keeps reasoning separate).
        text = delta.get("content") or ""
        return [text] if text else []

    @staticmethod
    def _anthropic_event_text(chunk: dict) -> list[str]:
        typ = chunk.get("type")
        if typ == "content_block_delta":
            d = chunk.get("delta") or {}
            if d.get("type") == "text_delta":
                return [str(d.get("text") or "")]
            # thinking_delta is chain-of-thought, not answer text.
        if typ == "content_block_start":
            b = chunk.get("content_block") or {}
            if b.get("type") == "text" and b.get("text"):
                return [str(b["text"])]
        return []

    @staticmethod
    def _responses_event_text(chunk: dict) -> list[str]:
        typ = chunk.get("type")
        if typ == "response.output_text.delta":
            return [str(chunk.get("delta") or "")]
        return []

    async def _stream_with_fallback(self, body: dict, parse_event, *,
                                    idle_timeout: float | None = None,
                                    total_timeout: float | None = None,
                                    socket_timeout: float | None = None):
        keys = self._keys()
        start = min(self._active_key_idx, len(keys) - 1)
        order = list(range(start, len(keys))) + list(range(0, start))
        last_err: Exception | None = None
        # Bounded waiting: a socket timeout only fires when no bytes arrive at all,
        # so SSE keep-alives or a half-open connection could otherwise stall a
        # stream forever.  Wait at most `idle` seconds for the next chunk and
        # `total` seconds for the whole stream.
        idle = float(idle_timeout if idle_timeout is not None else self.timeout)
        total = float(total_timeout if total_timeout is not None
                      else max(60.0, idle * 4.0))
        sock_timeout = (float(socket_timeout)
                        if socket_timeout and float(socket_timeout) > 0 else self.timeout)
        for idx in order:
            queue: asyncio.Queue = asyncio.Queue()

            def _produce(key=keys[idx]):
                try:
                    data = json.dumps(body).encode()
                    req = Request(self._endpoint(), data=data, method="POST",
                                  headers={"Content-Type": "application/json", **self._headers(key)})
                    with _open(req, sock_timeout, self.proxy) as r:
                        for raw in r:
                            line = raw.decode(errors="replace").strip()
                            if not line.startswith("data:"):
                                continue
                            payload = line[5:].strip()
                            if payload == "[DONE]":
                                break
                            try:
                                chunk = json.loads(payload)
                            except Exception:
                                continue
                            if chunk.get("type") in ("error", "response.failed"):
                                msg = chunk.get("error") or chunk.get("message") or chunk
                                queue.put_nowait(RuntimeError(f"stream error: {str(msg)[:200]}"))
                                return
                            for text in parse_event(chunk):
                                if text:
                                    queue.put_nowait(text)
                            if chunk.get("type") == "response.completed":
                                break
                except urllib.error.HTTPError as e:
                    if e.code in _KEY_RETRY_STATUS:
                        queue.put_nowait(("__key_error__", e.code))
                    else:
                        queue.put_nowait(ProviderHTTPError(e.code, "stream rejected"))
                except Exception as e:
                    queue.put_nowait(RuntimeError(str(e)))
                finally:
                    queue.put_nowait(None)

            task = asyncio.ensure_future(asyncio.to_thread(_produce))
            got_any = False
            retry = False
            stream_done = False
            deadline = time.monotonic() + total
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        if got_any:
                            raise RuntimeError(
                                f"stream interrupted: no completion within {total:.0f}s")
                        last_err = TimeoutError(f"stream timed out after {total:.0f}s")
                        retry = True
                        break
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=min(idle, remaining))
                    except asyncio.TimeoutError:
                        if got_any:
                            raise RuntimeError(
                                f"stream stalled: no data for {idle:.0f}s after a partial reply")
                        last_err = TimeoutError(f"no stream data within {idle:.0f}s")
                        retry = True
                        break
                    if item is None:
                        stream_done = True
                        break
                    if isinstance(item, tuple) and item and item[0] == "__key_error__":
                        retry = True
                        last_err = ProviderHTTPError(item[1], "stream rejected")
                        break
                    if isinstance(item, RuntimeError):
                        if not got_any:
                            last_err = item
                            retry = True
                            break
                        raise RuntimeError(f"stream interrupted: {item}") from item
                    got_any = True
                    yield item
            finally:
                if not stream_done and not task.done():
                    # Do not block on a stalled worker thread; its socket timeout
                    # bounds how long it lingers in the background.
                    task.cancel()
            if stream_done:
                try:
                    await asyncio.wait_for(task, timeout=1.0)
                except (Exception, asyncio.CancelledError):
                    pass
            if got_any:
                self._active_key_idx = idx
                return
            if not retry:
                return
        raise last_err or RuntimeError("all providers failed (stream)")

    async def chat_stream(self, messages, *, temperature=0.2, max_tokens=1024,
                          effort: str | None = None, timeout: float | None = None, **kw):
        """SSE streaming with key fallback before the first token."""
        model = await self._resolve_model()
        if self.wire_format == "anthropic":
            body = self._anthropic_body(messages, temperature=temperature, max_tokens=max_tokens,
                                        effort=effort, stream=True)
            parse = self._anthropic_event_text
        elif self.wire_format == "openai-responses":
            body = self._responses_body(messages, temperature=temperature, max_tokens=max_tokens,
                                        effort=effort, stream=True)
            parse = self._responses_event_text
        else:
            body = self._body(messages, temperature=temperature,
                              max_tokens=self._cap(max_tokens) or max_tokens,
                              effort=effort, stream=True)
            parse = self._openai_event_text
        body["model"] = model
        async for chunk in self._stream_with_fallback(
                body, parse, idle_timeout=timeout, socket_timeout=timeout):
            yield chunk


# ---------------------------------------------------------------------------
# Connection test + model discovery (used by CLI/TUI/GUI)
# ---------------------------------------------------------------------------
async def test_connection(provider: Provider, *, timeout: float = 30.0) -> dict:
    """Make a real minimal completion. Uses the profile's own streaming mode and
    thinking/effort/max-token settings so a passing test matches production."""
    t0 = time.monotonic()
    thinking = getattr(provider, "thinking_type", "") == "enabled"
    cap = 1024 if thinking else 128
    messages = [{"role": "user", "content": "Reply with the single word: OK"}]

    async def _run() -> str:
        if getattr(provider, "streaming", True):
            chunks: list[str] = []

            async def _collect():
                async for ch in provider.chat_stream(messages, max_tokens=cap, temperature=0):
                    chunks.append(ch)
            await _collect()
            return "".join(chunks)
        r = await provider.chat(messages, max_tokens=cap, temperature=0)
        return r.text or ""

    try:
        text = await asyncio.wait_for(_run(), timeout=timeout)
        ok = bool((text or "").strip())
        return {"ok": ok, "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                "model": getattr(provider, "model", ""), "reply": (text or "").strip()[:400],
                "error": "" if ok else "model returned an empty reply"}
    except asyncio.TimeoutError:
        return {"ok": False, "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                "model": getattr(provider, "model", ""), "reply": "",
                "error": f"timed out after {int(timeout)}s"}
    except Exception as e:
        return {"ok": False, "latency_ms": round((time.monotonic() - t0) * 1000, 1),
                "model": getattr(provider, "model", ""), "reply": "", "error": _format_error(e)}


def _model_limits(entry: dict) -> dict:
    ctx = entry.get("context_window") or entry.get("context_length") or 0
    out = entry.get("max_output_tokens") or 0
    limit = entry.get("limit") if isinstance(entry.get("limit"), dict) else {}
    top = entry.get("top_provider") if isinstance(entry.get("top_provider"), dict) else {}
    meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
    ctx = int(ctx or limit.get("context") or meta.get("n_ctx") or 0)
    out = int(out or top.get("max_completion_tokens") or limit.get("output") or 0)
    return {"context_window": ctx, "max_output_tokens": out}


def _candidate_model_urls(provider: OpenAICompatProvider) -> list[tuple[str, dict]]:
    fmt = provider.format
    base = provider.base_url
    extra = dict(provider.custom_headers)
    if provider.user_agent:
        extra["User-Agent"] = provider.user_agent
    bearer = dict(extra)
    if provider._api_key:
        bearer["Authorization"] = f"Bearer {provider._api_key}"
    if fmt in ("openai", "openai-responses"):
        b = base.removesuffix("/responses").removesuffix("/chat/completions").rstrip("/")
        return [(b + "/models", bearer)]
    if fmt == "ollama":
        b = base.removesuffix("/chat/completions").rstrip("/")
        if not b.endswith("/v1"):
            b += "/v1"
        return [(b + "/models", bearer)]
    # anthropic
    hdr = dict(extra)
    hdr["anthropic-version"] = "2023-06-01"
    if provider._api_key:
        hdr["x-api-key"] = provider._api_key
    cands = [(base + "/v1/models", hdr)]
    if base.endswith("/anthropic"):
        root = base[: -len("/anthropic")].rstrip("/")
        cands.append((root + "/models", bearer))
        cands.append((root + "/v1/models", bearer))
    return cands


async def fetch_models(provider: OpenAICompatProvider, *, timeout: float = 20.0) -> dict:
    """List model ids from the provider's model-list endpoint (+ limits when reported)."""
    cands = _candidate_model_urls(provider)
    last_err = ""
    for url, headers in cands:
        try:
            payload = await asyncio.to_thread(
                lambda u=url, h=headers: _http("GET", u, None, h, timeout, provider.proxy))
        except ProviderHTTPError as e:
            last_err = f"API returned HTTP {e.status}"
            continue
        except Exception as e:
            last_err = _format_error(e)
            continue
        entries = OpenAICompatProvider._models_list(payload)
        models: list[str] = []
        limits: dict[str, dict] = {}
        for e in entries:
            mid = str(e.get("id") or "").strip()
            if not mid or mid in limits:
                continue
            models.append(mid)
            lim = _model_limits(e)
            if lim["context_window"] or lim["max_output_tokens"]:
                limits[mid] = lim
        if models:
            models.sort()
            return {"ok": True, "models": models, "limits": limits, "error": ""}
        last_err = "endpoint returned an empty model list"
    return {"ok": False, "models": [], "limits": {}, "error": last_err or "could not list models"}


# ---------------------------------------------------------------------------
# Circuit breaker + router
# ---------------------------------------------------------------------------
class BreakerRegistry:
    """Process-wide failover breaker keyed by provider name (ARTEX llmpool).

    Hard failures (401/402/403/404/422/400) open immediately; transient ones
    (429/5xx/network) open after ``soft_trip_after`` consecutive failures.
    Cooldown ladder: 60s -> 5min -> 30min (last rung repeats). A success clears
    the state. ``reset`` clears immediately ("recover now").
    """

    BACKOFF = (60.0, 300.0, 1800.0)

    def __init__(self, soft_trip_after: int = 3, backoff: tuple[float, ...] = BACKOFF):
        self.soft_trip_after = max(1, int(soft_trip_after))
        self.backoff = tuple(backoff) or self.BACKOFF
        self._lock = threading.Lock()
        self._state: dict[str, dict] = {}

    def _now(self) -> float:
        return time.monotonic()

    def is_open(self, name: str) -> bool:
        with self._lock:
            st = self._state.get(name)
            return bool(st and st["open_until"] > self._now())

    def record_success(self, name: str) -> None:
        with self._lock:
            self._state.pop(name, None)

    def record_failure(self, name: str, *, hard: bool = False, error: str = "") -> bool:
        """Returns True when this failure opened the breaker."""
        with self._lock:
            st = self._state.setdefault(name, {"fails": 0, "trips": 0, "open_until": 0.0,
                                               "last_error": "", "last_at": 0.0})
            st["fails"] += 1
            st["last_error"] = (error or "")[:200]
            st["last_at"] = time.time()
            if hard or st["fails"] >= self.soft_trip_after:
                st["trips"] += 1
                idx = min(st["trips"] - 1, len(self.backoff) - 1)
                st["open_until"] = self._now() + self.backoff[idx]
                st["fails"] = 0
                return True
            return False

    def reset(self, name: str | None = None) -> None:
        with self._lock:
            if name:
                self._state.pop(name, None)
            else:
                self._state.clear()

    def snapshot(self) -> dict[str, dict]:
        now = self._now()
        with self._lock:
            out = {}
            for name, st in self._state.items():
                remaining = max(0.0, st["open_until"] - now)
                out[name] = {"open": remaining > 0, "cooldown_remaining_s": round(remaining, 1),
                             "fails": st["fails"], "trips": st["trips"],
                             "last_error": st["last_error"], "last_at": st["last_at"]}
            return out


@dataclass
class RouteRequest:
    complexity: str = "simple"        # simple | medium | complex
    needs_vision: bool = False
    needs_tools: bool = False
    privacy_local_only: bool = False  # never route sensitive evidence remotely
    effort: str = ""                  # per-call reasoning effort override
    purpose: str = ""                 # plan | analysis | summary | chat | ... (for usage stats)


class ModelRouter:
    """Health- and breaker-aware fallback routing.
    Complexity: O(P log P) per route, P=#providers."""

    LOCAL_NAMES = {"mock", "local", "lmstudio", "ollama", "llamacpp"}

    def __init__(self, providers: list[Provider], breakers: BreakerRegistry | None = None):
        self.providers = providers
        self.breakers = breakers or BreakerRegistry()
        self._health: dict[str, ModelCapabilities] = {}
        self.usage: dict[str, int] = {}
        self.metrics: dict[str, dict] = {}
        self.preferred: str = ""  # pinned via TUI/CLI /models — like OpenCode model picker
        self.active_profile: str = ""  # ARTEX active LLM profile (head of the failover pool)
        self.effort_override: str = ""  # set by /effort (xhigh/max/low/off); empty = per-model auto-max
        self.on_usage = None  # optional callback(provider, model, usage, latency_ms, purpose)
        # Auto-compaction at 85% of the active model's context window (all agents).
        self.compact_threshold: float = DEFAULT_COMPACT_THRESHOLD
        self.context_fallback: int = DEFAULT_CONTEXT_FALLBACK
        self.compact_enabled: bool = True
        self.compactions: int = 0
        self.last_compaction: dict = {}
        self.compaction_log: list[dict] = []
        self.on_compact = None  # optional callback(info) for UI/audit events
        # Model-change handoff brief injected into every LLM call (chat, planner,
        # sub-agents, nested sub-agents) so the new model starts with the context.
        self.handoff_brief: str = ""
        self.handoff_meta: dict = {}

    def model_identity(self) -> dict:
        """Identity of the model this router will actually use next."""
        names: list[str] = []
        for name in (self.preferred, self.active_profile):
            if name and name not in names:
                names.append(name)
        for p in self.providers:
            if p.name != "mock" and p.name not in names:
                names.append(p.name)
        chosen = None
        for name in names:
            p = next((x for x in self.providers if x.name == name), None)
            if p is None:
                continue
            if name in (self.preferred, self.active_profile):
                chosen = p
                break
            caps = self._health.get(p.name) or getattr(p, "caps", None)
            if not self._health or (caps is not None and caps.reachable):
                chosen = p
                break
        if chosen is None:
            chosen = next((p for p in self.providers if p.name != "mock"),
                          self.providers[0] if self.providers else None)
        if chosen is None:
            return {"provider": "", "model": "", "base_url": ""}
        caps = self._health.get(chosen.name) or getattr(chosen, "caps", None)
        model = ((getattr(caps, "model", "") if caps is not None else "")
                 or getattr(chosen, "model", "") or "")
        return {"provider": chosen.name, "model": str(model),
                "base_url": str(getattr(chosen, "base_url", "") or "")}

    def _with_handoff(self, messages):
        """Prepend/merge the model-change handoff brief into the prompt."""
        brief = str(getattr(self, "handoff_brief", "") or "").strip()
        if not brief:
            return messages
        msgs = list(messages or [])
        marker = "[Model handoff brief"
        if any(isinstance(m, dict) and marker in str(m.get("content") or "") for m in msgs):
            return msgs
        block = brief if marker in brief else marker + "]\n" + brief
        if msgs and isinstance(msgs[0], dict) and msgs[0].get("role") == "system":
            first = dict(msgs[0])
            first["content"] = block + "\n\n" + str(first.get("content") or "")
            msgs[0] = first
            return msgs
        return [{"role": "system", "content": block}] + msgs

    def best_available_effort(self) -> str:
        """Strongest effort tier advertised by the preferred/active/healthy model."""
        ordered_names = [n for n in (self.preferred, self.active_profile) if n]
        providers = sorted(
            self.providers,
            key=lambda p: (ordered_names.index(p.name) if p.name in ordered_names else len(ordered_names)))
        for p in providers:
            if getattr(p, "name", "") == "mock":
                continue
            caps = self._health.get(p.name) or getattr(p, "caps", None)
            efforts = getattr(caps, "efforts", None) if caps is not None else None
            if efforts:
                return best_effort(efforts)
        for p in providers:
            eff = normalize_effort(getattr(p, "effort", "") or "")
            if eff:
                return eff
        return ""

    def _provider_window(self, provider: Provider) -> int:
        window = context_window_of(provider, self._health.get(provider.name))
        if window <= 0:
            window = int(getattr(self, "context_fallback", 0) or 0)
        return max(0, window)

    def _fit_context(self, messages, provider: Provider, *, tools=None, purpose: str = ""):
        """Enforce the 85% context rule for every agent (planner + sub-agents)."""
        if not getattr(self, "compact_enabled", True):
            return messages
        if getattr(provider, "name", "") == "mock":
            return messages
        window = self._provider_window(provider)
        if window <= 0:
            return messages
        threshold = float(getattr(self, "compact_threshold", DEFAULT_COMPACT_THRESHOLD)
                          or DEFAULT_COMPACT_THRESHOLD)
        try:
            estimate = estimate_messages_tokens(messages, tools)
        except Exception:
            return messages
        if estimate < int(window * threshold):
            return messages
        compacted, info = compact_messages(messages, context_window=window,
                                           threshold=threshold, tools=tools)
        info.update({"provider": getattr(provider, "name", ""), "purpose": purpose,
                     "ts": time.time()})
        self.compactions += 1
        self.last_compaction = info
        self.compaction_log.append(info)
        if len(self.compaction_log) > 50:
            del self.compaction_log[:-50]
        callback = getattr(self, "on_compact", None)
        if callback:
            try:
                callback(info)
            except Exception:
                pass
        return compacted

    async def refresh_health(self) -> dict[str, ModelCapabilities]:
        caps = await asyncio.gather(*(p.health() for p in self.providers), return_exceptions=True)
        for p, c in zip(self.providers, caps):
            self._health[p.name] = c if isinstance(c, ModelCapabilities) else ModelCapabilities(error=str(c))
        return dict(self._health)

    def _real_healthy(self, privacy: bool = False) -> bool:
        return any(p.name != "mock" and (not privacy or p.name in self.LOCAL_NAMES)
                   and (self._health.get(p.name) or ModelCapabilities()).reachable
                   for p in self.providers)

    def last_errors(self) -> dict[str, str]:
        """Last recorded health error per provider (for user-facing diagnostics)."""
        out: dict[str, str] = {}
        for p in self.providers:
            caps = self._health.get(p.name)
            if caps is not None and caps.error:
                out[p.name] = str(caps.error)
        return out

    def _score(self, p: Provider, req: RouteRequest) -> tuple[int, float]:
        caps = self._health.get(p.name)
        if caps is None or not caps.reachable:
            return (10**9, 0.0)
        if self.breakers.is_open(p.name):
            return (10**9, 0.0)
        if req.needs_vision and not caps.vision:
            return (10**9, 0.0)
        penalty = 0
        if self.preferred and p.name == self.preferred:
            penalty -= 300  # user-pinned server goes first (still health-gated above)
        if self.active_profile and p.name == self.active_profile:
            penalty -= 200  # active profile heads the failover pool
        try:
            penalty -= min(int(getattr(p, "priority", 0) or 0), 100)
        except Exception:
            pass
        if (getattr(p, "pool_exclude", False) and p.name != self.preferred
                and p.name != self.active_profile):
            penalty += 100000  # not a failover target (still usable when explicitly pinned)
        if req.privacy_local_only and p.name not in self.LOCAL_NAMES:
            penalty += 1000
        if p.name == "mock" and self._real_healthy(req.privacy_local_only):
            penalty += 500  # mock is only an explicit fallback when a real model is up
        elif req.complexity == "complex" and p.name in self.LOCAL_NAMES and p.name != "mock":
            penalty += 1    # prefer stronger remote for hard reasoning, if healthy
        elif req.complexity == "simple" and p.name not in self.LOCAL_NAMES:
            penalty += 1    # cheap/local-first for simple work when a local real model exists
        return (penalty, caps.latency_ms)

    def ordered(self, req: RouteRequest) -> list[Provider]:
        return sorted(self.providers, key=lambda p: self._score(p, req))

    def _record(self, name: str, r: ChatResult | None = None, failed: bool = False,
                purpose: str = ""):
        m = self.metrics.setdefault(name, {"calls": 0, "failures": 0, "prompt_tokens": 0,
                                           "completion_tokens": 0, "total_tokens": 0,
                                           "latency_ms_total": 0.0, "last_latency_ms": 0.0})
        if failed:
            m["failures"] += 1
            return
        m["calls"] += 1
        usage = (r.usage if r else {}) or {}
        m["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        m["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        m["total_tokens"] += int(usage.get("total_tokens") or 0)
        if r:
            m["latency_ms_total"] = round(m["latency_ms_total"] + r.latency_ms, 1)
            m["last_latency_ms"] = r.latency_ms
        self.usage[name] = self.usage.get(name, 0) + int(usage.get("total_tokens") or 0)
        if usage and self.on_usage and r is not None:
            try:
                self.on_usage(name, r.model, usage, r.latency_ms, purpose)
            except Exception:
                pass

    def _call_kw(self, req: RouteRequest, kw: dict, provider: Provider | None = None) -> dict:
        chosen = req.effort or self.effort_override
        if not chosen and provider is not None:
            resolver = getattr(provider, "resolved_effort", None)
            if callable(resolver):
                try:
                    chosen = resolver() or ""
                except Exception:
                    chosen = ""
            if not chosen:
                chosen = normalize_effort(getattr(provider, "effort", "") or "")
        if chosen and provider is not None:
            caps = self._health.get(provider.name) or getattr(provider, "caps", None)
            supported = getattr(caps, "efforts", None) if caps is not None else None
            if supported:
                chosen = clamp_effort(chosen, supported)
        if chosen and "effort" not in kw:
            kw = dict(kw)
            kw["effort"] = chosen
        return kw

    def _on_failure(self, p: Provider, e: Exception) -> None:
        self._record(p.name, failed=True)
        self.breakers.record_failure(p.name, hard=_is_hard_error(e), error=_format_error(e))
        caps = self._health.get(p.name)
        if caps:
            caps.error = _format_error(e)

    async def chat(self, messages, req: RouteRequest | None = None, **kw) -> ChatResult:
        req = req or RouteRequest()
        if not self._health:
            await self.refresh_health()
        kw = dict(kw)
        no_compact = bool(kw.pop("_no_compact", False))
        last_err: Exception | None = None
        for p in self.ordered(req):
            if self.breakers.is_open(p.name):
                continue
            try:
                pkw = self._call_kw(req, kw, p)
                base = messages if no_compact else self._with_handoff(messages)
                pmsgs = (base if no_compact else
                         self._fit_context(base, p, tools=pkw.get("tools"), purpose=req.purpose))
                r = await p.chat(pmsgs, **pkw)
                self.breakers.record_success(p.name)
                caps = self._health.get(p.name)
                if caps:
                    caps.error = ""
                self._record(p.name, r, purpose=req.purpose)
                return r
            except Exception as e:
                last_err = e
                self._on_failure(p, e)
                continue
        if last_err is None:
            raise RuntimeError("all providers are cooling down (circuit breakers open); "
                               "reset the pool or wait for the cooldown")
        raise RuntimeError(f"all providers failed; last error: {last_err}")

    async def chat_stream(self, messages, req: RouteRequest | None = None, **kw):
        """Stream from the best healthy provider; fall back before first token."""
        req = req or RouteRequest()
        if not self._health:
            await self.refresh_health()
        kw = dict(kw)
        no_compact = bool(kw.pop("_no_compact", False))
        last_err: Exception | None = None
        for p in self.ordered(req):
            if self.breakers.is_open(p.name):
                continue
            got = False
            try:
                pkw = self._call_kw(req, kw, p)
                base = messages if no_compact else self._with_handoff(messages)
                pmsgs = (base if no_compact else
                         self._fit_context(base, p, tools=pkw.get("tools"), purpose=req.purpose))
                async for chunk in p.chat_stream(pmsgs, **pkw):
                    got = True
                    yield chunk
                if got:
                    self.breakers.record_success(p.name)
                    self._record(p.name, ChatResult(text="", provider=p.name, model=""))
                    return
            except Exception as e:
                last_err = e
                if got:
                    # Never pretend a stalled/interrupted stream was a normal end.
                    raise RuntimeError(f"stream interrupted after partial reply: {e}") from e
                self._on_failure(p, e)
                continue
        if last_err is None:
            raise RuntimeError("all providers are cooling down (circuit breakers open); "
                               "reset the pool or wait for the cooldown")
        raise RuntimeError(f"all providers failed (stream); last error: {last_err}")


def _apply_router_settings(router: ModelRouter, settings) -> ModelRouter:
    """Apply context-budget settings to every router built from settings."""
    try:
        router.compact_threshold = float(
            getattr(settings, "context_compact_threshold", DEFAULT_COMPACT_THRESHOLD)
            or DEFAULT_COMPACT_THRESHOLD)
    except Exception:
        router.compact_threshold = DEFAULT_COMPACT_THRESHOLD
    try:
        router.context_fallback = int(
            getattr(settings, "context_fallback_tokens", DEFAULT_CONTEXT_FALLBACK) or 0)
    except Exception:
        router.context_fallback = DEFAULT_CONTEXT_FALLBACK
    try:
        router.compact_enabled = bool(getattr(settings, "context_auto_compact", True))
    except Exception:
        router.compact_enabled = True
    return router


def build_router(settings, breakers: BreakerRegistry | None = None) -> ModelRouter:
    providers: list[Provider] = []
    seen: set[str] = set()
    active_profile = ""

    # 1) Explicit LLM profiles (GUI/CLI managed; active profile heads the pool).
    try:
        from .llm_profiles import LLMProfileStore
        store = LLMProfileStore(settings.data_dir)
        profiles = store.load()
        aid = store.active_id()
        for prof in profiles:
            if prof.name in seen:
                continue
            p = prof.to_provider(timeout=settings.model_timeout)
            p.streaming = prof.streaming
            p.pool_exclude = prof.pool_exclude
            p.provider_kind = "profile"
            p.provider_id = prof.id
            providers.append(p)
            seen.add(prof.name)
            if aid and prof.id == aid:
                active_profile = prof.name
    except Exception:
        pass

    if getattr(settings, "offline", False):
        # Offline/test mode: mock first (tests assert providers[0] == "mock"),
        # then explicitly user-added servers/profiles.
        providers.append(MockProvider())
        seen.add("mock")
        try:
            from .model_registry import ModelRegistry
            for srv in ModelRegistry(settings.data_dir).load():
                if srv.name in seen:
                    continue
                p = srv.to_provider(timeout=settings.model_timeout)
                p.provider_kind = "registry"
                p.provider_id = srv.name
                providers.append(p)
                seen.add(srv.name)
        except Exception:
            pass
        router = _apply_router_settings(ModelRouter(providers, breakers=breakers), settings)
        router.preferred = _initial_preferred(settings, providers)
        router.active_profile = active_profile
        return router

    # 2) Legacy/registry servers (Crush/OpenCode `/connect` registry: Colab
    # tunnels, local servers, cloud endpoints added at runtime).
    try:
        from .model_registry import ModelRegistry
        for srv in ModelRegistry(settings.data_dir).load():
            if srv.name in seen:
                continue
            p = srv.to_provider(timeout=settings.model_timeout)
            p.provider_kind = "registry"
            p.provider_id = srv.name
            providers.append(p)
            seen.add(srv.name)
    except Exception:
        pass

    # 3) Environment-configured providers (+ GUI overrides from env_providers.json).
    for spec in settings.provider_envs():
        if spec["name"] in seen:
            continue
        if spec["kind"] == "mock":
            providers.append(MockProvider())
        else:
            p = OpenAICompatProvider(
                spec["name"], spec["base_url"], spec.get("api_key"),
                spec.get("model", ""), timeout=settings.model_timeout,
                fallback_keys=spec.get("fallback_keys"),
                effort=spec.get("effort", ""))
            p.provider_kind = "env"
            p.provider_id = spec.get("env_name") or spec["name"]
            providers.append(p)
        seen.add(spec["name"])

    router = _apply_router_settings(ModelRouter(providers, breakers=breakers), settings)
    router.preferred = _initial_preferred(settings, providers)
    router.active_profile = active_profile
    return router


def _initial_preferred(settings, providers) -> str:
    """Persisted 'Use this model' pin (data/preferred_model.json), else the
    configured default provider; ignored when that provider no longer exists."""
    pinned = ""
    try:
        from .model_registry import load_preferred_model
        pinned = load_preferred_model(settings.data_dir)
    except Exception:
        pinned = ""
    pinned = pinned or getattr(settings, "default_provider", "") or ""
    names = {getattr(p, "name", "") for p in providers}
    return pinned if pinned and pinned in names else ""
