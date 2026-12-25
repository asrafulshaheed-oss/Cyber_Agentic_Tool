"""Hybrid model gateway: local / cloud / Colab, env-configured, with fallback.

OpenAI-compatible contract (also what the Colab-OpenCode provider probes):
  GET  /v1/models   -> model ids
  GET  /props       -> context, vision, effort levels (llama.cpp servers)
  POST /v1/chat/completions (stream optional)

Providers are probed in parallel; routing picks the first healthy provider
that meets a task's needs, else the next. MockProvider makes the whole
system testable offline. Secrets come from env, are never logged/returned.
"""
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from urllib.request import Request, urlopen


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


class Provider:
    name = "base"

    async def health(self) -> ModelCapabilities:
        raise NotImplementedError

    async def chat(self, messages: list[dict], *, temperature: float = 0.2,
                   max_tokens: int = 1024) -> ChatResult:
        raise NotImplementedError

    async def chat_stream(self, messages, **kw):
        """Yield text chunks. Default: whole reply once (non-streaming providers)."""
        r = await self.chat(messages, **kw)
        yield r.text


class MockProvider(Provider):
    """Deterministic offline provider. No network, no keys."""
    name = "mock"

    def __init__(self, model: str = "mock-1.7b"):
        self.model = model
        self.calls = 0

    async def health(self) -> ModelCapabilities:
        return ModelCapabilities(model=self.model, context_window=32768, max_output=4096,
                                 vision=False, efforts=["off", "low", "high"], reachable=True)

    async def chat(self, messages, *, temperature=0.2, max_tokens=1024) -> ChatResult:
        self.calls += 1
        last = messages[-1]["content"] if messages else ""
        # Structured-output friendly: if caller asks for JSON, return JSON.
        if "JSON" in last.upper():
            text = json.dumps({"summary": "mock analysis of: " + last[:120],
                               "confidence": 0.5, "findings": []})
        else:
            text = f"MOCK_OK: {last[:400]}"
        return ChatResult(text=text, provider=self.name, model=self.model,
                          usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})


def _http(method: str, url: str, body: dict | None, headers: dict, timeout: float):
    """Blocking HTTP via stdlib only; always called in a thread. O(response)."""
    data = json.dumps(body).encode() if body else None
    req = Request(url, data=data, method=method, headers={"Content-Type": "application/json", **headers})
    with urlopen(req, timeout=timeout) as r:  # noqa: S310 - operator-configured endpoints only
        return json.loads(r.read().decode(errors="replace") or "{}")


class OpenAICompatProvider(Provider):
    """Generic OpenAI-compatible adapter: LM Studio, llama.cpp, Ollama,
    OpenRouter, Token Harbor, Colab llama-server tunnels, OpenAI."""

    def __init__(self, name: str, base_url: str, api_key: str | None = None,
                 model: str = "", timeout: float = 60.0):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key  # never repr/logged
        self.model = model
        self.timeout = timeout

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}

    async def _call(self, fn):
        return await asyncio.to_thread(fn)

    async def health(self) -> ModelCapabilities:
        t0 = time.monotonic()
        caps = ModelCapabilities(model=self.model)
        try:
            models = await self._call(lambda: _http("GET", f"{self.base_url}/models", None, self._headers(), min(self.timeout, 10)))
            data = models.get("data") or []
            if data:
                first = data[0]
                caps.model = self.model or first.get("id", "")
                meta = first.get("meta") or {}
                caps.context_window = int(meta.get("n_ctx") or 0)
                mods = (first.get("architecture") or {}).get("input_modalities") or []
                caps.vision = "image" in mods
            try:  # llama.cpp /props (Colab notebooks expose this)
                props = await self._call(lambda: _http("GET", f"{self.base_url.removesuffix('/v1')}/props", None, self._headers(), min(self.timeout, 10)))
                caps.model = caps.model or props.get("model_alias", "")
                gen = props.get("default_generation_settings") or {}
                caps.context_window = caps.context_window or int(gen.get("n_ctx") or 0)
                caps.max_output = int((props.get("ui_settings") or {}).get("max_tokens") or 0)
                caps.vision = caps.vision or bool((props.get("modalities") or {}).get("vision"))
                caps.efforts = ((props.get("chat_template_caps") or {}).get("reasoning_effort_levels") or [])
            except Exception:
                pass
            caps.reachable = True
        except Exception as e:  # dead tunnel / expired Colab URL lands here
            caps.error = f"{type(e).__name__}: {e}"[:200]
        caps.latency_ms = round((time.monotonic() - t0) * 1000, 1)
        return caps

    async def chat(self, messages, *, temperature=0.2, max_tokens=1024) -> ChatResult:
        t0 = time.monotonic()
        model = self.model
        if not model:
            caps = await self.health()
            model = caps.model
            if not model:
                raise RuntimeError(f"provider {self.name}: no model discovered and none configured")
        body = {"model": model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}
        resp = await self._call(lambda: _http("POST", f"{self.base_url}/chat/completions", body, self._headers(), self.timeout))
        choice = (resp.get("choices") or [{}])[0]
        text = ((choice.get("message") or {}).get("content") or "")
        return ChatResult(text=text, provider=self.name, model=model,
                          usage=resp.get("usage") or {},
                          latency_ms=round((time.monotonic() - t0) * 1000, 1))

    async def chat_stream(self, messages, *, temperature=0.2, max_tokens=1024):
        """SSE streaming (OpenAI-compatible). Falls back to plain chat on any error."""
        model = self.model
        if not model:
            caps = await self.health()
            model = caps.model
            if not model:
                raise RuntimeError(f"provider {self.name}: no model discovered")
        body = {"model": model, "messages": messages, "temperature": temperature,
                "max_tokens": max_tokens, "stream": True}
        queue: asyncio.Queue = asyncio.Queue()

        def _produce():
            try:
                data = json.dumps(body).encode()
                req = Request(f"{self.base_url}/chat/completions", data=data, method="POST",
                              headers={"Content-Type": "application/json", **self._headers()})
                with urlopen(req, timeout=self.timeout) as r:  # noqa: S310
                    for raw in r:
                        line = raw.decode(errors="replace").strip()
                        if line.startswith("data:"):
                            payload = line[5:].strip()
                            if payload == "[DONE]":
                                break
                            try:
                                chunk = json.loads(payload)
                                delta = ((chunk.get("choices") or [{}])[0].get("delta") or {}).get("content") or ""
                                if delta:
                                    queue.put_nowait(delta)
                            except Exception:
                                continue
            except Exception as e:
                queue.put_nowait(RuntimeError(str(e)))
            finally:
                queue.put_nowait(None)

        task = asyncio.ensure_future(asyncio.to_thread(_produce))
        got_any = False
        while True:
            item = await queue.get()
            if item is None:
                break
            if isinstance(item, RuntimeError):
                if not got_any:
                    raise item
                break
            got_any = True
            yield item
        await task


@dataclass
class RouteRequest:
    complexity: str = "simple"        # simple | medium | complex
    needs_vision: bool = False
    needs_tools: bool = False
    privacy_local_only: bool = False  # never route sensitive evidence remotely


class ModelRouter:
    """Health-aware fallback routing. Complexity: O(#providers) per route."""

    LOCAL_NAMES = {"mock", "local", "lmstudio", "ollama", "llamacpp"}

    def __init__(self, providers: list[Provider]):
        self.providers = providers
        self._health: dict[str, ModelCapabilities] = {}
        self.usage: dict[str, int] = {}
        self.preferred: str = ""  # pinned via TUI/CLI /models — like OpenCode model picker

    async def refresh_health(self) -> dict[str, ModelCapabilities]:
        caps = await asyncio.gather(*(p.health() for p in self.providers), return_exceptions=True)
        for p, c in zip(self.providers, caps):
            self._health[p.name] = c if isinstance(c, ModelCapabilities) else ModelCapabilities(error=str(c))
        return dict(self._health)

    def _score(self, p: Provider, req: RouteRequest) -> tuple[int, float]:
        caps = self._health.get(p.name)
        if caps is None or not caps.reachable:
            return (10**9, 0.0)
        if req.needs_vision and not caps.vision:
            return (10**9, 0.0)
        penalty = 0
        if self.preferred and p.name == self.preferred:
            penalty -= 100  # user-pinned server goes first (still health-gated above)
        if req.privacy_local_only and p.name not in self.LOCAL_NAMES:
            penalty += 1000
        if req.complexity == "complex" and p.name in self.LOCAL_NAMES:
            penalty += 1  # prefer stronger remote for hard reasoning, if healthy
        if req.complexity == "simple" and p.name not in self.LOCAL_NAMES:
            penalty += 1  # cheap/local first for simple work
        return (penalty, caps.latency_ms)

    def ordered(self, req: RouteRequest) -> list[Provider]:
        return sorted(self.providers, key=lambda p: self._score(p, req))

    async def chat(self, messages, req: RouteRequest | None = None, **kw) -> ChatResult:
        req = req or RouteRequest()
        if not self._health:
            await self.refresh_health()
        last_err: Exception | None = None
        for p in self.ordered(req):
            try:
                r = await p.chat(messages, **kw)
                self.usage[p.name] = self.usage.get(p.name, 0) + int((r.usage or {}).get("total_tokens") or 0)
                return r
            except Exception as e:
                last_err = e
                self._health[p.name] = ModelCapabilities(model=getattr(p, "model", ""), error=str(e)[:200])
                continue
        raise RuntimeError(f"all providers failed; last error: {last_err}")

    async def chat_stream(self, messages, req: RouteRequest | None = None, **kw):
        """Stream from the best healthy provider; fall back before first token."""
        req = req or RouteRequest()
        if not self._health:
            await self.refresh_health()
        last_err: Exception | None = None
        for p in self.ordered(req):
            got = False
            try:
                async for chunk in p.chat_stream(messages, **kw):
                    got = True
                    yield chunk
                if got:
                    return
            except Exception as e:
                last_err = e
                if got:
                    return
                continue
        raise RuntimeError(f"all providers failed (stream); last error: {last_err}")


def build_router(settings) -> ModelRouter:
    providers: list[Provider] = []
    # Registered servers first (Crush/OpenCode `/connect` registry: Colab
    # tunnels, local servers, cloud endpoints added at runtime).
    try:
        from .model_registry import ModelRegistry
        for srv in ModelRegistry(settings.data_dir).load():
            providers.append(srv.to_provider(timeout=settings.model_timeout))
    except Exception:
        pass
    for spec in settings.provider_envs():
        if spec["kind"] == "mock":
            providers.append(MockProvider())
        else:
            providers.append(OpenAICompatProvider(
                spec["name"], spec["base_url"], spec.get("api_key"),
                spec.get("model", ""), timeout=settings.model_timeout))
    return ModelRouter(providers)
