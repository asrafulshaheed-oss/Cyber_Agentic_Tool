"""LLM provider profiles — ARTEX-style named cloud/local configurations.

A profile is a complete, reusable provider configuration: wire format
(openai chat-completions, openai-responses, anthropic messages, ollama),
endpoint, model, write-only API key, reasoning/thinking controls, output cap,
timeout, priority for the failover pool, and optional pricing.

Stored locally in ``data/llm_profiles.json`` (mode 0600, gitignored).
Secrets are write-only: :meth:`LLMProfile.public` never returns the key, only
``key_set`` + a short hint. A blank key on update keeps the saved key only when
the route (format + base URL + proxy) is unchanged, so a saved credential is
never silently sent to a different host.

No third-party dependencies; stdlib only.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

FORMATS = ("openai", "openai-responses", "anthropic", "ollama")
FORMAT_ALIASES = {
    "": "openai",
    "openai-compatible": "openai",
    "compatible": "openai",
    "chat": "openai",
    "responses": "openai-responses",
    "openai-responses": "openai-responses",
    "anthropic": "anthropic",
    "claude": "anthropic",
    "ollama": "ollama",
}
DEFAULT_URLS = {
    "openai": "https://api.openai.com/v1",
    "openai-responses": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "ollama": "http://127.0.0.1:11434/v1",
}
EFFORTS = ("", "off", "low", "medium", "high", "xhigh", "max")
EFFORT_LEVELS = ("off", "low", "medium", "high", "xhigh", "max")
EFFORT_ORDER = {name: i for i, name in enumerate(EFFORT_LEVELS)}
EFFORT_ALIASES = {"maximum": "max", "mid": "medium", "minimal": "low", "minimum": "low",
                  "auto": "", "none": "off", "disabled": "off"}
THINKING_TYPES = ("", "disabled", "enabled")
MAX_TOKENS_FIELDS = ("", "max_completion_tokens")
_FORBIDDEN_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "host",
                      "content-length", "transfer-encoding", "connection"}
_MASK_MARKERS = ("***", "••••", "…")


def normalize_effort(effort: str | None) -> str:
    e = (effort or "").strip().lower()
    return EFFORT_ALIASES.get(e, e)


def effort_rank(effort: str | None) -> int:
    """Ordering rank for a canonical effort level (-1 when unknown/empty)."""
    return EFFORT_ORDER.get(normalize_effort(effort), -1)


def best_effort(efforts, *, fallback: str = "") -> str:
    """Highest effort level a model/server actually advertises.

    Colab llama.cpp, OpenRouter and OpenAI-compatible catalogues advertise their
    own tiers (e.g. low/mid/high/xhigh/max). The default must be the strongest
    tier that server supports: max > xhigh > high > medium > low > off.
    """
    best = ""
    best_rank = -1
    for raw in efforts or []:
        level = normalize_effort(str(raw))
        if not level or level not in EFFORT_ORDER:
            continue
        rank = EFFORT_ORDER[level]
        # Prefer any real thinking tier over "off" when both are advertised.
        if level == "off" and best:
            continue
        if rank > best_rank:
            best, best_rank = level, rank
    if best:
        return best
    return normalize_effort(fallback)


def clamp_effort(effort: str | None, supported) -> str:
    """Clamp a chosen effort to the strongest tier the model supports (<= chosen).

    Keeps user selection meaningful across heterogeneous models: selecting max on
    a model that only advertises up to xhigh sends xhigh instead of an invalid
    value. When the server advertises no tiers, the value passes through as-is.
    """
    e = normalize_effort(effort)
    levels = [normalize_effort(str(x)) for x in (supported or [])]
    levels = [x for x in levels if x in EFFORT_ORDER]
    if not e or not levels or e not in EFFORT_ORDER:
        return e
    if e == "off":
        return "off"
    if e in levels:
        return e
    target = EFFORT_ORDER[e]
    lower = [x for x in levels if x != "off" and EFFORT_ORDER[x] <= target]
    if lower:
        return max(lower, key=lambda x: EFFORT_ORDER[x])
    real = [x for x in levels if x != "off"]
    if real:
        return min(real, key=lambda x: EFFORT_ORDER[x])
    return "off"


def ordered_efforts(supported, *, include_off: bool = True) -> list[str]:
    """Canonical, ordered tier list for cycling UI (deduped, normalized)."""
    have = {normalize_effort(str(x)) for x in (supported or [])}
    have = {x for x in have if x in EFFORT_ORDER}
    if not have:
        have = set(EFFORT_LEVELS)
    if include_off:
        have.add("off")
    else:
        have.discard("off")
    return [x for x in EFFORT_LEVELS if x in have]


def cycle_effort(current: str | None, supported, *, step: int = 1) -> str:
    """Next/previous effort tier in the ordered supported list."""
    opts = ordered_efforts(supported)
    cur = normalize_effort(current)
    if cur not in opts:
        return opts[0] if step > 0 else opts[-1]
    return opts[(opts.index(cur) + int(step)) % len(opts)]


def normalize_format(fmt: str | None) -> str:
    f = (fmt or "").strip().lower()
    return FORMAT_ALIASES.get(f, f)


def normalize_base_url(fmt: str, url: str | None) -> str:
    """Format-aware endpoint normalization (empty means the format's default).

    Unlike a blanket ``+ /v1``, an explicit path such as ``/v1beta/openai`` or
    ``/api/paas/v4`` is preserved — appending ``/v1`` there breaks the endpoint.
    """
    u = (url or "").strip().rstrip("/")
    if not u:
        return ""
    fmt = normalize_format(fmt)
    if fmt == "anthropic":
        for suffix in ("/v1/messages", "/messages", "/v1"):
            if u.endswith(suffix):
                u = u[: -len(suffix)].rstrip("/")
                break
        return u
    for suffix in ("/chat/completions", "/responses"):
        if u.endswith(suffix):
            u = u[: -len(suffix)].rstrip("/")
    parts = urlsplit(u)
    path = (parts.path or "").rstrip("/")
    if path in ("", "/"):
        return u + "/v1"
    return u


def effective_base_url(fmt: str, base_url: str) -> str:
    fmt = normalize_format(fmt)
    if base_url.strip():
        return normalize_base_url(fmt, base_url)
    return DEFAULT_URLS.get(fmt, DEFAULT_URLS["openai"])


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def is_local_url(url: str) -> bool:
    h = _host(url)
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.startswith("127.") or h.endswith(".local")


def mask_proxy(proxy: str) -> str:
    """Hide proxy credentials (user:pass@host) before returning config to a client."""
    if not proxy:
        return ""
    try:
        parts = urlsplit(proxy)
        if parts.username is not None or parts.password is not None:
            host = parts.hostname or ""
            if parts.port:
                host += f":{parts.port}"
            return urlunsplit((parts.scheme, "***@" + host, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return proxy


def _is_masked_proxy(proxy: str) -> bool:
    return bool(proxy) and "***@" in proxy


def _parse_custom_headers(text: str) -> dict[str, str]:
    """Validate ``Name: Value`` lines. Rejects auth/transport headers."""
    out: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"custom header line must be 'Name: Value': {line[:40]!r}")
        name, value = (s.strip() for s in line.split(":", 1))
        low = name.lower()
        if not name or any(c in name for c in " \t\r\n") or not all(
                c.isalnum() or c in "-_" for c in name):
            raise ValueError(f"invalid custom header name: {name[:40]!r}")
        if low in _FORBIDDEN_HEADERS:
            raise ValueError(f"custom header {name!r} is managed by the gateway and cannot be overridden")
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError(f"custom header {name!r} contains control characters")
        out[name] = value
    return out


def _parse_extra_body(text: str) -> dict:
    raw = (text or "").strip()
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except Exception as e:
        raise ValueError(f"extra_body must be a JSON object: {e}")
    if not isinstance(obj, dict):
        raise ValueError("extra_body must be a JSON object")
    return obj


# Public aliases used by models_gateway.
parse_custom_headers = _parse_custom_headers
parse_extra_body = _parse_extra_body


def _int(v, name: str, lo: int, hi: int, default: int = 0) -> int:
    try:
        n = int(v if v is not None and v != "" else default)
    except Exception:
        raise ValueError(f"{name} must be an integer")
    if n < lo or n > hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return n


def _float(v, name: str, default: float = 0.0) -> float:
    try:
        n = float(v if v is not None and v != "" else default)
    except Exception:
        raise ValueError(f"{name} must be a number")
    if n < 0:
        raise ValueError(f"{name} must be >= 0")
    return n


@dataclass
class LLMProfile:
    id: str = ""
    name: str = ""
    format: str = "openai"
    model: str = ""
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    proxy: str = field(default="", repr=False)
    context_window_k: int = 0
    thinking_type: str = ""
    reasoning_effort: str = ""
    streaming: bool = True
    max_tokens: int = 0
    max_tokens_field: str = ""
    request_timeout_seconds: int = 0
    extra_body: str = ""
    custom_headers: str = ""
    user_agent: str = ""
    priority: int = 0
    pool_exclude: bool = False
    prices: dict = field(default_factory=lambda: {"input": 0.0, "output": 0.0,
                                                   "cache_read": 0.0, "cache_write": 0.0})
    created: float = 0.0
    updated: float = 0.0

    # -- serialization -----------------------------------------------------
    def to_dict(self, include_key: bool = True) -> dict:
        d = asdict(self)
        if not include_key:
            d.pop("api_key", None)
            d["proxy"] = mask_proxy(self.proxy)
            d["proxy_set"] = bool(self.proxy)
            d["key_set"] = bool(self.api_key)
            d["api_key_hint"] = self.api_key_hint
        return d

    def public(self) -> dict:
        return self.to_dict(include_key=False)

    @property
    def api_key_hint(self) -> str:
        if not self.api_key:
            return ""
        k = self.api_key
        if len(k) <= 4:
            return "••••"
        return "••••" + k[-4:]

    @property
    def effective_base_url(self) -> str:
        return effective_base_url(self.format, self.base_url)

    @property
    def needs_api_key(self) -> bool:
        if self.format == "ollama":
            return False
        return not is_local_url(self.effective_base_url)

    def route(self) -> tuple[str, str, str]:
        return (self.format, self.effective_base_url, (self.proxy or "").strip())

    def to_provider(self, timeout: float = 90.0):
        from .models_gateway import OpenAICompatProvider
        return OpenAICompatProvider(
            self.name, self.effective_base_url,
            api_key=self.api_key or None, model=self.model, timeout=timeout,
            format=self.format, thinking_type=self.thinking_type,
            max_tokens=self.max_tokens, max_tokens_field=self.max_tokens_field,
            request_timeout=self.request_timeout_seconds, extra_body=self.extra_body,
            custom_headers=self.custom_headers, user_agent=self.user_agent,
            proxy=self.proxy, profile_id=self.id, priority=self.priority,
            effort=self.reasoning_effort,
            context_window_hint=int(self.context_window_k or 0) * 1024,
        )


def _profile_from_dict(d: dict) -> LLMProfile:
    known = {f for f in LLMProfile.__dataclass_fields__}  # type: ignore[attr-defined]
    clean = {k: v for k, v in d.items() if k in known}
    prices = clean.get("prices")
    if not isinstance(prices, dict):
        prices = {}
    clean["prices"] = {k: float(prices.get(k) or 0) for k in
                       ("input", "output", "cache_read", "cache_write")}
    return LLMProfile(**clean)


def validate_profile(payload: dict, existing: LLMProfile | None = None) -> LLMProfile:
    """Validate an API payload into an LLMProfile. Blank key keeps saved key
    only when the credential route is unchanged."""
    p = dict(payload or {})
    old = existing
    name = str(p.get("name") or (old.name if old else "")).strip()
    if not name:
        raise ValueError("profile name is required")
    if name.lower() == "mock":
        raise ValueError("profile name 'mock' is reserved for the offline mock provider")
    if len(name) > 80:
        raise ValueError("profile name is too long (max 80)")
    fmt = normalize_format(str(p.get("format") if p.get("format") is not None else (old.format if old else "openai")))
    if fmt not in FORMATS:
        raise ValueError(f"unknown format '{fmt}'. Valid: {', '.join(FORMATS)}")
    model = str(p.get("model") if p.get("model") is not None else (old.model if old else "")).strip()
    if not model:
        raise ValueError("model is required")
    raw_base = p.get("base_url") if "base_url" in p else (old.base_url if old else "")
    base_url = normalize_base_url(fmt, str(raw_base or ""))
    raw_proxy = p.get("proxy") if p.get("proxy") is not None else (old.proxy if old else "")
    proxy = str(raw_proxy or "").strip()
    if _is_masked_proxy(proxy):  # form echoed the masked proxy: keep the saved one
        proxy = (old.proxy if old else "").strip()
    if proxy and not proxy.startswith(("http://", "https://")):
        raise ValueError("proxy must start with http:// or https://")

    key = p.get("api_key")
    key = "" if key is None else str(key).strip()
    masked_input = bool(key) and any(key.startswith(m) for m in _MASK_MARKERS)
    if not key or masked_input:
        key = ""
        if old and old.api_key:
            same_route = (old.format == fmt and old.effective_base_url == effective_base_url(fmt, base_url)
                          and (old.proxy or "").strip() == proxy)
            if same_route:
                key = old.api_key

    effort = normalize_effort(str(p.get("reasoning_effort") if "reasoning_effort" in p
                                 else (old.reasoning_effort if old else "")))
    if effort not in EFFORTS:
        raise ValueError("reasoning_effort must be off|low|medium|high|xhigh|max or empty")
    thinking = str(p.get("thinking_type") if "thinking_type" in p
                   else (old.thinking_type if old else "")).strip().lower()
    if thinking not in THINKING_TYPES:
        raise ValueError("thinking_type must be empty, 'disabled' or 'enabled'")

    max_tokens_field = str(p.get("max_tokens_field") if "max_tokens_field" in p
                           else (old.max_tokens_field if old else "")).strip()
    if max_tokens_field not in MAX_TOKENS_FIELDS:
        raise ValueError("max_tokens_field must be empty or 'max_completion_tokens'")
    if fmt != "openai":
        max_tokens_field = ""

    extra_body = str(p.get("extra_body") if "extra_body" in p else (old.extra_body if old else "")).strip()
    if extra_body:
        _parse_extra_body(extra_body)
        if fmt != "openai-responses":
            extra_body = ""

    custom_headers = str(p.get("custom_headers") if "custom_headers" in p
                         else (old.custom_headers if old else "")).strip()
    if custom_headers:
        _parse_custom_headers(custom_headers)

    user_agent = str(p.get("user_agent") if "user_agent" in p else (old.user_agent if old else "")).strip()
    if len(user_agent) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in user_agent):
        raise ValueError("user_agent must be <= 256 chars without control characters")

    raw_prices = p.get("prices") if isinstance(p.get("prices"), dict) else (
        old.prices if old else {})
    prices = {k: _float(raw_prices.get(k), f"price_{k}") for k in
              ("input", "output", "cache_read", "cache_write")}

    streaming = p.get("streaming", old.streaming if old else True)
    if isinstance(streaming, str):
        streaming = streaming.strip().lower() not in ("0", "false", "no", "off")
    pool_exclude = p.get("pool_exclude", old.pool_exclude if old else False)
    if isinstance(pool_exclude, str):
        pool_exclude = pool_exclude.strip().lower() in ("1", "true", "yes", "on")

    now = time.time()
    profile = LLMProfile(
        id=old.id if old else str(p.get("id") or "").strip() or ("p_" + uuid.uuid4().hex[:10]),
        name=name, format=fmt, model=model, base_url=base_url, api_key=key, proxy=proxy,
        context_window_k=_int(p.get("context_window_k", old.context_window_k if old else 0),
                              "context_window_k", 0, 1000),
        thinking_type=thinking, reasoning_effort=effort, streaming=bool(streaming),
        max_tokens=_int(p.get("max_tokens", old.max_tokens if old else 0), "max_tokens", 0, 2_000_000),
        max_tokens_field=max_tokens_field,
        request_timeout_seconds=_int(p.get("request_timeout_seconds",
                                           old.request_timeout_seconds if old else 0),
                                     "request_timeout_seconds", -1, 3600),
        extra_body=extra_body, custom_headers=custom_headers, user_agent=user_agent,
        priority=_int(p.get("priority", old.priority if old else 0), "priority", 0, 1000),
        pool_exclude=bool(pool_exclude), prices=prices,
        created=old.created if old else now, updated=now,
    )
    if profile.needs_api_key and not profile.api_key:
        raise ValueError(f"api_key is required for format '{profile.format}' at {profile.effective_base_url}")
    return profile


class LLMProfileStore:
    """Atomic JSON store: ``{"active": "<id>", "profiles": [...]}``."""

    def __init__(self, data_dir):
        self.path = Path(data_dir) / "llm_profiles.json"

    def _read(self) -> dict:
        if not self.path.is_file():
            return {"active": "", "profiles": []}
        try:
            data = json.loads(self.path.read_text())
            if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                return data
        except Exception:
            pass
        return {"active": "", "profiles": []}

    def _write(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def load(self) -> list[LLMProfile]:
        out = []
        for raw in self._read().get("profiles", []):
            if isinstance(raw, dict) and raw.get("name") and raw.get("model"):
                try:
                    out.append(_profile_from_dict(raw))
                except Exception:
                    continue
        return out

    def active_id(self) -> str:
        aid = str(self._read().get("active") or "")
        if not aid:
            return ""
        return aid if any(p.id == aid for p in self.load()) else ""

    def active(self) -> LLMProfile | None:
        aid = self.active_id()
        if not aid:
            return None
        for p in self.load():
            if p.id == aid:
                return p
        return None

    def get(self, profile_id: str) -> LLMProfile | None:
        pid = str(profile_id or "").strip()
        for p in self.load():
            if p.id == pid:
                return p
        return None

    def get_by_name(self, name: str) -> LLMProfile | None:
        for p in self.load():
            if p.name == name:
                return p
        return None

    def save(self, profile: LLMProfile) -> LLMProfile:
        data = self._read()
        profiles = [p for p in self.load() if p.id != profile.id]
        if any(p.name == profile.name for p in profiles):
            raise ValueError(f"a profile named '{profile.name}' already exists")
        profiles.append(profile)
        profiles.sort(key=lambda p: (p.priority, p.name), reverse=True)
        data["profiles"] = [p.to_dict() for p in profiles]
        self._write(data)
        return profile

    def upsert(self, payload: dict) -> LLMProfile:
        pid = str((payload or {}).get("id") or "").strip()
        existing = self.get(pid) if pid else None
        if pid and existing is None:
            raise KeyError(f"profile not found: {pid}")
        profile = validate_profile(payload, existing)
        return self.save(profile)

    def remove(self, profile_id: str) -> bool:
        pid = str(profile_id or "").strip()
        data = self._read()
        before = self.load()
        kept = [p for p in before if p.id != pid]
        if len(kept) == len(before):
            return False
        data["profiles"] = [p.to_dict() for p in kept]
        if data.get("active") == pid:
            data["active"] = ""
        self._write(data)
        return True

    def activate(self, profile_id: str) -> LLMProfile:
        pid = str(profile_id or "").strip()
        data = self._read()
        profile = self.get(pid)
        if profile is None:
            raise KeyError(f"profile not found: {pid}")
        data["active"] = pid
        self._write(data)
        return profile

    def clear_active(self) -> None:
        data = self._read()
        data["active"] = ""
        self._write(data)

    def public_list(self) -> dict:
        profiles = self.load()
        aid = self.active_id()
        return {"profiles": [p.public() for p in profiles],
                "active": aid if any(p.id == aid for p in profiles) else ""}


# ---------------------------------------------------------------------------
# Model catalog presets (versioned choices, not endpoints). A model list from
# the configured endpoint always takes precedence; the preset only offers a
# one-click official base URL while the base URL field is still empty.
# ---------------------------------------------------------------------------
MODEL_CATALOG: list[dict] = [
    {"name": "Claude Opus 5.5", "id": "claude-opus-5-5", "format": "anthropic",
     "context_k": 1000, "max_output": 128000, "provider": "Anthropic"},
    {"name": "Claude Sonnet 5.5", "id": "claude-sonnet-5-5", "format": "anthropic",
     "context_k": 1000, "max_output": 128000, "provider": "Anthropic"},
    {"name": "GPT-6.3 Astra", "id": "gpt-6.3-astra", "format": "openai-responses",
     "context_k": 1000, "max_output": 128000, "provider": "OpenAI"},
    {"name": "GPT-5.5", "id": "gpt-5.5-2026-04-23", "format": "openai-responses",
     "context_k": 1000, "max_output": 128000, "provider": "OpenAI"},
    {"name": "Gemini 4 Carbon", "id": "gemini-4-carbon", "format": "openai",
     "context_k": 1000, "max_output": 65536, "provider": "Google",
     "suggested_base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    {"name": "Gemini 4 Neon", "id": "gemini-4-neon", "format": "openai",
     "context_k": 1000, "max_output": 65536, "provider": "Google",
     "suggested_base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    {"name": "DeepSeek V4.1 Flash (Token Harbor free)", "id": "deepseek-v4.1-flash:free",
     "format": "openai", "context_k": 1000, "max_output": 393216, "provider": "Token Harbor",
     "suggested_base_url": "https://tokenharbor.ai/v1"},
    {"name": "DeepSeek V4.1 Flash", "id": "deepseek-flash", "format": "openai",
     "context_k": 1000, "max_output": 393216, "provider": "DeepSeek",
     "suggested_base_url": "https://api.deepseek.com/v1"},
    {"name": "DeepSeek V4 Pro", "id": "deepseek-v4-pro", "format": "openai",
     "context_k": 1000, "max_output": 393216, "provider": "DeepSeek",
     "suggested_base_url": "https://api.deepseek.com/v1"},
    {"name": "Kimi K3.1 Pro", "id": "kimi-k3.1-pro", "format": "openai",
     "context_k": 1000, "provider": "Moonshot", "suggested_base_url": "https://api.moonshot.ai/v1"},
    {"name": "Qwen 3.6 Plus", "id": "qwen3.6-plus", "format": "openai",
     "context_k": 1000, "max_output": 64000, "provider": "Alibaba",
     "suggested_base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"},
    {"name": "Grok 4.7", "id": "grok-4.7", "format": "openai",
     "context_k": 500, "provider": "xAI", "suggested_base_url": "https://api.x.ai/v1"},
    {"name": "Mistral Large 4", "id": "mistral-large-4-0", "format": "openai",
     "context_k": 1000, "provider": "Mistral", "suggested_base_url": "https://api.mistral.ai/v1"},
    {"name": "GLM-5.1", "id": "glm-5.1", "format": "openai",
     "context_k": 200, "max_output": 128000, "provider": "Z.AI",
     "suggested_base_url": "https://api.z.ai/api/paas/v4"},
    {"name": "MiniMax M4", "id": "MiniMax-M4", "format": "openai",
     "context_k": 1000, "provider": "MiniMax", "suggested_base_url": "https://api.minimax.io/v1"},
]


def catalog() -> list[dict]:
    return [dict(x) for x in MODEL_CATALOG]
