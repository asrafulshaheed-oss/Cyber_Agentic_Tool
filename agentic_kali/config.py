"""Configuration: environment-first, .env aware, secrets never logged.

Precedence: process env > .env file (project root / cwd) > defaults.
Keys are read by name at use-site; this module never prints secret values.
"""
from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(path: Path | None = None) -> None:
    """Minimal .env loader (KEY=VALUE, quotes, comments). stdlib only. O(lines), O(1) extra."""
    candidates = [path] if path else [Path(__file__).resolve().parent.parent / ".env",
                                        Path.cwd() / ".env"]
    for p in candidates:
        if p and p.is_file():
            for line in p.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                os.environ.setdefault(k, v)
            return


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except Exception:
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except Exception:
        return default


def _split_keys(primary: str, fallback_envs: list[str]) -> list[str]:
    """Primary + fallback keys, preserving order, deduped, never logged."""
    out: list[str] = []
    for k in [primary] + [env(e) for e in fallback_envs]:
        for part in (k or "").split(","):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


class Settings:
    """Resolved settings. Safe to repr: contains no secret values."""

    def __init__(self, project_root: Path | None = None):
        load_dotenv()
        default_root = Path(project_root or Path(__file__).resolve().parent.parent)
        ws_env = env("AGENTIC_KALI_WORKSPACE", "").strip()
        self.root = Path(ws_env) if ws_env else default_root
        data_env = env("AGENTIC_KALI_DATA_DIR", "").strip()
        self.data_dir = Path(data_env) if data_env else self.root / "data"
        db_env = env("AGENTIC_KALI_DB", "").strip()
        self.db_path = Path(db_env) if db_env else self.data_dir / "agentic_kali.db"
        self.max_parallel = max(1, env_int("AGENTIC_KALI_MAX_PARALLEL", 4))
        self.max_output_bytes = env_int("AGENTIC_KALI_MAX_OUTPUT_BYTES", 1_000_000)
        self.tool_timeout = env_int("AGENTIC_KALI_TOOL_TIMEOUT", 120)
        self.model_timeout = env_int("AGENTIC_KALI_MODEL_TIMEOUT", 90)
        self.web_timeout = env_int("AGENTIC_KALI_WEB_TIMEOUT", 30)
        self.cache_max = env_int("AGENTIC_KALI_CACHE_MAX", 512)
        self.cache_ttl = env_int("AGENTIC_KALI_CACHE_TTL", 900)
        self.scan_rate = max(0.5, env_float("AGENTIC_KALI_SCAN_RATE", 8.0))
        self.max_pages = max(6, env_int("AGENTIC_KALI_SCAN_PAGES", 24))
        self.max_points = max(4, env_int("AGENTIC_KALI_MAX_POINTS", 16))
        self.request_budget = max(50, env_int("AGENTIC_KALI_REQUEST_BUDGET", 450))
        self.web_budget = max(20.0, env_float("AGENTIC_KALI_WEB_BUDGET", 150.0))
        self.api_probe_max = max(2, env_int("AGENTIC_KALI_API_PROBE_MAX", 12))
        self.swarm_width = max(2, env_int("AGENTIC_KALI_SWARM_WIDTH", 8))
        self.swarm_shards = max(1, env_int("AGENTIC_KALI_SWARM_SHARDS", 2))
        self.server_top_ports = max(1, min(1000, env_int("AGENTIC_KALI_SERVER_TOP_PORTS", 100)))
        self.code_audit_max_files = max(10, env_int("AGENTIC_KALI_CODE_AUDIT_MAX_FILES", 400))
        self.deep_fuzz = env_bool("AGENTIC_KALI_DEEP_FUZZ", False)
        self.enable_nuclei = env_bool("AGENTIC_KALI_NUCLEI", False)
        self.offline = env_bool("AGENTIC_KALI_OFFLINE", False)
        self.compact_chars = max(4000, env_int("AGENTIC_KALI_COMPACT_CHARS", 16000))
        self.default_provider = env("MODEL_DEFAULT_PROVIDER", "")
        self.default_effort = env("MODEL_DEFAULT_EFFORT", "")
        # LLM Chief Planner: auto (use when a healthy non-mock model exists),
        # on (same, explicit), off (deterministic planner only).
        self.llm_planner = (env("AGENTIC_KALI_LLM_PLANNER", "auto") or "auto").strip().lower()
        self.llm_planner_timeout = env_float("AGENTIC_KALI_LLM_PLANNER_TIMEOUT", 20.0)
        self.llm_planner_max_intents = env_int("AGENTIC_KALI_LLM_PLANNER_MAX_INTENTS", 6)
        # Reasoning models spend tokens on thinking + verbose JSON; 1200 truncated replies.
        self.llm_planner_max_tokens = max(256, env_int("AGENTIC_KALI_LLM_PLANNER_MAX_TOKENS", 3000))
        # Conversational tool-calling loop (chat.py): round/time budgets so long tasks
        # keep working instead of silently stopping, and no single call can hang forever.
        # Long pentest/analysis tasks need many tool steps (a local model often
        # issues one tool call per round): 40 rounds / 30 min per turn, with the
        # WebUI watchdog above the wall clock + one wrap-up call.
        self.chat_max_rounds = max(1, env_int("AGENTIC_KALI_CHAT_MAX_ROUNDS", 40))
        self.chat_call_timeout = max(5.0, env_float("AGENTIC_KALI_CHAT_CALL_TIMEOUT", 150.0))
        self.chat_wall_clock = max(30.0, env_float("AGENTIC_KALI_CHAT_WALL_CLOCK", 1800.0))
        self.chat_job_timeout = max(30.0, env_float("AGENTIC_KALI_CHAT_JOB_TIMEOUT", 2400.0))
        # Reasoning tokens share this budget at xhigh/max effort — keep headroom
        # so the visible answer is not cut off / empty.
        self.chat_max_tokens = max(512, env_int("AGENTIC_KALI_CHAT_MAX_TOKENS", 8192))
        # Context-window management: auto-compact/summarize at 85% of the model's
        # advertised context window for every agent (planner, sub-agents, chat).
        self.context_compact_threshold = min(
            0.98, max(0.50, env_float("AGENTIC_KALI_CONTEXT_COMPACT_THRESHOLD", 0.85)))
        self.context_fallback_tokens = max(0, env_int("AGENTIC_KALI_CONTEXT_FALLBACK_TOKENS", 128000))
        self.context_auto_compact = env_bool("AGENTIC_KALI_CONTEXT_AUTO_COMPACT", True)

    def provider_envs(self) -> list[dict]:
        """Provider specifications from env (+ GUI overrides). API keys referenced
        by env-var name; ``data/env_providers.json`` can rename/edit/disable an
        env provider without touching ``.env``."""
        specs: list[dict] = [{"name": "mock", "env_name": "mock", "kind": "mock", "enabled": True}]
        table = [
            # name, url_env, key_envs, model_env, effort_env, default_url, cloud
            ("token_harbor", "TOKEN_HARBOR_BASE_URL",
             ["TOKEN_HARBOR_API_KEY", "TOKEN_HARBOR_API_KEY_FALLBACK", "TOKEN_HARBOR_API_KEY_2"],
             "TOKEN_HARBOR_MODEL", "TOKEN_HARBOR_EFFORT", "https://tokenharbor.ai/v1", True),
            ("openrouter", "OPENROUTER_BASE_URL",
             ["OPENROUTER_API_KEY"], "OPENROUTER_MODEL", "OPENROUTER_EFFORT",
             "https://openrouter.ai/api/v1", True),
            ("openai", "OPENAI_BASE_URL",
             ["OPENAI_API_KEY"], "OPENAI_MODEL", "OPENAI_EFFORT",
             "https://api.openai.com/v1", True),
            ("local", "LOCAL_MODEL_URL",
             ["LOCAL_MODEL_API_KEY"], "LOCAL_MODEL_NAME", "LOCAL_MODEL_EFFORT",
             "http://127.0.0.1:11434/v1", False),
            ("lmstudio", "LMSTUDIO_URL",
             ["LMSTUDIO_API_KEY"], "LMSTUDIO_MODEL", "LMSTUDIO_EFFORT",
             "http://127.0.0.1:1234/v1", False),
            ("colab", "COLAB_MODEL_URL",
             ["COLAB_MODEL_API_KEY"], "COLAB_MODEL_NAME", "COLAB_MODEL_EFFORT",
             "", False),
        ]
        try:
            from .provider_overrides import EnvProviderStore
            overrides = EnvProviderStore(self.data_dir).load()
        except Exception:
            overrides = {}
        for name, url_env, key_envs, model_env, effort_env, default_url, cloud in table:
            ov = overrides.get(name) or {}
            if ov.get("disabled"):
                continue
            explicit_url = str(ov.get("base_url") or "") or os.environ.get(url_env, "")
            raw_key = os.environ.get(key_envs[0], "")
            override_key = str(ov.get("api_key") or "").strip()
            if cloud:
                # Cloud providers are only active when a key or explicit URL is configured.
                if not (raw_key or explicit_url or override_key):
                    continue
                url = explicit_url or default_url
            else:
                if not explicit_url:
                    continue
                url = explicit_url
            keys = _split_keys(raw_key, key_envs[1:])
            if override_key:
                keys = [override_key] + [k for k in keys if k != override_key]
            if not url:
                continue
            effort = env(effort_env)
            # Empty effort = auto: the router picks the strongest tier the model
            # advertises (max > xhigh > high > medium > low > off) per provider.
            if "effort" in ov:
                effort = str(ov.get("effort") or "")
            model = env(model_env)
            if "model" in ov:
                model = str(ov.get("model") or "")
            display_name = str(ov.get("name") or name).strip() or name
            specs.append({
                "name": display_name, "env_name": name, "kind": "openai",
                "base_url": url.rstrip("/"), "api_key_env": key_envs[0],
                "api_key": keys[0] if keys else None,
                "fallback_keys": keys[1:], "model": model, "effort": effort,
            })
        return specs

    def __repr__(self) -> str:  # secret-free by construction
        return (f"Settings(root={self.root}, db={self.db_path}, "
                f"max_parallel={self.max_parallel})")
