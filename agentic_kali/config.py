"""Configuration: environment-first, .env aware, secrets never logged.

Precedence: process env > .env file (project root / cwd) > defaults.
Keys are read by name at use-site; this module never prints secret values.
"""
from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(path: Path | None = None) -> None:
    """Minimal .env loader (KEY=VALUE, quotes, comments). stdlib only. O(lines), O(1) extra."""
    candidates = [path] if path else [Path.cwd() / ".env",
                                        Path(__file__).resolve().parent.parent / ".env"]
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


class Settings:
    """Resolved settings. Safe to repr: contains no secret values."""

    def __init__(self, project_root: Path | None = None):
        load_dotenv()
        self.root = project_root or Path(__file__).resolve().parent.parent
        self.data_dir = Path(env("AGENTIC_KALI_DATA_DIR", str(self.root / "data")))
        self.db_path = Path(env("AGENTIC_KALI_DB", str(self.data_dir / "agentic_kali.db")))
        self.max_parallel = max(1, env_int("AGENTIC_KALI_MAX_PARALLEL", 4))
        self.max_output_bytes = env_int("AGENTIC_KALI_MAX_OUTPUT_BYTES", 1_000_000)
        self.tool_timeout = env_int("AGENTIC_KALI_TOOL_TIMEOUT", 120)
        self.model_timeout = env_int("AGENTIC_KALI_MODEL_TIMEOUT", 60)
        self.web_timeout = env_int("AGENTIC_KALI_WEB_TIMEOUT", 30)
        self.cache_max = env_int("AGENTIC_KALI_CACHE_MAX", 512)
        self.cache_ttl = env_int("AGENTIC_KALI_CACHE_TTL", 900)

    def provider_envs(self) -> list[dict]:
        """Provider specifications from env only. API keys referenced by env-var name."""
        specs: list[dict] = [{"name": "mock", "kind": "mock", "enabled": True}]
        table = [
            ("local", "openai", "LOCAL_MODEL_URL", "LOCAL_MODEL_API_KEY", "LOCAL_MODEL_NAME", "http://127.0.0.1:11434/v1"),
            ("lmstudio", "openai", "LMSTUDIO_URL", "LMSTUDIO_API_KEY", "LMSTUDIO_MODEL", "http://127.0.0.1:1234/v1"),
            ("openrouter", "openai", "OPENROUTER_BASE_URL", "OPENROUTER_API_KEY", "OPENROUTER_MODEL", "https://openrouter.ai/api/v1"),
            ("token_harbor", "openai", "TOKEN_HARBOR_BASE_URL", "TOKEN_HARBOR_API_KEY", "TOKEN_HARBOR_MODEL", ""),
            ("colab", "openai", "COLAB_MODEL_URL", "COLAB_MODEL_API_KEY", "COLAB_MODEL_NAME", ""),
            ("openai", "openai", "OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL", "https://api.openai.com/v1"),
        ]
        for name, kind, url_env, key_env, model_env, default_url in table:
            url = env(url_env, default_url)
            enabled = bool(url) and name not in {"token_harbor", "colab"} or bool(env(url_env))
            # mock-like: enable if URL explicitly set or a sane localhost default exists
            if not enabled:
                continue
            specs.append({
                "name": name, "kind": kind, "base_url": url.rstrip("/"),
                "api_key_env": key_env, "model": env(model_env),
                "api_key": env(key_env) or None,  # in-memory only; never logged/serialized
            })
        return specs

    def __repr__(self) -> str:  # secret-free by construction
        return (f"Settings(root={self.root}, db={self.db_path}, "
                f"max_parallel={self.max_parallel})")
