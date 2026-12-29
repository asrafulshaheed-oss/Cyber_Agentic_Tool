"""Model server registry — the Crush-Colab / Colab-OpenCode `/connect` concept.

A server is any OpenAI-compatible endpoint: a Colab llama.cpp tunnel
(Cloudflare URL, changes every run), Ollama, LM Studio, llama.cpp,
OpenRouter, Token Harbor… Stored locally in data/model_servers.json
(mode 0600 when it contains keys; data/ is gitignored). Also reads a
Colab-OpenCode-style colab.env (repeated COLAB_AGENT_URL/MODEL/API_KEY
blocks) from the data dir if present, empty URLs ignored.
Probe contract (same as Colab-OpenCode): GET /v1/models + GET /props
detects model id, context window, max output, vision, effort levels.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class ModelServer:
    name: str
    base_url: str
    model: str = ""
    api_key: str = field(default="", repr=False)  # never repr'd/logged by UI tables
    effort: str = ""

    def to_dict(self, include_key: bool = True) -> dict:
        d = asdict(self)
        if not include_key:
            d["api_key"] = "***" if d["api_key"] else ""
        return d

    def to_provider(self, timeout: float = 60.0):
        from .models_gateway import OpenAICompatProvider
        return OpenAICompatProvider(self.name, self.base_url,
                                    api_key=self.api_key or None,
                                    model=self.model, timeout=timeout,
                                    effort=self.effort or "")


def _parse_colab_env(text: str) -> list[ModelServer]:
    servers: list[ModelServer] = []
    cur: dict = {}
    def flush():
        if cur.get("url"):
            n = len(servers) + 1
            servers.append(ModelServer(
                name=cur.get("name") or f"colab-{n}",
                base_url=cur["url"].rstrip("/"),
                model=cur.get("model", ""), api_key=cur.get("api_key", "")))
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = (s.strip() for s in line.split("=", 1))
        if k == "COLAB_AGENT_URL":
            if cur.get("url"):
                flush(); cur = {}
            cur["url"] = v
        elif k == "COLAB_AGENT_MODEL":
            cur["model"] = v
        elif k == "COLAB_AGENT_API_KEY":
            cur["api_key"] = v
        elif k == "COLAB_AGENT_NAME":
            cur["name"] = v
    flush()
    return servers


class ModelRegistry:
    def __init__(self, data_dir: Path):
        self.path = Path(data_dir) / "model_servers.json"
        self.colab_env = Path(data_dir) / "colab.env"

    def load(self) -> list[ModelServer]:
        out: list[ModelServer] = []
        if self.path.is_file():
            try:
                for s in json.loads(self.path.read_text()).get("servers", []):
                    if s.get("base_url"):
                        out.append(ModelServer(**{k: s.get(k, "") for k in
                                                  ("name", "base_url", "model", "api_key", "effort")}))
            except Exception:
                pass
        if self.colab_env.is_file():
            out.extend(_parse_colab_env(self.colab_env.read_text(errors="replace")))
        # dedup by (name, base_url): O(n)
        seen, uniq = set(), []
        for s in out:
            key = (s.name, s.base_url)
            if key not in seen:
                seen.add(key); uniq.append(s)
        return uniq

    def save(self, servers: list[ModelServer]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(
            {"servers": [s.to_dict() for s in servers]}, indent=2))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def add(self, server: ModelServer) -> list[ModelServer]:
        servers = [s for s in self.load()
                   if not (s.name == server.name or s.base_url.rstrip("/") == server.base_url.rstrip("/"))]
        servers.append(server)
        self.save(servers)
        return servers

    def update(self, name_or_url: str, payload: dict) -> ModelServer:
        """Edit a saved server (name / base URL / model / API key / effort).

        A blank or masked API key keeps the saved key only when the base URL is
        unchanged, so a credential is never silently sent to a new host."""
        servers = self.load()
        idx = next((i for i, s in enumerate(servers)
                    if s.name == name_or_url or s.base_url.rstrip("/") == str(name_or_url).rstrip("/")), None)
        if idx is None:
            raise KeyError(f"server not found: {name_or_url}")
        cur = servers[idx]
        new_name = str(payload.get("name") if payload.get("name") is not None else cur.name).strip() or cur.name
        if new_name.lower() == "mock":
            raise ValueError("server name 'mock' is reserved for the offline mock provider")
        if any(i != idx and s.name == new_name for i, s in enumerate(servers)):
            raise ValueError(f"a server named '{new_name}' already exists")
        raw_url = payload.get("base_url") if "base_url" in payload else cur.base_url
        new_url = str(raw_url or "").strip().rstrip("/")
        if not new_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        model = str(payload.get("model") if payload.get("model") is not None else cur.model).strip()
        from .llm_profiles import EFFORTS, normalize_effort
        effort = normalize_effort(str(payload.get("effort")
                                      if payload.get("effort") is not None else cur.effort))
        if effort not in EFFORTS:
            raise ValueError("effort must be off|low|medium|high|xhigh|max or empty")
        key = str(payload.get("api_key") or "").strip()
        if not key or key.startswith(("***", "••••", "…")):
            key = cur.api_key if new_url.rstrip("/") == cur.base_url.rstrip("/") else ""
        updated = ModelServer(name=new_name, base_url=new_url, model=model, api_key=key, effort=effort)
        servers[idx] = updated
        self.save(servers)
        return updated

    def remove(self, name_or_url: str) -> list[ModelServer]:
        servers = [s for s in self.load()
                   if s.name != name_or_url and s.base_url.rstrip("/") != name_or_url.rstrip("/")]
        self.save(servers)
        return servers


# -- Preferred-model persistence ------------------------------------------------
# The GUI/TUI "Use this model" pin used to live only in memory, so every restart
# silently reverted to latency-based provider ordering.  Keep it in the data dir.
_PREFERRED_FILE = "preferred_model.json"


def load_preferred_model(data_dir) -> str:
    """Return the pinned preferred provider name from the data dir ('' if none)."""
    try:
        path = Path(data_dir) / _PREFERRED_FILE
        if not path.is_file():
            return ""
        data = json.loads(path.read_text())
        return str(data.get("name") or "").strip() if isinstance(data, dict) else ""
    except Exception:
        return ""


def save_preferred_model(data_dir, name: str) -> None:
    """Persist (or clear, with an empty name) the pinned preferred provider."""
    try:
        path = Path(data_dir) / _PREFERRED_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps({"name": str(name or "").strip()}, indent=1))
        os.replace(tmp, path)
    except Exception:
        pass
