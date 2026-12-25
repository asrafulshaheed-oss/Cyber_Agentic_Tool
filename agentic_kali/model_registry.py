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

    def to_dict(self, include_key: bool = True) -> dict:
        d = asdict(self)
        if not include_key:
            d["api_key"] = "***" if d["api_key"] else ""
        return d

    def to_provider(self, timeout: float = 60.0):
        from .models_gateway import OpenAICompatProvider
        return OpenAICompatProvider(self.name, self.base_url,
                                    api_key=self.api_key or None,
                                    model=self.model, timeout=timeout)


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
                                                  ("name", "base_url", "model", "api_key")}))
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

    def remove(self, name_or_url: str) -> list[ModelServer]:
        servers = [s for s in self.load()
                   if s.name != name_or_url and s.base_url.rstrip("/") != name_or_url.rstrip("/")]
        self.save(servers)
        return servers
