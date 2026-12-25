"""Persistent GUI overrides for environment-configured LLM providers.

Environment providers (token_harbor, openrouter, openai, local, lmstudio,
colab) are derived from ``.env`` / process env by ``Settings.provider_envs()``.
The GUI can edit them (name, base URL, model, API key, effort) or delete
(disable) them; those changes are stored here in
``data/env_providers.json`` (mode 0600, gitignored) and applied by
``provider_envs()`` on top of the environment values.

Stored shape::

    {"providers": {"token_harbor": {"disabled": false, "name": "my-th",
                                    "base_url": "...", "model": "...",
                                    "api_key": "...", "effort": "xhigh"}}}

Only explicitly edited keys are stored (plus ``disabled`` for deletions).
Secrets never leave this file except into the provider spec.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

_EDITABLE = ("name", "base_url", "model", "api_key", "effort")


class EnvProviderStore:
    def __init__(self, data_dir):
        self.path = Path(data_dir) / "env_providers.json"

    def _read(self) -> dict:
        if not self.path.is_file():
            return {"providers": {}}
        try:
            data = json.loads(self.path.read_text())
            if isinstance(data, dict) and isinstance(data.get("providers"), dict):
                return data
        except Exception:
            pass
        return {"providers": {}}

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

    def load(self) -> dict[str, dict]:
        out = {}
        for k, v in self._read().get("providers", {}).items():
            if isinstance(k, str) and isinstance(v, dict):
                out[k] = dict(v)
        return out

    def get(self, env_name: str) -> dict:
        return dict(self.load().get(str(env_name or ""), {}))

    def update(self, env_name: str, patch: dict) -> dict:
        name = str(env_name or "").strip()
        if not name:
            raise ValueError("provider id is required")
        data = self._read()
        cur = dict(data["providers"].get(name) or {})
        for k in _EDITABLE:
            if k in patch:
                v = patch[k]
                cur[k] = str(v) if v is not None else ""
        cur["disabled"] = False
        data["providers"][name] = cur
        self._write(data)
        return dict(cur)

    def disable(self, env_name: str) -> None:
        name = str(env_name or "").strip()
        if not name:
            raise ValueError("provider id is required")
        data = self._read()
        cur = dict(data["providers"].get(name) or {})
        cur["disabled"] = True
        data["providers"][name] = cur
        self._write(data)

    def restore(self, env_name: str = "") -> list[str]:
        """Re-enable disabled env providers (one or all). Returns restored ids."""
        data = self._read()
        restored: list[str] = []
        name = str(env_name or "").strip()
        for k, v in list(data["providers"].items()):
            if name and k != name:
                continue
            if isinstance(v, dict) and v.get("disabled"):
                v["disabled"] = False
                restored.append(k)
        if restored:
            self._write(data)
        return restored

    def hidden(self) -> list[str]:
        return sorted(k for k, v in self.load().items() if v.get("disabled"))

    def drop(self, env_name: str) -> None:
        """Remove all overrides for one env provider (back to pure env values)."""
        data = self._read()
        if data["providers"].pop(str(env_name or ""), None) is not None:
            self._write(data)
