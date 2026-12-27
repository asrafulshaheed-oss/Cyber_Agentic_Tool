"""Section 0 scope invariant (shared by detection + response).

Every detection source and every response action must resolve to an asset that
is already present in the confirmed scope / asset graph (store.py). There is
no "emergency" bypass: the same check runs whether the system is calm or on
fire, because urgency is exactly when scope-spoofing is attempted.

Resolution order (any match = in scope):
  1. ``ScopeManager.is_allowed`` for the asset/host/URL (confirmed engagement scope)
  2. persistent asset graph (``assets`` table: target/key/url matches the asset)
"""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from .schema import normalize_asset


class ScopeResolver:
    def __init__(self, ctx=None, store=None):
        self.ctx = ctx
        self.store = store if store is not None else getattr(ctx, "store", None)
        self._asset_cache: tuple[float, set[str]] = (0.0, set())

    def _asset_keys(self) -> set[str]:
        """Cached confirmed-asset key set (2s TTL) for O(1) lookups per event."""
        if self.store is None:
            return set()
        now = time.time()
        ts, keys = self._asset_cache
        if keys and now - ts < 2.0:
            return keys
        try:
            rows = self.store.list_assets(limit=5000)
        except Exception:
            rows = []
        keys = set()
        for a in rows:
            keys.add(str(a.get("key") or "").lower())
            keys.add(str(a.get("target") or "").lower())
            try:
                data = a.get("data") if isinstance(a.get("data"), dict) else json.loads(
                    a.get("data_json") or "{}")
            except Exception:
                data = {}
            for field in ("url", "host", "hostname", "asset", "ip"):
                if data.get(field):
                    keys.add(str(data[field]).lower())
        keys.discard("")
        self._asset_cache = (now, keys)
        return keys

    def _candidates(self, asset: str) -> list[str]:
        raw = str(asset or "").strip()
        if not raw:
            return []
        out = [raw]
        if raw.startswith(("http://", "https://")):
            try:
                p = urlsplit(raw)
                if p.hostname:
                    out.append(p.hostname)
                if p.netloc:
                    out.append(p.netloc)
            except Exception:
                pass
        norm = normalize_asset(raw)
        if norm:
            out.append(norm)
        # If an event asset is a hostname with trailing dot, try without it.
        if raw.endswith("."):
            out.append(raw.rstrip("."))
        seen, uniq = set(), []
        for c in out:
            c = str(c).strip()
            if c and c not in seen:
                seen.add(c)
                uniq.append(c)
        return uniq

    def resolve(self, asset: str) -> dict:
        """Return {in_scope, asset, reason, matched} — deterministic, no bypass."""
        cands = self._candidates(asset)
        if not cands:
            return {"in_scope": False, "asset": str(asset or ""),
                    "reason": "empty asset", "matched": []}
        # 1) confirmed engagement scope
        sm = getattr(self.ctx, "scope_manager", None) if self.ctx is not None else None
        if sm is not None:
            for c in cands:
                try:
                    ok, why = sm.is_allowed(c)
                except Exception:
                    ok, why = False, "scope check error"
                if ok:
                    return {"in_scope": True, "asset": cands[0],
                            "reason": f"scope: {why}", "matched": [c]}
        # 2) persistent asset graph (store.py)
        if self.store is not None:
            low_cands = {c.lower() for c in cands}
            matched = sorted(low_cands & self._asset_keys())
            if matched:
                return {"in_scope": True, "asset": cands[0],
                        "reason": "asset graph: confirmed asset", "matched": matched[:10]}
        return {"in_scope": False, "asset": cands[0],
                "reason": "not in confirmed scope or asset graph", "matched": []}

    def is_in_scope(self, asset: str) -> bool:
        return bool(self.resolve(asset).get("in_scope"))

    def register_asset(self, asset: str, kind: str = "host", data: dict | None = None) -> str:
        """Record a confirmed in-scope asset in the shared persistent graph."""
        if self.store is None or not asset:
            return ""
        target = normalize_asset(asset) or asset
        try:
            aid = self.store.upsert_asset(target, kind, asset, data or {"asset": asset})
            self._asset_cache = (0.0, set())
            return aid
        except Exception:
            return ""
