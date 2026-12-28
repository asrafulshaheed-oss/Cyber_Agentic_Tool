"""CMDB asset inventory: criticality, ownership, class and tags.

Adapted (clean-room) from the asset inventory pattern in the Apache-2.0
Argus Agentic SOC Platform (Copyright 2026 SECLINK): assets carry an asset
class, criticality level, owner and free-form tags, which feed detection
alert prioritisation and response-policy selection.
"""
from __future__ import annotations

import json
import time

CRITICALITY_LABELS = {1: "low", 2: "moderate", 3: "normal", 4: "high", 5: "critical"}
VALID_CLASSES_HINT = ("default", "server", "workstation", "database", "domain-controller",
                      "network", "cloud", "container", "ot", "identity")


def _decode(row) -> dict:
    d = dict(row)
    try:
        d["tags"] = json.loads(d.pop("tags_json", "[]") or "[]")
    except Exception:
        d["tags"] = []
    return d


class CmdbMixin:
    """SQLite-backed CMDB methods mixed into ``Store``."""

    def upsert_cmdb_asset(self, asset: str, *, name: str | None = None,
                          owner: str | None = None, owner_team: str | None = None,
                          criticality: int | None = None, asset_class: str | None = None,
                          environment: str | None = None, tags: list[str] | None = None,
                          description: str | None = None) -> dict:
        asset = str(asset or "").strip()
        if not asset:
            raise ValueError("asset is required")
        existing = self.get_cmdb_asset(asset)
        if criticality is not None:
            crit = int(criticality)
            if crit < 1 or crit > 5:
                raise ValueError("criticality must be between 1 and 5")
        else:
            crit = int(existing.get("criticality", 3)) if existing else 3
        row = {
            "asset": asset,
            "name": str(name if name is not None else (existing or {}).get("name") or asset),
            "owner": str(owner if owner is not None else (existing or {}).get("owner") or ""),
            "owner_team": str(owner_team if owner_team is not None
                              else (existing or {}).get("owner_team") or ""),
            "criticality": crit,
            "asset_class": str(asset_class if asset_class is not None
                               else (existing or {}).get("asset_class") or "default"),
            "environment": str(environment if environment is not None
                               else (existing or {}).get("environment") or ""),
            "tags": list(tags) if tags is not None else list((existing or {}).get("tags") or []),
            "description": str(description if description is not None
                               else (existing or {}).get("description") or ""),
        }
        now = time.time()
        with self._lock:
            self.conn.execute(
                "INSERT INTO cmdb_assets(asset, name, owner, owner_team, criticality, asset_class, "
                "environment, tags_json, description, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(asset) DO UPDATE SET name=excluded.name, owner=excluded.owner, "
                "owner_team=excluded.owner_team, criticality=excluded.criticality, "
                "asset_class=excluded.asset_class, environment=excluded.environment, "
                "tags_json=excluded.tags_json, description=excluded.description, updated=excluded.updated",
                (asset, row["name"], row["owner"], row["owner_team"], row["criticality"],
                 row["asset_class"], row["environment"], json.dumps(row["tags"], default=str),
                 row["description"], (existing or {}).get("created", now) or now, now))
            self.conn.commit()
        out = self.get_cmdb_asset(asset) or row
        try:
            self.append_audit("cmdb", "asset_upserted", asset,
                              f"class={out.get('asset_class')} criticality={out.get('criticality')} "
                              f"owner={out.get('owner')}",
                              detail={"criticality": out.get("criticality"),
                                      "asset_class": out.get("asset_class"),
                                      "tags": out.get("tags")})
        except Exception:
            pass
        return out

    def get_cmdb_asset(self, asset: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM cmdb_assets WHERE asset=?",
                              (str(asset or "").strip(),)).fetchone()
        return _decode(r) if r else None

    def list_cmdb_assets(self, *, asset_class: str = "", criticality: int | None = None,
                         tag: str = "", environment: str = "", limit: int = 500) -> list[dict]:
        clauses, params = [], []
        if asset_class:
            clauses.append("asset_class=?"); params.append(asset_class)
        if criticality is not None:
            clauses.append("criticality=?"); params.append(int(criticality))
        if environment:
            clauses.append("environment=?"); params.append(environment)
        if tag:
            clauses.append("tags_json LIKE ?"); params.append(f'%"{tag}"%')
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM cmdb_assets {where} ORDER BY criticality DESC, asset LIMIT ?",
            (*params, int(limit))).fetchall()
        return [_decode(r) for r in rows]

    def delete_cmdb_asset(self, asset: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM cmdb_assets WHERE asset=?",
                                    (str(asset or "").strip(),))
            self.conn.commit()
            return cur.rowcount > 0

    def cmdb_summary(self) -> dict:
        by_class: dict[str, int] = {}
        for r in self.conn.execute(
                "SELECT asset_class, COUNT(*) FROM cmdb_assets GROUP BY asset_class").fetchall():
            by_class[r[0] or "default"] = int(r[1])
        by_crit: dict[str, int] = {}
        for r in self.conn.execute(
                "SELECT criticality, COUNT(*) FROM cmdb_assets GROUP BY criticality").fetchall():
            by_crit[str(int(r[0] or 3))] = int(r[1])
        total = int(self.conn.execute("SELECT COUNT(*) FROM cmdb_assets").fetchone()[0])
        return {"total": total, "by_class": by_class, "by_criticality": by_crit,
                "critical_assets": int(self.conn.execute(
                    "SELECT COUNT(*) FROM cmdb_assets WHERE criticality>=4").fetchone()[0])}


def get_asset(store, asset: str) -> dict | None:
    """Safe helper for callers that may hold a Store or a lightweight stub."""
    if store is None:
        return None
    try:
        return store.get_cmdb_asset(asset)
    except Exception:
        return None


def criticality_priority_boost(criticality: int) -> int:
    """Priority boost (lower number = more urgent) for valuable assets."""
    c = int(criticality or 3)
    if c >= 5:
        return 2
    if c >= 4:
        return 1
    return 0
