"""Threat-intelligence persistence + indicator normalization/parsing.

This module is stdlib-only and dependency-free so both ``store.py`` (which
mixes in :class:`ThreatIntelStoreMixin`) and ``detect/threat_intel.py`` (which
implements the O(1) lookup / enrichment engine) can import it without cycles.

Persistence tables (SQLite schema v6)
------------------------------------
``threat_indicators``  one row per (value, kind, source) with confidence,
                       first/last seen, expiry, revocation, tags, ATT&CK
                       techniques, description and provenance (source).
``ioc_allowlist``      trusted-infrastructure allowlist; matching indicators
                       are suppressed (never alert on allowlisted hosts).
``ti_feeds``           feed registry: source, kind, URL, enabled flag, last
                       run, status, error, indicator count.

Supported feed payloads (parsed by :func:`parse_feed`)
-------------------------------------------------------
* STIX 2.1 bundles (``type: bundle`` / ``objects``) with ``indicator`` SDOs
  whose ``pattern`` is a single comparison observable.
* IOC JSON: a list of indicator strings/objects, or an object with
  ``iocs`` / ``indicators`` / ``data`` / ``items``.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

KINDS = ("ip", "domain", "url", "hash")
DEFAULT_CONFIDENCE = 0.6

_KIND_ALIASES = {
    "ipv4": "ip", "ipv6": "ip", "ipv4-addr": "ip", "ipv6-addr": "ip", "ipv4_addr": "ip",
    "ipv6_addr": "ip", "ip_address": "ip", "addr": "ip",
    "domain-name": "domain", "domain_name": "domain", "hostname": "domain",
    "host": "domain", "fqdn": "domain", "domain": "domain",
    "sha256": "hash", "sha1": "hash", "sha-1": "hash", "sha-256": "hash", "md5": "hash",
    "sha512": "hash", "sha-512": "hash", "file_hash": "hash", "file-hash": "hash",
    "filehash": "hash", "hash": "hash",
    "uri": "url", "link": "url", "url": "url",
}
_HASH_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$")
_DOMAIN_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DOMAIN_RE = re.compile(rf"^{_DOMAIN_LABEL}(?:\.{_DOMAIN_LABEL})*$")
_HASH_LENGTH = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_STIX_COMPARISON_RE = re.compile(
    r"^\[(?P<obj>[a-zA-Z0-9_-]+):(?P<field>[a-zA-Z0-9_.'\-]+)\s*=\s*'(?P<val>[^']+)'\]$")


# ---------------------------------------------------------------------------
# normalization helpers
# ---------------------------------------------------------------------------
def _norm_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.strip().strip("[]")))
    except ValueError as exc:
        raise ValueError(f"invalid IP indicator: {raw!r}") from exc


def _norm_domain(raw: str) -> str:
    s = raw.strip().strip("\"'<>").lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if not s or len(s) > 253 or not _DOMAIN_RE.match(s):
        raise ValueError(f"invalid domain indicator: {raw!r}")
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return s
    raise ValueError(f"IP address is not a domain indicator: {raw!r}")


def _norm_url(raw: str) -> str:
    s = raw.strip().strip("\"'<>")
    if "://" not in s:
        raise ValueError(f"URL indicator needs a scheme: {raw!r}")
    try:
        p = urlsplit(s)
        scheme = p.scheme.lower()
        if scheme not in ("http", "https", "ftp"):
            raise ValueError(f"unsupported URL scheme: {p.scheme!r}")
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            raise ValueError(f"URL indicator has no host: {raw!r}")
        port = p.port
    except ValueError as exc:
        raise ValueError(f"invalid URL indicator: {raw!r}") from exc
    host_fmt = f"[{host}]" if ":" in host else host
    if port and (scheme, port) not in (("http", 80), ("https", 443), ("ftp", 21)):
        netloc = f"{host_fmt}:{port}"
    else:
        netloc = host_fmt
    return urlunsplit((scheme, netloc, p.path or "/", p.query, ""))


def _norm_hash(raw: str) -> str:
    s = raw.strip().strip("\"'").lower()
    if s.startswith(("sha256:", "sha1:", "md5:", "sha512:")):
        s = s.split(":", 1)[1]
    if not _HASH_RE.match(s):
        raise ValueError(f"invalid file-hash indicator: {raw!r}")
    return s


def normalize_ioc(value, kind: str | None = None) -> tuple[str, str]:
    """Normalize an indicator, returning ``(value, kind)``.

    ``kind`` is optional; when omitted it is inferred (IP -> domain -> URL ->
    hash; URL before domain so ``https://...`` is classified correctly).
    Raises ``ValueError`` for empty/unsupported/malformed indicators.
    """
    raw = str(value if value is not None else "").strip()
    if not raw:
        raise ValueError("empty indicator")
    k = str(kind or "").strip().lower()
    if k:
        k = _KIND_ALIASES.get(k, k)
        if k not in KINDS:
            raise ValueError(f"unsupported indicator kind: {kind!r}")
    if k == "ip":
        return _norm_ip(raw), "ip"
    if k == "domain":
        return _norm_domain(raw), "domain"
    if k == "url":
        return _norm_url(raw), "url"
    if k == "hash":
        return _norm_hash(raw), "hash"
    # Auto-detect.
    try:
        if "://" in raw:
            return _norm_url(raw), "url"
        return _norm_ip(raw), "ip"
    except ValueError:
        pass
    if _HASH_RE.match(raw.strip().strip("\"'").lower()):
        return _norm_hash(raw), "hash"
    return _norm_domain(raw), "domain"


def hash_algorithm(value: str) -> str:
    return _HASH_LENGTH.get(len(str(value or "")), "unknown")


def _as_float(value, default: float = 0.0) -> float:
    if value is None or value == "":
        return default
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except Exception:
        return default


def _confidence(value, default: float = DEFAULT_CONFIDENCE) -> float:
    c = _as_float(value, default)
    if 1.0 < c <= 100.0:
        c = c / 100.0
    return round(max(0.0, min(1.0, c)), 4)


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if str(x).strip()]
    return [p.strip() for p in re.split(r"[,;]", str(value)) if p.strip()]


def _techniques(*values) -> list[str]:
    found: set[str] = set()
    for val in values:
        for item in _as_list(val):
            for m in _TECH_RE.findall(item.upper()):
                found.add(m.upper())
    return sorted(found)


# ---------------------------------------------------------------------------
# feed parsers
# ---------------------------------------------------------------------------
def _item_from_mapping(raw: dict, default_confidence: float) -> tuple[dict | None, str]:
    value = None
    for key in ("value", "indicator", "ioc", "observable", "pattern"):
        if raw.get(key):
            value = raw.get(key)
            break
    if value is None:
        return None, "missing indicator value"
    kind = raw.get("type") or raw.get("kind") or raw.get("ioc_type") or raw.get("indicator_type")
    try:
        norm, norm_kind = normalize_ioc(value, kind)
    except ValueError as exc:
        return None, f"{exc}"
    expires = 0.0
    for key in ("expires_at", "expires", "expiry", "valid_until", "expiration"):
        if raw.get(key) not in (None, ""):
            expires = _as_float(raw.get(key), 0.0)
            break
    first_seen = 0.0
    for key in ("first_seen", "valid_from", "created"):
        if raw.get(key) not in (None, ""):
            first_seen = _as_float(raw.get(key), 0.0)
            break
    last_seen = 0.0
    for key in ("last_seen", "modified", "updated"):
        if raw.get(key) not in (None, ""):
            last_seen = _as_float(raw.get(key), 0.0)
            break
    return {
        "value": norm, "kind": norm_kind,
        "confidence": _confidence(raw.get("confidence"), default_confidence),
        "expires_at": expires, "first_seen": first_seen, "last_seen": last_seen,
        "revoked": bool(raw.get("revoked", False)),
        "tags": _as_list(raw.get("tags") or raw.get("labels")),
        "techniques": _techniques(raw.get("techniques"), raw.get("mitre"),
                                  raw.get("attack"), raw.get("kill_chain"),
                                  raw.get("labels")),
        "description": str(raw.get("description") or raw.get("name") or "")[:500],
    }, ""


def parse_ioc_json(payload, *, default_confidence: float = DEFAULT_CONFIDENCE
                   ) -> tuple[list[dict], list[str]]:
    """Parse loose IOC JSON (list of strings/objects or wrapped lists)."""
    items: list[dict] = []
    errors: list[str] = []
    if isinstance(payload, dict):
        container = None
        for key in ("iocs", "indicators", "data", "items", "observables"):
            if isinstance(payload.get(key), list):
                container = payload[key]
                break
        if container is None:
            container = [payload]
    elif isinstance(payload, list):
        container = payload
    else:
        return [], ["payload is not a JSON list/object"]
    for i, entry in enumerate(container):
        if isinstance(entry, str):
            try:
                norm, kind = normalize_ioc(entry)
            except ValueError as exc:
                errors.append(f"item[{i}]: {exc}")
                continue
            items.append({"value": norm, "kind": kind, "confidence": default_confidence,
                          "expires_at": 0.0, "first_seen": 0.0, "last_seen": 0.0,
                          "revoked": False, "tags": [], "techniques": [],
                          "description": ""})
        elif isinstance(entry, dict):
            item, err = _item_from_mapping(entry, default_confidence)
            if item is None:
                errors.append(f"item[{i}]: {err}")
            else:
                items.append(item)
        else:
            errors.append(f"item[{i}]: unsupported type {type(entry).__name__}")
    return items, errors


def parse_stix21(payload, *, default_confidence: float = DEFAULT_CONFIDENCE
                 ) -> tuple[list[dict], list[str]]:
    """Parse a STIX 2.1 bundle's indicator SDOs (single-comparison patterns)."""
    items: list[dict] = []
    errors: list[str] = []
    if isinstance(payload, list):
        objects = payload
    elif isinstance(payload, dict):
        objects = payload.get("objects")
        if not isinstance(objects, list):
            return [], ["STIX bundle has no objects list"]
    else:
        return [], ["STIX payload is not a JSON object"]
    for i, obj in enumerate(objects):
        if not isinstance(obj, dict):
            errors.append(f"object[{i}]: not an object")
            continue
        if obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "").strip()
        ptype = str(obj.get("pattern_type") or "stix").lower()
        if ptype != "stix":
            errors.append(f"indicator[{obj.get('id', i)}]: unsupported pattern_type {ptype}")
            continue
        m = _STIX_COMPARISON_RE.match(pattern)
        if not m:
            errors.append(f"indicator[{obj.get('id', i)}]: unsupported or malformed STIX pattern")
            continue
        sobj, field, raw_val = m.group("obj"), m.group("field"), m.group("val")
        kind = None
        if sobj in ("ipv4-addr", "ipv6-addr") and field == "value":
            kind = "ip"
        elif sobj == "domain-name" and field == "value":
            kind = "domain"
        elif sobj == "url" and field == "value":
            kind = "url"
        elif sobj == "file" and field.lower().startswith("hashes"):
            kind = "hash"
        if kind is None:
            errors.append(f"indicator[{obj.get('id', i)}]: unsupported observable {sobj}:{field}")
            continue
        try:
            norm, norm_kind = normalize_ioc(raw_val, kind)
        except ValueError as exc:
            errors.append(f"indicator[{obj.get('id', i)}]: {exc}")
            continue
        labels = _as_list(obj.get("labels"))
        items.append({
            "value": norm, "kind": norm_kind,
            "confidence": _confidence(obj.get("confidence"), default_confidence),
            "expires_at": _as_float(obj.get("valid_until"), 0.0),
            "first_seen": _as_float(obj.get("valid_from") or obj.get("created"), 0.0),
            "last_seen": _as_float(obj.get("modified"), 0.0),
            "revoked": bool(obj.get("revoked", False)),
            "tags": labels,
            "techniques": _techniques(obj.get("x_mitre_techniques"), labels,
                                      obj.get("description"), obj.get("name")),
            "description": str(obj.get("description") or obj.get("name") or "")[:500],
        })
    return items, errors


def parse_feed(payload, fmt: str = "auto", *,
               default_confidence: float = DEFAULT_CONFIDENCE
               ) -> tuple[list[dict], list[str], str]:
    """Parse an IOC JSON or STIX 2.1 payload. Returns ``(items, errors, fmt)``."""
    fmt = str(fmt or "auto").lower()
    if fmt == "auto":
        if isinstance(payload, dict) and (
                payload.get("type") == "bundle" or isinstance(payload.get("objects"), list)):
            fmt = "stix21"
        else:
            fmt = "ioc_json"
    if fmt in ("stix", "stix21", "stix2"):
        items, errors = parse_stix21(payload, default_confidence=default_confidence)
        return items, errors, "stix21"
    items, errors = parse_ioc_json(payload, default_confidence=default_confidence)
    return items, errors, "ioc_json"


# ---------------------------------------------------------------------------
# store mixin
# ---------------------------------------------------------------------------
def _row_indicator(row) -> dict:
    d = dict(row)
    try:
        d["tags"] = json.loads(d.pop("tags_json", "[]") or "[]")
    except Exception:
        d["tags"] = []
    try:
        d["techniques"] = json.loads(d.pop("techniques_json", "[]") or "[]")
    except Exception:
        d["techniques"] = []
    d["revoked"] = bool(d.get("revoked"))
    return d


class ThreatIntelStoreMixin:
    """Threat-intel tables mixed into ``store.Store``."""

    def upsert_threat_indicator(self, value: str, kind: str, source: str = "manual", *,
                                confidence: float = DEFAULT_CONFIDENCE,
                                first_seen: float = 0.0, last_seen: float = 0.0,
                                expires_at: float = 0.0, revoked: bool = False,
                                tags: list | None = None, techniques: list | None = None,
                                description: str = "") -> str:
        """Insert/update one indicator. Returns added|updated|revoked|unchanged."""
        now = time.time()
        source = str(source or "manual")[:120]
        with self._lock:
            existing = self.conn.execute(
                "SELECT * FROM threat_indicators WHERE value=? AND kind=? AND source=?",
                (value, kind, source)).fetchone()
            tags_json = json.dumps(sorted(set(tags or [])), default=str)
            tech_json = json.dumps(sorted(set(techniques or [])), default=str)
            if existing is None:
                self.conn.execute(
                    "INSERT INTO threat_indicators(value, kind, source, confidence, first_seen, "
                    "last_seen, expires_at, revoked, tags_json, techniques_json, description, updated) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (value, kind, source, float(confidence), float(first_seen or now),
                     float(last_seen or now), float(expires_at or 0.0), int(bool(revoked)),
                     tags_json, tech_json, str(description or "")[:500], now))
                self.conn.commit()
                return "revoked" if revoked else "added"
            # Duplicate entries inside one feed never downgrade confidence or
            # erase existing tags/techniques/description: merge them instead.
            try:
                old_tags = set(json.loads(existing["tags_json"] or "[]"))
            except Exception:
                old_tags = set()
            try:
                old_tech = set(json.loads(existing["techniques_json"] or "[]"))
            except Exception:
                old_tech = set()
            conf_final = max(float(existing["confidence"] or 0.0), float(confidence))
            tags_final = json.dumps(sorted(old_tags | set(tags or [])), default=str)
            tech_final = json.dumps(sorted(old_tech | set(techniques or [])), default=str)
            desc_final = str(description or "")[:500] or (existing["description"] or "")
            self.conn.execute(
                "UPDATE threat_indicators SET confidence=?, first_seen=?, last_seen=?, "
                "expires_at=?, revoked=?, tags_json=?, techniques_json=?, description=?, updated=? "
                "WHERE value=? AND kind=? AND source=?",
                (conf_final, float(first_seen or existing["first_seen"] or now),
                 float(last_seen or existing["last_seen"] or now), float(expires_at or 0.0),
                 int(bool(revoked)), tags_final, tech_final, desc_final,
                 now, value, kind, source))
            self.conn.commit()
            if revoked:
                return "revoked"
            changed = (abs(float(existing["confidence"]) - conf_final) > 1e-9
                       or abs(float(existing["expires_at"] or 0) - float(expires_at or 0)) > 1e-9
                       or bool(existing["revoked"])
                       or (existing["tags_json"] or "[]") != tags_final
                       or (existing["techniques_json"] or "[]") != tech_final
                       or (existing["description"] or "") != desc_final)
            return "updated" if changed else "unchanged"

    def list_threat_indicators(self, *, active_only: bool = False, now: float | None = None,
                               kind: str = "", value: str = "", source: str = "",
                               limit: int = 5000) -> list[dict]:
        clauses, params = [], []
        if active_only:
            t = time.time() if now is None else float(now)
            clauses.append("revoked=0 AND (expires_at=0 OR expires_at>?)")
            params.append(t)
        if kind:
            clauses.append("kind=?"); params.append(kind)
        if value:
            clauses.append("value=?"); params.append(value)
        if source:
            clauses.append("source=?"); params.append(source)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM threat_indicators {where} ORDER BY updated DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        return [_row_indicator(r) for r in rows]

    def delete_threat_indicator(self, value: str, kind: str = "", source: str = "") -> int:
        clauses, params = ["value=?"], [value]
        if kind:
            clauses.append("kind=?"); params.append(kind)
        if source:
            clauses.append("source=?"); params.append(source)
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM threat_indicators WHERE " + " AND ".join(clauses), params)
            self.conn.commit()
            return int(cur.rowcount or 0)

    def threat_intel_revision(self) -> tuple:
        try:
            a = self.conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(updated),0) FROM threat_indicators").fetchone()
            b = self.conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(created),0) FROM ioc_allowlist").fetchone()
            return (int(a[0]), float(a[1]), int(b[0]), float(b[1]))
        except Exception:
            return (0, 0.0, 0, 0.0)

    # -- trusted-infrastructure allowlist -------------------------------
    def add_ioc_allowlist(self, value: str, kind: str = "", reason: str = "") -> dict:
        norm, norm_kind = normalize_ioc(value, kind or None)
        now = time.time()
        with self._lock:
            self.conn.execute(
                "INSERT INTO ioc_allowlist(value, kind, reason, created) VALUES (?,?,?,?) "
                "ON CONFLICT(value) DO UPDATE SET kind=excluded.kind, reason=excluded.reason, "
                "created=excluded.created",
                (norm, norm_kind, str(reason or "")[:300], now))
            self.conn.commit()
        return {"value": norm, "kind": norm_kind, "reason": str(reason or ""), "created": now}

    def remove_ioc_allowlist(self, value: str) -> bool:
        candidates = {str(value or "").strip(), str(value or "").strip().lower()}
        try:
            norm, _ = normalize_ioc(value)
            candidates.add(norm)
        except Exception:
            pass
        with self._lock:
            cur = self.conn.execute(
                f"DELETE FROM ioc_allowlist WHERE value IN ({','.join('?' for _ in candidates)})",
                tuple(candidates))
            self.conn.commit()
            return bool(cur.rowcount)

    def list_ioc_allowlist(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM ioc_allowlist ORDER BY created DESC").fetchall()
        return [dict(r) for r in rows]

    # -- feed registry ---------------------------------------------------
    def upsert_ti_feed(self, source: str, *, kind: str = "ioc_json", url: str = "",
                       enabled: bool = True, status: str = "", error: str = "",
                       count: int = 0, config: dict | None = None,
                       last_run: float | None = None) -> dict:
        now = time.time()
        with self._lock:
            existing = self.conn.execute(
                "SELECT * FROM ti_feeds WHERE source=?", (source,)).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT INTO ti_feeds(source, kind, url, enabled, last_run, status, error, "
                    "count, config_json, updated) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (str(source), kind, url, int(bool(enabled)),
                     float(last_run if last_run is not None else now), status,
                     str(error or "")[:500], int(count or 0),
                     json.dumps(config or {}, default=str), now))
            else:
                self.conn.execute(
                    "UPDATE ti_feeds SET kind=?, url=?, enabled=?, "
                    "last_run=CASE WHEN ? IS NOT NULL THEN ? ELSE last_run END, status=?, "
                    "error=?, count=?, config_json=?, updated=? WHERE source=?",
                    (kind, url or existing["url"], int(bool(enabled)),
                     last_run, float(last_run or 0), status, str(error or "")[:500],
                     int(count or 0),
                     json.dumps(config or {}, default=str) if config is not None
                     else existing["config_json"], now, str(source)))
            self.conn.commit()
        return self.get_ti_feed(source) or {}

    def get_ti_feed(self, source: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM ti_feeds WHERE source=?", (source,)).fetchone()
        if not r:
            return None
        d = dict(r)
        try:
            d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
        except Exception:
            d["config"] = {}
        d["enabled"] = bool(d.get("enabled"))
        return d

    def list_ti_feeds(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT source FROM ti_feeds ORDER BY updated DESC LIMIT ?", (int(limit),)).fetchall()
        return [f for f in (self.get_ti_feed(r["source"]) for r in rows) if f]
