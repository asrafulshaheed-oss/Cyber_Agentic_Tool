"""Threat-intelligence lookup + enrichment engine (stdlib only, O(1) matching).

Fixes the broken IOC path in ``DetectionEngine._threat_intel_signals`` (a list
of tuples was iterated with ``.items()``) and turns it into a proper
subsystem:

* Indicators are normalized (IP / domain / URL / file hash), de-duplicated per
  ``(value, kind, source)`` and persisted in SQLite (see
  ``threat_intel_store.py``) with confidence, provenance, first/last seen,
  expiry, revocation, tags and ATT&CK techniques.
* Matching is dictionary-based (O(1) per candidate value) with bounded
  parent-domain suffix expansion for domain indicators.
* Trusted-infrastructure allowlist entries suppress matching (exact value and
  parent/child domain relationships).
* Feeds are ingested from IOC JSON or STIX 2.1 bundles; malformed entries are
  isolated and reported, never crash ingestion or detection.
* Enrichment failures are contained: ``enrich_event`` never raises, and the
  detection engine treats an enrichment error as "no IOC signals" so signature,
  behavioral and correlation detection continue uninterrupted.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from ..threat_intel_store import (DEFAULT_CONFIDENCE, KINDS, hash_algorithm,
                                  normalize_ioc, parse_feed)

__all__ = ["ThreatIntel", "DEFAULT_CONFIDENCE", "KINDS", "hash_algorithm",
           "normalize_ioc", "parse_feed"]


def _parent_domains(domain: str) -> list[str]:
    """Return ``domain`` plus each parent suffix (never a bare TLD unless input is one)."""
    d = str(domain or "").strip().lower().rstrip(".")
    if not d:
        return []
    labels = d.split(".")
    out = [d]
    if len(labels) > 1:
        for i in range(1, len(labels) - 1):
            out.append(".".join(labels[i:]))
    return out


class ThreatIntel:
    def __init__(self, store=None, *, static_iocs=None):
        self.store = store
        self._static = [str(x) for x in (static_iocs or []) if str(x).strip()]
        self._cache_key = None
        self._by_key: dict[tuple[str, str], list[dict]] = {}
        self._allow: dict[str, set[str]] = {k: set() for k in KINDS}
        self._loaded = False
        self.last_error = ""

    # ------------------------------------------------------------------
    # cache management
    # ------------------------------------------------------------------
    def _revision(self) -> tuple:
        rev = (0, 0.0, 0, 0.0)
        if self.store is not None and hasattr(self.store, "threat_intel_revision"):
            try:
                rev = tuple(self.store.threat_intel_revision())
            except Exception:
                rev = (0, 0.0, 0, 0.0)
        return rev + (len(self._static), hash(tuple(self._static)))

    def refresh(self, force: bool = False, now: float | None = None) -> None:
        key = self._revision()
        if not force and self._loaded and key == self._cache_key:
            return
        now = time.time() if now is None else float(now)
        by_key: dict[tuple[str, str], list[dict]] = {}
        allow: dict[str, set[str]] = {k: set() for k in KINDS}
        err = ""
        if self.store is not None and hasattr(self.store, "list_threat_indicators"):
            try:
                rows = self.store.list_threat_indicators(active_only=True, now=now, limit=50000)
            except Exception as exc:  # enrichment failure must not break detection
                rows = []
                err = f"{type(exc).__name__}: {exc}"
            for row in rows:
                value, kind = row.get("value"), row.get("kind")
                if not value or kind not in KINDS:
                    continue
                by_key.setdefault((kind, value), []).append({
                    "kind": kind, "value": value, "source": row.get("source") or "unknown",
                    "confidence": float(row.get("confidence") or 0.0),
                    "last_seen": float(row.get("last_seen") or 0.0),
                    "expires_at": float(row.get("expires_at") or 0.0),
                    "techniques": list(row.get("techniques") or []),
                    "tags": list(row.get("tags") or []),
                    "description": str(row.get("description") or ""),
                })
            try:
                for entry in self.store.list_ioc_allowlist():
                    kind = entry.get("kind")
                    if kind in allow and entry.get("value"):
                        allow[kind].add(str(entry["value"]))
            except Exception as exc:
                err = err or f"{type(exc).__name__}: {exc}"
        # Static/configured IOCs (e.g. data_dir/iocs.json) are in-memory only.
        for raw in self._static:
            try:
                value, kind = normalize_ioc(raw)
            except ValueError:
                continue
            by_key.setdefault((kind, value), []).append({
                "kind": kind, "value": value, "source": "iocs.json", "confidence": 0.8,
                "last_seen": 0.0, "expires_at": 0.0, "techniques": [], "tags": [],
                "description": "operator-configured static IOC",
            })
        self._by_key = by_key
        self._allow = allow
        self._cache_key = key
        self._loaded = True
        self.last_error = err

    # ------------------------------------------------------------------
    # candidate extraction
    # ------------------------------------------------------------------
    @staticmethod
    def _push(out: list[tuple[str, str]], seen: set, value, kind: str | None = None) -> None:
        if value is None:
            return
        s = str(value).strip()
        if not s:
            return
        try:
            norm, k = normalize_ioc(s, kind)
        except ValueError:
            return
        if (k, norm) not in seen:
            seen.add((k, norm))
            out.append((k, norm))

    def candidates_for_event(self, event: dict) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        ev = event or {}
        md = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        for field in ("src_ip", "dst_ip"):
            self._push(out, seen, ev.get(field), "ip")
        for field in ("host", "asset"):
            val = ev.get(field)
            if val:
                s = str(val).strip()
                if "://" in s:
                    try:
                        self._push(out, seen, urlsplit(s).hostname, "domain")
                        continue
                    except Exception:
                        pass
                self._push(out, seen, s)
        for field in ("process_hash",):
            self._push(out, seen, ev.get(field), "hash")
        for key in ("sha256", "sha1", "md5", "sha512", "hash", "file_hash", "process_hash"):
            self._push(out, seen, md.get(key), "hash")
        for key in ("query", "domain", "dst_domain", "qname", "dns_query", "hostname"):
            self._push(out, seen, md.get(key), "domain")
        url_val = md.get("url") or md.get("uri")
        if url_val:
            self._push(out, seen, url_val, "url")
            try:
                self._push(out, seen, urlsplit(str(url_val)).hostname, "domain")
            except Exception:
                pass
        return out

    def _is_allowlisted(self, kind: str, value: str) -> bool:
        if value in self._allow.get(kind, ()):
            return True
        if kind == "domain":
            for parent in _parent_domains(value)[1:]:
                if parent in self._allow["domain"]:
                    return True
        elif kind == "url":
            if value in self._allow["url"]:
                return True
            try:
                host = (urlsplit(value).hostname or "").lower()
            except Exception:
                host = ""
            if host and host in self._allow["ip"]:
                return True
            for parent in _parent_domains(host):
                if parent in self._allow["domain"]:
                    return True
        return False

    def _lookup(self, kind: str, value: str) -> list[dict]:
        if self._is_allowlisted(kind, value):
            return []
        found: list[dict] = []
        if kind == "domain":
            for key in _parent_domains(value):
                found.extend(self._by_key.get(("domain", key), []))
            return found
        if kind == "url":
            found.extend(self._by_key.get(("url", value), []))
            try:
                host = (urlsplit(value).hostname or "").lower()
            except Exception:
                host = ""
            if host:
                try:
                    ip = str(__import__("ipaddress").ip_address(host))
                    found.extend(self._by_key.get(("ip", ip), []))
                except ValueError:
                    for key in _parent_domains(host):
                        found.extend(self._by_key.get(("domain", key), []))
            return found
        return list(self._by_key.get((kind, value), []))

    @staticmethod
    def _group_hits(matches: list[tuple[str, str, dict]]) -> list[dict]:
        grouped: dict[tuple[str, str], list[dict]] = {}
        for kind, value, ind in matches:
            grouped.setdefault((kind, value), []).append(ind)
        hits: list[dict] = []
        for (kind, value), inds in sorted(grouped.items()):
            # De-duplicate per source keeping the highest confidence row.
            by_src: dict[str, dict] = {}
            for ind in inds:
                src = ind.get("source") or "unknown"
                cur = by_src.get(src)
                if cur is None or float(ind.get("confidence") or 0) > float(cur.get("confidence") or 0):
                    by_src[src] = ind
            provenance = [{
                "source": src, "confidence": float(ind.get("confidence") or 0.0),
                "last_seen": float(ind.get("last_seen") or 0.0),
                "expires_at": float(ind.get("expires_at") or 0.0),
            } for src, ind in sorted(by_src.items())]
            conf = max(p["confidence"] for p in provenance) if provenance else 0.0
            techniques = sorted({t for ind in inds for t in (ind.get("techniques") or [])})
            tags = sorted({t for ind in inds for t in (ind.get("tags") or [])})
            desc = next((str(ind.get("description")) for ind in inds
                         if ind.get("description")), "")
            hits.append({
                "kind": kind, "value": value, "match": f"{kind}:{value}",
                "confidence": conf, "sources": sorted(by_src),
                "provenance": provenance, "techniques": techniques, "tags": tags,
                "description": desc[:300],
            })
        return hits

    # ------------------------------------------------------------------
    # matching API
    # ------------------------------------------------------------------
    def match_event(self, event: dict, *, now: float | None = None) -> dict:
        self.refresh(now=now)
        cands = self.candidates_for_event(event)
        matches: list[tuple[str, str, dict]] = []
        suppressed = 0
        for kind, value in cands:
            if self._is_allowlisted(kind, value):
                suppressed += 1
                continue
            for ind in self._lookup(kind, value):
                matches.append((kind, value, ind))
        hits = self._group_hits(matches)
        return {"hits": hits, "suppressed_allowlisted": suppressed,
                "candidates": len(cands), "error": ""}

    def enrich_event(self, event: dict, *, now: float | None = None) -> dict:
        """Never-raise wrapper used by the detection engine."""
        try:
            res = self.match_event(event, now=now)
            res["max_confidence"] = max((h["confidence"] for h in res["hits"]), default=0.0)
            return res
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return {"hits": [], "suppressed_allowlisted": 0, "candidates": 0,
                    "max_confidence": 0.0, "error": f"{type(exc).__name__}: {exc}"}

    def match_value(self, value, kind: str | None = None, *, now: float | None = None) -> list[dict]:
        try:
            norm, k = normalize_ioc(value, kind)
        except ValueError:
            return []
        self.refresh(now=now)
        if self._is_allowlisted(k, norm):
            return []
        return self._group_hits([(k, norm, ind) for ind in self._lookup(k, norm)])

    # ------------------------------------------------------------------
    # ingestion + lifecycle
    # ------------------------------------------------------------------
    def ingest(self, data, source: str = "feed", *, fmt: str = "auto",
               default_confidence: float = DEFAULT_CONFIDENCE,
               now: float | None = None, url: str = "", enabled: bool = True) -> dict:
        ts_now = time.time() if now is None else float(now)
        report = {"source": source, "format": fmt, "parsed": 0, "added": 0, "updated": 0,
                  "unchanged": 0, "revoked": 0, "skipped": 0, "malformed": 0,
                  "errors": [], "error_count": 0}
        payload = data
        try:
            if isinstance(data, (str, bytes, os.PathLike)):
                text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else str(data)
                p = Path(text) if len(text) < 4096 and "\n" not in text else None
                if isinstance(data, os.PathLike) or (p is not None and p.exists()):
                    payload = json.loads(Path(p if p is not None else text).read_text(encoding="utf-8"))
                else:
                    payload = json.loads(text)
        except Exception as exc:
            report["errors"] = [f"payload parse error: {type(exc).__name__}: {exc}"]
            report["error_count"] = 1
            self._finish_ingest(source, fmt, url, enabled, "error",
                                report["errors"][0], 0, ts_now, report)
            return report
        items, errors, used_fmt = parse_feed(payload, fmt,
                                             default_confidence=default_confidence)
        report["format"] = used_fmt
        report["parsed"] = len(items)
        report["malformed"] = len(errors)
        for item in items:
            try:
                status = self.store.upsert_threat_indicator(
                    item["value"], item["kind"], source,
                    confidence=item.get("confidence", default_confidence),
                    first_seen=item.get("first_seen", 0.0),
                    last_seen=item.get("last_seen", 0.0) or ts_now,
                    expires_at=item.get("expires_at", 0.0),
                    revoked=bool(item.get("revoked")),
                    tags=item.get("tags"), techniques=item.get("techniques"),
                    description=item.get("description", ""))
                key = {"added": "added", "updated": "updated", "revoked": "revoked",
                       "unchanged": "unchanged"}.get(status, "unchanged")
                report[key] += 1
            except Exception as exc:
                report["malformed"] += 1
                errors.append(f"upsert {item.get('kind')}:{item.get('value')}: {exc}")
        report["errors"] = errors[:25]
        report["error_count"] = len(errors)
        status = "ok" if not errors else ("partial" if items else "error")
        self._finish_ingest(source, used_fmt, url, enabled, status,
                            errors[0] if errors else "", len(items), ts_now, report)
        return report

    def _finish_ingest(self, source: str, fmt: str, url: str, enabled: bool, status: str,
                       error: str, count: int, ts_now: float, report: dict) -> None:
        if self.store is not None and hasattr(self.store, "upsert_ti_feed"):
            try:
                self.store.upsert_ti_feed(source, kind=fmt, url=url, enabled=enabled,
                                          status=status, error=error, count=count,
                                          last_run=ts_now)
            except Exception:
                pass
        if self.store is not None and hasattr(self.store, "append_audit"):
            try:
                self.store.append_audit(
                    "threat_intel", "ti_ingest", source,
                    f"status={status} added={report['added']} updated={report['updated']} "
                    f"malformed={report['malformed']}",
                    detail={k: v for k, v in report.items() if k != "errors"})
            except Exception:
                pass
        self.refresh(force=True, now=ts_now)

    def ingest_file(self, path: str | os.PathLike, source: str | None = None, *,
                    fmt: str = "auto", **kw) -> dict:
        p = Path(path)
        return self.ingest(p, source=source or p.name, fmt=fmt, **kw)

    def purge_expired(self, now: float | None = None) -> int:
        if self.store is None:
            return 0
        ts_now = time.time() if now is None else float(now)
        try:
            with self.store._lock:
                cur = self.store.conn.execute(
                    "DELETE FROM threat_indicators WHERE revoked=1 OR "
                    "(expires_at>0 AND expires_at<=?)", (ts_now,))
                self.store.conn.commit()
                removed = int(cur.rowcount or 0)
        except Exception:
            removed = 0
        if removed:
            self.refresh(force=True, now=ts_now)
        return removed

    # allowlist convenience wrappers
    def allow(self, value, kind: str = "", reason: str = "") -> dict:
        out = self.store.add_ioc_allowlist(value, kind, reason)
        self.refresh(force=True)
        return out

    def unallow(self, value) -> bool:
        out = self.store.remove_ioc_allowlist(value)
        self.refresh(force=True)
        return out

    def allowlist(self) -> list[dict]:
        if self.store is None or not hasattr(self.store, "list_ioc_allowlist"):
            return []
        return self.store.list_ioc_allowlist()

    def stats(self, now: float | None = None) -> dict:
        ts_now = time.time() if now is None else float(now)
        out = {"total": 0, "active": 0, "expired": 0, "revoked": 0,
               "allowlist": 0, "sources": {}, "by_kind": {}}
        if self.store is None or not hasattr(self.store, "list_threat_indicators"):
            return out
        for row in self.store.list_threat_indicators(active_only=False, limit=100000):
            out["total"] += 1
            kind = row.get("kind") or "?"
            src = row.get("source") or "?"
            out["by_kind"][kind] = out["by_kind"].get(kind, 0) + 1
            out["sources"][src] = out["sources"].get(src, 0) + 1
            if row.get("revoked"):
                out["revoked"] += 1
            elif row.get("expires_at") and float(row["expires_at"]) <= ts_now:
                out["expired"] += 1
            else:
                out["active"] += 1
        out["allowlist"] = len(self.allowlist())
        return out
