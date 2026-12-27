"""Canonical security-event model (OCSF-style field naming, stdlib only).

Every connector normalizes its source-specific record into this common schema
so events from auth.log, auditd, journald, osquery, Suricata EVE, Zeek, CEF,
LEEF, webhooks, Wazuh/Elastic and Cyber's own traffic capture can be
correlated and searched together.

Fields (OCSF-inspired names)
---------------------------
ts, source_id, category, action, outcome, severity, host, asset, user,
process, process_hash, src_ip, dst_ip, src_port, dst_port, protocol,
technique (MITRE ATT&CK ID), confidence, raw_ref, raw_preview, provenance,
tenant, in_scope, message, metadata.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import re

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_ALIASES = {
    "informational": "info", "information": "info", "debug": "info", "notice": "info",
    "warn": "medium", "warning": "medium", "moderate": "medium", "error": "high",
    "err": "high", "alert": "high", "emergency": "critical", "fatal": "critical",
    "crit": "critical", "severe": "high", "auth": "medium",
}
_SEV_NUMERIC = {0: "info", 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

CATEGORIES = (
    "authentication", "process", "network", "dns", "web", "file", "ids_alert",
    "syslog", "audit", "cloud", "identity", "malware", "generic",
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")


def severity_rank(sev: str) -> int:
    return _SEV_RANK.get(normalize_severity(sev), 0)


def normalize_severity(value) -> str:
    """Map numeric / vendor / text severity to the canonical five levels."""
    if value is None or value == "":
        return "info"
    if isinstance(value, (int, float)):
        n = int(value)
        if n in _SEV_NUMERIC:
            return _SEV_NUMERIC[n]
        if 1 <= n <= 10:  # CEF 0-10 scale
            if n >= 9:
                return "critical"
            if n >= 7:
                return "high"
            if n >= 4:
                return "medium"
            return "low"
        if n in (12, 14):  # Suricata EVE severity 1/2/3 handled below by caller
            return "high"
        return "info"
    s = str(value).strip().lower()
    if s in SEVERITIES:
        return s
    if s in _SEV_ALIASES:
        return _SEV_ALIASES[s]
    if s.isdigit():
        return normalize_severity(int(s))
    return "info"


def parse_timestamp(value, *, default: float | None = None) -> float:
    """Parse epoch seconds/millis/micros, ISO-8601, or syslog timestamps."""
    import time as _time
    now = _time.time() if default is None else float(default)
    if value is None or value == "":
        return now
    if isinstance(value, (int, float)):
        v = float(value)
        # Heuristics for ms / us / ns epochs.
        if v > 1e17:
            return v / 1e9
        if v > 1e14:
            return v / 1e6
        if v > 1e11:
            return v / 1e3
        return v
    s = str(value).strip()
    if not s:
        return now
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        return parse_timestamp(float(s), default=now)
    iso = s.replace("Z", "+00:00")
    try:
        d = _dt.datetime.fromisoformat(iso)
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        return d.timestamp()
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            d = _dt.datetime.strptime(s, fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
            return d.timestamp()
        except Exception:
            continue
    # syslog "Mon DD HH:MM:SS" (no year): assume the current year explicitly
    # to avoid ambiguous-year parsing warnings.
    if re.fullmatch(r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}", s):
        try:
            norm = re.sub(r"\s+", " ", s)
            s2 = f"{_dt.datetime.now().year} {norm}"
            d = _dt.datetime.strptime(s2, "%Y %b %d %H:%M:%S")
            return d.replace(tzinfo=_dt.timezone.utc).timestamp()
        except Exception:
            pass
    return now


def valid_ip(value: str) -> str:
    """Return the IP string if it is a real IP literal, else empty."""
    s = str(value or "").strip().strip("[]")
    if not s:
        return ""
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return ""


def extract_ip(text: str) -> str:
    m = _IPV4_RE.search(str(text or ""))
    if m:
        return valid_ip(m.group(0))
    m = _IPV6_RE.search(str(text or ""))
    return valid_ip(m.group(0)) if m else ""


def normalize_asset(value: str) -> str:
    """Normalize a host/URL/IP/asset string for scope + graph lookups."""
    s = str(value or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://")):
        from urllib.parse import urlsplit
        try:
            p = urlsplit(s)
            return p.hostname or s
        except Exception:
            return s
    if "/" in s and not s.startswith("/"):
        s = s.split("/", 1)[0]
    if ":" in s and s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.lower()


def canonical_event(**kw) -> dict:
    """Build a normalized event dict with every canonical field present."""
    ts = parse_timestamp(kw.get("ts") or kw.get("timestamp") or kw.get("time"))
    src_ip = valid_ip(kw.get("src_ip") or "") or ""
    dst_ip = valid_ip(kw.get("dst_ip") or "") or ""
    host = str(kw.get("host") or kw.get("hostname") or "").strip()
    asset = str(kw.get("asset") or "").strip() or host or dst_ip or src_ip
    severity = normalize_severity(kw.get("severity") if kw.get("severity") is not None else kw.get("level"))
    ev = {
        "ts": ts,
        "source_id": str(kw.get("source_id") or ""),
        "source_kind": str(kw.get("source_kind") or ""),
        "category": str(kw.get("category") or "generic").strip().lower(),
        "action": str(kw.get("action") or "").strip().lower(),
        "outcome": str(kw.get("outcome") or "").strip().lower(),
        "severity": severity,
        "host": host,
        "asset": asset,
        "user": str(kw.get("user") or kw.get("user_name") or "").strip(),
        "process": str(kw.get("process") or kw.get("comm") or "").strip(),
        "process_hash": str(kw.get("process_hash") or "").strip(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": _to_int(kw.get("src_port")),
        "dst_port": _to_int(kw.get("dst_port")),
        "protocol": str(kw.get("protocol") or "").strip().lower(),
        "technique": str(kw.get("technique") or "").strip().upper(),
        "confidence": float(kw.get("confidence", 0.5) or 0.0),
        "raw_ref": str(kw.get("raw_ref") or ""),
        "raw_preview": str(kw.get("raw_preview") or kw.get("message") or "")[:2000],
        "provenance": str(kw.get("provenance") or ""),
        "tenant": str(kw.get("tenant") or ""),
        "in_scope": bool(kw.get("in_scope", True)),
        "message": str(kw.get("message") or kw.get("raw_preview") or "")[:4000],
        "metadata": dict(kw.get("metadata") or {}),
    }
    # Preserve extra structured fields inside metadata for Sigma rules.
    for k, v in kw.items():
        if k not in ev and k not in ("ts", "timestamp", "time", "level", "hostname", "user_name",
                                     "comm", "message", "raw_preview", "raw_ref", "severity",
                                     "source_kind", "process_hash"):
            ev["metadata"].setdefault(k, v)
    return ev


def _to_int(v) -> int:
    try:
        return int(float(v))
    except Exception:
        return 0


def event_dedupe_id(source_id: str, ts: float, raw: str, host: str = "", user: str = "",
                    action: str = "") -> str:
    """Deterministic event id so re-ingesting the same log line is idempotent."""
    material = f"{source_id}|{int(float(ts or 0))}|{host}|{user}|{action}|{raw}"
    return "E-" + hashlib.sha1(material.encode("utf-8", errors="replace")).hexdigest()[:14]


def infer_category(text: str) -> str:
    low = (text or "").lower()
    if any(k in low for k in ("sshd", "sudo", "pam_unix", "authentication", "login", "failed password")):
        return "authentication"
    if any(k in low for k in ("dns", "query", "qtype")):
        return "dns"
    if any(k in low for k in ("http", "url", "request", "web")):
        return "web"
    if any(k in low for k in ("execve", "command", "process", "syscall")):
        return "process"
    if any(k in low for k in ("file", "write", "chmod")):
        return "file"
    if any(k in low for k in ("alert", "signature", "ids")):
        return "ids_alert"
    return "generic"


def redact_preview(text: str) -> str:
    try:
        from ..security import redact
        return redact(text or "")[:2000]
    except Exception:
        return (text or "")[:2000]
