"""Egress control + noise governor (no Docker, no root, no nftables required).

Two cooperating pieces:

* ``EgressGuard`` — a pure-function policy over the authorized ``Scope``:
  allowlist (the scope) + hard denylist (cloud metadata, link-local, multicast,
  unspecified) + optional DNS resolution with pinning so a hostname cannot
  rebind to a metadata/private address after the check.  Every denial is a
  first-class signal returned to callers and forwarded to ``audit()``.

* ``NoiseGovernor`` — per-host token bucket (O(1) memory/time per host, LRU
  bounded host table), per-host concurrency cap, optional jitter, exponential
  backoff after 429/503, and TTL dedupe of identical requests.

The module is async- and exploit-safe by construction: it never touches the
network unless ``resolve=True`` is requested, and rejects every non-http(s)
URL scheme.
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

# Hard-deny destinations regardless of scope entries (defense in depth).
_ALWAYS_DENY_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),   # link-local + cloud metadata 169.254.169.254
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),        # "this network"
    ipaddress.ip_network("::/128"),           # unspecified
    ipaddress.ip_network("ff00::/8"),         # multicast
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("255.255.255.255/32"),
]
_ALWAYS_DENY_HOSTS = {
    "metadata.google.internal", "metadata.goog", "metadata", "instance-data",
    "169.254.169.254", "fd00:ec2::254",
}
_ALLOWED_SCHEMES = {"http", "https"}


class EgressError(PermissionError):
    """Raised when a caller requires an egress check to pass (fail closed)."""


@dataclass
class EgressDecision:
    allowed: bool
    host: str = ""
    port: int = 0
    reason: str = ""
    ips: list[str] = field(default_factory=list)
    pinned_ip: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _always_denied_ip(ip: ipaddress._BaseAddress) -> bool:
    return any(ip in net for net in _ALWAYS_DENY_NETS)


def _clean_host(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


class EgressGuard:
    """Scope-derived egress allowlist with hard metadata/link-local blocks."""

    def __init__(self, scope_manager, *, on_denial=None, resolve_timeout: float = 3.0,
                 resolver=None, store=None):
        self.scope = scope_manager
        self.on_denial = on_denial
        self.resolve_timeout = float(resolve_timeout)
        self._resolver = resolver or socket.getaddrinfo
        self._pins: OrderedDict[str, list[str]] = OrderedDict()
        self._max_pins = 1024
        self.denials = 0
        # Defensive blocklist (blue-team response): host/ip -> {expires, reason}.
        # Extended at the existing allow/deny enforcement point; TTL-limited.
        self._defensive_denies: OrderedDict[str, dict] = OrderedDict()
        self._max_defensive = 4096
        self.store = store
        if store is not None:
            try:
                for row in store.list_defensive_denies():
                    self._defensive_denies[row["host"]] = {
                        "host": row["host"], "expires": float(row["expires"]),
                        "reason": row.get("reason") or "", "created": float(row.get("created") or 0)}
            except Exception:
                pass

    # -- defensive deny-rules (SAFE response action, TTL-limited) ----------
    def add_defensive_deny(self, host: str, *, ttl_s: float = 3600.0,
                           reason: str = "defensive block") -> dict:
        """Block a malicious IP/domain at the existing egress enforcement point."""
        h = _clean_host(host)
        if not h:
            raise ValueError("defensive deny requires a host/IP/domain")
        now = time.time()
        entry = {"host": h, "expires": now + max(0.05, float(ttl_s)), "reason": str(reason or ""),
                 "created": now}
        self._defensive_denies[h] = entry
        if len(self._defensive_denies) > self._max_defensive:
            self._defensive_denies.popitem(last=False)
        if self.store is not None:
            try:
                self.store.put_defensive_deny(h, entry["expires"], entry["reason"])
            except Exception:
                pass
        return dict(entry)

    def remove_defensive_deny(self, host: str) -> bool:
        h = _clean_host(host)
        removed = self._defensive_denies.pop(h, None) is not None
        if self.store is not None:
            try:
                removed = bool(self.store.delete_defensive_deny(h)) or removed
            except Exception:
                pass
        return removed

    def is_defensively_denied(self, host: str) -> dict | None:
        h = _clean_host(host)
        entry = self._defensive_denies.get(h)
        if not entry:
            return None
        if float(entry.get("expires") or 0) <= time.time():
            self._defensive_denies.pop(h, None)
            if self.store is not None:
                try:
                    self.store.delete_defensive_deny(h)
                except Exception:
                    pass
            return None
        return entry

    def list_defensive_denies(self) -> list[dict]:
        now = time.time()
        expired = [h for h, v in self._defensive_denies.items()
                   if float(v.get("expires") or 0) <= now]
        for h in expired:
            self._defensive_denies.pop(h, None)
            if self.store is not None:
                try:
                    self.store.delete_defensive_deny(h)
                except Exception:
                    pass
        return [dict(v) for v in self._defensive_denies.values()]

    # -- policy ------------------------------------------------------------
    def check_host(self, host: str, port: int = 0, *, resolve: bool = False,
                   _scope_override: tuple[bool, str] | None = None) -> EgressDecision:
        h = _clean_host(host)
        if not h or any(c in h for c in (" ", "\t", "\n", "\r", "/", "@", "\\")):
            return self._deny(h, port, "malformed host")
        blocked = self.is_defensively_denied(h)
        if blocked:
            return self._deny(h, port, f"defensive blocklist: {blocked.get('reason') or 'blocked'}")
        if h in _ALWAYS_DENY_HOSTS:
            # Cloud metadata names are never authorized, even if a scope lists them.
            return self._deny(h, port, "metadata/denied host")
        if _is_ip_literal(h):
            try:
                ip = ipaddress.ip_address(h)
            except ValueError:
                return self._deny(h, port, "invalid ip")
            if _always_denied_ip(ip):
                return self._deny(h, port, "link-local/metadata/multicast address denied")
            ok, why = _scope_override or self._scope_decision(h)
            if not ok:
                return self._deny(h, port, why)
            return EgressDecision(True, h, port, why, ips=[h], pinned_ip=h)
        # Allow domestic localhost only if the scope allows localhost.
        if h == "localhost":
            ok, why = _scope_override or self._scope_decision("localhost")
            if not ok:
                return self._deny(h, port, why)
            ips = ["127.0.0.1"]
            if resolve:
                ips = self._resolve(h)
                if not ips:
                    return self._deny(h, port, "dns resolution failed")
                try:
                    if any(_always_denied_ip(ipaddress.ip_address(x)) for x in ips):
                        return self._deny(h, port, "resolved to denied address")
                except ValueError:
                    return self._deny(h, port, "resolver returned invalid ip")
            return EgressDecision(True, h, port, why, ips=ips, pinned_ip=ips[0] if ips else "")
        ok, why = _scope_override or self._scope_decision(h)
        if not ok:
            return self._deny(h, port, why)
        if not resolve:
            return EgressDecision(True, h, port, why)
        ips = self._pins.get(h)
        if not ips:
            ips = self._resolve(h)
        if not ips:
            return self._deny(h, port, "dns resolution failed (fail closed)")
        for ip_s in ips:
            try:
                ip = ipaddress.ip_address(ip_s)
            except ValueError:
                return self._deny(h, port, "resolver returned invalid ip")
            if _always_denied_ip(ip):
                return self._deny(h, port, f"resolved to denied address {ip_s}")
        self._pins[h] = list(ips)
        if len(self._pins) > self._max_pins:
            self._pins.popitem(last=False)
        return EgressDecision(True, h, port, why, ips=ips, pinned_ip=ips[0])

    def check_url(self, url: str, *, resolve: bool = False) -> EgressDecision:
        try:
            p = urlparse((url or "").strip())
        except Exception:
            return self._deny("", 0, "unparseable url")
        if p.scheme.lower() not in _ALLOWED_SCHEMES:
            return self._deny("", 0, f"scheme not allowed: {p.scheme!r}")
        if p.username or p.password:
            return self._deny(p.hostname or "", p.port or 0, "userinfo in URL rejected")
        host = p.hostname or ""
        try:
            port = int(p.port or (443 if p.scheme == "https" else 80))
        except ValueError:
            return self._deny(host, 0, "invalid port")
        if not (1 <= port <= 65535):
            return self._deny(host, port, "invalid port")
        override = None
        if self.scope is not None:
            # URL-level scope check covers allowed_urls entries + exclusions.
            ok, why = self.scope.is_allowed(url)
            if not ok:
                return self._deny(host, port, why)
            override = (True, why)
        return self.check_host(host, port, resolve=resolve, _scope_override=override)

    def pinned_ip(self, host: str) -> str:
        h = _clean_host(host)
        ips = self._pins.get(h)
        return ips[0] if ips else ""

    def require_url(self, url: str, *, resolve: bool = False) -> EgressDecision:
        d = self.check_url(url, resolve=resolve)
        if not d.allowed:
            raise EgressError(f"egress denied for {url}: {d.reason}")
        return d

    def _scope_decision(self, target: str) -> tuple[bool, str]:
        if self.scope is None:
            return False, "no scope configured"
        return self.scope.is_allowed(target)

    def _resolve(self, host: str) -> list[str]:
        try:
            infos = self._resolver(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except Exception:
            return []
        out: list[str] = []
        for info in infos or []:
            try:
                ip = str(info[4][0])
            except Exception:
                continue
            if ip not in out:
                out.append(ip)
        return out

    def _deny(self, host: str, port: int, reason: str) -> EgressDecision:
        self.denials += 1
        try:
            if self.on_denial:
                self.on_denial(host, port, reason)
        except Exception:
            pass
        return EgressDecision(False, host, port, reason)

    def stats(self) -> dict:
        return {"denials": self.denials, "pins": len(self._pins)}


class _HostBucket:
    __slots__ = ("tokens", "updated", "next_allowed", "consecutive_err")

    def __init__(self, tokens: float):
        self.tokens = tokens
        self.updated = time.monotonic()
        self.next_allowed = 0.0
        self.consecutive_err = 0


class NoiseGovernor:
    """Per-host pacing: token bucket + concurrency cap + jitter + backoff + dedupe."""

    def __init__(self, *, rate_per_sec: float = 5.0, burst: float | None = None,
                 max_hosts: int = 2048, concurrency_per_host: int = 2,
                 jitter_s: float = 0.0, base_backoff_s: float = 0.5,
                 max_backoff_s: float = 30.0, dedupe_ttl_s: float = 120.0,
                 dedupe_max: int = 4096, clock=time.monotonic):
        self.rate = max(0.05, float(rate_per_sec or 5.0))
        self.burst = float(burst if burst is not None else max(1.0, min(8.0, self.rate)))
        self.max_hosts = max(16, int(max_hosts))
        self.concurrency = max(1, int(concurrency_per_host))
        self.jitter_s = max(0.0, float(jitter_s))
        self.base_backoff_s = max(0.01, float(base_backoff_s))
        self.max_backoff_s = max(self.base_backoff_s, float(max_backoff_s))
        self.dedupe_ttl_s = max(0.0, float(dedupe_ttl_s))
        self.dedupe_max = max(16, int(dedupe_max))
        self._clock = clock or time.monotonic
        self._hosts: OrderedDict[str, _HostBucket] = OrderedDict()
        self._sems: dict[tuple[int, str], asyncio.Semaphore] = {}
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.stats = {"waits": 0, "backoffs": 0, "deduped": 0, "requests": 0}

    def _bucket(self, host: str) -> _HostBucket:
        b = self._hosts.get(host)
        if b is not None:
            self._hosts.move_to_end(host)
            return b
        b = _HostBucket(self.burst)
        self._hosts[host] = b
        while len(self._hosts) > self.max_hosts:
            self._hosts.popitem(last=False)
        return b

    def _refill(self, b: _HostBucket, now: float) -> None:
        elapsed = max(0.0, now - b.updated)
        b.tokens = min(self.burst, b.tokens + elapsed * self.rate)
        b.updated = now

    async def wait_turn(self, host: str, tokens: float = 1.0) -> float:
        """Wait until a request to ``host`` may be sent. Returns waited seconds."""
        host = (host or "").lower()
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                b = self._bucket(host)
                self._refill(b, now)
                backoff_wait = max(0.0, b.next_allowed - now)
                if backoff_wait <= 0 and b.tokens >= tokens:
                    b.tokens -= tokens
                    self.stats["requests"] += 1
                    break
                token_wait = 0.0
                if b.tokens < tokens:
                    token_wait = (tokens - b.tokens) / self.rate
                wait = max(backoff_wait, token_wait)
                if wait > 0:
                    self.stats["waits"] += 1
            await asyncio.sleep(min(wait, 5.0) + (random.uniform(0, self.jitter_s) if self.jitter_s else 0.0))
            waited += wait
        if self.jitter_s:
            j = random.uniform(0, self.jitter_s)
            await asyncio.sleep(j)
            waited += j
        return round(waited, 4)

    @asynccontextmanager
    async def host_slot(self, host: str):
        """Bound simultaneous in-flight requests per host."""
        host = (host or "").lower()
        key = (id(asyncio.get_running_loop()), host)
        with self._lock:
            self._bucket(host)  # also refreshes LRU for the host table
            sem = self._sems.get(key)
            if sem is None:
                sem = asyncio.Semaphore(self.concurrency)
                self._sems[key] = sem
                if len(self._sems) > self.max_hosts * 2:
                    # Drop stale loops' semaphores opportunistically.
                    for k in list(self._sems):
                        if k[0] != key[0]:
                            self._sems.pop(k, None)
        async with sem:
            yield

    def on_response(self, host: str, status: int) -> None:
        host = (host or "").lower()
        with self._lock:
            b = self._bucket(host)
            now = self._clock()
            if status in (429, 503):
                b.consecutive_err += 1
                delay = min(self.max_backoff_s,
                            self.base_backoff_s * (2 ** min(b.consecutive_err - 1, 10)))
                b.next_allowed = max(b.next_allowed, now + delay)
                self.stats["backoffs"] += 1
            elif 200 <= int(status or 0) < 400:
                b.consecutive_err = 0

    def backoff_remaining(self, host: str) -> float:
        host = (host or "").lower()
        with self._lock:
            b = self._hosts.get(host)
            if b is None:
                return 0.0
            return max(0.0, b.next_allowed - self._clock())

    # -- identical-request dedupe -----------------------------------------
    def _prune_seen(self, now: float) -> None:
        cutoff = now - self.dedupe_ttl_s
        while self._seen:
            k, ts = next(iter(self._seen.items()))
            if ts < cutoff or len(self._seen) > self.dedupe_max:
                self._seen.popitem(last=False)
            else:
                break

    def seen_recently(self, key: str) -> bool:
        if self.dedupe_ttl_s <= 0:
            return False
        with self._lock:
            now = self._clock()
            self._prune_seen(now)
            ts = self._seen.get(key)
            if ts is not None and now - ts <= self.dedupe_ttl_s:
                self.stats["deduped"] += 1
                return True
            return False

    def remember(self, key: str) -> None:
        if self.dedupe_ttl_s <= 0:
            return
        with self._lock:
            now = self._clock()
            self._prune_seen(now)
            self._seen[key] = now
            self._seen.move_to_end(key)

    def snapshot(self) -> dict:
        with self._lock:
            return {"hosts": len(self._hosts), "seen": len(self._seen),
                    **dict(self.stats)}
