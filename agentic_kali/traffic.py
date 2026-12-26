"""Traffic capture, content-addressed blobs, evidence binding, replay & retest.

Three layers:

* ``BlobStore`` — SHA-256 addressed raw bytes on disk (mode 0600, atomic
  writes, dedupe).  Used for traffic bodies and evidence blobs.
* ``TrafficStore`` — records every HTTP exchange (request + response, secrets
  masked at write time, bodies capped) into SQLite + BlobStore, creates
  replayable evidence rows and binds them to findings, replays recorded
  requests and retests findings through the standard ScopeManager/EgressGuard.
* ``RecordingProxy`` — stdlib asyncio HTTP proxy: deny-by-default allowlist via
  EgressGuard, per-host NoiseGovernor pacing, records every exchange.  With
  ``mitm=True`` and the ``openssl`` CLI available it generates a local CA and
  intercepts HTTPS CONNECT sessions with per-host leaf certificates so
  authenticated browser/tool HTTPS traffic is recorded too; without the CA it
  falls back to allowlist-checked tunnel logging (never silently open).

No third-party dependencies, no root, no Docker.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit

from .egress_guard import NoiseGovernor
from .security import redact, wrap_untrusted

_SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
    "x-auth-token", "api-key", "x-csrf-token", "x-xsrf-token",
}
_HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
                "te", "trailers", "transfer-encoding", "upgrade"}
_TEXTUAL_CT = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "html", "graphql")


def _to_bytes(v) -> bytes:
    if v is None:
        return b""
    if isinstance(v, bytes):
        return v
    if isinstance(v, bytearray):
        return bytes(v)
    return str(v).encode("utf-8", errors="replace")


def mask_headers(headers: dict | None) -> dict:
    out: dict = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in _SENSITIVE_HEADERS or any(w in lk for w in ("token", "secret", "api-key", "apikey")):
            out[str(k)] = "[REDACTED]"
        else:
            out[str(k)] = redact(str(v))
    return out


def _looks_textual(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return any(t in ct for t in _TEXTUAL_CT)


def mask_body(data: bytes, content_type: str = "") -> bytes:
    """Mask obvious secrets in textual bodies; never alter binary payloads."""
    if not data:
        return b""
    if _looks_textual(content_type):
        try:
            return redact(data.decode("utf-8", errors="replace")).encode("utf-8", errors="replace")
        except Exception:
            return data
    # Heuristic: valid UTF-8 without NUL bytes is treated as text.
    if b"\x00" not in data[:2048]:
        try:
            txt = data.decode("utf-8")
            if sum(ch.isprintable() or ch in "\r\n\t" for ch in txt[:1024]) >= 0.9 * min(len(txt), 1024):
                return redact(txt).encode("utf-8", errors="replace")
        except UnicodeDecodeError:
            pass
    return data


class BlobStore:
    """Content-addressed blob store: path = root/sha[:2]/sha, chmod 0600."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def path_for(self, sha: str) -> Path:
        return self.root / sha[:2] / sha

    def put(self, data: bytes, content_type: str = "") -> tuple[str, str]:
        data = _to_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        path = self.path_for(sha)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{sha}.{uuid.uuid4().hex[:8]}.tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, path)
            finally:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
        return sha, str(path)

    def get(self, sha_or_path: str) -> bytes | None:
        if not sha_or_path:
            return None
        p = Path(sha_or_path)
        if not p.is_absolute():
            # Accept both sha256 digests and relative/absolute stored paths.
            if "/" not in sha_or_path and len(sha_or_path) == 64:
                p = self.path_for(sha_or_path)
            else:
                p = Path(sha_or_path)
                if not p.is_absolute():
                    p = self.root / p
        try:
            return p.read_bytes()
        except OSError:
            return None

    def verify(self, sha: str) -> bool:
        p = self.path_for(sha)
        if not p.is_file():
            return False
        h = hashlib.sha256()
        try:
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return False
        return h.hexdigest() == sha


# ---------------------------------------------------------------------------
# TrafficStore
# ---------------------------------------------------------------------------
class TrafficStore:
    def __init__(self, store, blobs_dir: str | Path, *, max_body: int = 2_000_000):
        self.store = store
        self.blobs = BlobStore(blobs_dir)
        self.max_body = max(1024, int(max_body))

    def _put_body(self, data: bytes, content_type: str) -> tuple[str, str]:
        masked = mask_body(data[: self.max_body + 1], content_type)[: self.max_body]
        sha, path = self.blobs.put(masked, content_type)
        self.store.register_blob(sha, path, len(masked), content_type)
        return sha, path

    def record(self, *, assessment_id: str = "", task_id: str = "", method: str = "GET",
               url: str, req_headers: dict | None = None, req_body: bytes | str | None = None,
               status: int = 0, resp_headers: dict | None = None,
               resp_body: bytes | str | None = None, duration_ms: float = 0.0,
               error: str = "", source: str = "http", kind: str = "http",
               trace_id: str = "", worker: str = "http", preview_extra: str = "") -> str:
        """Persist one exchange + trace row. Returns exchange id."""
        req_b = _to_bytes(req_body)
        resp_b = _to_bytes(resp_body)
        req_ct = str((req_headers or {}).get("content-type") or
                     (req_headers or {}).get("Content-Type") or "")
        resp_ct = str((resp_headers or {}).get("content-type") or
                      (resp_headers or {}).get("Content-Type") or "")
        req_sha, req_path = self._put_body(req_b, req_ct)
        resp_sha, resp_path = self._put_body(resp_b, resp_ct)
        host = (urlparse(url).hostname or "") if url else ""
        tid = trace_id or ("T-" + uuid.uuid4().hex[:16])
        if not trace_id:
            self.store.add_trace(
                assessment_id, task_id=task_id, worker=worker, kind=kind, tool=method,
                argv=[method, url], target=url, status=("error" if error else "ok"),
                exit_code=(0 if not error else -1), start_ts=time.time() - max(0.0, duration_ms) / 1000.0,
                end_ts=time.time(), stdout_ref=resp_path, stdout_sha=resp_sha,
                preview=(f"{method} {url} -> {status} {error}".strip() + (" " + preview_extra if preview_extra else ""))[:4000],
                meta={"exchange_id": "", "source": source, "kind": kind}, trace_id=tid)
        eid = "X-" + uuid.uuid4().hex[:12]
        self.store.add_exchange({
            "id": eid, "assessment_id": assessment_id, "task_id": task_id, "trace_id": tid,
            "kind": kind, "method": method, "url": url, "host": host, "status": int(status or 0),
            "req_headers": mask_headers(req_headers), "req_body_ref": req_path, "req_sha": req_sha,
            "resp_headers": mask_headers(resp_headers), "resp_body_ref": resp_path,
            "resp_sha": resp_sha, "duration_ms": float(duration_ms or 0), "error": error or "",
            "source": source,
        })
        if not trace_id:
            tr = self.store.get_trace(tid)
            if tr:
                self.store.conn.execute("UPDATE traces SET meta_json=? WHERE id=?",
                                        (json.dumps({"exchange_id": eid, "source": source, "kind": kind},
                                                    default=str), tid))
                self.store.conn.commit()
        return eid

    def exchange_full(self, exchange_id: str) -> dict:
        ex = self.store.get_exchange(exchange_id)
        if not ex:
            raise KeyError(f"exchange not found: {exchange_id}")
        out = dict(ex)
        req_b = self.blobs.get(ex.get("req_sha") or "") or b""
        resp_b = self.blobs.get(ex.get("resp_sha") or "") or b""
        out["req_body"] = req_b.decode("utf-8", errors="replace")
        out["resp_body"] = resp_b.decode("utf-8", errors="replace")
        out["req_size"] = len(req_b)
        out["resp_size"] = len(resp_b)
        return out

    def raw_request(self, exchange_id: str) -> tuple[dict, dict, bytes]:
        ex = self.store.get_exchange(exchange_id)
        if not ex:
            raise KeyError(f"exchange not found: {exchange_id}")
        headers = dict(ex.get("req_headers") or {})
        body = self.blobs.get(ex.get("req_sha") or "") or b""
        return ex, headers, body

    def evidence_from_exchange(self, exchange_id: str, *, finding_id: str = "",
                               kind: str = "http_exchange") -> str:
        ex = self.store.get_exchange(exchange_id)
        if not ex:
            raise KeyError(f"exchange not found: {exchange_id}")
        req_b = self.blobs.get(ex.get("req_sha") or "") or b""
        resp_b = self.blobs.get(ex.get("resp_sha") or "") or b""
        req_h = json.dumps(ex.get("req_headers") or {}, indent=2, default=str)
        resp_h = json.dumps(ex.get("resp_headers") or {}, indent=2, default=str)
        preview = (
            f">>> {ex['method']} {ex['url']}\n{req_h}\n\n{req_b.decode('utf-8', errors='replace')[:2000]}\n\n"
            f"<<< HTTP {ex['status']}\n{resp_h}\n\n{resp_b.decode('utf-8', errors='replace')[:6000]}"
        )
        sha = ex.get("resp_sha") or ex.get("req_sha") or ""
        path = ex.get("resp_body_ref") or ex.get("req_body_ref") or ""
        ev = self.store.add_evidence_record(
            ex.get("assessment_id", ""), kind, ex.get("url", "")[:300],
            sha256=sha, path=path, preview=wrap_untrusted("http", preview, 12000),
            trace_id=ex.get("trace_id", ""), finding_id=finding_id)
        return ev

    def best_exchange_for_finding(self, assessment_id: str, url_hint: str = "",
                                  text_hint: str = "", limit: int = 3) -> str:
        """Pick the captured exchange that best matches a finding (O(recent exchanges))."""
        if not assessment_id:
            return ""
        rows = self.store.conn.execute(
            "SELECT id, url, method, status, created FROM exchanges WHERE assessment_id=? "
            "ORDER BY created DESC LIMIT 4000", (assessment_id,)).fetchall()
        if not rows:
            return ""
        hint = (url_hint or "").strip()
        hp = urlparse(hint) if hint.startswith(("http://", "https://")) else None
        h_base = ""
        h_host = ""
        h_path = ""
        if hp is not None:
            h_host = (hp.hostname or "").lower()
            h_path = hp.path or "/"
            h_base = f"{hp.scheme}://{hp.netloc}{'' if h_path == '/' else h_path}"
        elif hint:
            h_host = hint.lower().split("/")[0]
        txt = text_hint or ""
        best: tuple[int, float, str] | None = None
        for r in rows:
            u = r["url"] or ""
            up = urlparse(u) if u.startswith(("http://", "https://")) else None
            u_host = (up.hostname or "").lower() if up else ""
            u_path = (up.path or "/") if up else ""
            u_base = (f"{up.scheme}://{up.netloc}{'' if u_path == '/' else u_path}") if up else ""
            score = 0
            if hint and u == hint:
                score += 120
            if h_base and u_base == h_base:
                score += 90
            if h_path and h_path != "/" and u_path.startswith(h_path):
                score += 55
            if h_host and u_host == h_host:
                score += 35
            if txt:
                if u and u in txt:
                    score += 80
                elif u_path and u_path != "/" and u_path in txt:
                    score += 25
                elif u_host and u_host in txt:
                    score += 15
            if score > 0:
                # Prefer successful responses with bodies over errors.
                if r["status"] and r["status"] < 500:
                    score += 4
                cand = (score, float(r["created"] or 0), r["id"])
                if best is None or cand > best:
                    best = cand
        return best[2] if best else ""


    def verify_evidence(self, assessment_id: str | None = None) -> dict:
        """Re-hash every evidence blob that references raw bytes."""
        evs = self.store.list_evidence(assessment_id, limit=100000) if assessment_id else [
            dict(r) for r in self.store.conn.execute("SELECT * FROM evidence").fetchall()]
        checked, ok, bad = 0, 0, []
        for ev in evs:
            sha = ev.get("sha256") or ""
            # Only rows that point at raw bytes on disk are blob-verifiable;
            # free-text evidence rows hash their body text in the DB only.
            if not sha or not (ev.get("path") or ""):
                continue
            checked += 1
            if self.blobs.verify(sha):
                ok += 1
            else:
                bad.append({"evidence_id": ev["id"], "sha256": sha, "kind": ev.get("kind", "")})
        return {"checked": checked, "ok": ok, "bad": bad, "failed": len(bad)}


# ---------------------------------------------------------------------------
# Replay + retest
# ---------------------------------------------------------------------------
async def replay_exchange(traffic: TrafficStore, ctx, exchange_id: str, *,
                          overrides: dict | None = None, assessment_id: str | None = None,
                          timeout: float = 20.0) -> dict:
    """Re-issue a recorded request through the normal scope/egress-controlled client."""
    from .websec_http import HttpSession
    ex, headers, body = traffic.raw_request(exchange_id)
    ov = overrides or {}
    method = str(ov.get("method") or ex.get("method") or "GET").upper()
    url = str(ov.get("url") or ex.get("url") or "")
    if not url:
        raise ValueError("exchange has no URL to replay")
    req_headers = {k: v for k, v in headers.items() if str(v) != "[REDACTED]"}
    # Re-inject authenticated-session headers (masked at record time) when a
    # stored session matches the replayed host.
    try:
        from .auth_sessions import auth_headers_for
        for k, v in auth_headers_for(getattr(ctx, "store", None), url).items():
            req_headers.setdefault(str(k), str(v))
    except Exception:
        pass
    for k, v in (ov.get("headers") or {}).items():
        req_headers[str(k)] = str(v)
    data: bytes | str | None = body if body else None
    if "body" in ov:
        data = ov.get("body")
    # Enforce scope before any packet (fail closed).
    d = ctx.egress.check_url(url, resolve=True) if getattr(ctx, "egress", None) else None
    if d is not None and not d.allowed:
        raise PermissionError(f"egress denied on replay: {d.reason}")
    ctx.policy.check_target(url)
    sess = HttpSession(ctx.scope_manager, url, timeout=min(float(timeout), 20.0),
                       rate=float(getattr(ctx.settings, "scan_rate", 8.0) or 8.0),
                       capture=getattr(ctx, "http_capture", None),
                       egress=getattr(ctx, "egress", None),
                       governor=getattr(ctx, "governor", None))
    r = await sess.request(url, method=method, data=data, headers=req_headers, follow=False,
                           timeout=min(float(timeout), 20.0))
    aid = assessment_id if assessment_id is not None else ex.get("assessment_id", "")
    new_eid = traffic.record(
        assessment_id=aid, task_id=ex.get("task_id", ""), method=method, url=url,
        req_headers=req_headers, req_body=_to_bytes(data), status=r.status,
        resp_headers=r.headers, resp_body=r.body, duration_ms=r.elapsed_ms,
        error=r.error, source="replay", kind="http")
    before_bytes = traffic.blobs.get(ex.get("resp_sha") or "") or b""
    after_bytes = _to_bytes(r.body)
    return {
        "original_exchange": exchange_id, "exchange_id": new_eid, "url": url, "method": method,
        "request_body": (data.decode("utf-8", errors="replace") if isinstance(data, bytes)
                         else (data or ""))[:2000],
        "status_before": ex.get("status"), "status_after": r.status,
        "same_status": int(ex.get("status") or 0) == int(r.status or 0),
        "same_body": (ex.get("resp_sha") or "") == hashlib.sha256(
            mask_body(after_bytes[: traffic.max_body + 1],
                      str(r.headers.get("content-type") or ""))[: traffic.max_body]).hexdigest(),
        "body_before_sha": ex.get("resp_sha", ""), "body_before_len": len(before_bytes),
        "body_after_len": len(after_bytes), "error": r.error,
    }


def _lifecycle_path(cur: str, target: str) -> list[str] | None:
    """Shortest valid transition path (BFS over the tiny lifecycle graph)."""
    from .store import _LIFECYCLE_TRANSITIONS
    if cur == target:
        return []
    q = deque([(cur, [])])
    seen = {cur}
    while q:
        node, path = q.popleft()
        for nxt in _LIFECYCLE_TRANSITIONS.get(node, set()):
            if nxt in seen:
                continue
            np = path + [nxt]
            if nxt == target:
                return np
            seen.add(nxt)
            q.append((nxt, np))
    return None


def advance_finding(store, finding_id: str, target: str, evidence_id: str,
                    note: str = "") -> dict:
    """Move a finding to ``target`` through valid transitions using one evidence row."""
    f = store.get_finding(finding_id)
    if not f:
        raise KeyError(f"finding not found: {finding_id}")
    cur = f.get("status") or "suspected"
    path = _lifecycle_path(cur, target)
    if path is None:
        raise ValueError(f"no valid lifecycle path {cur} -> {target}")
    for step in path:
        store.transition_finding(finding_id, step, evidence_id=evidence_id, note=note)
    return store.get_finding(finding_id) or {}


async def retest_finding(traffic: TrafficStore, ctx, finding_id: str) -> dict:
    """Replay the evidence bound to a finding and update its lifecycle/retest state."""
    f = store_get_finding(traffic, finding_id)
    evs = traffic.store.finding_evidence(finding_id)
    exchanges: list[str] = []
    for ev in evs:
        tid = ev.get("trace_id") or ""
        if tid:
            for ex in traffic.store.exchanges_for_trace(tid):
                if ex["id"] not in exchanges:
                    exchanges.append(ex["id"])
    if not exchanges:
        raise PermissionError("finding has no replayable traffic evidence bound")
    replays = []
    for eid in exchanges[:5]:
        try:
            replays.append(await replay_exchange(traffic, ctx, eid))
        except Exception as e:
            replays.append({"original_exchange": eid, "error": f"{type(e).__name__}: {e}",
                            "same_status": False, "same_body": False})
    # Signature markers from the finding (payload/param) strengthen dynamic-page matching.
    detail = f.get("detail") or {}
    markers = [str(x) for x in (detail.get("payload"), detail.get("param")) if x and len(str(x)) >= 3]
    reproduced = False
    for rp in replays:
        if rp.get("same_status") and rp.get("same_body"):
            reproduced = True
            break
        if rp.get("same_status") and markers:
            try:
                full = traffic.exchange_full(rp["exchange_id"])
                if any(m in full.get("resp_body", "") for m in markers):
                    reproduced = True
                    break
            except Exception:
                pass
    new_ev_ids = []
    for rp in replays:
        if rp.get("exchange_id"):
            new_ev_ids.append(traffic.evidence_from_exchange(rp["exchange_id"], finding_id=finding_id))
    ev_id = new_ev_ids[0] if new_ev_ids else (evs[0]["id"] if evs else "")
    cur = f.get("status") or "suspected"
    if reproduced:
        target = "regressed" if cur == "fixed" else "still_present"
        note = "retest reproduced the finding"
    else:
        target = "fixed"
        note = "retest could not reproduce the finding"
    final = advance_finding(traffic.store, finding_id, target, ev_id, note=note)
    return {
        "finding_id": finding_id, "reproduced": reproduced, "status": final.get("status"),
        "retest_state": final.get("retest_state"), "replays": replays,
        "evidence_ids": new_ev_ids, "note": note,
    }


def store_get_finding(traffic: TrafficStore, finding_id: str) -> dict:
    f = traffic.store.get_finding(finding_id)
    if not f:
        raise KeyError(f"finding not found: {finding_id}")
    return f


# ---------------------------------------------------------------------------
# Recording proxy (stdlib asyncio)
# ---------------------------------------------------------------------------
def _http_forward(url: str, method: str, headers: dict, body: bytes, timeout: float,
                  max_body: int, connect_ip: str = "",
                  upstream_ca: str = "") -> tuple[int, str, dict, bytes, bool, str]:
    """Blocking HTTP(S) forward via http.client. Returns (status, reason, headers, body, truncated, error).
    ``connect_ip`` pins the TCP destination (DNS-rebinding protection) while the
    original hostname is kept in the Host header."""
    p = urlsplit(url)
    scheme = (p.scheme or "http").lower()
    host = p.hostname or ""
    default_port = 443 if scheme == "https" else 80
    port = int(p.port or default_port)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    conn = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context(cafile=upstream_ca) if upstream_ca else ssl.create_default_context()
            conn = http.client.HTTPSConnection(connect_ip or host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(connect_ip or host, port, timeout=timeout)
        hdrs = {k: v for k, v in headers.items()
                if k.lower() not in _HOP_HEADERS and k.lower() not in ("host", "content-length")}
        if "host" not in {k.lower() for k in headers}:
            hdrs["Host"] = host if port == default_port else f"{host}:{port}"
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if body or method.upper() in ("POST", "PUT", "PATCH"):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body if body else None)
        resp = conn.getresponse()
        data = resp.read(max_body + 1)
        truncated = len(data) > max_body
        data = data[:max_body]
        rh = {}
        for k, v in resp.getheaders():
            lk = k.lower()
            if lk in _HOP_HEADERS or lk == "content-length":
                continue
            rh[lk] = v
        return int(resp.status), str(resp.reason or ""), rh, data, truncated, ""
    except Exception as e:
        return 0, "", {}, b"", False, f"{type(e).__name__}: {e}"[:300]
    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass


class LocalCA:
    """Local certificate authority for HTTPS interception (openssl CLI only).

    The CA private key stays on disk with 0600 permissions inside a 0700
    directory; leaf certificates are minted per host and cached.  Nothing is
    generated or downloaded when openssl is unavailable — callers fall back to
    tunnel logging instead of weakening TLS verification.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.cert_path = self.root / "ca.crt"
        self.key_path = self.root / "ca.key"
        self._lock = threading.Lock()
        self._minted: dict[str, tuple[str, str]] = {}

    @staticmethod
    def _openssl() -> str:
        return shutil.which("openssl") or ""

    def ensure(self) -> bool:
        exe = self._openssl()
        if not exe:
            return False
        if self.cert_path.is_file() and self.key_path.is_file():
            return True
        with self._lock:
            if self.cert_path.is_file() and self.key_path.is_file():
                return True
            try:
                self.root.mkdir(parents=True, exist_ok=True)
                os.chmod(self.root, 0o700)
                r = subprocess.run(
                    [exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", str(self.key_path), "-out", str(self.cert_path),
                     "-days", "3650", "-sha256", "-subj", "/CN=Cyber Agentic Tool Local CA",
                     "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                    capture_output=True, text=True, timeout=30)
                if r.returncode != 0:
                    return False
                os.chmod(self.key_path, 0o600)
                os.chmod(self.cert_path, 0o644)
                return True
            except Exception:
                return False

    def issue(self, host: str) -> tuple[str, str]:
        """Mint (or return cached) leaf cert/key for ``host``."""
        if not self.ensure():
            raise RuntimeError("local CA unavailable (openssl missing or generation failed)")
        h = (host or "localhost").strip().lower()
        with self._lock:
            cached = self._minted.get(h)
            if cached and Path(cached[0]).is_file() and Path(cached[1]).is_file():
                return cached
        safe = hashlib.sha256(h.encode()).hexdigest()[:16]
        leaf_dir = self.root / "leaves"
        leaf_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(leaf_dir, 0o700)
        except OSError:
            pass
        cert = leaf_dir / f"{safe}.crt"
        key = leaf_dir / f"{safe}.key"
        csr = leaf_dir / f"{safe}.csr"
        ext = leaf_dir / f"{safe}.ext"
        try:
            ipaddress.ip_address(h)
            san = f"IP:{h}"
        except ValueError:
            san = f"DNS:{h}"
        ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName={san}\n", encoding="utf-8")
        exe = self._openssl()
        r1 = subprocess.run(
            [exe, "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={h}"],
            capture_output=True, text=True, timeout=30)
        if r1.returncode != 0:
            raise RuntimeError(f"leaf key/csr generation failed: {r1.stderr[:200]}")
        r2 = subprocess.run(
            [exe, "x509", "-req", "-in", str(csr), "-CA", str(self.cert_path),
             "-CAkey", str(self.key_path), "-CAcreateserial", "-out", str(cert),
             "-days", "365", "-sha256", "-extfile", str(ext)],
            capture_output=True, text=True, timeout=30)
        for pth in (csr, ext):
            try:
                pth.unlink()
            except OSError:
                pass
        if r2.returncode != 0:
            raise RuntimeError(f"leaf signing failed: {r2.stderr[:200]}")
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass
        with self._lock:
            self._minted[h] = (str(cert), str(key))
        return str(cert), str(key)


class RecordingProxy:
    """Allowlist-enforcing recording HTTP(S) proxy with optional local-CA MITM."""

    def __init__(self, traffic: TrafficStore, egress, governor: NoiseGovernor | None = None, *,
                 assessment_id: str = "", task_id: str = "", host: str = "127.0.0.1",
                 port: int = 0, max_body: int | None = None, timeout: float = 15.0,
                 source: str = "proxy", mitm: bool = False,
                 ca_dir: str | Path | None = None, upstream_ca: str = ""):
        self.traffic = traffic
        self.egress = egress
        self.governor = governor or NoiseGovernor(rate_per_sec=5.0)
        self.assessment_id = assessment_id
        self.task_id = task_id
        self.host = host
        self.port = int(port or 0)
        self.max_body = int(max_body or traffic.max_body)
        self.timeout = float(timeout)
        self.source = source
        self.upstream_ca = str(upstream_ca or "")
        self.ca: LocalCA | None = None
        self.mitm = False
        if mitm:
            try:
                root = Path(ca_dir) if ca_dir else (Path(traffic.blobs.root).parent / "proxy_ca")
                ca = LocalCA(root)
                if ca.ensure():
                    self.ca = ca
                    self.mitm = True
            except Exception:
                self.ca = None
                self.mitm = False
        self.url = ""
        self._server: asyncio.AbstractServer | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop_evt: asyncio.Event | None = None
        self.stats = {"http": 0, "tunnels": 0, "denied": 0, "errors": 0, "mitm": 0}

    @property
    def ca_cert_path(self) -> str:
        return str(self.ca.cert_path) if (self.mitm and self.ca is not None) else ""

    async def start(self) -> "RecordingProxy":
        self._server = await asyncio.start_server(self._handle, self.host, self.port or 0)
        self.port = self._server.sockets[0].getsockname()[1]
        self.url = f"http://{self.host}:{self.port}"
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    # -- thread wrapper (CLI/GUI) -----------------------------------------
    def start_background(self) -> int:
        if self._thread is not None:
            return self.port

        def run():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            self._stop_evt = asyncio.Event()
            try:
                loop.run_until_complete(self.start())
                self._ready.set()
                loop.run_until_complete(self._stop_evt.wait())
            finally:
                loop.run_until_complete(self.close())
                loop.close()

        self._thread = threading.Thread(target=run, name="recording-proxy", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)
        return self.port

    def stop_background(self) -> None:
        if self._loop is not None and self._stop_evt is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop_evt.set)
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    # -- helpers -----------------------------------------------------------
    def _deny(self, host: str, port: int, reason: str, method: str = "", url: str = "") -> None:
        self.stats["denied"] += 1
        try:
            self.traffic.store.record_egress_denial(self.assessment_id, host, port, reason)
        except Exception:
            pass
        try:
            self.traffic.store.audit("egress", "denied", f"{host}:{port} {reason}"[:500])
        except Exception:
            pass
        if url:
            try:
                self.traffic.record(assessment_id=self.assessment_id, task_id=self.task_id,
                                    method=method or "GET", url=url, status=403,
                                    resp_headers={"content-type": "text/plain"},
                                    resp_body=f"egress denied: {reason}".encode(),
                                    error=f"egress denied: {reason}", source=self.source,
                                    kind="http")
            except Exception:
                pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(self._read_head(reader), timeout=10.0)
            if not raw_head:
                return
            head_text = raw_head.decode("iso-8859-1", errors="replace")
            lines = head_text.split("\r\n")
            first = lines[0].split(" ")
            if len(first) < 2:
                await self._reply(writer, 400, "Bad Request", {}, b"bad request\n")
                return
            method, target = first[0].upper(), first[1]
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    lk = k.strip().lower()
                    if lk in headers:
                        headers[lk] = headers[lk] + "; " + v.strip()
                    else:
                        headers[lk] = v.strip()
            if method == "CONNECT":
                await self._handle_connect(target, writer, reader)
                return
            # Plain HTTP proxy request: absolute URI required.
            if not target.lower().startswith("http://"):
                await self._reply(writer, 400, "Bad Request", {}, b"absolute http:// URI required\n")
                return
            d = self.egress.check_url(target, resolve=True) if self.egress is not None else None
            if d is not None and not d.allowed:
                self._deny(d.host, d.port, d.reason, method, target)
                await self._reply(writer, 403, "Forbidden", {"content-type": "text/plain"},
                                  f"egress denied: {d.reason}\n".encode())
                return
            host = (urlparse(target).hostname or "").lower()
            connect_ip = d.pinned_ip if d is not None else ""
            body = b""
            cl = headers.get("content-length")
            if cl is not None:
                try:
                    n = int(cl)
                except ValueError:
                    n = -1
                if n < 0 or n > self.max_body:
                    await self._reply(writer, 413, "Payload Too Large", {}, b"body too large\n")
                    return
                if n:
                    body = await asyncio.wait_for(reader.readexactly(n), timeout=10.0)
            if "transfer-encoding" in headers and "chunked" in headers["transfer-encoding"].lower():
                await self._reply(writer, 411, "Length Required", {}, b"chunked request bodies unsupported\n")
                return
            await self.governor.wait_turn(host)
            async with self.governor.host_slot(host):
                t0 = time.monotonic()
                status, reason, rh, rbody, truncated, err = await asyncio.to_thread(
                    _http_forward, target, method, headers, body, self.timeout, self.max_body,
                    connect_ip if connect_ip and connect_ip != host else "")
                dur = (time.monotonic() - t0) * 1000.0
            if status:
                self.governor.on_response(host, status)
            self.stats["http"] += 1
            if err:
                self.stats["errors"] += 1
            self.traffic.record(
                assessment_id=self.assessment_id, task_id=self.task_id, method=method, url=target,
                req_headers={k: v for k, v in headers.items() if k != "proxy-connection"},
                req_body=body, status=status, resp_headers=rh, resp_body=rbody,
                duration_ms=dur, error=err, source=self.source, kind="http")
            if status == 0:
                await self._reply(writer, 502, "Bad Gateway", {"content-type": "text/plain"},
                                  f"upstream error: {err}\n".encode())
                return
            out_headers = dict(rh)
            out_headers["content-length"] = str(len(rbody))
            out_headers["connection"] = "close"
            await self._reply(writer, status, reason or "", out_headers, rbody)
        except Exception:
            self.stats["errors"] += 1
            try:
                await self._reply(writer, 500, "Internal Error", {}, b"proxy error\n")
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_connect(self, target: str, writer: asyncio.StreamWriter,
                              reader: asyncio.StreamReader) -> None:
        if ":" in target:
            host, _, port_s = target.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                port = 443
        else:
            host, port = target, 443
        host = host.strip("[]").lower()
        d = self.egress.check_host(host, port, resolve=True) if self.egress is not None else None
        if d is not None and not d.allowed:
            self._deny(host, port, d.reason, "CONNECT", f"https://{host}:{port}/")
            await self._reply(writer, 403, "Forbidden", {"content-type": "text/plain"},
                              f"egress denied: {d.reason}\n".encode())
            return
        connect_host = (d.pinned_ip if d and d.pinned_ip else host)
        # HTTPS interception with the local CA (records authenticated traffic
        # from browsers/tools; falls back to tunnel logging if minting fails).
        if self.mitm and self.ca is not None:
            try:
                cert, key = self.ca.issue(host)
                await self._handle_connect_mitm(host, port, writer, reader, cert, key,
                                                connect_host)
                return
            except Exception as e:
                self.stats["errors"] += 1
                try:
                    await self._reply(writer, 502, "Bad Gateway", {},
                                      f"mitm error: {type(e).__name__}\n".encode())
                except Exception:
                    pass
                return
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(connect_host, port), timeout=self.timeout)
        except Exception as e:
            self.stats["errors"] += 1
            await self._reply(writer, 502, "Bad Gateway", {}, f"connect failed: {e}\n".encode())
            return
        self.stats["tunnels"] += 1
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        bytes_c2u = 0
        bytes_u2c = 0
        t0 = time.monotonic()

        async def pump(src, dst, counter_name):
            nonlocal bytes_c2u, bytes_u2c
            try:
                while True:
                    chunk = await src.read(65536)
                    if not chunk:
                        break
                    if counter_name == "up":
                        bytes_c2u += len(chunk)
                    else:
                        bytes_u2c += len(chunk)
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        try:
            await asyncio.gather(pump(reader, up_writer, "up"),
                                 pump(up_reader, writer, "down"), return_exceptions=True)
        finally:
            try:
                up_writer.close()
            except Exception:
                pass
            dur = (time.monotonic() - t0) * 1000.0
            self.traffic.record(
                assessment_id=self.assessment_id, task_id=self.task_id, method="CONNECT",
                url=f"https://{host}:{port}/", status=200, resp_headers={"content-type": "text/plain"},
                resp_body=(f"tunnel bytes client->upstream={bytes_c2u} upstream->client={bytes_u2c} "
                           f"(TLS not decrypted; Host header inside tunnel not visible)").encode(),
                duration_ms=dur, source=self.source, kind="tunnel",
                preview_extra=f"tunnel {bytes_c2u}->{bytes_u2c} bytes")

    async def _handle_connect_mitm(self, host: str, port: int,
                                   writer: asyncio.StreamWriter,
                                   reader: asyncio.StreamReader,
                                   cert: str, key: str, connect_host: str) -> None:
        """Terminate TLS for an allowlisted CONNECT host, record one exchange."""
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        try:
            await writer.start_tls(ctx)
        except Exception:
            self.stats["errors"] += 1
            return
        self.stats["mitm"] += 1
        try:
            raw_head = await asyncio.wait_for(self._read_head(reader), timeout=10.0)
        except Exception:
            return
        if not raw_head:
            return
        lines = raw_head.decode("iso-8859-1", errors="replace").split("\r\n")
        first = lines[0].split(" ")
        if len(first) < 2:
            await self._reply(writer, 400, "Bad Request", {}, b"bad request\n")
            return
        method, target = first[0].upper(), first[1]
        headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if target.startswith("http://") or target.startswith("https://"):
            url = target
        else:
            if not target.startswith("/"):
                target = "/" + target
            host_hdr = f"{host}" if port == 443 else f"{host}:{port}"
            url = f"https://{host_hdr}{target}"
        d = self.egress.check_url(url, resolve=True) if self.egress is not None else None
        if d is not None and not d.allowed:
            self._deny(d.host, d.port, d.reason, method, url)
            await self._reply(writer, 403, "Forbidden", {"content-type": "text/plain"},
                              f"egress denied: {d.reason}\n".encode())
            return
        body = b""
        cl = headers.get("content-length")
        if cl is not None:
            try:
                n = int(cl)
            except ValueError:
                n = -1
            if n < 0 or n > self.max_body:
                await self._reply(writer, 413, "Payload Too Large", {}, b"body too large\n")
                return
            if n:
                body = await asyncio.wait_for(reader.readexactly(n), timeout=10.0)
        await self.governor.wait_turn(host)
        async with self.governor.host_slot(host):
            t0 = time.monotonic()
            status, reason, rh, rbody, truncated, err = await asyncio.to_thread(
                _http_forward, url, method, headers, body, self.timeout, self.max_body,
                connect_host if connect_host and connect_host != host else "",
                self.upstream_ca)
            dur = (time.monotonic() - t0) * 1000.0
        if status:
            self.governor.on_response(host, status)
        self.stats["http"] += 1
        if err:
            self.stats["errors"] += 1
        self.traffic.record(
            assessment_id=self.assessment_id, task_id=self.task_id, method=method, url=url,
            req_headers={k: v for k, v in headers.items() if k != "proxy-connection"},
            req_body=body, status=status, resp_headers=rh, resp_body=rbody,
            duration_ms=dur, error=err, source=f"{self.source}-mitm", kind="http")
        if status == 0:
            await self._reply(writer, 502, "Bad Gateway", {"content-type": "text/plain"},
                              f"upstream error: {err}\n".encode())
            return
        out_headers = dict(rh)
        out_headers["content-length"] = str(len(rbody))
        out_headers["connection"] = "close"
        await self._reply(writer, status, reason or "", out_headers, rbody)

    @staticmethod
    async def _read_head(reader: asyncio.StreamReader) -> bytes:
        buf = bytearray()
        while True:
            chunk = await reader.readuntil(b"\r\n\r\n")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise ValueError("headers too large")
            return bytes(buf)

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, status: int, reason: str,
                     headers: dict, body: bytes) -> None:
        reason = reason or "OK"
        hdrs = {k: v for k, v in dict(headers).items()
                if k.lower() not in ("content-length", "connection")}
        hdrs["Content-Length"] = str(len(body))
        hdrs["Connection"] = "close"
        lines = [f"HTTP/1.1 {status} {reason}"]
        lines += [f"{k}: {v}" for k, v in hdrs.items()]
        data = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + body
        writer.write(data)
        await writer.drain()
