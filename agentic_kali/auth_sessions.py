"""Authenticated-session capture and reuse (cookie import + Chromium CDP).

Two ways to give the assessment an authenticated browser session without
weakening scope or egress controls:

* ``import_cookies`` — parse a Netscape ``cookies.txt`` or JSON cookie export,
  drop expired/out-of-target cookies, and persist the session in the durable
  ``auth_sessions`` table.
* ``capture_browser_session`` — launch a local headless Chromium routed through
  the recording proxy, navigate to an authorized URL, and import the resulting
  cookies over the DevTools Protocol (CDP) using a small stdlib WebSocket
  client (no third-party packages).

``auth_headers_for`` returns the stored ``Cookie``/header set for a target so
``HttpSession``, the planner's probe workers and evidence replay reuse it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

_CHROME_NAMES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")


# ---------------------------------------------------------------------------
# Cookie parsing / import
# ---------------------------------------------------------------------------
def parse_netscape_cookies(text: str) -> list[dict]:
    out: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            # Netscape files mark HttpOnly cookies with "#HttpOnly_"
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            else:
                continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        domain, _flag, path, secure, expires, name, value = parts[:7]
        try:
            exp = int(float(expires or 0))
        except ValueError:
            exp = 0
        out.append({"domain": domain.lstrip(".").lower(), "path": path or "/",
                    "secure": str(secure).upper() == "TRUE", "expires": exp,
                    "name": name, "value": value})
    return out


def parse_cookie_json(text: str) -> list[dict]:
    data = json.loads(text or "[]")
    if isinstance(data, dict):
        data = data.get("cookies") or data.get("items") or []
    out: list[dict] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        value = str(item.get("value") or "")
        if not name:
            continue
        domain = str(item.get("domain") or "").lstrip(".").lower()
        try:
            exp = int(float(item.get("expires") or item.get("expirationDate") or 0))
        except (TypeError, ValueError):
            exp = 0
        out.append({"domain": domain, "path": str(item.get("path") or "/"),
                    "secure": bool(item.get("secure")), "expires": exp,
                    "name": name, "value": value})
    return out


def parse_cookie_file(path: str | Path) -> list[dict]:
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            return parse_cookie_json(text)
        except Exception:
            pass
    return parse_netscape_cookies(text)


def _domain_matches(host: str, cookie_domain: str) -> bool:
    host = (host or "").lower()
    dom = (cookie_domain or "").lower().lstrip(".")
    if not dom:
        return True
    return host == dom or host.endswith("." + dom)


def filter_cookies_for_host(cookies: list[dict], host: str, *, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    out = []
    for c in cookies:
        exp = int(c.get("expires") or 0)
        if exp and exp < now:
            continue
        if c.get("domain") and not _domain_matches(host, c.get("domain", "")):
            continue
        out.append(c)
    return out


def cookie_header(cookies: list[dict]) -> str:
    return "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name"))


def import_cookies(store, target: str, label: str, path: str | Path, *,
                   extra_headers: dict | None = None) -> dict:
    """Parse a cookie export and persist it as a reusable auth session."""
    host = (urlparse(target).hostname if "://" in target else target) or ""
    cookies = filter_cookies_for_host(parse_cookie_file(path), host)
    if not cookies:
        return {"ok": False, "error": "no valid in-scope cookies found", "target": target}
    headers = {"Cookie": cookie_header(cookies)}
    for k, v in (extra_headers or {}).items():
        headers[str(k)] = str(v)
    sid = store.put_auth_session(target, label, cookie_path=str(path), headers=headers)
    return {"ok": True, "session_id": sid, "target": target, "cookies": len(cookies),
            "cookie_names": [c["name"] for c in cookies], "headers": sorted(headers)}


def auth_headers_for(store, target_or_url: str) -> dict:
    """Return stored auth headers for the most recent matching session."""
    if store is None or not target_or_url:
        return {}
    host = (urlparse(target_or_url).hostname if "://" in target_or_url
            else target_or_url.split("/")[0]) or ""
    if not host:
        return {}
    try:
        sessions = store.list_auth_sessions()
    except Exception:
        return {}
    for s in sessions:
        starget = str(s.get("target") or "")
        shost = (urlparse(starget).hostname if "://" in starget else starget) or ""
        if shost and (host == shost or host.endswith("." + shost.lstrip("."))):
            return dict(s.get("headers") or {})
    return {}


# ---------------------------------------------------------------------------
# Minimal RFC6455 WebSocket client (text frames only) for CDP
# ---------------------------------------------------------------------------
class WebSocketError(RuntimeError):
    pass


class _WSClient:
    def __init__(self, url: str, timeout: float = 10.0):
        p = urlparse(url)
        if p.scheme != "ws":
            raise WebSocketError(f"only ws:// supported, got {p.scheme!r}")
        host = p.hostname or "127.0.0.1"
        port = int(p.port or 80)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               "Sec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise WebSocketError("handshake closed")
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        if b"101" not in head.split(b"\r\n")[0]:
            raise WebSocketError(f"websocket handshake failed: {head[:120]!r}")
        self._buf = bytearray(rest)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise WebSocketError("connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | (opcode & 0x0F)])
        mask = os.urandom(4)
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, timeout: float | None = None) -> str:
        if timeout is not None:
            self.sock.settimeout(timeout)
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(ln)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:          # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:          # pong
                continue
            if opcode == 0x8:          # close
                raise WebSocketError("websocket closed by peer")
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


class CDPClient:
    """Tiny Chrome DevTools Protocol client over the stdlib WebSocket above."""

    def __init__(self, ws_url: str, timeout: float = 15.0):
        self.ws = _WSClient(ws_url, timeout=timeout)
        self.timeout = timeout
        self._id = 0
        self.events: list[dict] = []

    def call(self, method: str, params: dict | None = None, *,
             session_id: str = "", timeout: float | None = None) -> dict:
        self._id += 1
        cid = self._id
        msg = {"id": cid, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self.ws.send_text(json.dumps(msg))
        deadline = time.monotonic() + float(timeout or self.timeout)
        while time.monotonic() < deadline:
            try:
                raw = self.ws.recv_text(timeout=max(0.1, deadline - time.monotonic()))
            except socket.timeout:
                break
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if obj.get("id") == cid:
                if "error" in obj:
                    raise WebSocketError(f"CDP error: {obj['error']}")
                return obj.get("result") or {}
            if obj.get("method"):
                self.events.append(obj)
        raise WebSocketError(f"CDP timeout waiting for {method}")

    def wait_event(self, method: str, *, session_id: str = "",
                   timeout: float | None = None) -> dict:
        for ev in list(self.events):
            if ev.get("method") == method:
                self.events.remove(ev)
                return ev
        deadline = time.monotonic() + float(timeout or self.timeout)
        while time.monotonic() < deadline:
            raw = self.ws.recv_text(timeout=max(0.1, deadline - time.monotonic()))
            try:
                obj = json.loads(raw)
            except Exception:
                continue
            if obj.get("method") == method and (not session_id or obj.get("sessionId") == session_id):
                return obj
            if obj.get("method"):
                self.events.append(obj)
        raise WebSocketError(f"CDP timeout waiting for event {method}")

    def close(self) -> None:
        self.ws.close()


def find_chromium() -> str:
    for name in _CHROME_NAMES:
        exe = shutil.which(name)
        if exe:
            return exe
    return ""


def capture_browser_session(store, url: str, *, label: str = "chromium-cdp",
                            proxy_url: str = "", ca_cert: str = "",
                            timeout: float = 30.0, executable: str = "") -> dict:
    """Launch headless Chromium via CDP, navigate, and import its cookies."""
    exe = executable or find_chromium()
    if not exe:
        return {"ok": False, "error": "no chromium/chrome executable found"}
    host = urlparse(url).hostname or ""
    user_dir = tempfile.mkdtemp(prefix="agentic-chromium-")
    args = [exe, "--headless=new", "--disable-gpu", "--no-first-run",
            "--no-default-browser-check", f"--user-data-dir={user_dir}",
            "--remote-debugging-port=0", "about:blank"]
    if proxy_url:
        args.insert(1, f"--proxy-server={proxy_url}")
        args.insert(2, "--ignore-certificate-errors")
    try:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                text=True, start_new_session=True)
    except Exception as e:
        shutil.rmtree(user_dir, ignore_errors=True)
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
    ws_url = ""
    client = None
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = proc.stderr.readline() if proc.stderr else ""
            if "DevTools listening on ws://" in line:
                ws_url = line.split("DevTools listening on ", 1)[1].strip()
                break
            if proc.poll() is not None:
                break
        if not ws_url:
            return {"ok": False, "error": "chromium did not expose a DevTools endpoint"}
        client = CDPClient(ws_url, timeout=timeout)
        tid = client.call("Target.createTarget", {"url": "about:blank"}).get("targetId")
        sid = client.call("Target.attachToTarget", {"targetId": tid, "flatten": True}).get("sessionId")
        client.call("Network.enable", {}, session_id=sid)
        client.call("Page.enable", {}, session_id=sid)
        client.call("Page.navigate", {"url": url}, session_id=sid)
        try:
            client.wait_event("Page.loadEventFired", session_id=sid, timeout=min(10.0, timeout))
        except Exception:
            pass
        res = client.call("Network.getAllCookies", {}, session_id=sid)
        raw = res.get("cookies") or []
        cookies = filter_cookies_for_host(
            [{"domain": c.get("domain", "").lstrip(".").lower(),
              "path": c.get("path", "/"), "secure": bool(c.get("secure")),
              "expires": int(c.get("expires") or 0) if float(c.get("expires") or 0) > 0 else 0,
              "name": c.get("name", ""), "value": c.get("value", "")} for c in raw], host)
        if not cookies:
            return {"ok": False, "error": "browser had no in-scope cookies", "target": url}
        headers = {"Cookie": cookie_header(cookies)}
        sess_id = store.put_auth_session(url, label, headers=headers)
        return {"ok": True, "session_id": sess_id, "target": url,
                "cookies": len(cookies), "cookie_names": [c["name"] for c in cookies]}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
    finally:
        try:
            if client is not None:
                client.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        shutil.rmtree(user_dir, ignore_errors=True)
