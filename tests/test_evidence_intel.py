"""Evidence intelligence tests: HTTPS MITM capture, auth sessions, independent
evidence validation, dual-graph anchors and prior-asset reuse."""
import asyncio
import base64
import hashlib
import http.client
import http.server
import json
import socket
import ssl
import struct
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.auth_sessions import (CDPClient, WebSocketError, auth_headers_for,
                                        capture_browser_session, cookie_header,
                                        filter_cookies_for_host, find_chromium,
                                        import_cookies, parse_netscape_cookies)
from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.evidence_validator import EvidenceValidator
from agentic_kali.planner_loop import AutonomousLoop, planner_task_id
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store
from agentic_kali.traffic import LocalCA, RecordingProxy, TrafficStore, replay_exchange


class _Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def _offline_ctx(tmp_path, monkeypatch, db="ev.db"):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / db))
    monkeypatch.setenv("AGENTIC_KALI_WORKSPACE", str(tmp_path))
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    ctx = build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))
    ctx.settings.scan_rate = 60.0
    ctx.settings.web_timeout = 5
    ctx.settings.web_budget = 40
    ctx.settings.max_pages = 8
    return ctx


# ---------------------------------------------------------------------------
# HTTPS MITM capture
# ---------------------------------------------------------------------------
def test_https_mitm_proxy_captures_authenticated_style_traffic(tmp_path):
    if not LocalCA._openssl():
        pytest.skip("openssl CLI unavailable for local CA")
    ca = LocalCA(tmp_path / "ca")
    assert ca.ensure()
    cert, key = ca.issue("127.0.0.1")

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"msg": "mitm-ok", "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _Quiet(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    store = Store(tmp_path / "m.db")
    traffic = TrafficStore(store, tmp_path / "blobs")
    egress = EgressGuard(ScopeManager(Scope(allow_localhost=True)))
    proxy = RecordingProxy(traffic, egress, NoiseGovernor(rate_per_sec=50.0),
                           source="mitm-test", mitm=True, ca_dir=tmp_path / "ca",
                           upstream_ca=str(ca.cert_path))
    assert proxy.mitm is True and proxy.ca_cert_path

    async def main():
        await proxy.start()
        def client_req():
            cctx = ssl.create_default_context(cafile=str(ca.cert_path))
            conn = http.client.HTTPSConnection(proxy.host, proxy.port, context=cctx, timeout=10)
            conn.set_tunnel("127.0.0.1", port)
            conn.request("GET", "/proof?q=mitm")
            r = conn.getresponse()
            return r.status, r.read()
        try:
            status, body = await asyncio.to_thread(client_req)
        finally:
            await proxy.close()
        return status, body

    status, body = asyncio.run(main())
    assert status == 200 and b"mitm-ok" in body
    assert proxy.stats["mitm"] == 1 and proxy.stats["http"] == 1
    exs = store.list_exchanges(limit=10)
    assert exs and exs[0]["method"] == "GET" and "/proof?q=mitm" in exs[0]["url"]
    assert exs[0]["status"] == 200 and exs[0]["source"] == "mitm-test-mitm"
    full = traffic.exchange_full(exs[0]["id"])
    assert "mitm-ok" in full["resp_body"]
    srv.shutdown()
    store.close()


# ---------------------------------------------------------------------------
# Auth session cookie import + reuse + CDP websocket client
# ---------------------------------------------------------------------------
def test_cookie_import_filter_and_reuse_in_http_and_replay(tmp_path, monkeypatch):
    seen = {"cookies": []}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen["cookies"].append(self.headers.get("Cookie") or "")
            body = b"<html>auth-area-ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv2 = _Quiet(("127.0.0.1", 0), H)
    port = srv2.server_address[1]
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{port}/"
    jar = tmp_path / "cookies.txt"
    jar.write_text(
        "# Netscape HTTP Cookie File\n"
        ".127.0.0.1\tTRUE\t/\tFALSE\t0\tsid\tabc123\n"
        "other.example\tTRUE\t/\tFALSE\t0\tother\tno\n"
        "127.0.0.1\tTRUE\t/\tFALSE\t1\texpired\told\n")
    parsed = parse_netscape_cookies(jar.read_text())
    assert len(parsed) == 3
    live = filter_cookies_for_host(parsed, "127.0.0.1")
    assert {c["name"] for c in live} == {"sid"}
    assert cookie_header(live) == "sid=abc123"

    ctx = _offline_ctx(tmp_path, monkeypatch)
    res = import_cookies(ctx.store, target, "lab-login", jar)
    assert res["ok"] and res["cookie_names"] == ["sid"]
    hdrs = auth_headers_for(ctx.store, target + "admin")
    assert hdrs.get("Cookie") == "sid=abc123"

    async def main():
        from agentic_kali.websec_http import HttpSession
        sess = HttpSession(ctx.scope_manager, target, extra_headers=hdrs,
                           egress=ctx.egress, governor=ctx.governor,
                           capture=ctx.traffic, assessment_id="A-auth")
        r = await sess.request(target)
        assert r.status == 200 and "auth-area-ok" in r.body
        # Recorded request headers are masked at write time.
        ex = ctx.traffic.store.get_exchange(sess.exchanges[-1])
        assert any(k.lower() == "cookie" and v == "[REDACTED]"
                   for k, v in (ex["req_headers"] or {}).items())
        # Replay re-injects the stored auth session even though the stored
        # request header was masked.
        rp = await replay_exchange(ctx.traffic, ctx, sess.exchanges[-1])
        assert rp["same_status"] is True and rp["same_body"] is True
    asyncio.run(main())
    assert len(seen["cookies"]) >= 2
    assert all(c == "sid=abc123" for c in seen["cookies"][-2:])
    srv2.shutdown()
    ctx.store.close()


def _ws_frame(text: str) -> bytes:
    data = text.encode()
    if len(data) < 126:
        return bytes([0x81, len(data)]) + data
    return bytes([0x81, 126]) + struct.pack("!H", len(data)) + data


def _fake_cdp_server():
    """Minimal WebSocket server replying to one CDP call."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    result = {"cookies": [{"name": "sid", "value": "v1", "domain": "127.0.0.1",
                           "path": "/", "secure": False, "expires": 0}]}

    def serve():
        try:
            conn, _ = srv.accept()
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(4096)
            head = buf.split(b"\r\n\r\n", 1)[0].decode()
            key = ""
            for ln in head.split("\r\n"):
                if ln.lower().startswith("sec-websocket-key:"):
                    key = ln.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept +
                          "\r\n\r\n").encode())
            hdr = conn.recv(2)
            ln = hdr[1] & 0x7F
            mask = conn.recv(4)
            payload = conn.recv(ln)
            msg = json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(payload)).decode())
            conn.sendall(_ws_frame(json.dumps({"id": msg["id"], "result": result})))
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def test_cdp_websocket_client_roundtrip():
    port = _fake_cdp_server()
    client = CDPClient(f"ws://127.0.0.1:{port}/devtools/browser/fake", timeout=5)
    try:
        res = client.call("Network.getAllCookies")
        assert res["cookies"][0]["name"] == "sid"
    finally:
        client.close()


def test_capture_browser_session_unavailable_executable_returns_error(tmp_path):
    store = Store(tmp_path / "cdp.db")
    res = capture_browser_session(store, "http://127.0.0.1:9/",
                                  executable="/nonexistent/chromium-xyz", timeout=2)
    # Launching a missing binary must fail cleanly, not hang or raise.
    assert res["ok"] is False and res.get("error")
    store.close()


# ---------------------------------------------------------------------------
# Independent Evidence Validator
# ---------------------------------------------------------------------------
def test_evidence_validator_accepts_recorded_replay_and_rejects_tamper(tmp_path, monkeypatch):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            q = parse_qs(urlsplit(self.path).query)
            body = f"<html>hello probe-marker q={q.get('q', [''])[0]}</html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _Quiet(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}/search?q=probe"
    ctx = _offline_ctx(tmp_path, monkeypatch, "validator.db")
    aid = ctx.store.create_assessment("validator", {"targets": [url]})
    ex_id = ctx.traffic.record(
        assessment_id=aid, method="GET", url=url, req_headers={"Accept": "*/*"},
        status=200, resp_headers={"content-type": "text/html"},
        resp_body="<html>hello probe-marker q=probe</html>".encode(),
        source="test", kind="http")
    fid = ctx.store.add_finding(aid, {
        "asset": url, "title": "Reflected marker in q", "severity": "medium",
        "confidence": 0.9, "validation_status": "potential",
        "detail": {"param": "q", "payload": "probe-marker", "url": url}})
    ev = ctx.traffic.evidence_from_exchange(ex_id, finding_id=fid)
    v = asyncio.run(EvidenceValidator.validate(ctx.traffic, ctx, fid))
    assert v["verified"] is True, v
    assert v["checks"]["exchange_bound"] and v["checks"]["replay_reproduced"]
    assert v["checks"]["hashes_bad"] == 0 and v["evidence_ids"]

    # Tamper with the stored response blob -> validator must reject (fail closed).
    ex = ctx.store.get_exchange(ex_id)
    blob_path = ctx.traffic.blobs.path_for(ex["resp_sha"])
    blob_path.write_bytes(b"<html>tampered</html>")
    v2 = asyncio.run(EvidenceValidator.validate(ctx.traffic, ctx, fid))
    assert v2["verified"] is False
    assert any("tampered" in r for r in v2["reasons"])
    # Finding without evidence rows is rejected.
    fid2 = ctx.store.add_finding(aid, {"asset": url, "title": "No evidence",
                                       "severity": "low", "confidence": 0.2})
    v3 = asyncio.run(EvidenceValidator.validate(ctx.traffic, ctx, fid2))
    assert v3["verified"] is False and "no evidence rows" in " ".join(v3["reasons"])
    srv.shutdown()
    ctx.store.close()


# ---------------------------------------------------------------------------
# Dual-graph anchors + prior asset reuse
# ---------------------------------------------------------------------------
def test_dual_graph_anchors_and_prior_asset_param_reuse(tmp_path, monkeypatch):
    ctx = _offline_ctx(tmp_path, monkeypatch, "anchors.db")
    store = ctx.store
    target = "http://127.0.0.1:9/"
    url = target + "search"
    # Simulate a prior assessment that persisted endpoint + param assets.
    a_old = "A-old"
    root = store.upsert_asset(target, "target", target, {"url": target})
    a_ep = store.upsert_asset(target, "endpoint", url, {"url": url})
    a_param = store.upsert_asset(target, "param", f"{url}#q", {"param": "q", "method": "GET"})
    store.add_asset_edge(target, root, a_ep, "discovers")
    store.add_asset_edge(target, a_ep, a_param, "has_parameter")
    n_old = store.ensure_node(a_old, "param", f"{url}#q", target=target,
                              data={"param": "q", "method": "GET"})
    assert store.add_anchor(a_old, n_old, a_param, target) is True
    ac = store.asset_context(target)
    assert {a["kind"] for a in ac["assets"]} == {"target", "endpoint", "param"}
    assert ac["anchors"] and ac["anchors"][0]["node_id"] == n_old
    assert any(n["id"] == n_old for n in ac["exploration_nodes"])

    # New assessment on the same target reuses the prior param asset even
    # though its own exploration graph has no param node yet.
    aid = store.create_assessment("find injection points", {"targets": [target]})
    ptid = planner_task_id(aid)
    store.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "obj",
                         "status": "paused", "payload": {"planner": True, "targets": [target],
                                                         "bootstrapped": True, "wakeups": 0,
                                                         "no_progress": 0, "last_sig": ""},
                         "attempts": 0})
    loop = AutonomousLoop(ctx, max_parallel=6, max_wakeups=6, max_no_progress=2)
    loop._ensure_todo(aid, ptid, "find injection points", [target])
    loop._record_intent_trace(
        aid, ptid, {"id": "seed", "kind": "recon", "target": target, "objective": "seeded",
                    "payload": {}},
        "ok", {"intent_id": "seed", "intent_kind": "recon", "ok": True, "finding_id": "",
               "worker_trace": "", "error": "", "technique": ""})
    snap = loop._snapshot(aid, ptid, "find injection points", [target])
    assert any(a.get("kind") == "param" for a in snap.assets)
    specs = loop._plan(snap, 0)
    exploits = [s for s in specs if s["kind"] == "exploit_attempt"]
    assert exploits and all(s["payload"]["param"] == "q" for s in exploits)
    assert any(s["payload"]["url"] == url for s in exploits)
    store.close()
