"""Traffic capture, masking, evidence binding, replay/retest and recording proxy tests."""
import asyncio
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store
from agentic_kali.traffic import (BlobStore, RecordingProxy, TrafficStore,
                                  advance_finding, replay_exchange, retest_finding)
from agentic_kali.websec_http import HttpSession


class _TargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state = {"fixed": False, "hits": 0}

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/plain", extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Probe", "alive")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        type(self).state["hits"] += 1
        p = urlsplit(self.path)
        if p.path == "/hello":
            if type(self).state["fixed"]:
                self._send(200, "hello fixed")
            else:
                self._send(200, "hello world", extra={"Set-Cookie": "sid=supersecretcookie; HttpOnly"})
        elif p.path == "/search":
            q = parse_qs(p.query).get("q", [""])[0]
            if type(self).state["fixed"]:
                self._send(200, "safe search: " + q.replace("<", "&lt;"))
            else:
                self._send(200, "results for " + q, "text/html")
        elif p.path == "/redirect":
            self._send(302, "go", extra={"Location": "/hello"})
        elif p.path == "/secret":
            self._send(200, json.dumps({"password": "hunter2", "ok": True}),
                       "application/json")
        else:
            self._send(404, "nope")

    def do_POST(self):
        type(self).state["hits"] += 1
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        self._send(200, "echo:" + body, "text/plain")


@pytest.fixture(scope="module")
def target():
    _TargetHandler.state = {"fixed": False, "hits": 0}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def env(tmp_path):
    store = Store(tmp_path / "t.db")
    traffic = TrafficStore(store, tmp_path / "blobs")
    sm = ScopeManager(Scope(allow_localhost=True, allowed_ips=["127.0.0.1"]))
    egress = EgressGuard(sm)
    gov = NoiseGovernor(rate_per_sec=200.0, burst=50.0, dedupe_ttl_s=0.0)
    yield store, traffic, sm, egress, gov
    store.close()


def test_blob_store_content_addressed_and_permissions(tmp_path):
    bs = BlobStore(tmp_path / "blobs")
    sha1, p1 = bs.put(b"hello", "text/plain")
    sha2, p2 = bs.put(b"hello", "text/plain")
    assert sha1 == sha2 and p1 == p2 and bs.verify(sha1)
    assert bs.get(sha1) == b"hello"
    assert bs.get(p1) == b"hello" and bs.get("0" * 64) is None
    mode = os.stat(p1).st_mode & 0o777
    assert mode == 0o600, oct(mode)
    assert not bs.verify("0" * 64)


def test_masking_at_write_time_and_verification(env, tmp_path):
    store, traffic, *_ = env
    aid = store.create_assessment("mask", {"targets": ["http://127.0.0.1"]})
    xid = traffic.record(
        assessment_id=aid, method="POST", url="http://127.0.0.1/login",
        req_headers={"Authorization": "Bearer topsecretvalue", "X-Api-Key": "abc",
                     "Content-Type": "application/json", "Accept": "application/json"},
        req_body=b'{"password": "hunter2", "user": "bob"}',
        status=200, resp_headers={"Content-Type": "application/json",
                                  "Set-Cookie": "session=verysecret; HttpOnly"},
        resp_body=b'{"token": "tok_abcdef123", "ok": true}', duration_ms=12.5)
    full = traffic.exchange_full(xid)
    assert full["req_headers"]["Authorization"] == "[REDACTED]"
    assert full["req_headers"]["X-Api-Key"] == "[REDACTED]"
    assert full["resp_headers"]["Set-Cookie"] == "[REDACTED]"
    raw_all = json.dumps(full)
    for secret in ("topsecretvalue", "hunter2", "tok_abcdef123", "verysecret"):
        assert secret not in raw_all, f"secret leaked: {secret}"
    assert "[REDACTED]" in full["req_body"] and "[REDACTED]" in full["resp_body"]
    # binding of raw response bytes to a finding/evidence row
    ev = traffic.evidence_from_exchange(xid)
    row = store.get_evidence(ev)
    assert row["trace_id"] and row["sha256"] and row["path"] and Path(row["path"]).is_file()
    assert traffic.verify_evidence(aid) == {"checked": 1, "ok": 1, "bad": [], "failed": 0}
    # tamper with the blob -> verification must fail
    Path(row["path"]).write_bytes(b"tampered")
    res = traffic.verify_evidence(aid)
    assert res["failed"] == 1 and res["bad"][0]["evidence_id"] == ev


def test_http_session_capture_egress_redirects_and_governor(env, target):
    store, traffic, sm, egress, gov = env
    aid = store.create_assessment("web", {"targets": [target]})
    asyncio.run(_http_session_flow(store, traffic, sm, egress, gov, aid, target))
    # Even if a metadata hostname is (mis)configured in scope, egress hard-denies it
    # before any packet leaves.
    aid2 = store.create_assessment("web2", {"targets": ["http://metadata.google.internal/"]})
    sm2 = ScopeManager(Scope(allow_localhost=False,
                             allowed_domains=["metadata.google.internal"]))
    eg2 = EgressGuard(sm2)
    traffic2 = TrafficStore(store, store.path.parent / "blobs")
    sess = HttpSession(sm2, "http://metadata.google.internal/", capture=traffic2,
                       assessment_id=aid2, egress=eg2, source="test")
    r = asyncio.run(sess.request("http://metadata.google.internal/latest/meta-data/"))
    assert r.status == 0 and "egress" in r.error and "metadata" in r.error
    assert store.list_egress_denials(aid2)
    assert not store.list_exchanges(aid2)


async def _http_session_flow(store, traffic, sm, egress, gov, aid, target):
    sess = HttpSession(sm, target, capture=traffic, assessment_id=aid, egress=egress,
                       governor=gov, source="pytest")
    r = await sess.request(target + "/hello", follow=True)
    assert r.status == 200 and "hello world" in r.body and not r.error
    assert "set-cookie" in r.headers
    raw = await sess.request(target + "/redirect", follow=True)
    assert raw.status == 200 and raw.url == target + "/hello"
    post = await sess.request(target + "/echo", method="POST", data="a=1",
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert post.status == 200 and "echo:a=1" in post.body
    # all hops captured with trace rows
    exs = store.list_exchanges(aid, limit=20)
    assert len(exs) == 4, [e["url"] for e in exs]
    assert all(e["trace_id"] for e in exs)
    traces = store.list_traces(aid, limit=20)
    assert len(traces) == 4
    # captured header masking happened at write time
    hello_ex = next(e for e in exs if e["url"].endswith("/hello"))
    assert hello_ex["resp_headers"].get("set-cookie") == "[REDACTED]"
    # searchable trace index
    hits = store.search_traces("POST echo", aid=aid)
    assert hits and any(h["tool"] == "POST" for h in hits)
    hits2 = store.search_traces("hello", aid=aid)
    assert hits2
    # exfil / out of scope path stays blocked
    evil = await sess.request("http://example.invalid/")
    assert evil.status == 0 and "out of scope" in evil.error
    # body cap still enforced in capture
    assert sess.requests == 4
    assert sess.capture_errors == 0


def test_replay_and_retest_lifecycle(env, target):
    store, traffic, sm, egress, gov = env
    aid = store.create_assessment("retest", {"targets": [target]})
    asyncio.run(_replay_flow(store, traffic, sm, egress, gov, aid, target))


async def _replay_flow(store, traffic, sm, egress, gov, aid, target):
    _TargetHandler.state["fixed"] = False
    sess = HttpSession(sm, target, capture=traffic, assessment_id=aid, egress=egress, governor=gov)
    r = await sess.request(target + "/search?q=" + "<svg/onload=1>")
    assert r.status == 200 and "results for" in r.body
    ex_id = sess.exchanges[-1]
    ev = traffic.evidence_from_exchange(ex_id)
    fid = store.add_finding(aid, {
        "asset": target + "/search", "title": "Reflected XSS in q", "severity": "high",
        "confidence": 0.9, "validation_status": "validated",
        "evidence_reference": ev, "detail": {"url": target + "/search?q=x", "param": "q",
                                             "payload": "<svg/onload=1>"},
        "category": "xss"})
    store.bind_finding_evidence(fid, ev)
    f = store.get_finding(fid)
    assert f["status"] == "confirmed" and f["evidence_links"]
    # transitions fail closed without evidence / without binding
    with pytest.raises(PermissionError):
        store.transition_finding(fid, "verified", evidence_id=None)
    other_ev = store.add_evidence(aid, "note", "x", "free text proof")
    with pytest.raises(PermissionError):
        store.transition_finding(fid, "verified", evidence_id=other_ev)
    store.bind_finding_evidence(fid, other_ev, role="note")
    with pytest.raises(PermissionError):
        store.transition_finding(fid, "verified", evidence_id=other_ev)  # text is not replayable
    f = advance_finding(store, fid, "verified", ev)
    assert f["status"] == "verified" and f["verified"] is True
    # invalid transition rejected
    with pytest.raises(ValueError):
        store.transition_finding(fid, "fixed", evidence_id=ev)

    # replay with modified method/body
    replay = await replay_exchange(traffic, _Ctx(sm, egress, traffic, gov), ex_id,
                                   overrides={"method": "POST", "body": "changed=1"})
    assert replay["status_after"] == 200 and replay["method"] == "POST"
    assert replay["request_body"] == "changed=1" and replay["same_body"] is False
    assert "changed=1" in traffic.exchange_full(replay["exchange_id"])["req_body"]

    # retest reproduces the issue -> still_present
    res = await retest_finding(traffic, _Ctx(sm, egress, traffic, gov), fid)
    assert res["reproduced"] is True and res["retest_state"] == "still_present"
    assert res["status"] == "still_present" and res["evidence_ids"]
    # server fixed -> retest -> fixed
    _TargetHandler.state["fixed"] = True
    res2 = await retest_finding(traffic, _Ctx(sm, egress, traffic, gov), fid)
    assert res2["reproduced"] is False and res2["retest_state"] == "fixed"
    # no replayable evidence -> fail closed
    fid2 = store.add_finding(aid, {"asset": target, "title": "No proof", "severity": "low",
                                   "confidence": 0.2, "validation_status": "potential"})
    with pytest.raises(PermissionError):
        await retest_finding(traffic, _Ctx(sm, egress, traffic, gov), fid2)


class _Ctx:
    def __init__(self, sm, egress, traffic, gov):
        self.egress = egress
        self.scope_manager = sm
        self.policy = type("P", (), {"check_target": lambda self, u: sm.require(u)})()
        self.traffic = traffic
        self.http_capture = traffic
        self.governor = gov
        self.settings = type("S", (), {"scan_rate": 200.0})()


def test_recording_proxy_allowlist_records_plain_http(env, target):
    store, traffic, sm, egress, gov = env
    _TargetHandler.state["fixed"] = False
    aid = store.create_assessment("proxy", {"targets": [target]})
    asyncio.run(_proxy_flow(store, traffic, egress, gov, aid, target))


async def _proxy_flow(store, traffic, egress, gov, aid, target):
    proxy = RecordingProxy(traffic, egress, NoiseGovernor(rate_per_sec=200.0, burst=50.0),
                           assessment_id=aid, source="proxy-test")
    await proxy.start()
    try:
        hostport = target.split("//", 1)[1]
        # allowed absolute-URI request
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(f"GET {target}/hello HTTP/1.1\r\nHost: {hostport}\r\nX-Test: 1\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=5)
        writer.close()
        assert b"200" in data.split(b"\r\n", 1)[0] and b"hello world" in data
        # denied host
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(b"GET http://example.invalid/x HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=5)
        writer.close()
        assert b"403" in data.split(b"\r\n", 1)[0] and b"egress denied" in data
        exs = store.list_exchanges(aid, limit=10)
        # allowed exchange (200) + denied exchange (403, recorded for visibility)
        assert len(exs) == 2, [e["url"] for e in exs]
        allowed = [e for e in exs if e["status"] == 200]
        denied = [e for e in exs if e["status"] == 403]
        assert len(allowed) == 1 and allowed[0]["url"].endswith("/hello")
        assert allowed[0]["source"] == "proxy-test" and allowed[0]["host"] == "127.0.0.1"
        assert len(denied) == 1 and "example.invalid" in denied[0]["url"]
        assert store.list_egress_denials(aid)
        assert proxy.stats["http"] == 1 and proxy.stats["denied"] == 1
    finally:
        await proxy.close()
