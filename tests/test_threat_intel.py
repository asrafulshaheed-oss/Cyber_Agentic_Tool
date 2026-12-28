"""Threat-intelligence subsystem regression tests (im.md Phase 1).

Covers the previously broken ``_threat_intel_signals`` path (list iterated with
``.items()``) plus normalization, IOC JSON / STIX 2.1 ingestion, expiry,
revocation, duplicates, allowlisting, confidence/provenance and failure
isolation of the detection pipeline.
"""
import json
import time
from pathlib import Path

import pytest

from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, event_dedupe_id
from agentic_kali.detect.threat_intel import ThreatIntel, normalize_ioc, parse_feed
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, scope_manager):
        self.store = store
        self.scope_manager = scope_manager


@pytest.fixture()
def env(tmp_path):
    st = Store(tmp_path / "ti.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    yield st, ctx, eng
    st.close()


def _ev(ts=None, **kw):
    kw.setdefault("ts", ts if ts is not None else time.time())
    ev = canonical_event(**kw)
    if not ev.get("id"):
        ev["id"] = event_dedupe_id(ev.get("source_id", "t"), ev.get("ts", 0),
                                   ev.get("raw_preview", ""), ev.get("host", ""),
                                   ev.get("user", ""), ev.get("action", ""))
    return ev


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------
def test_normalize_indicator_kinds_and_validation():
    assert normalize_ioc("203.0.113.9") == ("203.0.113.9", "ip")
    assert normalize_ioc("2001:DB8::1") == ("2001:db8::1", "ip")
    assert normalize_ioc("Malicious.Example.COM.") == ("malicious.example.com", "domain")
    assert normalize_ioc("*.evil.example") == ("evil.example", "domain")
    assert normalize_ioc("HTTPS://Evil.Example.COM:443/a?b=1#frag") == (
        "https://evil.example.com/a?b=1", "url")
    h = "a" * 64
    assert normalize_ioc(h.upper()) == (h, "hash")
    assert normalize_ioc(h, "sha256") == (h, "hash")
    for bad, kind in [("", None), ("not a domain!", None), ("1.2.3.999", "ip"),
                      ("javascript://x", "url"),
                      ("abc123", "hash"), ("example.com", "bogus")]:
        with pytest.raises(ValueError):
            normalize_ioc(bad, kind)


# ---------------------------------------------------------------------------
# ingestion: IOC JSON + STIX 2.1
# ---------------------------------------------------------------------------
def test_ioc_json_ingest_dedupe_confidence_and_malformed_isolation(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    now = time.time()
    payload = {
        "iocs": [
            {"value": "198.51.100.23", "type": "ip", "confidence": 0.9,
             "tags": ["c2", "scanner"], "mitre": "T1071", "description": "known C2"},
            {"value": "198.51.100.23", "type": "ip", "confidence": 0.7},  # duplicate
            {"value": "bad.example", "type": "domain", "confidence": 80,
             "expires": now + 3600, "techniques": ["T1566"]},
            {"value": "deadbeef" * 8, "type": "sha256", "confidence": 0.95},
            {"value": "https://bad.example/payload.bin", "type": "url"},
            {"value": "not an indicator!!", "type": "domain"},
            "203.0.113.77",
            {"no_value": True},
            12345,
        ]
    }
    rep = ti.ingest(payload, source="feed-a", now=now)
    assert rep["added"] == 5 and rep["unchanged"] == 1  # duplicate in-feed entry, no downgrade
    assert rep["malformed"] == 3 and rep["error_count"] == 3
    assert rep["parsed"] == 6 and rep["format"] == "ioc_json"
    # Re-ingesting the same payload dedupes per (value, kind, source).
    rep2 = ti.ingest(payload, source="feed-a", now=now + 1)
    assert rep2["added"] == 0 and rep2["unchanged"] == 6
    # Same value from another source is tracked as separate provenance.
    ti.ingest([{"value": "198.51.100.23", "type": "ip", "confidence": 0.4}],
              source="feed-b", now=now + 2)
    ind = st.list_threat_indicators(value="198.51.100.23", kind="ip")
    assert {i["source"] for i in ind} == {"feed-a", "feed-b"}
    hits = ti.match_value("198.51.100.23", "ip")
    assert len(hits) == 1 and hits[0]["sources"] == ["feed-a", "feed-b"]
    assert hits[0]["confidence"] == pytest.approx(0.9)
    assert "T1071" in hits[0]["techniques"] and "c2" in hits[0]["tags"]
    assert hits[0]["description"] == "known C2"
    # Confidence 80 -> 0.8; provenance exposed.
    dom_hits = ti.match_value("bad.example", "domain")
    assert dom_hits[0]["confidence"] == pytest.approx(0.8)
    assert dom_hits[0]["provenance"][0]["source"] == "feed-a"
    # Feed registry updated.
    feed = st.get_ti_feed("feed-a")
    assert feed["status"] == "partial" and feed["count"] == 6 and feed["error"]
    # Audit history recorded.
    audits = [a for a in st.list_audit_log(limit=20) if a.get("action") == "ti_ingest"]
    assert any(a["target"] == "feed-a" for a in audits)


def test_stix21_bundle_ingest(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    bundle = {
        "type": "bundle", "id": "bundle--1",
        "objects": [
            {"type": "indicator", "id": "indicator--1", "pattern_type": "stix",
             "pattern": "[ipv4-addr:value = '192.0.2.66']",
             "confidence": 85, "labels": ["malicious-activity", "T1071"],
             "valid_from": "2026-01-01T00:00:00Z",
             "valid_until": "2030-01-01T00:00:00Z",
             "description": "C2 server"},
            {"type": "indicator", "id": "indicator--2",
             "pattern": "[domain-name:value = 'c2.evil.example']", "confidence": 60},
            {"type": "indicator", "id": "indicator--3",
             "pattern": "[url:value = 'https://c2.evil.example/gate']",
             "confidence": 40},
            {"type": "indicator", "id": "indicator--4",
             "pattern": "[file:hashes.'SHA-256' = '" + "b" * 64 + "']",
             "confidence": 90},
            {"type": "indicator", "id": "indicator--5", "revoked": True,
             "pattern": "[domain-name:value = 'revoked.evil.example']"},
            {"type": "indicator", "id": "indicator--6",
             "pattern": "[ipv4-addr:value = '192.0.2.1'] AND [domain-name:value = 'x']"},
            {"type": "observable", "id": "observable--1"},
            "not-an-object",
        ],
    }
    rep = ti.ingest(bundle, source="stix-feed")
    assert rep["format"] == "stix21"
    assert rep["added"] == 4 and rep["revoked"] == 1
    assert rep["malformed"] == 2  # complex pattern + non-dict object
    hit = ti.match_value("192.0.2.66", "ip")
    assert hit and hit[0]["confidence"] == pytest.approx(0.85)
    assert "T1071" in hit[0]["techniques"]
    # revoked + unsupported complex pattern never activate
    assert ti.match_value("revoked.evil.example", "domain") == []
    assert ti.match_value("x", "domain") == []
    # file hash + URL
    assert ti.match_value("b" * 64, "hash")
    assert ti.match_value("https://c2.evil.example/gate", "url")
    # subdomain of a domain indicator matches; parent does not.
    assert ti.match_value("sub.c2.evil.example", "domain")
    assert ti.match_value("evil.example", "domain") == []


def test_empty_and_malformed_feeds_never_raise(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    for payload in ("{not json", "", [], {}, {"iocs": "not-a-list"}, None, 42):
        rep = ti.ingest(payload, source="bad-feed")
        assert isinstance(rep, dict) and rep["added"] == 0
        assert rep["error_count"] >= 1 or rep["parsed"] == 0
    # Feed parse errors surface in the registry and engine still runs.
    assert st.get_ti_feed("bad-feed")["status"] in ("error", "ok")
    local = Path(st.path).with_name("feed.json")
    local.write_text(json.dumps({"iocs": ["198.51.100.99"]}), encoding="utf-8")
    rep = ti.ingest_file(local)
    assert rep["added"] == 1 and rep["source"] == "feed.json"


# ---------------------------------------------------------------------------
# expiry, revocation, allowlist
# ---------------------------------------------------------------------------
def test_expired_and_revoked_indicators_do_not_match_and_are_purged(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    now = time.time()
    ti.ingest([{"value": "203.0.113.10", "type": "ip", "expires": now - 10}],
              source="f", now=now)
    ti.ingest([{"value": "203.0.113.11", "type": "ip", "expires": now + 3600}],
              source="f", now=now)
    assert ti.match_value("203.0.113.10", "ip", now=now) == []
    assert ti.match_value("203.0.113.11", "ip", now=now)
    # A later STIX bundle revoking the active indicator deactivates it.
    ti.ingest({"type": "bundle", "objects": [
        {"type": "indicator", "pattern": "[ipv4-addr:value = '203.0.113.11']",
         "revoked": True}]}, source="f", now=now)
    assert ti.match_value("203.0.113.11", "ip", now=now) == []
    removed = ti.purge_expired(now=now)
    assert removed >= 2
    assert st.list_threat_indicators(value="203.0.113.11") == []


def test_allowlist_suppresses_exact_and_subdomains(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    ti.ingest(["203.0.113.50", "example.org", "https://example.org/x"], source="f")
    assert ti.match_value("203.0.113.50", "ip")
    assert ti.match_value("a.example.org", "domain")
    ti.allow("example.org", "domain", "corporate domain")
    ti.allow("203.0.113.50", "ip", "resolver")
    assert ti.match_value("203.0.113.50", "ip") == []
    assert ti.match_value("example.org", "domain") == []
    assert ti.match_value("deep.sub.example.org", "domain") == []
    assert ti.match_value("https://example.org/x", "url") == []
    assert ti.match_value("203.0.113.50", "ip") == []  # still allowlisted
    assert len(ti.allowlist()) == 2
    # Removing the allowlist restores matching.
    assert ti.unallow("example.org") is True
    assert ti.match_value("a.example.org", "domain")
    assert ti.unallow("does-not-exist.example") is False


# ---------------------------------------------------------------------------
# event matching (source + destination, URL, hash)
# ---------------------------------------------------------------------------
def test_event_matching_covers_src_dst_domain_url_and_hash(env):
    st, _ctx, _eng = env
    ti = ThreatIntel(st)
    ti.ingest(["198.51.100.1", "198.51.100.2", "evil.example",
               "https://evil.example/drop.bin", "c" * 64], source="f")
    ev = _ev(category="network", action="connect", asset="10.0.0.5", host="web1",
             src_ip="10.0.0.5", dst_ip="198.51.100.2",
             metadata={"query": "api.evil.example", "url": "https://evil.example/drop.bin"})
    res = ti.enrich_event(ev)
    matches = {h["match"] for h in res["hits"]}
    assert "ip:198.51.100.2" in matches
    assert "domain:api.evil.example" in matches or "domain:evil.example" in matches
    assert "url:https://evil.example/drop.bin" in matches
    assert res["max_confidence"] > 0
    ev2 = _ev(category="process", action="exec", asset="10.0.0.5", host="web1",
              src_ip="198.51.100.1", process_hash="C" * 64)
    m2 = {h["match"] for h in ti.enrich_event(ev2)["hits"]}
    assert "ip:198.51.100.1" in m2 and f"hash:{'c' * 64}" in m2
    # non-matching event
    assert ti.enrich_event(_ev(category="network", dst_ip="10.0.0.9",
                               asset="10.0.0.5"))["hits"] == []


# ---------------------------------------------------------------------------
# detection engine integration (the original bug)
# ---------------------------------------------------------------------------
def test_engine_threat_intel_signal_and_alert(env):
    st, _ctx, eng = env
    eng.threat_intel.ingest(
        [{"value": "203.0.113.77", "type": "ip", "confidence": 0.9, "techniques": ["T1071"]}],
        source="unit-feed")
    # static IOC list must also work (the old AttributeError path).
    eng.threat_intel._static.append("198.51.100.200")
    eng.threat_intel.refresh(force=True)
    res = eng.ingest([_ev(category="network", action="connect", asset="10.0.0.5",
                          host="10.0.0.5", src_ip="10.0.0.5", dst_ip="203.0.113.77")])
    assert res["signals"] >= 1
    assert any(a["rule_id"] == "ti-ioc-match" for a in res["alerts"])
    alert = next(a for a in res["alerts"] if a["rule_id"] == "ti-ioc-match")
    assert alert["mitre_technique"] == "T1071"
    det = st.get_detection(alert["detection_id"])
    assert det and det["kind"] == "threat_intel"
    res2 = eng.ingest([_ev(category="network", action="connect", asset="10.0.0.5",
                           host="10.0.0.5", src_ip="198.51.100.200", dst_ip="10.0.0.9")])
    assert any(a["rule_id"] == "ti-ioc-match" for a in res2["alerts"])
    # low-confidence single indicator: detection recorded, no alert
    eng.threat_intel.ingest(
        [{"value": "192.0.2.200", "type": "ip", "confidence": 0.1}], source="weak-feed")
    res3 = eng.ingest([_ev(category="network", action="connect", asset="10.0.0.6",
                           host="10.0.0.6", src_ip="10.0.0.6", dst_ip="192.0.2.200")])
    assert not any(a["rule_id"] == "ti-ioc-match" for a in res3["alerts"])
    assert any(d["rule_id"] == "ti-ioc-match" for d in res3["detections"])


def test_engine_scope_invariant_applies_to_ioc_matches(env):
    st, _ctx, eng = env
    eng.threat_intel.ingest(["203.0.113.77"], source="feed")
    res = eng.ingest([_ev(category="network", action="connect", asset="192.168.55.5",
                          host="outsider", dst_ip="203.0.113.77")])
    assert res["in_scope"] == 0
    assert not res["detections"] and not res["alerts"]
    assert res["out_of_scope"]


def test_enrichment_failure_does_not_break_detection_pipeline(env, monkeypatch):
    st, _ctx, eng = env
    # Rule-based signal that must still fire when threat intel is broken.
    events = [
        _ev(ts=time.time() - 10, category="authentication", action="ssh_accepted",
            outcome="success", asset="10.0.0.5", host="10.0.0.5", user="root",
            src_ip="203.0.113.200", severity="medium", technique="T1078",
            message="Accepted password for root"),
    ]
    orig_enrich = eng.threat_intel.enrich_event
    # 1) enrich_event raises outright
    monkeypatch.setattr(eng.threat_intel, "enrich_event",
                        lambda ev, now=None: (_ for _ in ()).throw(RuntimeError("feed down")))
    res = eng.ingest(events)
    assert res["signals"] >= 1
    # 2) store lookup raises during refresh -> enrich returns error, no match
    eng.threat_intel.last_error = ""
    monkeypatch.setattr(eng.threat_intel, "enrich_event", orig_enrich)
    monkeypatch.setattr(eng.threat_intel, "refresh",
                        lambda force=False, now=None: (_ for _ in ()).throw(RuntimeError("db locked")))
    out = eng.threat_intel.enrich_event(events[0])
    assert out["hits"] == [] and "db locked" in out["error"]
    assert eng.evaluate([events[0]])["detections"] is not None


def test_store_revision_changes_on_ingest_and_allowlist(env):
    st, _ctx, _eng = env
    r0 = st.threat_intel_revision()
    ti = ThreatIntel(st)
    ti.ingest(["198.51.100.44"], source="f")
    r1 = st.threat_intel_revision()
    assert r1 != r0 and r1[0] == 1
    ti.allow("198.51.100.44")
    assert st.threat_intel_revision() != r1
    stats = ti.stats()
    assert stats["active"] == 1 and stats["allowlist"] == 1
