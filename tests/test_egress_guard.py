"""Tests for egress allowlist/denylist, DNS pinning and the noise governor."""
import asyncio
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.egress_guard import (EgressError, EgressGuard, NoiseGovernor)
from agentic_kali.security import Scope, ScopeManager


def _sm(**kw):
    return ScopeManager(Scope(**kw))


def test_scope_allowlist_and_hard_denies():
    sm = _sm(allowed_domains=["*.lab.test", "app.example"], allowed_ips=["10.10.0.0/24", "127.0.0.1"],
             exclusions=["bad.lab.test"])
    g = EgressGuard(sm)
    assert g.check_url("https://api.lab.test/path").allowed
    assert g.check_url("http://app.example:8080/").allowed
    assert g.check_url("http://10.10.0.7/").allowed
    assert not g.check_url("https://evil.example/").allowed
    assert not g.check_url("https://bad.lab.test/").allowed
    assert not g.check_url("https://api.lab.test.evil.com/").allowed
    assert not g.check_url("file:///etc/passwd").allowed
    assert not g.check_url("gopher://api.lab.test/").allowed
    assert not g.check_url("http://user:pass@app.example/").allowed
    assert not g.check_url("http://10.10.0.7@evil.example/").allowed
    # metadata IPs are denied even when explicitly placed in scope
    sm2 = _sm(allowed_ips=["169.254.169.254", "0.0.0.0"])
    g2 = EgressGuard(sm2)
    assert not g2.check_url("http://169.254.169.254/latest/meta-data/").allowed
    assert not g2.check_host("metadata.google.internal").allowed
    assert not g2.check_host("0.0.0.0").allowed
    # localhost requires allow_localhost
    assert EgressGuard(_sm(allow_localhost=True)).check_url("http://localhost:8000/").allowed
    assert not EgressGuard(_sm(allow_localhost=False)).check_url("http://localhost:8000/").allowed


def test_dns_pinning_and_rebinding_protection():
    sm = _sm(allowed_domains=["*.lab.test"])
    calls = []

    def fake_resolver(host, *a, **kw):
        calls.append(host)
        if host == "sink.lab.test":
            return [(2, 1, 6, "", ("169.254.169.254", 80))]
        if host == "web.lab.test":
            return [(2, 1, 6, "", ("93.184.216.34", 80))]
        return []

    g = EgressGuard(sm, resolver=fake_resolver)
    d = g.check_url("https://web.lab.test/", resolve=True)
    assert d.allowed and d.ips == ["93.184.216.34"] and d.pinned_ip == "93.184.216.34"
    assert g.pinned_ip("web.lab.test") == "93.184.216.34"
    assert calls == ["web.lab.test"]
    # second call is served from the pin (no new DNS lookup)
    assert g.check_host("web.lab.test", 443, resolve=True).pinned_ip == "93.184.216.34"
    assert calls == ["web.lab.test"]
    # rebinding to metadata must fail closed
    d2 = g.check_url("http://sink.lab.test/", resolve=True)
    assert not d2.allowed and "denied address" in d2.reason
    # unresolved host fails closed when resolve=True
    assert not g.check_url("https://nope.lab.test/", resolve=True).allowed


def test_denials_are_surfaced_and_audited(tmp_path):
    from agentic_kali.store import Store
    st = Store(tmp_path / "e.db")
    seen = []
    g = EgressGuard(_sm(allowed_domains=["good.test"]),
                    on_denial=lambda host, port, why: (seen.append((host, why)),
                                                       st.audit("egress", "denied", f"{host}:{port} {why}")))
    assert not g.check_url("https://bad.test/x").allowed
    assert seen and "not in authorized scope" in seen[0][1]
    rows = st.recent_audit(5)
    assert any(r["action"] == "denied" and "bad.test" in r["detail"] for r in rows)
    with pytest.raises(EgressError):
        g.require_url("https://bad.test/")
    assert g.stats()["denials"] == 2
    st.close()


def test_noise_governor_rate_backoff_dedupe():
    async def main():
        gov = NoiseGovernor(rate_per_sec=25.0, burst=1.0, base_backoff_s=0.15,
                            max_backoff_s=0.4, dedupe_ttl_s=0.2, jitter_s=0.0)
        t0 = time.monotonic()
        for _ in range(3):
            await gov.wait_turn("host.test")
        elapsed = time.monotonic() - t0
        assert elapsed >= 0.07, f"token bucket did not pace requests: {elapsed}"

        gov.on_response("host.test", 429)
        rem1 = gov.backoff_remaining("host.test")
        assert 0.05 <= rem1 <= 0.16
        gov.on_response("host.test", 503)
        rem2 = gov.backoff_remaining("host.test")
        assert rem2 > rem1
        t1 = time.monotonic()
        await gov.wait_turn("host.test")
        assert time.monotonic() - t1 >= 0.05
        # success resets consecutive error state
        gov.on_response("host.test", 200)
        assert gov.backoff_remaining("host.test") == 0.0
        gov.on_response("host.test", 429)
        gov.on_response("host.test", 200)
        gov.on_response("host.test", 429)
        assert gov.backoff_remaining("host.test") <= 0.16

        # dedupe window
        assert not gov.seen_recently("GET /a")
        gov.remember("GET /a")
        assert gov.seen_recently("GET /a")
        await asyncio.sleep(0.25)
        assert not gov.seen_recently("GET /a")

        # per-host concurrency cap
        gov2 = NoiseGovernor(concurrency_per_host=2, rate_per_sec=500.0, burst=100.0)
        active = 0
        peak = 0

        async def job():
            nonlocal active, peak
            async with gov2.host_slot("h.test"):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.03)
                active -= 1
        await asyncio.gather(*(job() for _ in range(10)))
        assert peak <= 2
        assert gov2.snapshot()["hosts"] == 1

        # host table is bounded (LRU)
        gov3 = NoiseGovernor(max_hosts=16)
        for i in range(100):
            await gov3.wait_turn(f"h{i}.test")
        assert gov3.snapshot()["hosts"] == 16
    asyncio.run(main())
