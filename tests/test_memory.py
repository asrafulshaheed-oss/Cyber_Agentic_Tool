"""Memory tests: provenance, confidence, expiry, dedupe and target isolation."""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali import extensibility as ex
from agentic_kali.store import Store


def test_memory_provenance_confidence_and_dedupe(tmp_path):
    st = Store(tmp_path / "mem.db")
    mid1 = st.put_memory("http://a.test/", "login", "Login form reflects q unsafely",
                         tags="xss", source="recon", confidence=0.4, client="client-a")
    # Duplicate knowledge under a different key collapses into the same row.
    mid2 = st.put_memory("http://a.test/", "other-key", "login form   reflects Q unsafely",
                         source="validator", confidence=0.9)
    assert mid2 == mid1
    rows = st.list_memory("http://a.test/")
    assert len(rows) == 1
    row = rows[0]
    assert row["source"] == "validator" and abs(row["confidence"] - 0.9) < 1e-9
    assert row["use_count"] >= 1 and row["target"] == "http://a.test/"
    assert len(row["content_hash"]) == 64
    st.close()


def test_memory_expiry_purge_and_include_expired(tmp_path):
    st = Store(tmp_path / "mem2.db")
    st.put_memory("proj", "fresh", "fresh note about headers", ttl_s=3600)
    st.put_memory("proj", "stale", "stale note about headers", ttl_s=10, now=1000.0)
    live = st.list_memory("proj")
    assert {r["mem_key"] for r in live} == {"fresh"}
    assert {r["mem_key"] for r in st.search_memory("headers", scope="proj")} == {"fresh"}
    allrows = st.list_memory("proj", include_expired=True)
    assert {r["mem_key"] for r in allrows} == {"fresh", "stale"}
    removed = st.purge_expired_memory()
    assert removed == 1
    assert {r["mem_key"] for r in st.list_memory("proj", include_expired=True)} == {"fresh"}
    st.close()


def test_memory_target_isolation_and_confidence_ranking(tmp_path):
    st = Store(tmp_path / "mem3.db")
    ex.remember(st, "missing CSP header observed on alpha", scope="http://alpha.test/",
                key="csp", source="recon", confidence=0.4)
    ex.remember(st, "missing CSP header observed on alpha verified", scope="http://alpha.test/",
                key="csp2", source="validator", confidence=0.95)
    ex.remember(st, "missing CSP header observed on beta", scope="http://beta.test/",
                key="csp", source="recon", confidence=0.9)
    ex.remember(st, "project wide note about CSP header", scope="project", key="proj",
                source="operator", confidence=0.7)
    ex.remember(st, "other client assessment CSP header", scope="assessment:other",
                key="other", source="recon", confidence=0.9)
    rows = ex.relevant_memory(st, "missing CSP header on alpha", ["http://alpha.test/"], limit=10)
    scopes = {r["scope"] for r in rows}
    assert "http://alpha.test/" in scopes and "project" in scopes
    assert "http://beta.test/" not in scopes
    assert "assessment:other" not in scopes
    # All returned rows carry provenance/confidence/freshness metadata.
    for r in rows:
        assert r["untrusted"] is True and "confidence" in r and "source" in r
    # Higher-confidence note outranks the low-confidence note for same overlap.
    alpha_rows = [r for r in rows if r["scope"] == "http://alpha.test/"]
    assert alpha_rows[0]["confidence"] == 0.95
    # Explicit scope allows that assessment's own notes only.
    rows2 = ex.relevant_memory(st, "other client assessment CSP header",
                               ["http://alpha.test/"], scope="assessment:other", limit=10)
    assert any(r["scope"] == "assessment:other" for r in rows2)
    st.close()


def test_compact_memory_purges_expired_first(tmp_path):
    st = Store(tmp_path / "mem4.db")
    st.put_memory("proj", "stale", "expired note", ttl_s=5, now=1000.0)
    st.put_memory("proj", "live", "live note")
    res = ex.compact_memory(st, keep_per_scope=10)
    assert res["removed"] >= 1
    assert {r["mem_key"] for r in st.list_memory("proj", include_expired=True)} == {"live"}
    st.close()
