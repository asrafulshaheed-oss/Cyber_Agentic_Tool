"""Persistent case-management tests: owner, comments, merge, SLA metrics."""
import time

import pytest

from agentic_kali.store import Store


def test_case_model_owner_comments_tags_sla(tmp_path):
    st = Store(tmp_path / "cases.db")
    t0 = time.time()
    iid = st.create_incident({
        "title": "Credential theft on db-1", "severity": "high", "asset": "10.0.0.9",
        "owner": "alice", "campaign_id": "CAMP-1", "tags": ["credential", "pii"],
        "confidence": 0.9,
    })
    inc = st.get_incident(iid)
    assert inc["owner"] == "alice" and inc["campaign_id"] == "CAMP-1"
    assert inc["tags"] == ["credential", "pii"] and inc["priority"] == 2
    assert inc["sla_due"] > t0 + 7 * 3600  # high SLA = 8h
    assert inc["comments"] == []

    c1 = st.add_case_comment(iid, "first triage note", actor="alice")
    c2 = st.add_case_comment(iid, "evidence added", actor="bob", kind="evidence")
    assert c1["id"] < c2["id"] and c2["kind"] == "evidence"
    assert [c["body"] for c in st.list_case_comments(iid)] == [
        "first triage note", "evidence added"]
    with pytest.raises(ValueError):
        st.add_case_comment(iid, "   ")
    with pytest.raises(KeyError):
        st.add_case_comment("INC-missing", "x")

    upd = st.assign_case(iid, "carol", actor="alice")
    assert upd["owner"] == "carol"
    assert any(c["kind"] == "assignment" for c in st.list_case_comments(iid))
    # update_incident handles tags alias + new fields
    upd2 = st.update_incident(iid, tags=["credential"], priority=1, campaign_id="CAMP-2")
    assert upd2["tags"] == ["credential"] and upd2["priority"] == 1
    assert upd2["campaign_id"] == "CAMP-2"

    # filters
    assert [x["id"] for x in st.list_incidents(owner="carol")] == [iid]
    assert [x["id"] for x in st.list_incidents(tag="credential")] == [iid]
    assert st.list_incidents(tag="other") == []
    assert [x["id"] for x in st.list_incidents(campaign_id="CAMP-2")] == [iid]


def test_case_merge_duplicate_rules_and_hidden_from_default_list(tmp_path):
    st = Store(tmp_path / "merge.db")
    a = st.create_incident({"title": "dup A", "severity": "low", "asset": "10.0.0.5"})
    b = st.create_incident({"title": "dup B", "severity": "low", "asset": "10.0.0.5"})
    c = st.create_incident({"title": "primary", "severity": "high", "asset": "10.0.0.5"})
    with pytest.raises(ValueError):
        st.merge_case(a, a)
    with pytest.raises(KeyError):
        st.merge_case(a, "INC-nope")
    out = st.merge_case(a, c, actor="alice", note="same root cause")
    assert out["ok"] is True and out["target"]["id"] == c
    assert st.get_incident(a)["merged_into"] == c
    assert out["source"]["merged_into"] == c
    assert a not in [x["id"] for x in st.list_incidents()]
    assert c in [x["id"] for x in st.list_incidents()]
    assert {a, b, c} <= {x["id"] for x in st.list_incidents(include_merged=True)}
    assert any(cm["kind"] == "merge" for cm in st.list_case_comments(c))
    assert any(cm["kind"] == "merge" for cm in st.list_case_comments(a))
    # cannot merge already-merged source, nor into a merged target
    with pytest.raises(ValueError):
        st.merge_case(a, b)
    with pytest.raises(ValueError):
        st.merge_case(b, a)
    st.merge_case(b, c)
    # target lifecycle: close primary, then auto-close merged duplicates
    ev = st.add_evidence(c, "case_merge_test", "x", '{"ok": true}')
    st.transition_incident(c, "triaging", evidence_id=ev)
    st.transition_incident(c, "investigating", evidence_id=ev)
    st.transition_incident(c, "contained", evidence_id=ev)
    st.transition_incident(c, "eradicated", evidence_id=ev)
    st.transition_incident(c, "recovered", evidence_id=ev)
    st.transition_incident(c, "closed", evidence_id=ev)
    assert st.get_incident(a)["status"] == "new"
    closed = st.close_merged_cases(actor="alice")
    assert closed == 2
    assert st.get_incident(a)["status"] == "closed"
    assert st.get_incident(b)["status"] == "closed"
    assert st.close_merged_cases() == 0
    assert st.verify_audit_chain()["ok"]


def test_case_sla_metrics_overdue_due_soon_unassigned(tmp_path):
    st = Store(tmp_path / "sla.db")
    now = time.time()
    overdue = st.create_incident({"title": "overdue", "severity": "critical",
                                  "asset": "10.0.0.5", "sla_due": now - 10})
    due_soon = st.create_incident({"title": "soon", "severity": "high",
                                   "asset": "10.0.0.6", "sla_due": now + 600,
                                   "owner": "alice"})
    later = st.create_incident({"title": "later", "severity": "low",
                                "asset": "10.0.0.7", "sla_due": now + 7200})
    closed = st.create_incident({"title": "closed", "severity": "high",
                                 "asset": "10.0.0.8", "sla_due": now - 5})
    ev = st.add_evidence(closed, "sla", "x", "{}")
    st.transition_incident(closed, "triaging", evidence_id=ev)
    st.transition_incident(closed, "investigating", evidence_id=ev)
    st.transition_incident(closed, "contained", evidence_id=ev)
    st.transition_incident(closed, "eradicated", evidence_id=ev)
    st.transition_incident(closed, "recovered", evidence_id=ev)
    st.transition_incident(closed, "closed", evidence_id=ev)

    m = st.case_sla_metrics(now=now)
    assert m["open"] == 3
    assert m["overdue"] == 1 and m["overdue_ids"] == [overdue]
    assert m["due_soon"] == 1 and m["due_soon_ids"] == [due_soon]
    assert m["unassigned"] == 2
    assert m["by_owner"] == {"alice": 1}
    assert later  # referenced
    # priority ordering: high priority (lower number) first in list_incidents
    ids = [x["id"] for x in st.list_incidents()]
    assert ids.index(due_soon) < ids.index(later)
