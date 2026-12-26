"""Progress tracker tests: evidence, graph, hypotheses, coverage and stalls."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.progress import ProgressMetrics, progress_reasons
from agentic_kali.store import Store


def _snap(store, aid, ptid, graph=None, findings=None, targets=None):
    targets = targets or ["http://127.0.0.1:9/"]
    return SimpleNamespace(
        graph=graph or store.graph(aid),
        findings=findings if findings is not None else store.finding_records(aid, include_suspected=True),
        evidence_count=store.evidence_count(aid),
        completed_hypotheses=sum(
            v for k, v in store.hypothesis_counts(ptid).items()
            if k in ("completed", "exhausted")),
        coverage=store.coverage_counts(aid),
        assets=[a for t in targets for a in store.list_assets(t)],
    )


def test_new_evidence_alone_counts_as_progress(tmp_path):
    store = Store(tmp_path / "p.db")
    aid = store.create_assessment("obj", {})
    ptid = "P-" + aid
    store.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "obj",
                         "status": "running", "payload": {}, "attempts": 0})
    s1 = _snap(store, aid, ptid)
    m1 = ProgressMetrics.from_snapshot(s1)
    store.add_evidence(aid, "proof", "http://127.0.0.1:9/", "raw proof bytes")
    s2 = _snap(store, aid, ptid)
    m2 = ProgressMetrics.from_snapshot(s2)
    assert m2.evidence == m1.evidence + 1
    assert m2.signature() != m1.signature()
    assert "evidence+1" in progress_reasons(m1, m2)
    store.close()


def test_completed_hypothesis_and_coverage_count_as_progress(tmp_path):
    store = Store(tmp_path / "p2.db")
    aid = store.create_assessment("obj", {})
    ptid = "P-" + aid
    store.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "obj",
                         "status": "running", "payload": {}, "attempts": 0})
    m0 = ProgressMetrics.from_snapshot(_snap(store, aid, ptid))
    store.ensure_node(aid, "endpoint", "http://127.0.0.1:9/search", target="http://127.0.0.1:9/")
    store.ensure_node(aid, "param", "http://127.0.0.1:9/search#q", target="http://127.0.0.1:9/")
    iid = store.add_intent(ptid, aid, "exploit_attempt", "http://127.0.0.1:9/search", "test xss",
                           payload={"technique": "xss", "step_id": "exploit:x"})
    store.finish_intent(iid, "exhausted", error="no reflection")
    m1 = ProgressMetrics.from_snapshot(_snap(store, aid, ptid))
    assert m1.completed_hypotheses == 1
    assert m1.coverage_endpoints == 1 and m1.coverage_params == 1
    assert m1.signature() != m0.signature()
    reasons = progress_reasons(m0, m1)
    assert "completed_hypotheses+1" in reasons and "coverage_params+1" in reasons
    store.close()


def test_finding_lifecycle_advances_signature_and_stall_is_detected(tmp_path):
    store = Store(tmp_path / "p3.db")
    aid = store.create_assessment("obj", {})
    ptid = "P-" + aid
    store.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "obj",
                         "status": "running", "payload": {}, "attempts": 0})
    fid = store.add_finding(aid, {"asset": "http://127.0.0.1:9/", "title": "XSS",
                                  "severity": "high", "confidence": 0.9})
    m0 = ProgressMetrics.from_snapshot(_snap(store, aid, ptid))
    assert m0.findings == 1 and m0.verified_findings == 0
    store.conn.execute("UPDATE findings SET status='verified', verified=1 WHERE id=?", (fid,))
    store.conn.commit()
    m1 = ProgressMetrics.from_snapshot(_snap(store, aid, ptid))
    assert m1.verified_findings == 1 and m1.signature() != m0.signature()
    # Two identical wake snapshots (traces/todos/intents excluded) are a stall.
    s = _snap(store, aid, ptid)
    assert ProgressMetrics.from_snapshot(s).signature() == ProgressMetrics.from_snapshot(s).signature()
    assert progress_reasons(m1, m1) == []
    store.close()
