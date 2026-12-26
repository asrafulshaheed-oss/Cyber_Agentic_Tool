"""Outcome metrics tests."""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.metrics import collect_run_metrics
from agentic_kali.planner_loop import planner_task_id
from agentic_kali.store import Store


def test_collect_run_metrics_measures_real_outcomes(tmp_path):
    st = Store(tmp_path / "metrics.db")
    aid = st.create_assessment("measure me", {"targets": ["http://127.0.0.1:9/"]})
    ptid = planner_task_id(aid)
    st.put_task(aid, {"task_id": ptid, "agent_type": "planner", "objective": "measure me",
                      "status": "running", "payload": {"recoveries": 2}, "attempts": 0})
    st.create_budget(ptid, aid, max_turns=10, max_tool_calls=10, max_requests=50)
    st.increment_budget(ptid, requests=12, tokens=600)
    n1 = st.ensure_node(aid, "endpoint", "http://127.0.0.1:9/search", target="http://127.0.0.1:9/")
    fid = st.add_finding(aid, {"asset": "http://127.0.0.1:9/search", "title": "Reflected XSS",
                               "severity": "high", "confidence": 0.9})
    st.conn.execute("UPDATE findings SET status='verified', verified=1, updated=? WHERE id=?",
                    (time.time(), fid))
    st.conn.commit()
    # Two identical investigations + one distinct -> duplicate rate 1/3.
    for i, (kind, target, tech) in enumerate([("probe", "u", "xss"), ("probe", "u", "xss"),
                                              ("probe", "u", "sqli")]):
        iid = st.add_intent(ptid, aid, kind, target, f"obj {i}", payload={"technique": tech,
                                                                          "step_id": f"s{i}"})
        st.finish_intent(iid, "completed")
    st.add_trace(aid, kind="evidence_validation", worker="validator", tool="EvidenceValidator",
                 status="verified")
    st.add_trace(aid, kind="evidence_validation", worker="validator", tool="EvidenceValidator",
                 status="rejected")
    m = collect_run_metrics(st, aid, ptid, recoveries=2)
    assert m["findings_total"] == 1 and m["findings_verified"] == 1
    assert m["time_to_first_discovery_s"] is not None and m["time_to_first_discovery_s"] >= 0
    assert m["time_to_first_verified_s"] is not None
    assert m["evidence_validation"]["accepted"] == 1
    assert m["evidence_validation"]["rejected"] == 1
    assert m["evidence_validation"]["reproduced_rate"] == 0.5
    assert m["duplicate_intents"] == 1
    assert abs(m["duplicate_investigation_rate"] - 1 / 3) < 1e-3
    assert m["requests_total"] == 12 and m["tokens_total"] == 600
    assert m["requests_per_verified_finding"] == 12.0
    assert m["tokens_per_verified_finding"] == 600.0
    assert m["peak_rss_mb"] > 0 and m["cpu_user_s"] >= 0
    assert m["recoveries"] == 2
    assert m["wall_clock_s"] >= 0
    st.close()
