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


def test_collect_blue_kpis_mttd_mttr_rule_tp_fp_and_red_blue_feedback(tmp_path):
    import json

    from agentic_kali.metrics import collect_blue_kpis

    st = Store(tmp_path / "kpis.db")
    now = time.time()
    # Event 12s before the alert it triggers -> MTTD ~= 12s.
    st.add_events([{"id": "E-kpi-1", "source_id": "auth", "ts": now - 12.0,
                    "category": "authentication", "action": "ssh_failed",
                    "severity": "medium", "asset": "10.0.0.5", "host": "10.0.0.5",
                    "raw_preview": "Failed password", "message": "Failed password",
                    "in_scope": 1, "technique": "T1110"}])
    inc_tp = st.create_incident({"title": "real brute force", "asset": "10.0.0.5",
                                 "status": "investigating", "severity": "high"})
    inc_fp = st.create_incident({"title": "benign scan", "asset": "10.0.0.5",
                                 "status": "false_positive", "severity": "low"})
    st.add_alert({"id": "AL-kpi-tp", "title": "SSH brute force", "asset": "10.0.0.5",
                  "status": "new", "severity": "high", "rule_id": "sigma-ssh-bruteforce-001",
                  "confidence": 0.9, "incident_id": inc_tp, "event_ids": ["E-kpi-1"],
                  "mitre_technique": "T1110"})
    st.add_alert({"id": "AL-kpi-fp", "title": "Weak signal", "asset": "10.0.0.5",
                  "status": "new", "severity": "low", "rule_id": "rule-weak",
                  "confidence": 0.6, "incident_id": inc_fp, "event_ids": ["E-kpi-1"]})
    # Purple-team evidence: one verified detection, one missed rule.
    st.add_evidence("", "purple_test", "T1110@10.0.0.5", json.dumps(
        {"technique": "T1110", "asset": "10.0.0.5", "detected": True,
         "rule_ids": ["sigma-ssh-bruteforce-001"]}))
    st.add_evidence("", "purple_test", "T1110@10.0.0.5", json.dumps(
        {"technique": "T1110", "asset": "10.0.0.5", "detected": False,
         "rule_ids": ["rule-weak"]}))
    # Response actions: 2s in SAFE tier, 5s in CAUTION tier.
    st.add_response_action({"id": "RA-safe", "action": "notify_user", "target": "10.0.0.5",
                            "risk_class": "SAFE", "outcome": "verified",
                            "executed_at": now + 2.0, "verified": True})
    st.add_response_action({"id": "RA-caution", "action": "isolate_host", "target": "10.0.0.5",
                            "risk_class": "CAUTION", "outcome": "executed",
                            "executed_at": now + 5.0})
    # Red finding on 10.0.0.5 has a later blue alert on the same asset;
    # finding on 10.0.0.9 has none (feedback rate 1/2).
    st.add_finding("A-1", {"asset": "10.0.0.5", "title": "SQLi", "severity": "high",
                           "status": "verified"})
    st.add_finding("A-2", {"asset": "10.0.0.9", "title": "XSS", "severity": "medium",
                           "status": "suspected"})
    kpi = collect_blue_kpis(st)
    assert kpi["alerts_total"] == 2 and kpi["incidents_total"] == 2
    assert kpi["mttd"]["samples"] == 2
    assert 10.0 <= kpi["mttd"]["mean_s"] <= 20.0
    safe = kpi["mttr_by_tier"]["SAFE"]
    assert safe["verified"] == 1 and 1.0 <= safe["mean_s"] <= 3.0
    caution = kpi["mttr_by_tier"]["CAUTION"]
    assert caution["executed"] == 1 and 4.0 <= caution["mean_s"] <= 6.0
    good = kpi["rules"]["sigma-ssh-bruteforce-001"]
    assert good["true_positive"] == 1 and good["false_positive"] == 0
    assert good["triage_precision"] == 1.0
    assert good["purple_tests"] == 1 and good["purple_detection_rate"] == 1.0
    weak = kpi["rules"]["rule-weak"]
    assert weak["false_positive"] == 1 and weak["triage_precision"] == 0.0
    assert weak["purple_detected"] == 0 and weak["purple_missed"] == 1
    assert kpi["rule_totals"]["alerts_true_positive"] == 1
    assert kpi["rule_totals"]["alerts_false_positive"] == 1
    fb = kpi["red_to_blue_feedback"]
    assert fb["findings_total"] == 2 and fb["findings_with_later_alert"] == 1
    assert fb["feedback_rate"] == 0.5
    st.close()
