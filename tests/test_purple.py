"""Purple-team tests: simulated techniques, red finding -> auto rule -> detection,
coverage matrix + markdown, no real containment from simulation."""
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, parse_record
from agentic_kali.egress_guard import EgressGuard, NoiseGovernor
from agentic_kali.respond import ResponseExecutor
from agentic_kali.respond.purple import (coverage_matrix, defense_coverage_markdown,
                                         run_red_finding_scenario, simulate_attack,
                                         synthetic_events)
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, sm):
        self.store = store
        self.scope_manager = sm
        self.egress = EgressGuard(sm)
        self.governor = NoiseGovernor(rate_per_sec=5.0)


@pytest.fixture()
def env(tmp_path):
    st = Store(tmp_path / "purple.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    ex = ResponseExecutor(st, ctx, scope=scope)
    yield st, ctx, scope, eng, ex
    st.close()


DETECTED_TECHNIQUES = ["T1110", "T1059.004", "T1003", "T1190", "T1046", "T1071.004",
                       "T1071", "T1548", "T1136", "T1486", "T1070", "T1562", "T1053.003",
                       "T1021", "T1041", "T1048", "T1105", "T1543", "T1547", "T1098",
                       "T1552", "T1490", "T1222", "T1539", "T1087", "T1568.002"]


@pytest.mark.parametrize("technique", DETECTED_TECHNIQUES)
def test_purple_simulation_detected_for_covered_techniques(env, technique):
    st, ctx, scope, eng, ex = env
    res = simulate_attack(st, eng, technique=technique, asset="10.0.0.5")
    assert res["detected"] is True, f"{technique} should be detected: {res}"
    assert res["observed"] is True
    assert res["alert_ids"] and res["evidence_id"]
    ev = st.get_evidence(res["evidence_id"])
    assert ev and ev["kind"] == "purple_test"
    assert json.loads(ev["body"])["simulated"] is True


def test_purple_simulation_low_signal_observed_only_and_out_of_scope(env):
    st, ctx, scope, eng, ex = env
    # A benign low-confidence single signal is recorded as observed, never alerted.
    from agentic_kali.detect import canonical_event, event_dedupe_id
    eng.add_rule("title: Benign Low Signal\nid: purple-low-001\nlevel: low\nlogsource:\n"
                 "  category: process\ndetection:\n  selection:\n    category: process\n"
                 "    action: benign_marker\n  condition: selection\n"
                 "tags:\n  - attack.t1053.003\n", source="operator")
    ev = canonical_event(ts=time.time(), source_id="t", host="10.0.0.5", asset="10.0.0.5",
                         category="process", action="benign_marker", severity="low",
                         technique="T1053.003", message="benign marker")
    ev["id"] = event_dedupe_id("t", ev["ts"], "benign")
    res = eng.ingest([ev])
    assert res["detections"] and not res["alerts"]
    oos = simulate_attack(st, eng, technique="T1110", asset="198.51.100.5")
    assert oos["out_of_scope"] is True and oos["message"] == "out of scope, no action taken"
    assert not any(t["asset"] == "198.51.100.5"
                   for t in coverage_matrix(st, eng)["matrix"])


def test_purple_simulation_never_executes_real_containment(env):
    st, ctx, scope, eng, ex = env
    ex.policy.set_policy("autonomous_low_risk", confidence_threshold=0.5)
    ex.policy.promote_to_live(ttl_seconds=3600, reason="test")
    res = simulate_attack(st, eng, technique="T1110", asset="10.0.0.5")
    assert res["detected"] is True
    assert st.list_response_actions() == [], "simulation must not execute response actions"
    assert not ctx.egress.is_defensively_denied("203.0.113.250")


def test_red_finding_scenario_generates_rule_and_verifies_detection(env):
    st, ctx, scope, eng, ex = env
    finding = {"finding_id": "F-sqli-1", "asset": "http://10.0.0.5/search",
               "title": "SQL injection in parameter q", "severity": "high",
               "detail": {"param": "q", "payload": "' union select 1--",
                          "url": "http://10.0.0.5/search?q=1"}}
    res = run_red_finding_scenario(st, eng, finding)
    assert res["ok"] is True and res["detected"] is True
    assert res["rule_id"] and "union select" in res["rule_text"]
    rule = st.get_rule(res["rule_id"])
    assert rule and rule["auto_generated"] == 1 and rule["source"] == "red-team-finding"
    assert res["alert_ids"]
    cov = coverage_matrix(st, eng)
    assert any(t["technique"] == "T1190" and t["detected"] >= 1 for t in cov["techniques"])
    assert cov["summary"]["purple_tests"] >= 1


def test_coverage_matrix_and_markdown(env):
    st, ctx, scope, eng, ex = env
    simulate_attack(st, eng, technique="T1110", asset="10.0.0.5")
    simulate_attack(st, eng, technique="T1190", asset="10.0.0.5")
    simulate_attack(st, eng, technique="T1136", asset="10.0.0.6")
    cov = coverage_matrix(st, eng)
    tested = {t["technique"]: t for t in cov["techniques"]}
    assert tested["T1110"]["tests"] >= 1 and tested["T1110"]["detected"] >= 1
    assert "10.0.0.5" in tested["T1110"]["tested_assets"]
    assert "10.0.0.6" in tested["T1136"]["tested_assets"]
    assert cov["summary"]["tested_techniques"] >= 3
    assert cov["summary"]["with_rules"] >= 10
    md = defense_coverage_markdown(st, eng)
    assert "Defense Coverage" in md and "| Technique |" in md and "T1110" in md
    assert "purple_test" in md


def test_coverage_matrix_table_persists_harness_outcomes(env):
    st, ctx, scope, eng, ex = env
    res = simulate_attack(st, eng, technique="T1110", asset="10.0.0.5")
    assert res["detected"] is True
    rows = st.list_coverage_matrix(technique="T1110")
    assert rows and rows[0]["asset"] == "10.0.0.5"
    assert rows[0]["tested"] == 1 and rows[0]["detected"] == 1
    assert rows[0]["evidence_id"] == res["evidence_id"]
    # a missed simulation updates the latest outcome to detected=0
    eng.add_rule("title: Benign Low Signal\nid: purple-low-001\nlevel: low\nlogsource:\n"
                 "  category: process\ndetection:\n  selection:\n    category: process\n"
                 "    action: benign_marker\n  condition: selection\n"
                 "tags:\n  - attack.t1053.003\n", source="operator")
    from agentic_kali.detect import canonical_event, event_dedupe_id
    ev = canonical_event(ts=time.time(), source_id="t", host="10.0.0.5", asset="10.0.0.5",
                         category="process", action="benign_marker", severity="low",
                         technique="T1053.003", message="benign marker")
    ev["id"] = event_dedupe_id("t", ev["ts"], "benign")
    eng.ingest([ev])
    st.upsert_coverage_test("T1053.003", "10.0.0.5", tested=True, detected=False,
                            rule_id="purple-low-001")
    row = st.list_coverage_matrix(technique="T1053.003", asset="10.0.0.5")[0]
    assert row["tested"] == 1 and row["detected"] == 0


def test_synthetic_events_are_canonical_and_safe(env):
    evs = synthetic_events("T1190", "10.0.0.5")
    assert evs and all(e["asset"] == "10.0.0.5" for e in evs)
    assert any("union select" in e["message"] for e in evs)
    # no real network traffic is sent: events are pure dicts with provenance marker
    assert all(e["provenance"] == "purple-team-simulation" for e in evs)
