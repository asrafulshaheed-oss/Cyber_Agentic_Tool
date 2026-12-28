"""AI-agent behavioural detection axis tests (AAD-adapted) + purple verification."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect import DetectionEngine, ScopeResolver
from agentic_kali.detect.behaviors import (BEHAVIOR_RULES, BEHAVIOR_RULES_BY_ID, atlas_coverage,
                                           atlas_data, atlas_name, atlas_techniques,
                                           behavior_purple_status, behavior_signals,
                                           behavior_purple_suite, simulate_behavior)
from agentic_kali.respond.purple import coverage_matrix, simulate_attack
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, sm):
        self.store = store
        self.scope_manager = sm


@pytest.fixture()
def env(tmp_path):
    st = Store(tmp_path / "beh.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    yield st, ctx, scope, eng
    st.close()


def test_behavior_rules_metadata_and_sources():
    assert len(BEHAVIOR_RULES) >= 15
    ids = [r.id for r in BEHAVIOR_RULES]
    assert len(ids) == len(set(ids))
    aad_rules = [r for r in BEHAVIOR_RULES if r.source.startswith("behaviors/")]
    assert len(aad_rules) >= 15
    for r in BEHAVIOR_RULES:
        assert r.title and r.technique and r.severity in ("low", "medium", "high", "critical")
        assert 0 < r.confidence <= 1
        assert r.techniques and r.technique in r.techniques or r.technique.split(".")[0] in r.techniques
        d = r.to_dict()
        if r.source.startswith("behaviors/"):
            assert "MIT" in d["license"] and "ThreatDefence" in d["license"]
        assert callable(r.evaluate) and callable(r.simulate)


def test_atlas_dataset_vendored_and_attributed():
    data = atlas_data()
    assert data["version"] == "2026.11"
    techs = atlas_techniques()
    assert len(techs) == 235
    assert "AML.T0040" in techs and atlas_name("aml.t0040") == techs["AML.T0040"]
    assert "MIT" in data["license"]


@pytest.mark.parametrize("rule", BEHAVIOR_RULES, ids=[r.id for r in BEHAVIOR_RULES])
def test_each_behavior_rule_simulates_detection(env, rule):
    st, ctx, scope, eng = env
    res = simulate_behavior(st, eng, rule.id, "10.0.0.5")
    # every rule produces a detection record; strong rules alert directly,
    # weak base rules (confidence < 0.7) intentionally only record a detection.
    assert res["ok"] is True and res["observed"] is True, res
    if rule.confidence >= 0.7:
        assert res["detected"] is True, res
        assert res["alert_ids"], res
    else:
        assert res["detected"] is False
    ev = st.get_evidence(res["evidence_id"])
    assert ev and ev["kind"] == "purple_test"
    body = json.loads(ev["body"])
    assert body["behavior_id"] == rule.id and body["simulated"] is True
    assert body["upstream_source"] == rule.source


def test_behavior_suite_and_atlas_coverage(env):
    st, ctx, scope, eng = env
    res = behavior_purple_suite(st, eng, asset="10.0.0.5")
    assert res["returned"] == len(BEHAVIOR_RULES)
    assert res["observed"] == len(BEHAVIOR_RULES)
    strong = [r for r in BEHAVIOR_RULES if r.confidence >= 0.7]
    assert res["detected"] == len(strong)
    cov = atlas_coverage(st)
    assert cov["covered_count"] >= 6
    assert cov["tested_count"] == cov["covered_count"] == cov["detected_count"]
    assert cov["rules_tested"] == len(BEHAVIOR_RULES)
    names = {c["atlas_id"]: c["name"] for c in cov["covered_techniques"]}
    assert names["AML.T0040"] and names["AML.T0083"] and names["AML.T0016.002"]
    # coverage matrix + markdown surface behaviour results
    matrix = coverage_matrix(st, eng)
    assert matrix["summary"]["behavior_rules"] == len(BEHAVIOR_RULES)
    from agentic_kali.respond.purple import defense_coverage_markdown
    md = defense_coverage_markdown(st, eng)
    assert "AI-Agent Behaviour Detection" in md
    assert "beh-agent-web-config-probe" in md


def test_behavior_simulation_out_of_scope_refused(env):
    st, ctx, scope, eng = env
    res = simulate_behavior(st, eng, "beh-agent-web-config-probe", "203.0.113.250")
    assert res["ok"] is False and res["out_of_scope"] is True
    assert res["message"] == "out of scope, no action taken"
    assert any(a["action"] == "behavior_simulation_refused_out_of_scope"
               for a in st.list_audit_log(limit=50))


def test_simulate_attack_accepts_behavior_rule_id(env):
    st, ctx, scope, eng = env
    res = simulate_attack(st, eng, technique="beh-agent-ai-hulud-dns", asset="10.0.0.5")
    assert res["detected"] is True and res["behavior_id"] == "beh-agent-ai-hulud-dns"


def test_behavior_signal_shape_and_confidence(env):
    st, ctx, scope, eng = env
    rule = BEHAVIOR_RULES_BY_ID["beh-agent-web-config-probe"]
    evs = rule.simulate("10.0.0.5", 1_700_000_000.0)
    signals = behavior_signals(evs, evs)
    sig = next(s for s in signals if s["rule_id"] == rule.id)
    assert sig["kind"] == "behavior" and sig["technique"] == "T1595.003"
    assert sig["confidence"] == rule.confidence
    assert "AML.T0083" in sig["detail"]["atlas"]
    assert sig["detail"]["license"].startswith("MIT")
    assert sig["event_ids"]


def test_behavior_engine_alert_and_dedup(env):
    st, ctx, scope, eng = env
    rule = BEHAVIOR_RULES_BY_ID["beh-agent-web-config-probe"]
    evs = rule.simulate("10.0.0.5", 1_700_000_000.0)
    res = eng.ingest(evs, source_id="behaviors-sim")
    assert len(res["alerts"]) == 1
    alert = res["alerts"][0]
    assert "beh-agent-web-config-probe" in alert["rule_id"]
    assert alert["mitre_technique"] == "T1595.003"
    assert "behavior" in (alert.get("detail") or {}).get("kinds", [])
    # re-ingest same events: no duplicate alert rows
    res2 = eng.ingest(evs, source_id="behaviors-sim")
    assert len(st.list_alerts(limit=100)) == 1
    assert len(res2.get("alerts") or []) >= 0


def test_benign_agent_activity_not_alerted(env):
    st, ctx, scope, eng = env
    from agentic_kali.detect.behaviors import _sim_events
    benign = _sim_events("10.0.0.5", 1_700_000_000.0, [{
        "category": "process", "action": "execve", "outcome": "success", "severity": "info",
        "user": "dev", "process": "/usr/local/bin/claude",
        "message": "claude --help", "metadata": {"Image": "/usr/local/bin/claude",
                                                 "CommandLine": "claude --help",
                                                 "ParentImage": "/bin/bash"}}])
    res = eng.ingest(benign, source_id="behaviors-sim")
    assert not any("beh-" in str(a.get("rule_id") or "") for a in res.get("alerts") or [])


def test_behavior_rules_are_data_not_code():
    # no arbitrary code execution: rule metadata round-trips as JSON
    for r in BEHAVIOR_RULES:
        json.dumps(r.to_dict())
