"""CLI smoke/integration tests for the blue-team commands (siem/detect/incident/
respond/purple/patch/defend)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali import cli


@pytest.fixture()
def blue_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "blue.db"))
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_LLM_PLANNER", "off")
    return tmp_path


def _run(capsys, argv):
    rc = cli.main(argv)
    out = capsys.readouterr().out
    return rc, out


def test_cli_siem_detect_incident_respond_purple_flow(blue_env, capsys):
    log = blue_env / "auth.log"
    log.write_text("\n".join(
        f"Jan  1 10:00:{i:02d} web1 sshd[1]: Failed password for root from "
        f"203.0.113.9 port {40000 + i} ssh2" for i in range(6)) + "\n")

    rc, out = _run(capsys, ["siem", "ingest", str(log), "--kind", "auth", "--source", "auth-cli",
                            "--host", "10.0.0.5", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    data = json.loads(out)
    assert data["summary"]["events"] == 6 and data["summary"]["alerts"] >= 1
    assert data["summary"]["incidents"] >= 1
    alert_id = data["result"]["alerts"][0]["id"]
    inc_id = data["result"]["incidents"][0]["id"]

    rc, out = _run(capsys, ["siem", "events", "--asset", "10.0.0.5", "--allow-ip", "10.0.0.0/24",
                            "--json"])
    assert rc == 0 and len(json.loads(out)) == 6
    rc, out = _run(capsys, ["siem", "health", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["events_total"] == 6

    rc, out = _run(capsys, ["detect", "rules", "list", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and len(json.loads(out)) >= 14
    rc, out = _run(capsys, ["detect", "alerts", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and any(a["id"] == alert_id for a in json.loads(out))
    rc, out = _run(capsys, ["detect", "coverage", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["summary"]["with_rules"] >= 10

    rc, out = _run(capsys, ["incident", "list", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and any(i["id"] == inc_id for i in json.loads(out))
    rc, out = _run(capsys, ["incident", "show", inc_id, "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    inc = json.loads(out)
    assert inc["timeline"] and inc["compliance"]["frameworks"]
    rc, out = _run(capsys, ["incident", "investigate", inc_id, "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "root_cause" in out
    rc, out = _run(capsys, ["incident", "compliance", inc_id, "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "NIST_CSF_2.0" in out

    # response: default observe-only -> proposed; then autonomous -> verified -> rollback
    rc, out = _run(capsys, ["respond", "policy", "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "observe_only" in out
    rc, out = _run(capsys, ["respond", "execute", "block_ip", "--target", "10.0.0.5",
                            "--incident", inc_id, "--confidence", "0.95",
                            "--params", json.dumps({"indicator": "203.0.113.9", "ttl_s": 60}),
                            "--allow-ip", "10.0.0.0/24"])
    assert rc == 1 and "proposed" in out
    rc, out = _run(capsys, ["respond", "policy", "--set", "autonomous_low_risk",
                            "--threshold", "0.5", "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "autonomous_low_risk" in out
    rc, out = _run(capsys, ["respond", "execute", "block_ip", "--target", "10.0.0.5",
                            "--incident", inc_id, "--confidence", "0.95",
                            "--params", json.dumps({"indicator": "203.0.113.9", "ttl_s": 60}),
                            "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "verified" in out
    payload = json.loads(out)
    action_id = payload["action_id"]
    rc, out = _run(capsys, ["respond", "rollback", action_id, "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "rolled_back" in out

    rc, out = _run(capsys, ["respond", "killswitch", "--engage", "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "true" in out.lower()
    rc, out = _run(capsys, ["respond", "killswitch", "--release", "--allow-ip", "10.0.0.0/24"])
    assert rc == 0
    rc, out = _run(capsys, ["respond", "audit", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["chain"]["ok"] is True

    rc, out = _run(capsys, ["purple", "simulate", "T1110", "--asset", "10.0.0.5",
                            "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["detected"] is True
    rc, out = _run(capsys, ["purple", "coverage", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["summary"]["purple_tests"] >= 1

    rc, out = _run(capsys, ["defend", "--alert", alert_id, "--no-llm",
                            "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    loop_res = json.loads(out)
    assert loop_res["ok"] is True and loop_res["steps"]


def test_cli_unified_campaign_and_kpis(blue_env, capsys):
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope

    log = blue_env / "auth.log"
    log.write_text("\n".join(
        f"Jan  1 10:00:{i:02d} web1 sshd[1]: Failed password for root from "
        f"203.0.113.9 port {40000 + i} ssh2" for i in range(6)) + "\n")
    rc, out = _run(capsys, ["siem", "ingest", str(log), "--kind", "auth", "--source", "auth-cli",
                            "--host", "10.0.0.5", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    data = json.loads(out)
    alert_id = data["result"]["alerts"][0]["id"]

    # combined objective -> red + blue sub-plans, durable campaign
    rc, out = _run(capsys, ["campaign", "plan", "assess", "and", "harden", "this", "asset",
                            "--target", "10.0.0.5", "--allow-ip", "10.0.0.0/24",
                            "--no-llm", "--json"])
    assert rc == 0
    plan = json.loads(out)
    assert plan["mode"] == "combined" and plan["campaign_id"]
    doms = [s["domain"] for s in plan["subplans"]]
    assert "red" in doms and "blue" in doms
    cid = plan["campaign_id"]

    # a verified finding with no rule appears -> replan adds a purple sub-plan
    ctx = build_runtime(Settings(), Scope(allowed_ips=["10.0.0.0/24"]))
    ctx.store.add_finding("A-cli", {
        "asset": "10.0.0.5", "title": "Obfuscated payload detected",
        "severity": "high", "status": "verified"})
    ctx.store.close()
    rc, out = _run(capsys, ["campaign", "replan", cid, "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    replanned = json.loads(out)
    assert any(c["action"] == "add_subplan" and c["domain"] == "purple"
               for c in replanned.get("replan_changes") or [])

    rc, out = _run(capsys, ["campaign", "show", cid, "--json"])
    assert rc == 0 and json.loads(out)["mode"] == "combined"
    rc, out = _run(capsys, ["campaign", "list", "--json"])
    assert rc == 0 and any(c["id"] == cid for c in json.loads(out))

    # unified run: blue triage of the live alert, governed defender loop
    rc, out = _run(capsys, ["campaign", "run", "triage", "this", "alert",
                            "--alert-id", alert_id, "--no-llm", "--max-rounds", "1",
                            "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    run = json.loads(out)
    assert run["ok"] is True and run["mode"] == "blue"
    assert run["rounds"][0]["results"][0]["domain"] == "blue"
    # durable Tier-1 hierarchy intents persisted under the campaign
    from agentic_kali.cli import build_runtime
    ctx2 = build_runtime(Settings(), Scope(allowed_ips=["10.0.0.0/24"]))
    hi = ctx2.store.list_intents(task_id=run["campaign_id"], limit=20)
    ctx2.store.close()
    assert hi and all(i["payload"].get("tier") == 1 and
                      i["payload"].get("parent_campaign") == run["campaign_id"] for i in hi)
    # resume of an already-completed campaign is a clean no-op JSON result
    rc, out = _run(capsys, ["campaign", "resume", run["campaign_id"], "--no-llm",
                            "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    resumed = json.loads(out)
    assert resumed["rounds"] == [] and "already" in resumed["stop_reason"]

    # out-of-scope target refused deterministically
    rc, out = _run(capsys, ["campaign", "run", "pentest", "this", "target",
                            "--target", "198.51.100.9", "--allow-ip", "10.0.0.0/24",
                            "--no-llm", "--json"])
    assert rc == 1
    oos = json.loads(out)
    assert oos.get("out_of_scope") is True
    assert oos.get("message") == "out of scope, no action taken"

    # KPIs surface (after one purple validation run)
    rc, out = _run(capsys, ["purple", "simulate", "T1110", "--asset", "10.0.0.5",
                            "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["detected"] is True
    rc, out = _run(capsys, ["kpis", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    k = json.loads(out)
    assert k["alerts_total"] >= 1 and "mttr_by_tier" in k
    assert "red_to_blue_feedback" in k and k["rule_totals"]["purple_tests"] >= 1
    rc, out = _run(capsys, ["kpis", "--allow-ip", "10.0.0.0/24"])
    assert rc == 0 and "MTTD" in out and "red->blue feedback" in out


def test_cli_patch_suggest_and_list(blue_env, capsys):
    from agentic_kali.security import Scope
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    ctx = build_runtime(Settings(), Scope(allow_localhost=True))
    aid = ctx.store.create_assessment("red", {"targets": ["10.0.0.5"]})
    fid = ctx.store.add_finding(aid, {
        "asset": "http://10.0.0.5/search", "title": "SQL injection in q", "severity": "high",
        "confidence": 0.9, "validation_status": "validated",
        "detail": {"param": "q", "url": "http://10.0.0.5/search?q=1",
                   "payload": "' union select 1--"}})
    ctx.store.close()
    rc, out = _run(capsys, ["patch", "suggest", fid, "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0
    patch = json.loads(out)
    assert patch["auto_applied"] is False and patch["change_type"] == "source_diff"
    rc, out = _run(capsys, ["patch", "list", "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and any(p["patch_id"] == patch["patch_id"] for p in json.loads(out))
    rc, out = _run(capsys, ["purple", "scenario", fid, "--allow-ip", "10.0.0.0/24", "--json"])
    assert rc == 0 and json.loads(out)["detected"] is True
