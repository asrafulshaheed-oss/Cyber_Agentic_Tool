"""External-integration allowlist + combined privilege-gate tests."""
import pytest

from agentic_kali import integration_policy as ip
from agentic_kali.store import Store


def _store(tmp_path):
    return Store(tmp_path / "int.db")


def test_default_deny_and_register_validation(tmp_path):
    st = _store(tmp_path)
    res = ip.authorize(st, "unknown-siem", "query", endpoint="https://siem.example/api")
    assert res["allowed"] is False and res["decision"] == "deny"
    assert any("not in allowlist" in r for r in res["reasons"])
    assert any(a["action"] == "integration_denied" for a in st.list_audit_log(limit=20))
    with pytest.raises(ValueError):
        ip.register_system(st, "", endpoint="https://x.test")
    with pytest.raises(ValueError):
        ip.register_system(st, "wild", endpoint="https://*.example/api")
    with pytest.raises(ValueError):
        ip.register_system(st, "wildhost", host="*.example")
    with pytest.raises(ValueError):
        ip.register_system(st, "nowhere")
    with pytest.raises(ValueError):
        ip.register_system(st, "baddir", endpoint="https://x.test", direction="sideways")
    with pytest.raises(KeyError):
        ip.update_system(st, "missing", enabled=False)
    with pytest.raises(KeyError):
        ip.revoke_system(st, "missing")


def test_register_match_capabilities_direction_and_exact_target(tmp_path):
    st = _store(tmp_path)
    row = ip.register_system(st, "wazuh", kind="siem",
                             endpoint="https://wazuh.example:9200/api/alerts",
                             capabilities=["Query", "read"],
                             direction="egress", note="prod SIEM")
    assert row["system"] == "wazuh" and row["host"] == "wazuh.example"
    assert row["capabilities"] == ["query", "read"]
    assert row["enabled"] is True and row["state_changing"] is False
    # exact match succeeds
    ok = ip.authorize(st, "wazuh", "query",
                      endpoint="https://wazuh.example:9200/api/alerts")
    assert ok["allowed"] is True and ok["decision"] == "allow"
    assert ok["reasons"] == [] and ok["drift"]["drift"] is False
    assert any(a["action"] == "integration_allowed" for a in st.list_audit_log(limit=20))
    # omitted target binds to registered endpoint/host
    ok2 = ip.authorize(st, "wazuh", "read")
    assert ok2["allowed"] is True
    # endpoint drift (different path) denied
    d1 = ip.authorize(st, "wazuh", "query",
                      endpoint="https://wazuh.example:9200/api/users")
    assert d1["allowed"] is False and "endpoint drift" in " ".join(d1["reasons"])
    # lookalike / subdomain host denied (no suffix matching)
    d2 = ip.authorize(st, "wazuh", "query",
                      endpoint="https://sub.wazuh.example:9200/api/alerts")
    assert d2["allowed"] is False and "host drift" in " ".join(d2["reasons"])
    # capability not granted
    d3 = ip.authorize(st, "wazuh", "delete_index",
                      endpoint="https://wazuh.example:9200/api/alerts")
    assert d3["allowed"] is False and "not granted" in " ".join(d3["reasons"])
    # direction mismatch
    d4 = ip.authorize(st, "wazuh", "query",
                      endpoint="https://wazuh.example:9200/api/alerts",
                      direction="ingress")
    assert d4["allowed"] is False and "direction" in " ".join(d4["reasons"])
    # host-bound allowlist (no endpoint) matches any path on that exact host
    ip.register_system(st, "edr", kind="edr", host="edr.example",
                       capabilities=["isolate"])
    hok = ip.authorize(st, "edr", "isolate", endpoint="https://edr.example/v1/host/x")
    assert hok["allowed"] is True
    hbad = ip.authorize(st, "edr", "isolate", endpoint="https://edr.example.evil.test/x")
    assert hbad["allowed"] is False
    # disabled / revoked entry denied
    ip.revoke_system(st, "edr", reason="maintenance")
    rev = ip.authorize(st, "edr", "isolate", endpoint="https://edr.example/v1/x")
    assert rev["allowed"] is False and "disabled" in " ".join(rev["reasons"])
    # list / summary / update / unregister
    assert {r["system"] for r in ip.list_systems(st)} == {"wazuh", "edr"}
    assert [r["system"] for r in ip.list_systems(st, enabled=True)] == ["wazuh"]
    summ = ip.integration_summary(st)
    assert summ["total"] == 2 and summ["enabled"] == 1
    upd = ip.update_system(st, "edr", enabled=True, capabilities=["isolate", "status"])
    assert upd["enabled"] is True and upd["capabilities"] == ["isolate", "status"]
    assert ip.unregister_system(st, "edr") is True
    assert ip.unregister_system(st, "edr") is False
    assert ip.get_system(st, "edr") is None
    assert st.verify_audit_chain()["ok"]


def test_state_changing_requires_approval_and_permission(tmp_path):
    st = _store(tmp_path)
    ip.register_system(st, "ticketing", kind="ticketing",
                       endpoint="https://tickets.example/api/tickets",
                       capabilities=["create", "close"], state_changing=True)
    no_approval = ip.authorize(st, "ticketing", "create",
                               endpoint="https://tickets.example/api/tickets")
    assert no_approval["allowed"] is False
    assert no_approval["decision"] == "needs_approval"
    assert "approval" in " ".join(no_approval["reasons"])
    assert any(a["action"] == "integration_needs_approval"
               for a in st.list_audit_log(limit=20))
    approved = ip.authorize(st, "ticketing", "create",
                            endpoint="https://tickets.example/api/tickets",
                            approved=True)
    assert approved["allowed"] is True and approved["state_changing"] is True
    # entry that does NOT permit state-changing actions cannot be unlocked by approval
    ip.register_system(st, "readonly-siem", endpoint="https://siem.example/api",
                       capabilities=["close"], state_changing=False)
    denied = ip.authorize(st, "readonly-siem", "close",
                          endpoint="https://siem.example/api",
                          state_changing=True, approved=True)
    assert denied["allowed"] is False
    assert "does not permit state-changing" in " ".join(denied["reasons"])
    # read call on a state-changing allowlist entry still requires approval
    read = ip.authorize(st, "ticketing", "create",
                        endpoint="https://tickets.example/api/tickets",
                        state_changing=False)
    assert read["decision"] == "needs_approval"


def test_combined_gate_with_privilege_gate(tmp_path):
    st = _store(tmp_path)
    ip.register_system(st, "firewall", kind="firewall",
                       endpoint="https://fw.example/api/rules",
                       capabilities=["apply"], direction="egress")
    # SAFE local command passes privilege gate and integration gate
    safe = ip.authorize(st, "firewall", "apply",
                        endpoint="https://fw.example/api/rules",
                        privilege_argv=["ls", "-la"])
    assert safe["allowed"] is True
    assert safe["privilege"]["level"] == "SAFE"
    # CAUTION privilege command requires approval even if integration is read-only
    caution = ip.authorize(st, "firewall", "apply",
                           endpoint="https://fw.example/api/rules",
                           privilege_argv=["apt-get", "install", "-y", "nmap"])
    assert caution["allowed"] is False and caution["decision"] == "needs_approval"
    assert caution["privilege"]["needs_approval"] is True
    caution_ok = ip.authorize(st, "firewall", "apply",
                              endpoint="https://fw.example/api/rules",
                              privilege_argv=["apt-get", "install", "-y", "nmap"],
                              approved=True)
    assert caution_ok["allowed"] is True and caution_ok["privilege"]["level"] == "CAUTION"
    # DESTRUCTIVE privilege command is denied even when approved
    doomed = ip.authorize(st, "firewall", "apply",
                          endpoint="https://fw.example/api/rules",
                          privilege_argv=["rm", "-rf", "/etc"], approved=True)
    assert doomed["allowed"] is False and doomed["decision"] == "deny"
    assert doomed["privilege"]["level"] == "DESTRUCTIVE"
    assert "privilege gate denied" in " ".join(doomed["reasons"])
    # both gates must pass: wrong capability fails even with SAFE command
    wrong_cap = ip.authorize(st, "firewall", "reboot",
                             endpoint="https://fw.example/api/rules",
                             privilege_argv=["ls"], approved=True)
    assert wrong_cap["allowed"] is False


def test_check_drift(tmp_path):
    st = _store(tmp_path)
    missing = ip.check_drift(st, "nope", endpoint="https://x.test")
    assert missing["drift"] is True and "default deny" in missing["reason"]
    ip.register_system(st, "siem", endpoint="https://siem.example/api", host="siem.example",
                       capabilities=["query"])
    assert ip.check_drift(st, "siem", endpoint="https://siem.example/api")["drift"] is False
    assert ip.check_drift(st, "siem", host="siem.example")["drift"] is False
    assert ip.check_drift(st, "siem", endpoint="https://siem.example/api/v2")["drift"] is True
    assert ip.check_drift(st, "siem", host="other.example")["drift"] is True
    ip.revoke_system(st, "siem", reason="drift test")
    d = ip.check_drift(st, "siem", endpoint="https://siem.example/api")
    assert d["drift"] is True and "disabled" in d["reason"]
