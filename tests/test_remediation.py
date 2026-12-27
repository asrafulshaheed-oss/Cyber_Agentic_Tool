"""Remediation / patch-suggestion pipeline tests (never auto-applied)."""
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentic_kali.detect import DetectionEngine, ScopeResolver
from agentic_kali.respond.remediation import (apply_to_staging, cvss_for, list_patch_suggestions,
                                              parse_cve, suggest_patch, tag_finding_cve)
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store


class _Ctx:
    def __init__(self, store, sm):
        self.store = store
        self.scope_manager = sm


@pytest.fixture()
def env(tmp_path):
    st = Store(tmp_path / "patch.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allowed_domains=["app.test"],
                            allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    yield st, ctx, eng, tmp_path
    st.close()


def _finding(st, **kw):
    aid = st.create_assessment("red", {"targets": ["10.0.0.5"]})
    base = {"asset": "http://10.0.0.5/app", "title": "Finding", "severity": "high",
            "confidence": 0.9, "validation_status": "validated",
            "detail": {"param": "q", "url": "http://10.0.0.5/app?q=1", "payload": "x"}}
    base.update(kw)
    fid = st.add_finding(aid, base)
    return st.get_finding(fid)


def test_patch_suggestions_for_each_finding_class(env):
    st, ctx, eng, tmp_path = env
    cases = [
        ({"title": "SQL injection in q"}, "source_diff", "parameterized"),
        ({"title": "Reflected XSS in q", "detail": {"param": "q", "payload": "<script>"}},
         "source_diff", "escape"),
        ({"title": "Path traversal in file", "detail": {"param": "file", "payload": "../"}},
         "source_diff", "realpath"),
        ({"title": "Open redirect in next", "detail": {"param": "next"}},
         "source_diff", "redirect"),
        ({"title": "SSRF in url", "detail": {"param": "url", "payload": "http://169.254.169.254"}},
         "source_diff", "scheme"),
        ({"title": "Missing security header CSP", "detail": {}},
         "config_change", "add_header"),
        ({"title": "Vulnerable dependency requests CVE-2024-35195",
          "detail": {"package": "requests", "version": "2.25.0", "fixed_version": "2.32.3"}},
         "dependency_bump", "requests=="),
        ({"title": "Weak configuration issue", "detail": {}}, "config_change", "hardened"),
    ]
    for override, want_type, needle in cases:
        f = _finding(st, **override)
        p = suggest_patch(st, f, engine=eng)
        assert p["change_type"] == want_type, f"{override['title']} -> {p['change_type']}"
        assert needle in p["diff"], f"{override['title']} diff missing {needle}"
        assert p["auto_applied"] is False and p["production_touched"] is False
        assert p["requires_human_review"] is True
        assert p["root_cause"] and p["rollback"] and p["validation_steps"]
        assert p["detection_rule"] and p["retest_plan"]
        assert p["patch_id"] and p["evidence_id"]
        assert st.get_evidence(p["evidence_id"])["kind"] == "patch_suggestion"
    rows = list_patch_suggestions(st)
    assert len(rows) >= len(cases)
    assert all(r["auto_applied"] is False for r in rows)
    assert st.verify_audit_chain()["ok"]


def test_patch_uses_user_field_when_param_missing(env):
    st, ctx, eng, tmp_path = env
    fid = st.add_finding("A-auth", {
        "asset": "http://10.0.0.5/doLogin", "title": "SQL injection authentication bypass in login form (uid)",
        "severity": "high", "detail": {"user_field": "uid", "password_field": "passw",
                                       "payload": "admin'-- -", "url": "http://10.0.0.5/doLogin"}})
    f = st.get_finding(fid)
    patch = suggest_patch(st, f, engine=eng)
    assert "uid" in patch["root_cause"]
    assert "WHERE uid = ?" in patch["diff"]
    assert "input" not in patch["root_cause"]


def test_cve_and_cvss_tagging(env):
    st, ctx, eng, tmp_path = env
    assert parse_cve("vuln CVE-2024-35195 in requests") == "CVE-2024-35195"
    assert cvss_for({"severity": "critical"})["score"] == 9.8
    assert cvss_for({"severity": "low"})["score"] == 3.1
    f = _finding(st, title="Vulnerable dependency CVE-2023-12345",
                 detail={"package": "x", "version": "1.0.0"})
    fid = f["finding_id"]
    tagged = tag_finding_cve(st, fid)
    assert tagged["cve"] == "CVE-2023-12345" and tagged["cvss"]["score"] == 8.1
    f2 = st.get_finding(fid)
    assert f2["cve"] == "CVE-2023-12345" and f2["cvss"]["score"] == 8.1
    p = suggest_patch(st, f2, engine=eng)
    assert p["cve"] == "CVE-2023-12345" and p["cvss"]["score"] == 8.1


def test_apply_to_staging_never_touches_production(env):
    st, ctx, eng, tmp_path = env
    f = _finding(st, title="SQL injection in q")
    patch = suggest_patch(st, f, engine=eng)
    pid = patch["patch_id"]
    staging = tmp_path / "staging"
    staging.mkdir()
    # production override refused
    r0 = apply_to_staging(st, pid, staging_dir=str(staging), allow_production=True)
    assert r0["applied"] is False and "production" in r0["error"]
    # nonexistent staging dir refused
    r1 = apply_to_staging(st, pid, staging_dir=str(tmp_path / "nope"))
    assert r1["applied"] is False
    # valid staging copy: writes diff/remediation, runs test cmd, never touches production
    r2 = apply_to_staging(st, pid, staging_dir=str(staging),
                          test_cmd=[sys.executable, "-c", "print('ok')"])
    assert r2["applied"] is True and r2["production_touched"] is False
    assert r2["tests"]["ran"] is True and r2["tests"]["passed"] is True
    out_dir = Path(r2["output_dir"])
    assert (out_dir / "change.diff").read_text() == patch["diff"]
    assert json.loads((out_dir / "remediation.json").read_text())["patch_id"] == pid
    # apply_to_staging also accepts the evidence id
    r2b = apply_to_staging(st, patch["evidence_id"], staging_dir=str(staging))
    assert r2b["applied"] is True and r2b["patch_id"] == pid
    # failing test command is reported honestly
    r3 = apply_to_staging(st, pid, staging_dir=str(staging),
                          test_cmd=[sys.executable, "-c", "import sys; sys.exit(3)"])
    assert r3["applied"] is True and r3["tests"]["passed"] is False
    # staging dir that is part of the production asset path is refused
    r4 = apply_to_staging(st, pid, staging_dir=str(staging))
    assert r4["production_touched"] is False
