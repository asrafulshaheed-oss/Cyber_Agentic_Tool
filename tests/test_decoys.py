"""Randomized decoys tests: determinism, safe deployment, tripwire detection."""
import os
import stat
import time
from pathlib import Path
import sys

import pytest

from agentic_kali import decoys
from agentic_kali.detect import DetectionEngine, ScopeResolver, canonical_event, event_dedupe_id
from agentic_kali.security import Scope, ScopeManager
from agentic_kali.store import Store

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class _Ctx:
    def __init__(self, store, scope_manager):
        self.store = store
        self.scope_manager = scope_manager


def _env(tmp_path):
    st = Store(tmp_path / "decoy.db")
    sm = ScopeManager(Scope(allowed_ips=["10.0.0.0/24"], allow_localhost=True))
    ctx = _Ctx(st, sm)
    scope = ScopeResolver(ctx=ctx, store=st)
    eng = DetectionEngine(st, ctx=ctx, scope=scope)
    return st, ctx, scope, eng


def test_roll_deterministic_unique_and_no_side_effects(tmp_path):
    a = decoys.roll("seed-1")
    b = decoys.roll("seed-1")
    c = decoys.roll("seed-2")
    assert a == b
    assert a["seed"] == "seed-1"
    assert a["canary"]["api_key"] != c["canary"]["api_key"]
    assert a["honey_user"]["username"] != c["honey_user"]["username"]
    assert len(a["files"]) == 3
    kinds = [f["kind"] for f in a["files"]]
    assert set(kinds) == {"honey_dotenv", "honey_aws_credentials", "honey_tfvars"}
    assert a["license"].startswith("MIT")
    # cryptographic seed when omitted + valid fake key formats
    r = decoys.roll()
    assert r["seed"]
    assert r["canary"]["aws_access_key_id"].startswith("AKIA")
    assert len(r["canary"]["aws_access_key_id"]) == 20
    assert r["canary"]["api_key"].startswith("sk_live_")
    assert "ANTHROPIC_API_KEY" in a["files"][0]["content"]
    # no files written by roll
    assert not (tmp_path / "decoys").exists()


def test_deploy_writes_only_inside_workspace_with_0600_and_removes(tmp_path):
    st, ctx, scope, eng = _env(tmp_path)
    res = decoys.deploy(st, seed="deploy-seed", n_files=4)
    root = (Path(st.path).resolve().parent / "decoys").resolve()
    assert res["ok"] is True and res["root"] == str(root)
    kinds = [d["kind"] for d in res["decoys"]]
    assert kinds.count("honey_file") == 4
    assert "honey_user" in kinds and "canary_key" in kinds and "canary_config" in kinds
    for f in res["files"]:
        p = Path(f["path"])
        assert p.exists()
        p.resolve().relative_to(root)
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
        assert f["sha256"] == decoys._sha256_bytes(p.read_bytes())
    # honey user is only a specification (never touched the OS)
    assert res["honey_user"]["note"].startswith("decoy local account specification")
    # idempotent re-deploy does not duplicate manifest rows
    n1 = decoys.decoy_summary(st)["total"]
    decoys.deploy(st, seed="deploy-seed", n_files=4)
    assert decoys.decoy_summary(st)["total"] == n1
    assert len(decoys.list_decoys(st, kind="honey_file")) == 4
    # remove deletes only files under the decoy root and clears manifest
    outside = tmp_path / "keep.txt"
    outside.write_text("keep")
    rem = decoys.remove_decoys(st)
    assert rem["ok"] is True and rem["removed"] == n1
    assert rem["files_deleted"] == 4
    assert outside.exists()
    assert not any(p.is_file() for p in root.rglob("*"))
    assert decoys.decoy_summary(st)["total"] == 0


def test_check_touches_triggers_behavior_rule_and_is_idempotent(tmp_path):
    st, ctx, scope, eng = _env(tmp_path)
    dep = decoys.deploy(st, seed="touch-seed")
    hf = dep["files"][0]
    user = dep["honey_user"]["username"]
    canary = dep["canary"]["api_key"]
    canary_aws = dep["canary"]["aws_access_key_id"]

    def mk(i, **kw):
        ev = canonical_event(ts=time.time() + i, source_id="src", host="10.0.0.5",
                             asset="10.0.0.5", category=kw.pop("category", "file"),
                             action=kw.pop("action", "file_open"), outcome="success",
                             severity="low", **kw)
        ev["id"] = event_dedupe_id("src", ev["ts"], ev["raw_preview"], ev["host"],
                                   ev["user"], ev["action"])
        return ev

    events = [
        mk(1, user="dev", message=f"opened {hf['path']}"),
        mk(2, category="authentication", action="user_login", user=user, message="login"),
        mk(3, category="cloud", action="api_call", user="svc",
           message=f"Authorization: Bearer {canary}"),
        mk(4, category="cloud", action="api_call", user="svc",
           message=f"AWS_ACCESS_KEY_ID={canary_aws}"),
        mk(5, user="dev", message="harmless ls command"),
    ]
    eng.ingest(events)
    out = decoys.check_touches(st, eng)
    assert out["ok"] is True
    assert out["touches"] == 4 and out["ingested"] == 4
    titles = [a["title"] for a in out["alerts"]]
    assert any("Honey File" in t for t in titles)
    decoy_alerts = [a for a in st.list_alerts(limit=100)
                    if "honey" in (a.get("title") or "").lower() or
                    any("beh-decoy-tripwire" in (s.get("rule_id") or "")
                        for s in (a.get("detail") or {}).get("signals", []))]
    assert len(decoy_alerts) >= 1
    # every decoy kind was reported
    assert {e["decoy_kind"] for e in out["events"]} == {
        "honey_file", "honey_user", "canary_key", "canary_config"}
    # repeated pass does not recreate duplicate tripwire events
    out2 = decoys.check_touches(st, eng)
    assert out2["touches"] == 0 and out2["ingested"] == 0
    # audit chain intact
    assert st.verify_audit_chain()["ok"]


def test_check_touches_out_of_scope_never_alerts(tmp_path):
    st, ctx, scope, eng = _env(tmp_path)
    dep = decoys.deploy(st, seed="scope-seed")
    hf = dep["files"][0]
    ev = canonical_event(ts=time.time(), source_id="src", host="198.51.100.7",
                         asset="198.51.100.7", category="file", action="file_open",
                         outcome="success", severity="low", user="dev",
                         message=f"opened {hf['path']}")
    ev["id"] = "EV-out-of-scope-decoy"
    eng.ingest([ev])
    out = decoys.check_touches(st, eng)
    assert out["touches"] == 1
    assert out["alerts"] == []
    assert any(a["status"] == "out_of_scope" for a in st.list_alerts(limit=50))


def test_check_touches_without_decoys_or_engine(tmp_path):
    st = Store(tmp_path / "empty.db")
    assert decoys.check_touches(st)["message"] == "no decoys deployed"
    decoys.deploy(st, seed="no-engine")
    ev = canonical_event(ts=time.time(), source_id="s", asset="10.0.0.5", host="10.0.0.5",
                         category="file", action="file_open", user="dev",
                         message=decoys.list_decoys(st, kind="honey_file")[0]["path"])
    ev["id"] = "EV-no-engine"
    st.add_events([ev])
    out = decoys.check_touches(st)
    assert out["touches"] == 1 and out["ingested"] == 1 and out["alerts"] == []
