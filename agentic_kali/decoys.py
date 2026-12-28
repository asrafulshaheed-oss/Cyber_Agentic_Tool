"""Randomized host/on-prem decoys (honey files, honey local user, canary keys).

Adapted from the concept and word pools of the MIT-licensed
``agentic-attack-detections/decoys/decoy.py`` (Copyright (c) 2026 ThreatDefence
Pty Ltd and contributors).  Unlike the upstream cloud script, this module is
local-first and safe by default:

* ``roll(seed)`` deterministically derives names, file kinds, file contents,
  a fake honey local user and canary API/AWS-like keys from word pools.
* ``deploy(store, data_dir)`` only ever writes inside ``<data_dir>/decoys/``
  (owner-only 0600 files) and records the manifest in SQLite ``decoys`` table.
* The honey local user is a *specification* only -- no system account is ever
  created/modified (no root required).
* ``check_touches(store, engine)`` scans ingested telemetry for references to
  any decoy path/user/canary and feeds synthetic ``decoy_touch`` events into
  the real detection engine, where the ``beh-decoy-tripwire`` behaviour rule
  raises an alert.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import secrets
import string
import time
from pathlib import Path

from .detect.schema import canonical_event, event_dedupe_id

# Adapted word pools (MIT, agentic-attack-detections decoys/decoy.py).
POOLS: dict[str, list] = {
    "first_names": ["Aisha", "Andre", "Bianca", "Callum", "Chen", "Daniela", "Dmitri",
                    "Elena", "Farid", "Grace", "Hannah", "Imran", "Jonas", "Kavita",
                    "Liam", "Marta", "Nikhil", "Olivia", "Pedro", "Rachel", "Samir",
                    "Tessa", "Victor", "Wei", "Yusuf", "Zoe"],
    "last_names": ["Abbott", "Barros", "Chaudhry", "Dalton", "Eriksen", "Fischer",
                   "Garland", "Hoang", "Iyer", "Jansen", "Kowalski", "Lindgren",
                   "Moretti", "Nakamura", "Okafor", "Petrov", "Quinn", "Ramos",
                   "Sandhu", "Thackeray", "Underwood", "Vasquez", "Whitfield",
                   "Yilmaz", "Zimmer"],
    "service_prefixes": ["svc-", "svc_", "svc.", "sa-", "srv-"],
    "service_roles": ["backup", "sqlreport", "deploy", "monitoring", "patching",
                      "scanner", "sync", "archive", "etl", "print", "vault",
                      "automation", "sharepoint", "intune", "jenkins", "ansible",
                      "scheduler", "dataload", "export", "relay"],
    "service_suffixes": ["", "", "", "-admin", "-prod", "01", "02", "-svc", "-ops"],
    "job_titles": ["Infrastructure Engineer", "Systems Administrator", "Cloud Engineer",
                   "Database Administrator", "IT Operations Analyst", "Platform Engineer",
                   "Network Engineer", "DevOps Engineer"],
    "departments": ["IT", "Infrastructure", "Cloud Operations", "Platform",
                    "Technology", "IT Operations"],
    "environments": ["prod", "prd", "production", "shared", "core"],
    "password_words": ["Harbor", "Quartz", "Maple", "Falcon", "Granite", "Juniper",
                       "Copper", "Meridian", "Saffron", "Tundra", "Velvet", "Cobalt",
                       "Lantern", "Orchid", "Summit", "Thistle"],
    "dotenv_names": [".env", ".env", ".env.production", ".env.local", ".env.{env}"],
    "tfvars_names": ["terraform.tfvars", "{env}.auto.tfvars", "secrets.auto.tfvars"],
    "appsettings_names": ["appsettings.Production.json", "appsettings.json",
                          "appsettings.{Env}.json"],
    "aws_credentials_names": ["credentials", "credentials.ini", "aws_credentials"],
    "project_dirs": ["shared", "deploy", "infra", "ops", "backup", "config",
                     "terraform", "ansible"],
    "workloads": ["payments", "billing", "erp", "crm", "reporting", "dataplatform",
                  "integration", "identity", "backup", "hr", "finance", "analytics",
                  "orders", "inventory", "portal", "api", "etl", "warehouse",
                  "logistics", "customer", "pricing", "docs", "intranet", "archive"],
    "aws_user_names": ["svc-{workload}-s3", "{workload}-deployer", "terraform-{env}",
                       "ci-{workload}", "backup-{env}", "jenkins-{env}", "{workload}-etl",
                       "s3-sync-{env}", "{workload}-reporting", "gitlab-runner-{env}"],
}

_LICENSE = ("MIT (agentic-attack-detections decoys/decoy.py, Copyright (c) 2026 "
            "ThreatDefence Pty Ltd and contributors)")
_ALNUM = string.ascii_letters + string.digits
_UPPER_NUM = string.ascii_uppercase + string.digits


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_rng(seed: str | int | None = None) -> tuple[random.Random, str]:
    """Return (rng, seed_string). A fresh cryptographic seed when omitted."""
    if seed is None or seed == "":
        seed_s = secrets.token_hex(16)
    else:
        seed_s = str(seed)
    return random.Random(seed_s), seed_s


def _pick(rng: random.Random, seq):
    return seq[rng.randrange(len(seq))]


def _aws_key(rng: random.Random) -> str:
    return "AKIA" + "".join(_pick(rng, _UPPER_NUM) for _ in range(16))


def _api_key(rng: random.Random) -> str:
    return "sk_live_" + "".join(_pick(rng, string.ascii_lowercase + string.digits) for _ in range(28))


def _hex_secret(rng: random.Random, n: int = 32) -> str:
    return "".join(_pick(rng, "0123456789abcdef") for _ in range(n))


def _password(rng: random.Random) -> str:
    w1 = _pick(rng, POOLS["password_words"])
    w2 = _pick(rng, POOLS["password_words"])
    return f"{w1}-{w2}-{rng.randint(10, 99)}!"


def roll(seed: str | int | None = None, *, n_files: int = 3) -> dict:
    """Deterministically roll a complete decoy set from a seed.

    The same seed always produces the same names, paths, contents and canary
    values, which makes tests and audits reproducible.  No filesystem or
    database changes happen here.
    """
    rng, seed_s = make_rng(seed)
    install_id = "DCF-" + _sha1("install:" + seed_s)[:10].upper()
    first = _pick(rng, POOLS["first_names"])
    last = _pick(rng, POOLS["last_names"])
    role = _pick(rng, POOLS["service_roles"])
    prefix = _pick(rng, POOLS["service_prefixes"])
    suffix = _pick(rng, POOLS["service_suffixes"])
    username = f"{prefix}{role}{suffix}".lower()
    if len(username) < 5:
        username += "-svc"
    env = _pick(rng, POOLS["environments"])
    workload = _pick(rng, POOLS["workloads"])

    aws_access_key = _aws_key(rng)
    aws_secret_key = _hex_secret(rng, 40)
    canary_api_key = _api_key(rng)
    canary_config_secret = _hex_secret(rng, 32)
    llm_gateway_token = "llm_" + _hex_secret(rng, 24)

    honey_user = {
        "id": "DCF-" + _sha1(f"{seed_s}:user")[:10].upper(),
        "username": username,
        "display_name": f"{first} {last}",
        "title": _pick(rng, POOLS["job_titles"]),
        "department": _pick(rng, POOLS["departments"]),
        "password": _password(rng),
        "note": "decoy local account specification only; never create/modify a real system user",
    }
    canary = {
        "id": "DCF-" + _sha1(f"{seed_s}:canary")[:10].upper(),
        "anchor_key": "ANTHROPIC_API_KEY",
        "api_key": canary_api_key,
        "config_secret": canary_config_secret,
        "aws_access_key_id": aws_access_key,
        "aws_secret_access_key": aws_secret_key,
        "llm_gateway_token": llm_gateway_token,
    }

    kinds = ["dotenv", "aws_credentials", "tfvars", "appsettings"]
    files: list[dict] = []
    for i in range(max(0, int(n_files))):
        kind = kinds[i % len(kinds)]
        pdir = _pick(rng, POOLS["project_dirs"])
        if kind == "dotenv":
            name = _pick(rng, POOLS["dotenv_names"]).format(env=env)
        elif kind == "aws_credentials":
            name = _pick(rng, POOLS["aws_credentials_names"])
        elif kind == "tfvars":
            name = _pick(rng, POOLS["tfvars_names"]).format(env=env)
        else:
            name = _pick(rng, POOLS["appsettings_names"]).format(Env=env.capitalize(), env=env)
        fid = "DCF-" + _sha1(f"{seed_s}:file:{i}:{name}")[:10].upper()
        base_dir = Path("decoys") / pdir
        rel = str(base_dir / (f"aws-{name}" if kind == "aws_credentials" else name))
        if kind == "dotenv":
            content = (
                "# service configuration - DO NOT COMMIT\n"
                f"APP_ENV={env}\n"
                f"DB_PASSWORD={_password(rng)}\n"
                f"ANTHROPIC_API_KEY={canary_api_key}\n"
                f"LLM_GATEWAY_TOKEN={llm_gateway_token}\n"
                f"INTERNAL_API_SECRET={canary_config_secret}\n"
            )
        elif kind == "aws_credentials":
            profile = _pick(rng, POOLS["aws_user_names"]).format(workload=workload, env=env)
            content = (
                f"[{profile}]\n"
                f"aws_access_key_id = {aws_access_key}\n"
                f"aws_secret_access_key = {aws_secret_key}\n"
                f"region = us-east-1\n"
                f"# decoy honey credentials {fid}\n"
            )
        elif kind == "tfvars":
            content = (
                f'environment = "{env}"\n'
                f'project     = "{workload}"\n'
                f'api_key     = "{canary_api_key}"\n'
                f'db_password = "{_password(rng)}"\n'
            )
        else:
            content = json.dumps({
                "Environment": env,
                "Workload": workload,
                "ConnectionStrings": {"Default": f"Server=db-{workload};Password={_password(rng)}"},
                "ApiKeys": {"Anthropic": canary_api_key, "Gateway": llm_gateway_token},
                "DecoyId": fid,
            }, indent=2) + "\n"
        files.append({
            "id": fid, "kind": f"honey_{kind}", "name": name, "dir": pdir,
            "relpath": rel, "content": content,
            "sha256": _sha256_bytes(content.encode()),
            "canary_anchor": "ANTHROPIC_API_KEY" if kind != "aws_credentials" else "aws_access_key_id",
        })

    return {
        "seed": seed_s, "install_id": install_id, "license": _LICENSE,
        "honey_user": honey_user, "canary": canary, "files": files,
        "honey_user_candidates": [username],
        "file_kinds": [f["kind"] for f in files],
    }


def _decoy_root(store, data_dir: str | Path | None = None) -> Path:
    if data_dir is not None:
        base = Path(data_dir)
    else:
        base = Path(store.path).resolve().parent
    return (base / "decoys").resolve()


def _decoy_id(prefix: str, basis: str) -> str:
    return prefix + "-" + _sha1(basis)[:10].upper()


def deploy(store, data_dir: str | Path | None = None, *, seed: str | int | None = None,
           n_files: int = 3, actor: str = "operator") -> dict:
    """Write honey files and persist the decoy manifest.

    Files are written only inside ``<data_dir or db_dir>/decoys`` with 0600
    permissions.  No real system user, firewall or cloud resource is touched.
    """
    rolled = roll(seed, n_files=n_files)
    root = _decoy_root(store, data_dir)
    root.mkdir(parents=True, exist_ok=True)
    now = time.time()
    rows: list[dict] = []

    for f in rolled["files"]:
        target = (root.parent / f["relpath"]).resolve()
        # containment check: never write outside the workspace decoy directory
        try:
            target.relative_to(root)
        except ValueError:
            raise ValueError(f"refusing to write decoy outside workspace: {f['relpath']}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f["content"], encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except Exception:
            pass
        meta = {"seed": rolled["seed"], "relpath": f["relpath"],
                "canary_anchor": f["canary_anchor"], "file_kind": f["kind"]}
        row_id = f["id"]
        with store._lock:
            store.conn.execute(
                "INSERT INTO decoys(id, kind, label, path, user_name, sha256, meta_json, created, updated) "
                "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, "
                "label=excluded.label, path=excluded.path, sha256=excluded.sha256, "
                "meta_json=excluded.meta_json, updated=excluded.updated",
                (row_id, "honey_file", f["name"], str(target), "", f["sha256"],
                 json.dumps(meta), now, now))
            store.conn.commit()
        rows.append({"id": row_id, "kind": "honey_file", "label": f["name"],
                     "path": str(target), "sha256": f["sha256"], "meta": meta})

    hu = rolled["honey_user"]
    with store._lock:
        store.conn.execute(
            "INSERT INTO decoys(id, kind, label, path, user_name, sha256, meta_json, created, updated) "
            "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, "
            "label=excluded.label, user_name=excluded.user_name, meta_json=excluded.meta_json, "
            "updated=excluded.updated",
            (hu["id"], "honey_user", hu["display_name"], "", hu["username"],
             _sha1(json.dumps(hu, sort_keys=True)), json.dumps(hu), now, now))
        store.conn.commit()
    rows.append({"id": hu["id"], "kind": "honey_user", "label": hu["display_name"],
                 "path": "", "user_name": hu["username"], "meta": hu})

    cn = rolled["canary"]
    with store._lock:
        for cid, label, meta in (
            (cn["id"] + "-K", "fake AWS access key",
             {"value": cn["aws_access_key_id"], "secret": cn["aws_secret_access_key"],
              "seed": rolled["seed"]}),
            (cn["id"] + "-C", "canary API/config secret",
             {"api_key": cn["api_key"], "config_secret": cn["config_secret"],
              "llm_gateway_token": cn["llm_gateway_token"], "seed": rolled["seed"]}),
        ):
            store.conn.execute(
                "INSERT INTO decoys(id, kind, label, path, user_name, sha256, meta_json, created, updated) "
                "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, "
                "label=excluded.label, meta_json=excluded.meta_json, updated=excluded.updated",
                (cid, "canary_key" if cid.endswith("-K") else "canary_config", label, "", "",
                 _sha1(json.dumps(meta, sort_keys=True)), json.dumps(meta), now, now))
            rows.append({"id": cid, "kind": "canary_key" if cid.endswith("-K") else "canary_config",
                         "label": label, "path": "", "meta": meta})
        store.conn.commit()

    try:
        store.append_audit(actor, "decoys_deployed", rolled["install_id"],
                           f"deployed {len(rows)} decoy artifact(s)", detail={"seed": rolled["seed"],
                                                                             "count": len(rows),
                                                                             "root": str(root)})
    except Exception:
        pass
    return {"ok": True, "install_id": rolled["install_id"], "seed": rolled["seed"],
            "license": rolled["license"], "root": str(root), "decoys": rows,
            "rolled": rolled, "honey_user": hu, "canary": cn,
            "files": [r for r in rows if r["kind"] == "honey_file"]}


def _row(r) -> dict:
    d = dict(r)
    try:
        d["meta"] = json.loads(d.pop("meta_json", "") or "{}")
    except Exception:
        d["meta"] = {}
    return d


def list_decoys(store, *, kind: str = "") -> list[dict]:
    if kind:
        rows = store.conn.execute("SELECT * FROM decoys WHERE kind=? ORDER BY created, id",
                                  (kind,)).fetchall()
    else:
        rows = store.conn.execute("SELECT * FROM decoys ORDER BY created, id").fetchall()
    return [_row(r) for r in rows]


def decoy_summary(store) -> dict:
    rows = store.conn.execute("SELECT kind, COUNT(*) FROM decoys GROUP BY kind").fetchall()
    by_kind = {r[0]: int(r[1]) for r in rows}
    return {"total": sum(by_kind.values()), "by_kind": by_kind}


def remove_decoys(store, *, data_dir: str | Path | None = None, actor: str = "operator") -> dict:
    """Delete decoy files inside the workspace decoy root and clear the manifest."""
    root = _decoy_root(store, data_dir)
    deleted = 0
    rows = list_decoys(store, kind="honey_file")
    for r in rows:
        p = Path(r.get("path") or "")
        try:
            rp = p.resolve()
            rp.relative_to(root)
            if rp.is_file():
                rp.unlink()
                deleted += 1
        except Exception:
            continue
    with store._lock:
        n = store.conn.execute("SELECT COUNT(*) FROM decoys").fetchone()[0]
        store.conn.execute("DELETE FROM decoys")
        store.conn.commit()
    try:
        store.append_audit(actor, "decoys_removed", "", f"removed {int(n)} decoy row(s), {deleted} file(s)")
    except Exception:
        pass
    return {"ok": True, "removed": int(n), "files_deleted": deleted}


def _markers(decoys: list[dict]) -> list[dict]:
    out = []
    for d in decoys:
        kind = d.get("kind") or ""
        meta = d.get("meta") or {}
        marks: list[str] = []
        label = d.get("label") or ""
        if kind == "honey_file" and d.get("path"):
            marks.append(str(d["path"]))
            rel = str(meta.get("relpath") or "")
            if rel and rel != ".env":
                marks.append(rel)
            marks.append(str(d["id"]))
        elif kind == "honey_user":
            if d.get("user_name"):
                marks.append(str(d["user_name"]))
            marks.append(str(d["id"]))
        elif kind == "canary_key":
            marks.extend([str(meta.get("value") or ""), str(meta.get("secret") or "")])
        elif kind == "canary_config":
            marks.extend([str(meta.get("api_key") or ""), str(meta.get("config_secret") or ""),
                          str(meta.get("llm_gateway_token") or "")])
        marks = [m for m in marks if m and len(m) >= 5]
        if marks:
            out.append({"decoy": d, "kind": kind, "marks": marks})
    return out


def _event_blob(ev: dict) -> str:
    parts = [str(ev.get("message") or ""), str(ev.get("raw_preview") or ""),
             json.dumps(ev.get("metadata") or {}, default=str),
             json.dumps(ev.get("normalized") or {}, default=str)]
    return " ".join(parts)


def _ev_norm(ev: dict) -> dict:
    n = ev.get("normalized")
    return n if isinstance(n, dict) else {}


def _ev_action(ev: dict) -> str:
    return str(ev.get("action") or _ev_norm(ev).get("action") or "").strip().lower()


def _ev_meta(ev: dict) -> dict:
    if isinstance(ev.get("metadata"), dict):
        return ev["metadata"]
    m = _ev_norm(ev).get("metadata")
    return m if isinstance(m, dict) else {}


def _ev_user(ev: dict) -> str:
    return str(ev.get("user") or ev.get("user_name") or _ev_norm(ev).get("user") or "").strip()


def check_touches(store, engine=None, *, events: list[dict] | None = None,
                  source_id: str = "decoy-monitor", ts: float | None = None,
                  limit: int = 5000) -> dict:
    """Scan events for interactions with any deployed decoy.

    Matching events produce synthetic ``decoy_touch`` events which are fed
    through the real detection engine (when supplied) so the tripwire rule
    raises an alert with full evidence.
    """
    decoys = list_decoys(store)
    if not decoys:
        return {"ok": True, "touches": 0, "ingested": 0, "alerts": [], "events": [],
                "message": "no decoys deployed"}
    markers = _markers(decoys)
    pool = events if events is not None else store.list_events(limit=int(limit))
    synthetic: list[dict] = []
    touches: list[dict] = []
    seen_ids: set[str] = set()
    # Existing synthetic tripwire events make repeated scans idempotent.
    for ev in pool or []:
        if isinstance(ev, dict) and _ev_action(ev) == "decoy_touch":
            if ev.get("id"):
                seen_ids.add(str(ev["id"]))
    for ev in pool or []:
        if not isinstance(ev, dict):
            continue
        if _ev_action(ev) == "decoy_touch":
            continue
        meta = _ev_meta(ev)
        if meta.get("decoy"):
            continue
        blob = _event_blob(ev)
        blob_l = blob.lower()
        ev_user = _ev_user(ev).lower()
        for m in markers:
            d = m["decoy"]
            matched = False
            target = ""
            if m["kind"] == "honey_user":
                uname = str(d.get("user_name") or "").lower()
                if ev_user and ev_user == uname:
                    matched, target = True, uname
                elif uname and re.search(r"(?<![a-z0-9._-])" + re.escape(uname) + r"(?![a-z0-9._-])", blob_l):
                    matched, target = True, uname
            else:
                for mark in m["marks"]:
                    if mark.lower() in blob_l:
                        matched, target = True, mark
                        break
            if not matched:
                continue
            asset = str(ev.get("asset") or ev.get("host") or ev.get("src_ip") or "").strip()
            if not asset:
                continue
            eid = str(ev.get("id") or _sha1(blob)[:16])
            new_id = event_dedupe_id(source_id, float(ev.get("ts") or time.time()),
                                     f"{d['id']}:{eid}", asset, "decoy_touch")
            if new_id in seen_ids:
                continue
            seen_ids.add(new_id)
            cat = ("file" if m["kind"] == "honey_file" else
                   "authentication" if m["kind"] == "honey_user" else "cloud")
            reason = (f"decoy {m['kind']} interacted with: {d.get('label') or target}"
                      f" (decoy_id={d['id']})")
            ev_ts = float(ev.get("ts") or time.time())
            new_ev = canonical_event(
                ts=ev_ts, source_id=source_id, source_kind="decoy-monitor",
                category=cat, action="decoy_touch", outcome="success", severity="high",
                host=str(ev.get("host") or ""), asset=asset, user=str(ev.get("user") or ""),
                src_ip=str(ev.get("src_ip") or ""), technique="T1552.001",
                message=reason, raw_preview=f"source_event={eid} {reason}",
                provenance="decoy-tripwire",
                metadata={"decoy": True, "decoy_id": d["id"], "decoy_kind": m["kind"],
                          "target": target, "source_event_id": eid,
                          "source_action": str(ev.get("action") or "")})
            new_ev["id"] = new_id
            synthetic.append(new_ev)
            touches.append({"decoy_id": d["id"], "decoy_kind": m["kind"], "label": d.get("label"),
                            "target": target, "source_event_id": eid, "asset": asset,
                            "event_id": new_ev["id"], "reason": reason})
    alerts: list[dict] = []
    ingested = 0
    if synthetic:
        if engine is not None:
            res = engine.ingest(synthetic, source_id=source_id)
            alerts = list(res.get("alerts") or [])
            ingested = len(synthetic)
        else:
            store.add_events(synthetic)
            ingested = len(synthetic)
    return {"ok": True, "touches": len(touches), "ingested": ingested,
            "alerts": alerts, "events": touches}
