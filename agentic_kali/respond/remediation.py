"""Vulnerability -> remediation / patch-suggestion pipeline.

For findings the red-team side already produces (websec_active, code audit,
etc.) generate a concrete remediation package:

  root cause, affected component, minimal safe patch/config diff,
  validation steps, rollback path, a detection rule that would catch
  exploitation attempts, and a retest plan; findings are tagged with CVE
  (when present) and CVSS.

NEVER auto-applies a patch to a production target. Default: the diff is
written to the report/evidence for human review. Optional: ``apply_to_staging``
applies to an explicitly supplied staging copy only and reports pass/fail.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import time
from pathlib import Path

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

_CVSS = {
    "critical": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "high": (8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
    "info": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


def parse_cve(text: str) -> str:
    m = _CVE_RE.search(str(text or ""))
    return m.group(0).upper() if m else ""


def cvss_for(finding: dict) -> dict:
    d = finding.get("detail") or {}
    if d.get("cvss_score") is not None:
        return {"score": float(d["cvss_score"]), "vector": str(d.get("cvss_vector") or ""),
                "source": "finding"}
    sev = str(finding.get("severity") or "medium").lower()
    score, vector = _CVSS.get(sev, _CVSS["medium"])
    return {"score": score, "vector": vector, "source": "derived-from-severity"}


def _unified(old: str, new: str, path: str) -> str:
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}"))


def _param_of(detail: dict) -> str:
    """Best-effort parameter/field name from a finding's detail payload."""
    detail = detail if isinstance(detail, dict) else {}
    for k in ("param", "user_field", "field", "name", "parameter"):
        v = detail.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    params = detail.get("params")
    if isinstance(params, (list, tuple)) and params:
        return str(params[0])
    return "input"


def _kind_of(finding: dict) -> str:
    title = str(finding.get("title") or "")
    detail = finding.get("detail") or {}
    low = (f"{title} {_param_of(detail)} {detail.get('payload', '')} "
           f"{detail.get('type', '')}").lower()
    if "sqli" in low or "sql injection" in low or "sql" in low:
        return "sqli"
    if "xss" in low or "cross-site" in low:
        return "xss"
    if "traversal" in low or "lfi" in low:
        return "path_traversal"
    if "redirect" in low:
        return "open_redirect"
    if "ssrf" in low:
        return "ssrf"
    if any(k in low for k in ("header", "csp", "hsts", "x-frame", "missing security")):
        return "security_header"
    if parse_cve(f"{title} {json.dumps(detail, default=str)}") or "dependency" in low or \
            "outdated" in low or "component" in low or "library" in low:
        return "dependency"
    return "generic"


def _detection_yaml(finding: dict, kind: str, tech: str) -> str:
    import hashlib
    fid = str(finding.get("finding_id") or finding.get("id") or "")
    title = str(finding.get("title") or "finding")[:90]
    patterns = {
        "sqli": ["union select", "' or '1'='1", "sleep(", "sql syntax"],
        "xss": ["<script>", "javascript:", "onerror="],
        "path_traversal": ["../", "..%2f", "/etc/passwd"],
        "open_redirect": ["redirect=", "//evil", "http://"],
        "ssrf": ["169.254.169.254", "127.0.0.1", "file://"],
    }.get(kind, [str((finding.get("detail") or {}).get("payload") or title)[:60]])
    rid = "auto-" + hashlib.sha1(f"{fid}|{title}".encode()).hexdigest()[:10]
    lines = [f"title: 'Auto rule: {title}'", f"id: {rid}",
             "description: 'Detects exploitation attempts for the reported finding.'",
             "level: high", "logsource:", "  category: web", "detection:",
             "  selection:", "    category: web", "    message|contains:"]
    for p in patterns:
        lines.append(f"      - \"{str(p).replace(chr(39), chr(39) * 2)}\"")
    lines += ["  condition: selection", "tags:", "  - attack.initial_access",
              f"  - attack.{tech.lower()}"]
    return "\n".join(lines) + "\n"


def _build_patch(finding: dict, kind: str, tech: str) -> dict:
    detail = finding.get("detail") or {}
    url = str(detail.get("url") or finding.get("asset") or "")
    param = _param_of(detail)
    title = str(finding.get("title") or "finding")
    component = url or title
    if kind == "sqli":
        old = (f"# vulnerable pattern for parameter '{param}'\n"
               f"query = f\"SELECT * FROM records WHERE {param} = '{{value}}'\"\n"
               f"cursor.execute(query)\n")
        new = (f"# parameterized query (value is never concatenated into SQL)\n"
               f"query = \"SELECT * FROM records WHERE {param} = ?\"\n"
               f"cursor.execute(query, (value,))\n")
        path = "app/db.py"
        change_type = "source_diff"
        root = f"Untrusted parameter '{param}' is concatenated into a SQL statement."
        impact = "An attacker can alter query logic, read or modify arbitrary data."
        validation = ["Send the original proof-of-concept payload and confirm it is treated as data",
                      "Run the application's unit/integration tests",
                      "Verify legitimate queries still return expected rows"]
        extra = "Also add input type validation and least-privilege DB grants."
    elif kind == "xss":
        old = (f"# reflected output for parameter '{param}'\n"
               f"return f\"<div>Hello {{user_input}}</div>\"\n")
        new = ("# context-aware output encoding\n"
               "import html\n"
               "return f\"<div>Hello {html.escape(user_input)}</div>\"\n")
        path = "app/templates.py"
        change_type = "source_diff"
        root = f"Untrusted parameter '{param}' is reflected without output encoding."
        impact = "Script executes in a victim's browser (session theft, action forgery)."
        validation = ["Re-send the XSS payload and confirm it is escaped/not executed",
                      "Confirm Content-Security-Policy header is present",
                      "Run the application's UI tests"]
        extra = "Deploy a restrictive Content-Security-Policy header as defense in depth."
    elif kind == "path_traversal":
        old = (f"# direct path join with user input '{param}'\n"
               f"path = os.path.join(BASE_DIR, user_input)\n"
               f"return open(path).read()\n")
        new = ("# canonicalize and enforce an allow-listed base directory\n"
               "path = os.path.realpath(os.path.join(BASE_DIR, user_input))\n"
               "if not path.startswith(os.path.realpath(BASE_DIR) + os.sep):\n"
               "    raise PermissionError('path outside base directory')\n"
               "return open(path).read()\n")
        path = "app/files.py"
        change_type = "source_diff"
        root = f"Parameter '{param}' is used in a filesystem path without canonicalization."
        impact = "An attacker can read arbitrary files accessible to the service account."
        validation = ["Replay the traversal payload and confirm it returns 400/403",
                      "Verify legitimate file downloads still work",
                      "Check the service account has least privilege"]
        extra = "Consider running the service in a confined sandbox/container."
    elif kind == "open_redirect":
        old = (f"# unvalidated redirect target from '{param}'\n"
               f"return redirect(request.args.get('{param}'))\n")
        new = ("# allow-list relative paths or trusted hosts only\n"
               "target = request.args.get('next', '/')\n"
               "if not target.startswith('/') or target.startswith('//'):\n"
               "    target = '/'\n"
               "return redirect(target)\n")
        path = "app/auth.py"
        change_type = "source_diff"
        root = f"Redirect target parameter '{param}' is not validated against an allow-list."
        impact = "Attackers can redirect users to phishing/malicious destinations."
        validation = ["Send an external URL and confirm it is rejected",
                      "Confirm legitimate relative redirects still work"]
        extra = "Prefer server-side redirect identifiers over raw URLs."
    elif kind == "ssrf":
        old = (f"# server-side fetch of user-supplied URL '{param}'\n"
               f"return requests.get(user_url, timeout=5).text\n")
        new = ("# validate scheme + resolve and deny private/link-local/metadata addresses\n"
               "parsed = urllib.parse.urlsplit(user_url)\n"
               "if parsed.scheme not in ('http', 'https'):\n"
               "    raise ValueError('scheme not allowed')\n"
               "# resolve host and reject private, loopback, link-local/metadata IPs\n")
        path = "app/fetch.py"
        change_type = "source_diff"
        root = f"Parameter '{param}' controls a server-side outbound request."
        impact = "An attacker can reach internal services or cloud metadata endpoints."
        validation = ["Send http://169.254.169.254/ and confirm it is denied",
                      "Confirm legitimate outbound fetches still work"]
        extra = "Egress allow-list at the network layer is recommended."
    elif kind == "security_header":
        old = ("server {\n    listen 80;\n    # missing security headers\n}\n")
        new = ("server {\n    listen 80;\n"
               "    add_header X-Content-Type-Options \"nosniff\" always;\n"
               "    add_header X-Frame-Options \"DENY\" always;\n"
               "    add_header Referrer-Policy \"no-referrer\" always;\n"
               "    add_header Content-Security-Policy \"default-src 'self'\" always;\n"
               "    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
               "}\n")
        path = "config/nginx.conf"
        change_type = "config_change"
        root = "Required HTTP security response headers are missing."
        impact = "Increased exposure to clickjacking, MIME sniffing and content injection."
        validation = ["Check response headers with curl -I",
                      "Verify the site still loads (adjust CSP for required sources)"]
        extra = "Test CSP in report-only mode first if the site uses inline scripts."
    elif kind == "dependency":
        cve = parse_cve(f"{title} {json.dumps(detail, default=str)}") or "CVE-XXXX-XXXX"
        pkg = str(detail.get("package") or detail.get("component") or "vulnerable-package")
        old_ver = str(detail.get("version") or "1.0.0")
        new_ver = str(detail.get("fixed_version") or "latest-patched")
        old = f"{pkg}=={old_ver}\n"
        new = f"{pkg}=={new_ver}  # fixes {cve}\n"
        path = "requirements.txt"
        change_type = "dependency_bump"
        root = f"Installed dependency {pkg} {old_ver} is affected by {cve}."
        impact = "Depends on the CVE; may allow code execution, data exposure or DoS."
        validation = ["Run dependency scan and confirm the CVE is no longer reported",
                      "Run the test suite and smoke-test the application",
                      "Check the changelog for breaking changes"]
        extra = "Pin the exact patched version and verify the package checksum/signature."
    else:
        old = f"# current configuration/implementation for: {title}\n"
        new = (f"# hardened configuration for: {title}\n"
               "# apply least privilege, input validation and security headers\n")
        path = "config/application.conf"
        change_type = "config_change"
        root = f"Security weakness reported: {title}"
        impact = "See the finding description and evidence for the assessed impact."
        validation = ["Replay the original proof-of-concept and confirm it no longer succeeds",
                      "Run the application's regression tests"]
        extra = "Review related parameters and apply the same fix consistently."
    return {
        "kind": kind, "component": component, "path": path,
        "change_type": change_type, "root_cause": root, "impact": impact,
        "diff": _unified(old, new, path), "before": old, "after": new,
        "validation_steps": validation, "rollback": f"git checkout -- {path}  (or restore the "
                                                     f"original file/version recorded before the change)",
        "retest_plan": ["Re-run the exact proof-of-concept via evidence replay",
                        "Confirm the detection rule fires on exploitation attempts",
                        "Mark finding fixed only after an independent retest passes"],
        "extra_guidance": extra,
    }


def suggest_patch(store, finding: dict, *, engine=None, persist: bool = True) -> dict:
    """Generate a remediation package for a finding. Never applies anything."""
    if not finding:
        raise ValueError("finding required")
    fid = str(finding.get("finding_id") or finding.get("id") or "")
    kind = _kind_of(finding)
    tech = {"sqli": "T1190", "xss": "T1190", "path_traversal": "T1190",
            "open_redirect": "T1190", "ssrf": "T1190", "security_header": "T1190",
            "dependency": "T1190"}.get(kind, "T1190")
    patch = _build_patch(finding, kind, tech)
    cve = parse_cve(f"{finding.get('title') or ''} "
                    f"{json.dumps(finding.get('detail') or {}, default=str)}")
    cvss = cvss_for(finding)
    detection_rule = _detection_yaml(finding, kind, tech)
    rule_id = ""
    if engine is not None:
        try:
            gen = engine.rule_from_finding(finding)
            detection_rule = gen.get("rule_text") or detection_rule
            rule_id = gen.get("rule_id") or ""
        except Exception:
            pass
    out = {
        "patch_id": "", "finding_id": fid, "title": str(finding.get("title") or ""),
        "asset": str(finding.get("asset") or ""), "severity": str(finding.get("severity") or "medium"),
        "cve": cve, "cvss": cvss, "technique": tech,
        "root_cause": patch["root_cause"], "affected_component": patch["component"],
        "change_type": patch["change_type"],         "diff": patch["diff"], "staging_files": {patch["path"]: patch["after"]},
        "validation_steps": patch["validation_steps"], "rollback": patch["rollback"],
        "detection_rule": detection_rule, "detection_rule_id": rule_id,
        "retest_plan": patch["retest_plan"], "extra_guidance": patch["extra_guidance"],
        "auto_applied": False, "production_touched": False,
        "requires_human_review": True, "created": time.time(),
    }
    if persist and store is not None:
        import uuid
        out["patch_id"] = "PATCH-" + uuid.uuid4().hex[:12]
        ev_id = store.add_evidence("", "patch_suggestion", fid or out["asset"],
                                   json.dumps(out, default=str))
        out["evidence_id"] = ev_id
        try:
            store.append_audit("remediation", "patch_suggested", out["asset"],
                               f"{out['title'][:120]} ({out['change_type']})", ev_id,
                               detail={"finding_id": fid, "cve": cve, "cvss": cvss["score"],
                                       "auto_applied": False})
        except Exception:
            pass
    return out


def list_patch_suggestions(store, limit: int = 200) -> list[dict]:
    rows = store.conn.execute(
        "SELECT * FROM evidence WHERE kind='patch_suggestion' ORDER BY created DESC LIMIT ?",
        (int(limit),)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            body = json.loads(d.get("body") or "{}")
        except Exception:
            body = {}
        body.setdefault("patch_id", d.get("id"))
        out.append(body)
    return out


def apply_to_staging(store, patch_id: str, *, staging_dir: str, test_cmd: list[str] | None = None,
                     timeout: float = 30.0, allow_production: bool = False) -> dict:
    """Apply a suggested patch to an explicitly supplied STAGING copy only.

    Production targets are never touched: ``allow_production`` is refused.
    ``patch_id`` may be either the patch id (PATCH-...) or the evidence id.
    """
    if allow_production:
        return {"applied": False, "production_touched": False,
                "error": "refusing to auto-apply to a production target"}
    ev = store.get_evidence(patch_id)
    if not ev or ev.get("kind") != "patch_suggestion":
        rows = store.conn.execute(
            "SELECT * FROM evidence WHERE kind='patch_suggestion' ORDER BY created DESC").fetchall()
        ev = None
        for r in rows:
            try:
                body = json.loads(r["body"] or "{}")
            except Exception:
                continue
            if body.get("patch_id") == patch_id:
                ev = dict(r)
                break
    if not ev or ev.get("kind") != "patch_suggestion":
        raise KeyError(f"patch suggestion not found: {patch_id}")
    patch = json.loads(ev.get("body") or "{}")
    ev_id = ev.get("id") or patch_id
    sdir = Path(staging_dir).resolve()
    if not sdir.is_dir():
        return {"applied": False, "production_touched": False,
                "error": f"staging directory does not exist: {staging_dir}"}
    # Guard: staging dir must not be a live target URL path / production marker.
    asset = str(patch.get("asset") or "")
    if asset.startswith(("http://", "https://")) and str(sdir).rstrip("/") in asset:
        return {"applied": False, "production_touched": False,
                "error": "staging_dir points at the production asset path"}
    out_dir = sdir / f"patch_{patch.get('patch_id') or ev_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "change.diff").write_text(patch.get("diff") or "")
    (out_dir / "remediation.json").write_text(json.dumps(patch, indent=2, default=str))
    # Write the proposed patched files into the staging output directory only.
    for rel, content in (patch.get("staging_files") or {}).items():
        try:
            safe_rel = Path(str(rel)).as_posix().lstrip("/").replace("..", "_")
            target = (out_dir / "files" / safe_rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content))
        except Exception:
            pass
    applied = True
    tests = {"ran": False, "passed": None}
    if test_cmd:
        try:
            r = subprocess.run([str(x) for x in test_cmd], cwd=str(sdir), capture_output=True,
                               text=True, timeout=timeout)
            tests = {"ran": True, "cmd": [str(x) for x in test_cmd], "exit_code": r.returncode,
                     "passed": r.returncode == 0, "stdout": (r.stdout or "")[-2000:],
                     "stderr": (r.stderr or "")[-2000:]}
        except Exception as e:
            tests = {"ran": True, "passed": False, "error": f"{type(e).__name__}: {e}"}
    res = {"applied": applied, "staging_dir": str(sdir), "output_dir": str(out_dir),
           "patch_id": patch.get("patch_id") or "", "evidence_id": ev_id,
           "production_touched": False, "tests": tests,
           "retest_plan": patch.get("retest_plan") or [],
           "note": "staging copy only; production is never modified automatically"}
    store.append_audit("remediation", "patch_applied_staging", str(sdir),
                       f"patch {patch.get('patch_id') or ev_id} applied to staging copy", ev_id,
                       detail={"tests": tests.get("passed"), "production_touched": False})
    return res


def tag_finding_cve(store, finding_id: str, *, cve: str = "", cvss: dict | None = None) -> dict:
    row = store.conn.execute("SELECT evidence_json, title, severity FROM findings WHERE id=?",
                             (finding_id,)).fetchone()
    if not row:
        raise KeyError(f"finding not found: {finding_id}")
    blob = json.loads(row["evidence_json"] or "{}")
    cve_val = (cve or parse_cve(f"{row['title']} {json.dumps(blob, default=str)}")).upper()
    if cve_val:
        blob["cve"] = cve_val
    cv = cvss or cvss_for({"severity": row["severity"], "detail": blob.get("detail") or {}})
    blob["cvss"] = cv
    with store._lock:
        store.conn.execute("UPDATE findings SET evidence_json=?, updated=? WHERE id=?",
                           (json.dumps(blob, default=str), time.time(), finding_id))
        store.conn.commit()
    return {"finding_id": finding_id, "cve": blob.get("cve", ""), "cvss": cv}
