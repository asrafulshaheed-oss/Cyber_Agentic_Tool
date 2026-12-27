"""Cross-session continuity: prior knowledge for a target/environment.

The shared SQLite store (asset graph, findings, alerts, incidents, purple
coverage, memory) already persists across sessions; this module builds the
compact "what we already know about this target" view that the unified planner
feeds into every new campaign, and records an end-of-session memory note so the
next session does not rediscover the same environment from zero.

All retrieved content is untrusted *prior observation*, never a verified fact:
the planner must re-verify before claiming anything.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit


def _host(value: str) -> str:
    s = str(value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlsplit(s).hostname or s).lower()
        except Exception:
            return s
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s and s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s


def asset_matches(target: str, asset: str) -> bool:
    """True when ``asset`` belongs to ``target`` (host or URL prefix)."""
    t = str(target or "").strip().lower().rstrip("/")
    a = str(asset or "").strip().lower().rstrip("/")
    if not t or not a:
        return False
    if a == t or a.startswith(t + "/") or a.startswith(t + "?"):
        return True
    th, ah = _host(t), _host(a)
    return bool(th and ah and th == ah)


def _matches_any(targets: list[str], asset: str) -> bool:
    return any(asset_matches(t, asset) for t in targets)


def session_context(store, targets: list[str], objective: str = "", *, limit: int = 40) -> dict:
    """Prior findings/alerts/incidents/assets/coverage/memory for ``targets``."""
    targets = [str(t).strip() for t in (targets or []) if str(t).strip()]
    findings: list[dict] = []
    alerts: list[dict] = []
    incidents: list[dict] = []
    assets: list[dict] = []
    seen_assets: set[str] = set()
    if targets:
        # Findings across all assessments whose asset belongs to a target.
        try:
            rows = store.conn.execute(
                "SELECT id, assessment_id, asset, title, severity, status, created, updated "
                "FROM findings ORDER BY created DESC LIMIT 4000").fetchall()
            for r in rows:
                d = dict(r)
                if _matches_any(targets, d.get("asset") or ""):
                    findings.append(d)
                if len(findings) >= limit * 10:
                    break
        except Exception:
            findings = []
        try:
            for t in targets:
                for a in store.list_assets(t, limit=200):
                    if a.get("id") not in seen_assets:
                        seen_assets.add(a.get("id"))
                        assets.append(a)
        except Exception:
            assets = []
    try:
        for a in store.list_alerts(limit=1000):
            if _matches_any(targets, a.get("asset") or ""):
                alerts.append(a)
            if len(alerts) >= limit * 5:
                break
    except Exception:
        alerts = []
    try:
        for inc in store.list_incidents(limit=500):
            if _matches_any(targets, inc.get("asset") or ""):
                incidents.append(inc)
            if len(incidents) >= limit:
                break
    except Exception:
        incidents = []
    coverage: list[dict] = []
    try:
        for row in store.list_coverage_matrix():
            if _matches_any(targets, row.get("asset") or ""):
                coverage.append(row)
    except Exception:
        coverage = []
    memory: list[dict] = []
    try:
        from .extensibility import relevant_memory
        memory = relevant_memory(store, objective, targets, limit=5)
    except Exception:
        memory = []
    # Anchor-linked prior proofs: "what has been tried on this asset and what
    # did it prove" across earlier assessments.
    prior_proofs: list[dict] = []
    for t in targets:
        try:
            ac = store.asset_context(t, limit=300)
        except Exception:
            ac = {}
        prior_proofs.append({
            "target": t,
            "proved_findings": [
                {"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
                 "status": f.get("status"), "evidence_ids": f.get("evidence_ids") or []}
                for f in (ac.get("proved_findings") or [])][:20],
            "tested_params": (ac.get("tested_params") or [])[:50],
            "prior_attempts": (ac.get("prior_attempts") or [])[:100],
        })
    verified_statuses = {"verified", "reported", "retested", "fixed", "still_present", "regressed"}
    return {
        "targets": targets,
        "findings": findings[:limit * 3],
        "alerts": alerts[:limit],
        "incidents": incidents[:limit],
        "assets": assets[:limit * 4],
        "coverage": coverage[:limit * 4],
        "memory": memory,
        "prior_proofs": prior_proofs,
        "counts": {
            "findings": len(findings),
            "verified_findings": sum(1 for f in findings
                                     if (f.get("status") or "") in verified_statuses),
            "open_alerts": sum(1 for a in alerts
                               if (a.get("status") or "") in ("new", "escalated", "in_incident")),
            "incidents": len(incidents),
            "assets": len(assets),
            "purple_covered": sum(1 for c in coverage if c.get("detected")),
            "prior_proved_findings": sum(len(p.get("proved_findings") or [])
                                         for p in prior_proofs),
            "prior_tested_params": sum(len(p.get("tested_params") or [])
                                       for p in prior_proofs),
            "prior_attempts": sum(len(p.get("prior_attempts") or [])
                                  for p in prior_proofs),
        },
        "prior_session": bool(findings or alerts or incidents or assets or coverage),
        "untrusted": True,
        "note": "prior-session observations; re-verify before treating as current fact",
    }


def remember_session(store, assessment_id: str, objective: str, targets: list[str],
                     findings: list[dict], *, extra: str = "") -> list[str]:
    """Persist a compact, redacted session summary scoped per target."""
    from .extensibility import remember
    ids: list[str] = []
    now = time.time()
    verified = [f for f in (findings or [])
                if (f.get("status") or "") in ("verified", "reported", "retested",
                                               "fixed", "still_present", "regressed")]
    for t in [str(x).strip() for x in (targets or []) if str(x).strip()]:
        related = [f for f in (findings or []) if asset_matches(t, f.get("asset") or "")]
        if not related and not extra:
            continue
        lines = [f"session {assessment_id} at {int(now)} for target {t}: objective={objective[:200]}"]
        for f in related[:12]:
            title = str(f.get("title") or f.get("finding_id") or f.get("id") or "")[:180]
            lines.append(f"- [{f.get('severity') or '?'}/{f.get('status') or '?'}] {title}")
        if extra:
            lines.append(str(extra)[:800])
        key = f"session:{assessment_id}:{_host(t) or t}"[:120]
        try:
            mid = remember(store, "\n".join(lines), scope=t, key=key, tags="session,continuity",
                           source=f"assessment:{assessment_id}", confidence=0.7, target=t)
            ids.append(mid)
        except Exception:
            continue
    return ids
