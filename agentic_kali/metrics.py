"""Outcome-based performance metrics for autonomous assessments.

Concurrency is not intelligence: these metrics measure real results so runs
can be compared objectively across models, tools and environments.

* time to first useful discovery (first durable graph node / exchange / trace)
* time to first verified finding
* independently reproduced rate (EvidenceValidator accepted / attempted)
* duplicate investigation rate (repeated kind+target+technique intents)
* requests and LLM tokens per verified finding
* wall-clock time, peak RSS and CPU time (Linux ``getrusage``)
* recovery count after interruption
"""
from __future__ import annotations

import resource
import time


def _as_float(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def collect_run_metrics(store, aid: str, ptid: str, *,
                        peak_rss_kb: int = 0,
                        recoveries: int = 0) -> dict:
    now = time.time()
    assessment = store.get_assessment(aid) or {}
    started = _as_float(assessment.get("created"), 0.0)
    # Earliest durable artefact timestamps.
    graph_first = 0.0
    try:
        row = store.conn.execute(
            "SELECT MIN(created) FROM graph_nodes WHERE assessment_id=?", (aid,)).fetchone()
        graph_first = _as_float(row[0] if row else 0)
    except Exception:
        pass
    trace_first = 0.0
    try:
        row = store.conn.execute(
            "SELECT MIN(start_ts) FROM traces WHERE assessment_id=? AND kind IN "
            "('recon','http','tool','intent')", (aid,)).fetchone()
        trace_first = _as_float(row[0] if row else 0)
    except Exception:
        pass
    exch_first = 0.0
    try:
        row = store.conn.execute(
            "SELECT MIN(created) FROM exchanges WHERE assessment_id=?", (aid,)).fetchone()
        exch_first = _as_float(row[0] if row else 0)
    except Exception:
        pass
    discovery_times = [t for t in (graph_first, trace_first, exch_first) if t > 0]
    first_discovery = min(discovery_times) if discovery_times else 0.0
    if not started:
        started = first_discovery or now

    findings = store.finding_records(aid, include_suspected=True)
    total_findings = len(findings)
    verified_findings = sum(
        1 for f in findings
        if (f.get("status") or "") in ("verified", "reported", "retested",
                                       "fixed", "still_present", "regressed"))
    first_verified = 0.0
    try:
        row = store.conn.execute(
            "SELECT MIN(updated) FROM findings WHERE assessment_id=? AND status IN "
            "('verified','reported','retested','fixed','still_present','regressed')",
            (aid,)).fetchone()
        first_verified = _as_float(row[0] if row else 0)
    except Exception:
        pass

    # Independent EvidenceValidator outcomes.
    val_ok = val_rejected = 0
    try:
        rows = store.conn.execute(
            "SELECT status FROM traces WHERE assessment_id=? AND kind='evidence_validation'",
            (aid,)).fetchall()
        val_ok = sum(1 for r in rows if r[0] == "verified")
        val_rejected = sum(1 for r in rows if r[0] == "rejected")
    except Exception:
        pass

    intents = store.list_intents(ptid, limit=5000)
    total_intents = len(intents)
    signatures: set[tuple] = set()
    dup_intents = 0
    for it in intents:
        p = it.get("payload") or {}
        sig = (it.get("kind"), it.get("target") or "",
               p.get("technique") or p.get("step_id") or p.get("finding_id") or "")
        if sig in signatures:
            dup_intents += 1
        else:
            signatures.add(sig)

    budget = store.get_budget(ptid) or {}
    requests = int(budget.get("requests_used") or 0)
    tokens = int(budget.get("tokens_used") or 0)
    wall_s = max(0.0, now - started)
    denom = max(1, verified_findings)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    rss_kb = int(peak_rss_kb or getattr(usage, "ru_maxrss", 0) or 0)
    return {
        "assessment_id": aid, "task_id": ptid,
        "wall_clock_s": round(wall_s, 3),
        "time_to_first_discovery_s": (round(max(0.0, first_discovery - started), 3)
                                      if first_discovery else None),
        "time_to_first_verified_s": (round(max(0.0, first_verified - started), 3)
                                     if first_verified else None),
        "findings_total": total_findings,
        "findings_verified": verified_findings,
        "evidence_validation": {"accepted": val_ok, "rejected": val_rejected,
                                "reproduced_rate": round(val_ok / max(1, val_ok + val_rejected), 4)
                                if (val_ok + val_rejected) else None},
        "intents_total": total_intents,
        "duplicate_intents": dup_intents,
        "duplicate_investigation_rate": round(dup_intents / max(1, total_intents), 4)
        if total_intents else 0.0,
        "requests_total": requests,
        "tokens_total": tokens,
        "requests_per_verified_finding": round(requests / denom, 2),
        "tokens_per_verified_finding": round(tokens / denom, 2),
        "peak_rss_mb": round(rss_kb / 1024.0, 2) if rss_kb else 0.0,
        "cpu_user_s": round(_as_float(getattr(usage, "ru_utime", 0.0)), 3),
        "cpu_system_s": round(_as_float(getattr(usage, "ru_stime", 0.0)), 3),
        "recoveries": int(recoveries or 0),
        "collected_at": now,
    }


def collect_blue_kpis(store) -> dict:
    """Defensive + purple KPIs (no invented numbers: every value is computed
    from stored alerts, incidents, response actions, purple-test evidence and
    red-team findings).

    * mean time to detect (MTTD): alert.created - earliest triggering event ts
    * mean time to respond (MTTR) per risk tier: executed_at - created
    * per-rule true/false positives: purple-team detections + real triage
      outcomes (an alert marked false positive directly or via its incident)
    * red-to-blue feedback rate: how often a red-team finding on an asset is
      followed by a blue-team alert on that same asset
    """
    import json as _json
    from .continuity import asset_matches
    now = time.time()
    alerts = store.list_alerts(limit=5000)
    incidents = store.list_incidents(limit=2000)
    inc_by_id = {str(i.get("id")): i for i in incidents if i.get("id")}

    # ---- MTTD: alert.created vs earliest event timestamp -------------------
    mttd_samples: list[float] = []
    try:
        rows = store.conn.execute(
            "SELECT id, created, event_ids_json FROM alerts WHERE in_scope=1").fetchall()
        for r in rows:
            try:
                eids = _json.loads(r["event_ids_json"] or "[]") or []
            except Exception:
                eids = []
            if not eids or not r["created"]:
                continue
            marks = ",".join("?" for _ in eids)
            try:
                row = store.conn.execute(
                    f"SELECT MIN(ts) FROM events WHERE id IN ({marks})", eids).fetchone()
            except Exception:
                row = None
            first_ts = _as_float(row[0] if row else 0.0)
            if first_ts > 0:
                mttd_samples.append(max(0.0, _as_float(r["created"]) - first_ts))
    except Exception:
        mttd_samples = []

    # ---- MTTR per risk tier ------------------------------------------------
    tier_samples: dict[str, list[float]] = {}
    tier_counts: dict[str, dict] = {}
    for a in store.list_response_actions(limit=5000):
        tier = str(a.get("risk_class") or "SAFE").upper()
        tc = tier_counts.setdefault(tier, {"total": 0, "executed": 0, "verified": 0,
                                           "rolled_back": 0, "refused": 0})
        tc["total"] += 1
        outcome = str(a.get("outcome") or "")
        if outcome in ("executed", "verified", "rolled_back"):
            tc["executed"] += 1
        if outcome == "verified" or a.get("verified"):
            tc["verified"] += 1
        if outcome == "rolled_back":
            tc["rolled_back"] += 1
        if outcome == "refused":
            tc["refused"] += 1
        created = _as_float(a.get("created"))
        executed = _as_float(a.get("executed_at"))
        if created > 0 and executed > 0 and executed >= created:
            tier_samples.setdefault(tier, []).append(executed - created)
    mttr_by_tier = {}
    for tier, tc in sorted(tier_counts.items()):
        samples = tier_samples.get(tier) or []
        mttr_by_tier[tier] = {
            **tc,
            "mean_s": round(sum(samples) / len(samples), 3) if samples else None,
            "samples": len(samples),
        }

    # ---- per-rule TP / FP --------------------------------------------------
    rule_rows = {}
    try:
        for r in store.list_rules(limit=2000):
            rule_rows[str(r.get("id"))] = r
    except Exception:
        rule_rows = {}
    # purple-team evidence (synthetic validation)
    purple_by_rule: dict[str, dict] = {}
    try:
        ev_rows = store.conn.execute(
            "SELECT body FROM evidence WHERE kind='purple_test'").fetchall()
        for r in ev_rows:
            try:
                body = _json.loads(r[0] or "{}")
            except Exception:
                continue
            detected = bool(body.get("detected"))
            rids = [str(x) for x in (body.get("rule_ids") or []) if x]
            if not rids:
                # fall back to the rule mapped to the simulated technique
                tech = str(body.get("technique") or "")
                rids = [rid for rid, rr in rule_rows.items()
                        if str(rr.get("mitre_technique") or "") == tech]
            for rid in rids:
                st = purple_by_rule.setdefault(rid, {"purple_tests": 0, "purple_detected": 0,
                                                     "purple_missed": 0})
                st["purple_tests"] += 1
                if detected:
                    st["purple_detected"] += 1
                else:
                    st["purple_missed"] += 1
    except Exception:
        purple_by_rule = {}
    # real triage outcomes
    triage_by_rule: dict[str, dict] = {}
    for a in alerts:
        status = str(a.get("status") or "")
        if status == "out_of_scope":
            continue
        rid = str(a.get("rule_id") or "unknown")
        st = triage_by_rule.setdefault(rid, {"alerts": 0, "true_positive": 0,
                                             "false_positive": 0, "pending": 0})
        st["alerts"] += 1
        inc = inc_by_id.get(str(a.get("incident_id") or ""))
        inc_status = str((inc or {}).get("status") or "")
        if status == "false_positive" or inc_status == "false_positive":
            st["false_positive"] += 1
        elif inc_status in ("triaging", "investigating", "contained", "eradicated",
                            "recovered", "closed") or status in ("true_positive", "resolved"):
            st["true_positive"] += 1
        else:
            st["pending"] += 1
    per_rule = {}
    for rid in sorted(set(rule_rows) | set(purple_by_rule) | set(triage_by_rule)):
        rr = rule_rows.get(rid) or {}
        p = purple_by_rule.get(rid) or {"purple_tests": 0, "purple_detected": 0,
                                        "purple_missed": 0}
        t = triage_by_rule.get(rid) or {"alerts": 0, "true_positive": 0,
                                        "false_positive": 0, "pending": 0}
        triaged = t["true_positive"] + t["false_positive"]
        per_rule[rid] = {
            "rule_id": rid,
            "title": str(rr.get("title") or ""),
            "severity": str(rr.get("severity") or ""),
            "technique": str(rr.get("mitre_technique") or ""),
            "source": str(rr.get("source") or ""),
            **p, **t,
            "triage_precision": round(t["true_positive"] / triaged, 4) if triaged else None,
            "purple_detection_rate": (round(p["purple_detected"] / p["purple_tests"], 4)
                                      if p["purple_tests"] else None),
        }

    # ---- red -> blue feedback rate ----------------------------------------
    findings_total = findings_with_alert = 0
    try:
        frows = store.conn.execute(
            "SELECT id, asset, status, created FROM findings").fetchall()
        alert_list = [(str(a.get("asset") or ""), _as_float(a.get("created")))
                      for a in alerts if a.get("asset")]
        for fr in frows:
            asset = str(fr["asset"] or "")
            if not asset:
                continue
            findings_total += 1
            fcreated = _as_float(fr["created"])
            # any alert on the same asset recorded at/after the finding
            if any(asset_matches(asset, aa) and ac >= fcreated - 1.0
                   for aa, ac in alert_list):
                findings_with_alert += 1
    except Exception:
        pass
    feedback = {
        "findings_total": findings_total,
        "findings_with_later_alert": findings_with_alert,
        "feedback_rate": (round(findings_with_alert / findings_total, 4)
                          if findings_total else 0.0),
    }

    def _mean(vals):
        return round(sum(vals) / len(vals), 3) if vals else None

    return {
        "generated_at": now,
        "alerts_total": len(alerts),
        "incidents_total": len(incidents),
        "mttd": {"mean_s": _mean(mttd_samples), "samples": len(mttd_samples)},
        "mttr_by_tier": mttr_by_tier,
        "rules": per_rule,
        "rule_totals": {
            "rules": len(per_rule),
            "with_purple_tests": sum(1 for r in per_rule.values() if r["purple_tests"] > 0),
            "purple_tests": sum(r["purple_tests"] for r in per_rule.values()),
            "purple_detected": sum(r["purple_detected"] for r in per_rule.values()),
            "alerts_false_positive": sum(r["false_positive"] for r in per_rule.values()),
            "alerts_true_positive": sum(r["true_positive"] for r in per_rule.values()),
        },
        "red_to_blue_feedback": feedback,
    }
