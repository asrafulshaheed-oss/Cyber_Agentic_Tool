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
