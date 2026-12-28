"""Continuous / cron security-workflow scheduler for the blue-team loop.

This is deliberately separate from ``agentic_kali/scheduler.py`` (the existing
red-team DAG scheduler) and does not modify or wrap it.  It provides a small,
local-first scheduler for the detect -> triage -> respond loop that stores
workflow definitions and run history in SQLite (``blue_workflows`` /
``blue_workflow_runs``):

* Schedules: fixed interval (seconds) or standard 5-field cron (UTC, names
  allowed for month/weekday, lists, ranges, steps).
* Built-in tasks: ``detect_sweep``, ``decoy_check``, ``sla_escalate``,
  ``purge_threat_intel``, ``coverage_refresh``.  Tasks call the existing
  deterministic engines and stores; no LLM is involved.
* Execution: ``run_due(now)`` runs every enabled workflow whose ``next_run``
  is due, retries failures, records every attempt count/result/error, and
  writes append-only audit entries.  A failure in one workflow never stops
  the others.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable

TASK_NAMES = ("detect_sweep", "decoy_check", "sla_escalate",
              "purge_threat_intel", "coverage_refresh")
SCHEDULE_KINDS = ("interval", "cron")

_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
           "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
_DOWS = {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
_CRON_MAX_MINUTES = 366 * 24 * 60


def _now() -> float:
    return time.time()


def _decode_workflow(row) -> dict:
    d = dict(row)
    try:
        d["params"] = json.loads(d.pop("params_json", "{}") or "{}")
    except Exception:
        d["params"] = {}
    d["enabled"] = bool(d.get("enabled", 1))
    return d


def _decode_run(row) -> dict:
    d = dict(row)
    try:
        d["result"] = json.loads(d.pop("result_json", "{}") or "{}")
    except Exception:
        d["result"] = {}
    return d


# ---------------------------------------------------------------------------
# schedule parsing
# ---------------------------------------------------------------------------
def _cron_val(tok: str, *, lo: int, hi: int, names: dict | None = None,
              dow: bool = False) -> int:
    t = tok.strip().lower()
    if names and t in names:
        return int(names[t])
    try:
        v = int(t)
    except ValueError:
        raise ValueError(f"invalid cron value: {tok!r}")
    if dow and v == 7:
        return 0
    if v < lo or v > hi:
        raise ValueError(f"cron value out of range [{lo},{hi}]: {tok!r}")
    return v


def _parse_field(expr: str, *, lo: int, hi: int, names: dict | None = None,
                 dow: bool = False) -> set[int]:
    out: set[int] = set()
    for part in str(expr).strip().split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty cron field part")
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            try:
                step = int(step_s)
            except ValueError:
                raise ValueError(f"invalid cron step: {part!r}")
            if step <= 0:
                raise ValueError(f"cron step must be > 0: {part!r}")
            base = base.strip()
        else:
            base = part
        if base in ("*", "?"):
            start, end = lo, hi
            if dow:
                end = hi - 1
        elif "-" in base:
            a, b = base.split("-", 1)
            start = _cron_val(a, lo=lo, hi=hi, names=names, dow=dow)
            end = _cron_val(b, lo=lo, hi=hi, names=names, dow=dow)
            if dow and start == 0 and b.strip() == "7":
                end = 7
            if start > end:
                raise ValueError(f"invalid cron range: {base!r}")
        else:
            start = end = _cron_val(base, lo=lo, hi=hi, names=names, dow=dow)
        for v in range(start, end + 1, step):
            out.add(v % 7 if dow else v)
    if not out:
        raise ValueError(f"empty cron field: {expr!r}")
    return out


def parse_cron(expr: str) -> dict:
    """Parse a 5-field cron expression (UTC) into per-field value sets."""
    parts = str(expr or "").split()
    if len(parts) != 5:
        raise ValueError("cron expression must have exactly 5 fields "
                         "(minute hour day-of-month month day-of-week)")
    minute = _parse_field(parts[0], lo=0, hi=59)
    hour = _parse_field(parts[1], lo=0, hi=23)
    dom = _parse_field(parts[2], lo=1, hi=31)
    month = _parse_field(parts[3], lo=1, hi=12, names=_MONTHS)
    dow = _parse_field(parts[4], lo=0, hi=7, names=_DOWS, dow=True)
    return {"minute": minute, "hour": hour, "dom": dom, "month": month,
            "dow": dow, "dom_restricted": parts[2].strip() not in ("*", "?"),
            "dow_restricted": parts[4].strip() not in ("*", "?")}


def _cron_matches(dt: datetime, cron: dict) -> bool:
    if dt.minute not in cron["minute"] or dt.hour not in cron["hour"]:
        return False
    if dt.month not in cron["month"]:
        return False
    dom_ok = dt.day in cron["dom"]
    # Python weekday(): Monday=0..Sunday=6 -> cron Sunday=0..Saturday=6
    cron_dow = (dt.weekday() + 1) % 7
    dow_ok = cron_dow in cron["dow"]
    if cron["dom_restricted"] and cron["dow_restricted"]:
        return dom_ok or dow_ok
    if cron["dom_restricted"]:
        return dom_ok
    if cron["dow_restricted"]:
        return dow_ok
    return True


def next_cron_after(expr: str, after: float) -> float:
    """Return the next UTC epoch time strictly after ``after`` matching cron."""
    cron = parse_cron(expr)
    dt = datetime.fromtimestamp(float(after), tz=timezone.utc).replace(
        second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(_CRON_MAX_MINUTES):
        if _cron_matches(dt, cron):
            return dt.timestamp()
        dt += timedelta(minutes=1)
    raise ValueError("cron expression has no occurrence within the next 366 days")


def validate_schedule(schedule_kind: str, schedule_expr: str, *, now: float | None = None) -> float:
    """Validate a schedule and return its next run time from ``now``."""
    kind = str(schedule_kind or "interval").strip().lower()
    expr = str(schedule_expr or "").strip()
    if kind not in SCHEDULE_KINDS:
        raise ValueError(f"unknown schedule_kind: {schedule_kind!r} (use interval or cron)")
    base = _now() if now is None else float(now)
    if kind == "interval":
        try:
            sec = float(expr)
        except ValueError:
            raise ValueError(f"interval schedule_expr must be seconds, got {expr!r}")
        if sec <= 0:
            raise ValueError("interval schedule_expr must be > 0")
        return base + sec
    return next_cron_after(expr, base)


def next_run_for(schedule_kind: str, schedule_expr: str, after: float) -> float:
    return validate_schedule(schedule_kind, schedule_expr, now=after)


# ---------------------------------------------------------------------------
# built-in deterministic tasks
# ---------------------------------------------------------------------------
def task_detect_sweep(store, params: dict, engine=None, now: float | None = None) -> dict:
    now = _now() if now is None else float(now)
    if engine is None:
        raise RuntimeError("detect_sweep requires a detection engine")
    window = float(params.get("window_s", 900) or 900)
    limit = int(params.get("limit", 2000) or 2000)
    events = [e for e in store.list_events(since=now - window, limit=limit)
              if e.get("in_scope", 1) not in (0, False)]
    if not events:
        return {"events": 0, "detections": 0, "alerts": 0, "alert_ids": []}
    res = engine.evaluate(events)
    alerts = list(res.get("alerts") or [])
    return {"events": len(events),
            "detections": len(res.get("detections") or []),
            "alerts": len(alerts),
            "alert_ids": [a.get("id") for a in alerts if a.get("id")][:50],
            "window_s": window}


def task_decoy_check(store, params: dict, engine=None, now: float | None = None) -> dict:
    from . import decoys
    now = _now() if now is None else float(now)
    res = decoys.check_touches(
        store, engine, source_id=str(params.get("source_id") or "decoy-scheduler"),
        ts=now, limit=int(params.get("limit", 5000) or 5000))
    alerts = list(res.get("alerts") or [])
    return {"touches": int(res.get("touches") or 0),
            "ingested": int(res.get("ingested") or 0),
            "alerts": len(alerts),
            "alert_ids": [a.get("id") for a in alerts if a.get("id")][:50],
            "events": list(res.get("events") or [])[:50],
            "message": res.get("message")}


def task_sla_escalate(store, params: dict, engine=None, now: float | None = None) -> dict:
    now = _now() if now is None else float(now)
    metrics = store.case_sla_metrics(now=now)
    escalated: list[str] = []
    for iid in list(metrics.get("overdue_ids") or []):
        inc = store.get_incident(iid)
        if not inc:
            continue
        tags = list(inc.get("tags") or [])
        if "sla_breached" in tags:
            continue
        tags.append("sla_breached")
        old_p = int(inc.get("priority") or 4)
        new_p = max(1, old_p - 1)
        store.update_incident(iid, tags=tags, priority=new_p)
        store.add_case_comment(
            iid, f"SLA breached (due {inc.get('sla_due')}); escalation raised "
                  f"priority {old_p}->{new_p}", actor="scheduler", kind="escalation")
        try:
            store.append_audit("scheduler", "case_sla_escalated", iid,
                               f"overdue case escalated priority {old_p}->{new_p}",
                               detail={"sla_due": inc.get("sla_due"), "now": now,
                                       "priority": new_p})
        except Exception:
            pass
        escalated.append(iid)
    return {"open": metrics.get("open", 0), "overdue": metrics.get("overdue", 0),
            "due_soon": metrics.get("due_soon", 0), "unassigned": metrics.get("unassigned", 0),
            "escalated": escalated, "escalated_count": len(escalated)}


def task_purge_threat_intel(store, params: dict, engine=None, now: float | None = None) -> dict:
    now = _now() if now is None else float(now)
    purge_revoked = bool(params.get("revoked", True))
    purge_expired = bool(params.get("expired", True))
    rows = store.list_threat_indicators(active_only=False, now=now,
                                        limit=int(params.get("limit", 10000) or 10000))
    purged = 0
    for r in rows:
        expired = bool(r.get("expires_at")) and float(r.get("expires_at") or 0) <= now
        revoked = bool(r.get("revoked"))
        if (purge_revoked and revoked) or (purge_expired and expired):
            purged += store.delete_threat_indicator(
                str(r.get("value") or ""), kind=str(r.get("kind") or ""),
                source=str(r.get("source") or ""))
    return {"scanned": len(rows), "purged": purged}


def task_coverage_refresh(store, params: dict, engine=None, now: float | None = None) -> dict:
    from .respond.purple import coverage_matrix
    cov = coverage_matrix(store, engine)
    summary = dict(cov.get("summary") or {})
    return {"summary": summary,
            "techniques": len(cov.get("techniques") or []),
            "behaviors": len((cov.get("behavior") or {}).get("rules") or [])}


TASKS: dict[str, Callable] = {
    "detect_sweep": task_detect_sweep,
    "decoy_check": task_decoy_check,
    "sla_escalate": task_sla_escalate,
    "purge_threat_intel": task_purge_threat_intel,
    "coverage_refresh": task_coverage_refresh,
}


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------
def create_workflow(store, name: str, task: str, *, schedule_kind: str = "interval",
                    schedule_expr: str = "300", params: dict | None = None,
                    enabled: bool = True, actor: str = "operator",
                    workflow_id: str = "", now: float | None = None) -> dict:
    if task not in TASKS:
        raise ValueError(f"unknown workflow task: {task!r} (known: {', '.join(TASK_NAMES)})")
    kind = str(schedule_kind or "interval").strip().lower()
    expr = str(schedule_expr if schedule_expr is not None else "300").strip()
    ts = _now() if now is None else float(now)
    nxt = validate_schedule(kind, expr, now=ts) if enabled else 0.0
    wid = str(workflow_id or ("WF-" + uuid.uuid4().hex[:10]))
    with store._lock:
        store.conn.execute(
            "INSERT INTO blue_workflows(id, name, task, schedule_kind, schedule_expr, params_json, "
            "enabled, last_run, next_run, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (wid, str(name or task), task, kind, expr,
             json.dumps(params or {}, default=str), int(bool(enabled)), 0.0, nxt, ts, ts))
        store.conn.commit()
    try:
        store.append_audit(actor, "workflow_created", wid,
                           f"task={task} {kind}={expr} enabled={bool(enabled)}",
                           detail={"workflow_id": wid, "task": task, "schedule_kind": kind,
                                   "schedule_expr": expr, "enabled": bool(enabled),
                                   "next_run": nxt, "params": params or {}})
    except Exception:
        pass
    return get_workflow(store, wid) or {}


def get_workflow(store, workflow_id: str) -> dict | None:
    row = store.conn.execute("SELECT * FROM blue_workflows WHERE id=?",
                             (str(workflow_id or ""),)).fetchone()
    return _decode_workflow(row) if row else None


def list_workflows(store, *, enabled: bool | None = None, limit: int = 500) -> list[dict]:
    if enabled is None:
        rows = store.conn.execute(
            "SELECT * FROM blue_workflows ORDER BY created, id LIMIT ?", (int(limit),)).fetchall()
    else:
        rows = store.conn.execute(
            "SELECT * FROM blue_workflows WHERE enabled=? ORDER BY created, id LIMIT ?",
            (int(bool(enabled)), int(limit))).fetchall()
    return [_decode_workflow(r) for r in rows]


def update_workflow(store, workflow_id: str, *, actor: str = "operator",
                    now: float | None = None, **fields) -> dict:
    wf = get_workflow(store, workflow_id)
    if not wf:
        raise KeyError(f"workflow not found: {workflow_id}")
    ts = _now() if now is None else float(now)
    name = fields.get("name", wf["name"])
    task = fields.get("task", wf["task"])
    if task not in TASKS:
        raise ValueError(f"unknown workflow task: {task!r}")
    kind = str(fields.get("schedule_kind", wf["schedule_kind"]) or "interval").lower()
    expr = str(fields.get("schedule_expr", wf["schedule_expr"]) or "").strip()
    params = fields.get("params", wf.get("params") or {})
    enabled = bool(fields.get("enabled", wf.get("enabled")))
    schedule_changed = (kind != wf.get("schedule_kind") or
                        expr != wf.get("schedule_expr") or
                        enabled != bool(wf.get("enabled")))
    if schedule_changed or float(wf.get("next_run") or 0) == 0:
        nxt = validate_schedule(kind, expr, now=ts) if enabled else 0.0
    else:
        nxt = float(wf.get("next_run") or 0)
    with store._lock:
        store.conn.execute(
            "UPDATE blue_workflows SET name=?, task=?, schedule_kind=?, schedule_expr=?, "
            "params_json=?, enabled=?, next_run=?, updated=? WHERE id=?",
            (str(name), task, kind, expr, json.dumps(params or {}, default=str),
             int(enabled), nxt, ts, workflow_id))
        store.conn.commit()
    upd = get_workflow(store, workflow_id) or {}
    try:
        store.append_audit(actor, "workflow_updated", workflow_id,
                           f"task={task} {kind}={expr} enabled={enabled}",
                           detail={"workflow_id": workflow_id, "next_run": nxt})
    except Exception:
        pass
    return upd


def delete_workflow(store, workflow_id: str, *, actor: str = "operator") -> bool:
    with store._lock:
        cur = store.conn.execute("DELETE FROM blue_workflows WHERE id=?", (workflow_id,))
        store.conn.execute("DELETE FROM blue_workflow_runs WHERE workflow_id=?", (workflow_id,))
        store.conn.commit()
    ok = cur.rowcount > 0
    if ok:
        try:
            store.append_audit(actor, "workflow_deleted", workflow_id, "workflow deleted")
        except Exception:
            pass
    return ok


def workflow_runs(store, workflow_id: str = "", *, limit: int = 200) -> list[dict]:
    if workflow_id:
        rows = store.conn.execute(
            "SELECT * FROM blue_workflow_runs WHERE workflow_id=? ORDER BY started DESC LIMIT ?",
            (str(workflow_id), int(limit))).fetchall()
    else:
        rows = store.conn.execute(
            "SELECT * FROM blue_workflow_runs ORDER BY started DESC LIMIT ?", (int(limit),)).fetchall()
    return [_decode_run(r) for r in rows]


def due_workflows(store, now: float | None = None, *, limit: int = 100) -> list[dict]:
    ts = _now() if now is None else float(now)
    rows = store.conn.execute(
        "SELECT * FROM blue_workflows WHERE enabled=1 AND next_run<=? "
        "ORDER BY next_run, created LIMIT ?", (ts, int(limit))).fetchall()
    return [_decode_workflow(r) for r in rows]


# ---------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------
def run_workflow(store, workflow_id: str, *, engine=None, now: float | None = None,
                 max_attempts: int = 2, actor: str = "scheduler",
                 advance_schedule: bool = True) -> dict:
    wf = get_workflow(store, workflow_id)
    if not wf:
        raise KeyError(f"workflow not found: {workflow_id}")
    ts = _now() if now is None else float(now)
    run_id = "WFR-" + uuid.uuid4().hex[:12]
    params = dict(wf.get("params") or {})
    fn = TASKS.get(str(wf.get("task") or ""))
    with store._lock:
        store.conn.execute(
            "INSERT INTO blue_workflow_runs(id, workflow_id, started, finished, status, attempts, "
            "result_json, error) VALUES (?,?,?,?,?,?,?,?)",
            (run_id, workflow_id, ts, 0.0, "running", 0, "{}", ""))
        store.conn.commit()
    attempts = 0
    result: dict = {}
    error = ""
    status = "failed"
    tries = max(1, int(max_attempts or 1))
    while attempts < tries:
        attempts += 1
        try:
            if fn is None:
                raise ValueError(f"unknown workflow task: {wf.get('task')!r}")
            result = fn(store, params, engine, ts) or {}
            if not isinstance(result, dict):
                result = {"result": result}
            error = ""
            status = "success"
            break
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:500]
            status = "failed"
            try:
                store.append_audit(actor, "workflow_attempt_failed", workflow_id,
                                   f"attempt {attempts}/{tries}: {error}",
                                   detail={"workflow_id": workflow_id, "run_id": run_id,
                                           "attempt": attempts, "max_attempts": tries})
            except Exception:
                pass
    finished = _now() if now is None else float(now)
    with store._lock:
        store.conn.execute(
            "UPDATE blue_workflow_runs SET finished=?, status=?, attempts=?, result_json=?, "
            "error=? WHERE id=?",
            (finished, status, attempts, json.dumps(result, default=str), error, run_id))
        if advance_schedule:
            try:
                nxt = next_run_for(str(wf.get("schedule_kind") or "interval"),
                                   str(wf.get("schedule_expr") or "300"), finished)
            except Exception:
                nxt = finished + 300.0
            store.conn.execute(
                "UPDATE blue_workflows SET last_run=?, next_run=?, updated=? WHERE id=?",
                (finished, nxt, finished, workflow_id))
        store.conn.commit()
    try:
        store.append_audit(actor, f"workflow_run_{status}", workflow_id,
                           f"task={wf.get('task')} attempts={attempts} "
                           f"{error if status == 'failed' else ''}".strip(),
                           detail={"workflow_id": workflow_id, "run_id": run_id,
                                   "status": status, "attempts": attempts,
                                   "result": result, "error": error})
    except Exception:
        pass
    row = store.conn.execute("SELECT * FROM blue_workflow_runs WHERE id=?", (run_id,)).fetchone()
    out = _decode_run(row) if row else {}
    out["workflow"] = get_workflow(store, workflow_id)
    return out


def run_due(store, *, engine=None, now: float | None = None, max_workflows: int = 50,
            max_attempts: int = 2, actor: str = "scheduler") -> dict:
    """Run all due enabled workflows; failures are isolated and retried."""
    ts = _now() if now is None else float(now)
    workflows = due_workflows(store, ts, limit=max_workflows)
    ran: list[dict] = []
    failed: list[dict] = []
    for wf in workflows:
        try:
            run = run_workflow(store, wf["id"], engine=engine, now=ts,
                               max_attempts=max_attempts, actor=actor)
        except Exception as exc:  # defensive: never let one workflow stop the loop
            run = {"id": "", "workflow_id": wf["id"], "status": "failed",
                   "error": f"{type(exc).__name__}: {exc}"[:500], "attempts": 0,
                   "result": {}}
        entry = {"workflow_id": wf["id"], "name": wf.get("name"),
                 "task": wf.get("task"), "run_id": run.get("id"),
                 "status": run.get("status"), "attempts": run.get("attempts"),
                 "error": run.get("error") or "",
                 "result": run.get("result") or {}}
        if entry["status"] == "success":
            ran.append(entry)
        else:
            failed.append(entry)
    summary = {"ok": True, "now": ts, "due": len(workflows), "ran": ran,
               "failed": failed, "succeeded": len(ran), "failed_count": len(failed)}
    try:
        store.append_audit(actor, "workflow_due_run", "",
                           f"scheduled run: {len(ran)} succeeded, {len(failed)} failed "
                           f"of {len(workflows)} due",
                           detail={"now": ts, "due": len(workflows),
                                   "succeeded": [x["workflow_id"] for x in ran],
                                   "failed": [x["workflow_id"] for x in failed],
                                   "max_attempts": max_attempts})
    except Exception:
        pass
    return summary


def workflow_stats(store, *, now: float | None = None) -> dict:
    ts = _now() if now is None else float(now)
    rows = list_workflows(store, limit=1000)
    runs = workflow_runs(store, limit=1000)
    by_status: dict[str, int] = {}
    for r in runs:
        by_status[r.get("status") or "unknown"] = by_status.get(r.get("status") or "unknown", 0) + 1
    return {"total": len(rows),
            "enabled": sum(1 for w in rows if w.get("enabled")),
            "due": sum(1 for w in rows if w.get("enabled") and
                       float(w.get("next_run") or 0) <= ts),
            "by_task": {t: sum(1 for w in rows if w.get("task") == t) for t in TASK_NAMES},
            "runs": len(runs), "runs_by_status": by_status,
            "failed_runs": by_status.get("failed", 0)}
