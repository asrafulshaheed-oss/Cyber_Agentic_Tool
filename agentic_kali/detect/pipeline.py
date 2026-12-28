"""Production ingestion pipeline for security telemetry (stdlib only).

Builds on the pluggable connector parsers in ``connectors.py`` /
``connectors_ext.py`` and adds the durability / reliability layer required for
continuous SOC ingestion:

* Persistent log-tail checkpoints (byte offset, line number, inode and file
  fingerprint) so a restarted collector resumes where it stopped and detects
  log rotation.
* Streaming ingestion with a bounded queue and explicit backpressure policies.
* Batched incremental processing with retries and exponential backoff.
* Duplicate prevention using the canonical deterministic event id
  (``schema.event_dedupe_id``) + ``INSERT OR IGNORE`` in the event store.
* Malformed-event isolation into a persistent dead-letter queue with replay
  and purge helpers.  One bad record never aborts a batch.
* Timestamp normalization (``schema.parse_timestamp``) and event-order
  tolerance: out-of-order events are still ingested and counted.
* Source-health monitoring (healthy / stale / error / disconnected), failure
  tracking with exponential reconnect backoff, stale-source detection and
  ingestion-lag monitoring.

All state is stored in the local SQLite database (schema v8): tables
``ingest_checkpoints``, ``ingest_dead_letters``, ``ingest_runs`` and extra
columns on ``telemetry_sources``.  No external queue/broker is required.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from collections import deque

from .connectors import _ingest_events, parse_record
from .schema import event_dedupe_id, parse_timestamp, redact_preview

# ---------------------------------------------------------------------------
# retry / backoff
# ---------------------------------------------------------------------------


def backoff_delays(attempts: int, base_delay: float = 0.5, max_delay: float = 30.0,
                   multiplier: float = 2.0) -> list[float]:
    """Delays between retries for ``attempts`` total tries (attempts-1 delays)."""
    attempts = int(attempts)
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    if base_delay < 0 or max_delay < 0 or multiplier < 1:
        raise ValueError("invalid backoff parameters")
    out: list[float] = []
    delay = float(base_delay)
    for _ in range(attempts - 1):
        out.append(min(float(max_delay), delay))
        delay *= multiplier
    return out


def retry_call(fn, *, attempts: int = 3, base_delay: float = 0.5,
               max_delay: float = 30.0, multiplier: float = 2.0,
               sleep=time.sleep, retry_on=(Exception,), on_retry=None):
    """Call ``fn()`` with exponential backoff; re-raises the final exception."""
    delays = backoff_delays(attempts, base_delay, max_delay, multiplier)
    last_exc: Exception | None = None
    for idx in range(int(attempts)):
        try:
            return fn()
        except retry_on as exc:  # type: ignore[misc]
            last_exc = exc
            if idx >= len(delays):
                raise
            delay = delays[idx]
            if on_retry is not None:
                try:
                    on_retry(idx + 1, exc, delay)
                except Exception:
                    pass
            if delay > 0:
                sleep(delay)
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("retry_call requires attempts >= 1")


# ---------------------------------------------------------------------------
# bounded queue / backpressure
# ---------------------------------------------------------------------------


class BackpressureError(RuntimeError):
    """Raised when a bounded queue is full and the policy rejects the item."""


class QueueEmpty(Exception):
    """Raised by :meth:`BoundedQueue.get` on timeout."""


class QueueClosed(Exception):
    """Raised when reading from a closed and drained queue."""


class BoundedQueue:
    """Thread-safe bounded queue with selectable backpressure policy.

    Policies:
      * ``block``       - producers wait until space is available (or timeout).
      * ``drop_oldest`` - evict the oldest queued item to admit the new one.
      * ``reject``      - raise :class:`BackpressureError` immediately.

    ``backpressure_events`` counts every push that found the queue full,
    regardless of policy, which makes pressure observable in metrics.
    """

    POLICIES = ("block", "drop_oldest", "reject")

    def __init__(self, maxsize: int = 1000, policy: str = "block"):
        if int(maxsize) < 1:
            raise ValueError("maxsize must be >= 1")
        if policy not in self.POLICIES:
            raise ValueError(f"unknown backpressure policy: {policy}")
        self.maxsize = int(maxsize)
        self.policy = policy
        self._dq: deque = deque()
        self._cond = threading.Condition()
        self._closed = False
        self.enqueued = 0
        self.dequeued = 0
        self.dropped = 0
        self.rejected = 0
        self.backpressure_events = 0
        self.max_depth = 0

    def put(self, item, timeout: float | None = None) -> None:
        with self._cond:
            if self._closed:
                raise RuntimeError("queue is closed")
            if len(self._dq) >= self.maxsize:
                self.backpressure_events += 1
                if self.policy == "reject":
                    self.rejected += 1
                    raise BackpressureError(f"bounded queue full ({self.maxsize})")
                if self.policy == "drop_oldest":
                    self._dq.popleft()
                    self.dropped += 1
                else:
                    deadline = None if timeout is None else time.monotonic() + timeout
                    while len(self._dq) >= self.maxsize and not self._closed:
                        remaining = None if deadline is None else deadline - time.monotonic()
                        if remaining is not None and remaining <= 0:
                            raise BackpressureError("bounded queue full (timeout)")
                        self._cond.wait(remaining)
                    if self._closed:
                        raise RuntimeError("queue is closed")
            self._dq.append(item)
            self.enqueued += 1
            if len(self._dq) > self.max_depth:
                self.max_depth = len(self._dq)
            self._cond.notify_all()

    def get(self, timeout: float | None = None):
        with self._cond:
            deadline = None if timeout is None else time.monotonic() + timeout
            while not self._dq and not self._closed:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise QueueEmpty("timed out waiting for item")
                self._cond.wait(remaining)
            if not self._dq:
                if self._closed:
                    raise QueueClosed("queue closed")
                raise QueueEmpty("empty")
            item = self._dq.popleft()
            self.dequeued += 1
            self._cond.notify_all()
            return item

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    def qsize(self) -> int:
        with self._cond:
            return len(self._dq)

    def stats(self) -> dict:
        with self._cond:
            return {
                "maxsize": self.maxsize,
                "policy": self.policy,
                "depth": len(self._dq),
                "max_depth": self.max_depth,
                "enqueued": self.enqueued,
                "dequeued": self.dequeued,
                "dropped": self.dropped,
                "rejected": self.rejected,
                "backpressure_events": self.backpressure_events,
                "closed": self._closed,
            }


# ---------------------------------------------------------------------------
# internal helpers
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.time()


def _ensure_source(store, source_id: str, kind: str = "", name: str = "") -> None:
    try:
        if not store.get_source(source_id):
            store.upsert_source(source_id, kind or "ingest", name or source_id)
    except Exception:
        pass


def _existing_event_ids(store, ids: list[str]) -> set[str]:
    found: set[str] = set()
    unique = list(dict.fromkeys(i for i in ids if i))
    with store._lock:
        for i in range(0, len(unique), 400):
            chunk = unique[i:i + 400]
            marks = ",".join("?" for _ in chunk)
            rows = store.conn.execute(
                f"SELECT id FROM events WHERE id IN ({marks})", chunk).fetchall()
            found.update(str(r[0]) for r in rows)
    return found


def _prepare_events(events: list[dict], sid: str) -> list[dict]:
    out: list[dict] = []
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        if not ev.get("id"):
            ev["id"] = event_dedupe_id(sid, ev.get("ts", 0), ev.get("raw_preview", ""),
                                       ev.get("host", ""), ev.get("user", ""),
                                       ev.get("action", ""))
        ev.setdefault("source_id", sid)
        if not ev.get("ts"):
            ev["ts"] = _now()
        out.append(ev)
    return out


def _ingest_batch(store, events: list[dict], engine, sid: str, *, attempts: int = 1,
                  base_delay: float = 0.0, max_delay: float = 0.0,
                  sleep=time.sleep) -> tuple[dict, int]:
    """Ingest a prepared batch; returns (result, retry_count)."""
    retries = [0]

    def _on_retry(attempt_no, exc, delay):
        retries[0] += 1

    def _do():
        return _ingest_events(store, events, engine, source_id=sid)

    res = retry_call(_do, attempts=max(1, int(attempts)), base_delay=base_delay,
                     max_delay=max_delay, sleep=sleep, on_retry=_on_retry)
    return (res or {}), retries[0]


def _isolated_ingest(store, events: list[dict], engine, sid: str, *, attempts: int = 1,
                     base_delay: float = 0.0, max_delay: float = 0.0,
                     sleep=time.sleep, dead_letters: list[str] | None = None,
                     kind: str = "auto") -> tuple[dict, int, int]:
    """Ingest events, retrying the batch, then falling back per-event.

    Returns ``(aggregate_result, retries, failed_events)``.  Events that fail
    on the per-event fallback are isolated into the dead-letter queue.
    """
    retries = 0
    if not events:
        return ({"events": 0, "detections": [], "alerts": [], "out_of_scope": [],
                 "incidents": []}, 0, 0)
    try:
        res, r = _ingest_batch(store, events, engine, sid, attempts=attempts,
                               base_delay=base_delay, max_delay=max_delay, sleep=sleep)
        return res, r, 0
    except Exception as batch_exc:
        agg = {"events": 0, "detections": [], "alerts": [], "out_of_scope": [],
               "incidents": [], "batch_error": str(batch_exc)[:300]}
        failed = 0
        for ev in events:
            try:
                one, r = _ingest_batch(store, [ev], engine, sid, attempts=1)
                retries += r
                agg["events"] += int(one.get("events") or 0)
                for key in ("detections", "alerts", "out_of_scope", "incidents"):
                    if isinstance(one.get(key), list):
                        agg.setdefault(key, []).extend(one[key])
            except Exception as exc:
                failed += 1
                dl_id = record_dead_letter(
                    store, sid, json.dumps(ev, default=str),
                    f"ingest failed: {exc}", kind=kind,
                    raw_ref=str(ev.get("raw_ref") or ""))
                if dead_letters is not None:
                    dead_letters.append(dl_id)
        return agg, retries, failed


def _parse_isolated(store, raw, *, kind: str, sid: str, host: str, raw_ref: str,
                    dead_letters: list[str]) -> tuple[list[dict], bool]:
    """Parse one record; on failure or empty mapping create a dead letter.

    Returns ``(events, malformed)``.
    """
    try:
        events = parse_record(raw, kind, source_id=sid, host=host, raw_ref=raw_ref)
    except Exception as exc:
        dl = record_dead_letter(store, sid, raw, f"parse error: {exc}", kind=kind,
                                raw_ref=raw_ref)
        dead_letters.append(dl)
        return [], True
    if not events:
        is_blank = isinstance(raw, str) and not raw.strip()
        if is_blank:
            return [], False
        dl = record_dead_letter(store, sid, raw, "no event produced by parser",
                                kind=kind, raw_ref=raw_ref)
        dead_letters.append(dl)
        return [], True
    return _prepare_events(events, sid), False


def _order_stats(events: list[dict], prev_last_ts: float, max_ts_seen: float) -> tuple[int, float]:
    out_of_order = 0
    for ev in events:
        try:
            ts = float(ev.get("ts") or 0)
        except Exception:
            ts = 0.0
        if max_ts_seen > 0 and ts < max_ts_seen:
            out_of_order += 1
        if ts > max_ts_seen:
            max_ts_seen = ts
    return out_of_order, max_ts_seen


# ---------------------------------------------------------------------------
# dead-letter queue
# ---------------------------------------------------------------------------


def _raw_text(raw) -> str:
    if isinstance(raw, str):
        return raw[:8000]
    try:
        return json.dumps(raw, default=str)[:8000]
    except Exception:
        return str(raw)[:8000]


def record_dead_letter(store, source_id: str, raw, error: str, *, kind: str = "",
                       raw_ref: str = "", now: float | None = None) -> str:
    """Persist an isolated malformed/unprocessable record. Returns its id."""
    ts = _now() if now is None else float(now)
    dl_id = "DL-" + uuid.uuid4().hex[:14]
    with store._lock:
        store.conn.execute(
            "INSERT INTO ingest_dead_letters(id, source_id, kind, raw_ref, raw_text, error, "
            "created, updated, status, attempts) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (dl_id, source_id or "", kind or "", raw_ref or "", _raw_text(raw),
             str(error or "")[:500], ts, ts, "open", 1))
        store.conn.commit()
    return dl_id


def _dead_letter_row(row) -> dict:
    d = dict(row)
    d["raw_preview"] = redact_preview(d.get("raw_text") or "")
    d.pop("raw_text", None)
    return d


def get_dead_letter(store, dl_id: str, *, include_raw: bool = False) -> dict | None:
    r = store.conn.execute("SELECT * FROM ingest_dead_letters WHERE id=?", (dl_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    if include_raw:
        d["raw_preview"] = redact_preview(d.get("raw_text") or "")
        return d
    return _dead_letter_row(r)


def list_dead_letters(store, *, source_id: str = "", status: str = "",
                      kind: str = "", limit: int = 100) -> list[dict]:
    clauses, params = [], []
    if source_id:
        clauses.append("source_id=?")
        params.append(source_id)
    if status:
        clauses.append("status=?")
        params.append(status)
    if kind:
        clauses.append("kind=?")
        params.append(kind)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(int(limit or 100))
    rows = store.conn.execute(
        f"SELECT * FROM ingest_dead_letters{where} ORDER BY created DESC, id DESC LIMIT ?",
        params).fetchall()
    return [_dead_letter_row(r) for r in rows]


def _update_dead_letter(store, dl_id: str, **fields) -> None:
    allowed = {"status", "error", "attempts", "replayed_at", "updated"}
    sets, params = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            params.append(v)
    if not sets:
        return
    params.append(dl_id)
    with store._lock:
        store.conn.execute(f"UPDATE ingest_dead_letters SET {', '.join(sets)} WHERE id=?",
                           params)
        store.conn.commit()


def replay_dead_letter(store, dl_id: str, *, kind: str = "", engine=None,
                       host: str = "") -> dict:
    """Re-parse and ingest one dead-letter record; marks it replayed on success."""
    row = get_dead_letter(store, dl_id, include_raw=True)
    if not row:
        return {"ok": False, "dead_letter_id": dl_id, "error": "dead letter not found"}
    use_kind = (kind or row.get("kind") or "auto").strip() or "auto"
    now = _now()
    attempts = int(row.get("attempts") or 1) + 1
    try:
        events = parse_record(row.get("raw_text") or "", use_kind,
                              source_id=row.get("source_id") or "dead-letter",
                              host=host, raw_ref=row.get("raw_ref") or "")
    except Exception as exc:
        _update_dead_letter(store, dl_id, attempts=attempts, updated=now,
                            error=f"replay parse error: {exc}"[:500])
        return {"ok": False, "dead_letter_id": dl_id, "error": f"parse error: {exc}"}
    if not events:
        _update_dead_letter(store, dl_id, attempts=attempts, updated=now,
                            error="replay produced no event")
        return {"ok": False, "dead_letter_id": dl_id, "error": "no event produced"}
    sid = row.get("source_id") or "dead-letter"
    events = _prepare_events(events, sid)
    res, _retries, failed = _isolated_ingest(store, events, engine, sid, kind=use_kind)
    if failed:
        _update_dead_letter(store, dl_id, attempts=attempts, updated=now,
                            error="replay ingest failed")
        return {"ok": False, "dead_letter_id": dl_id, "error": "ingest failed"}
    _update_dead_letter(store, dl_id, status="replayed", attempts=attempts,
                        replayed_at=now, updated=now, error="")
    try:
        store.append_audit("ingestion_pipeline", "dead_letter_replayed", dl_id,
                           reasoning=f"source={sid} kind={use_kind} events={len(events)}")
    except Exception:
        pass
    return {"ok": True, "dead_letter_id": dl_id, "events": len(events), "result": res}


def replay_dead_letters(store, *, source_id: str = "", kind: str = "", engine=None,
                        limit: int = 100, host: str = "") -> dict:
    rows = list_dead_letters(store, source_id=source_id, status="open", limit=limit)
    replayed, failed, ids = 0, 0, []
    for row in rows:
        r = replay_dead_letter(store, row["id"], kind=kind, engine=engine, host=host)
        ids.append(row["id"])
        if r.get("ok"):
            replayed += 1
        else:
            failed += 1
    return {"attempted": len(rows), "replayed": replayed, "failed": failed, "ids": ids}


def purge_dead_letters(store, *, older_than_seconds: float | None = None,
                       status: str = "", source_id: str = "",
                       actor: str = "ingestion_pipeline") -> int:
    clauses, params = [], []
    if older_than_seconds is not None:
        clauses.append("created < ?")
        params.append(_now() - float(older_than_seconds))
    if status:
        clauses.append("status=?")
        params.append(status)
    if source_id:
        clauses.append("source_id=?")
        params.append(source_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with store._lock:
        cur = store.conn.execute(f"DELETE FROM ingest_dead_letters{where}", params)
        store.conn.commit()
        count = int(cur.rowcount or 0)
    try:
        store.append_audit(actor, "dead_letters_purged", "ingest_dead_letters",
                           reasoning=f"purged={count}", detail={"count": count})
    except Exception:
        pass
    return count


# ---------------------------------------------------------------------------
# persistent log-tail checkpoints
# ---------------------------------------------------------------------------


def get_checkpoint(store, source_id: str) -> dict | None:
    r = store.conn.execute("SELECT * FROM ingest_checkpoints WHERE source_id=?",
                           (source_id,)).fetchone()
    return dict(r) if r else None


def save_checkpoint(store, source_id: str, *, path: str = "", inode: str = "",
                    offset: int = 0, line_no: int = 0, fingerprint: str = "",
                    last_error: str = "", events_count: int = 0,
                    malformed_count: int = 0) -> dict:
    now = _now()
    with store._lock:
        store.conn.execute(
            "INSERT INTO ingest_checkpoints(source_id, path, inode, offset, line_no, "
            "fingerprint, updated, last_error, events_count, malformed_count) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET "
            "path=excluded.path, inode=excluded.inode, offset=excluded.offset, "
            "line_no=excluded.line_no, fingerprint=excluded.fingerprint, "
            "updated=excluded.updated, last_error=excluded.last_error, "
            "events_count=excluded.events_count, malformed_count=excluded.malformed_count",
            (source_id, path, inode, int(offset), int(line_no), fingerprint, now,
             str(last_error or "")[:500], int(events_count), int(malformed_count)))
        store.conn.commit()
    return get_checkpoint(store, source_id) or {}


def delete_checkpoint(store, source_id: str) -> bool:
    with store._lock:
        cur = store.conn.execute("DELETE FROM ingest_checkpoints WHERE source_id=?",
                                 (source_id,))
        store.conn.commit()
        return bool(cur.rowcount)


def list_checkpoints(store, limit: int = 200) -> list[dict]:
    rows = store.conn.execute(
        "SELECT * FROM ingest_checkpoints ORDER BY updated DESC LIMIT ?",
        (int(limit or 200),)).fetchall()
    return [dict(r) for r in rows]


def _file_fingerprint(path: str, size: int = 4096) -> str:
    """Hash of the first ``size`` bytes of a file.

    The digest is always taken over a length derived from the consumed offset
    (``min(4096, offset)``) so a file that merely grows keeps the same
    fingerprint; only a real prefix change (rotation/replacement) differs.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(max(0, int(size)))
        return hashlib.sha1(head).hexdigest()
    except Exception:
        return ""


def _stat_inode(path: str) -> str:
    st = os.stat(path)
    return f"{st.st_dev}:{st.st_ino}"


def tail_file(store, path, *, kind: str = "auto", source_id: str = "",
              engine=None, host: str = "", max_lines: int = 0,
              max_bytes: int = 20_000_000, from_checkpoint: bool = True,
              consume_partial: bool = False, retry_attempts: int = 1,
              retry_delay: float = 0.0) -> dict:
    """Incrementally ingest new lines from ``path`` using a persisted checkpoint.

    Only complete newline-terminated lines are consumed unless
    ``consume_partial=True``.  Rotated/truncated/replaced files reset the
    offset to zero.  Parsing/ingestion failures are isolated into dead letters
    and never abort the tail cycle.
    """
    p = os.path.realpath(str(path))
    if not os.path.isfile(p):
        raise FileNotFoundError(f"telemetry file not found: {path}")
    sid = source_id or os.path.basename(p)
    _ensure_source(store, sid, kind=kind, name=os.path.basename(p))
    inode = _stat_inode(p)
    size = os.path.getsize(p)
    fingerprint = _file_fingerprint(p)
    cp = get_checkpoint(store, sid) if from_checkpoint else None
    start_offset, line_no, rotated = 0, 0, False
    prev_events, prev_malformed = 0, 0
    if cp and cp.get("path") == p:
        prev_events = int(cp.get("events_count") or 0)
        prev_malformed = int(cp.get("malformed_count") or 0)
        if cp.get("inode") and str(cp.get("inode")) != inode:
            rotated = True
        elif size < int(cp.get("offset") or 0):
            rotated = True
        elif cp.get("fingerprint") and cp.get("fingerprint") != _file_fingerprint(
                p, min(4096, int(cp.get("offset") or 0))):
            rotated = True
        elif cp.get("path") == p:
            start_offset = int(cp.get("offset") or 0)
            line_no = int(cp.get("line_no") or 0)
    if rotated:
        start_offset, line_no = 0, 0

    with open(p, "rb") as f:
        f.seek(start_offset)
        data = f.read(int(max_bytes)) if max_bytes else f.read()

    # Split into complete lines (keep byte offsets accurate).
    segments: list[tuple[bytes, int]] = []
    pos = 0
    partial_bytes = 0
    while pos < len(data):
        nl = data.find(b"\n", pos)
        if nl < 0:
            if consume_partial:
                segments.append((data[pos:], len(data)))
                pos = len(data)
            else:
                partial_bytes = len(data) - pos
            break
        segments.append((data[pos:nl + 1], nl + 1))
        pos = nl + 1
    if max_lines and max_lines > 0 and len(segments) > int(max_lines):
        dropped_rest = segments[int(max_lines):]
        segments = segments[:int(max_lines)]
        consumed = segments[-1][1] if segments else 0
        partial_bytes = sum(len(b) for b, _ in dropped_rest)
    else:
        consumed = pos
    end_offset = start_offset + consumed

    if not data and cp and not rotated:
        return {"source_id": sid, "path": p, "lines": 0, "events": 0, "new_events": 0,
                "duplicates": 0, "malformed": 0, "dead_letter_ids": [], "alerts": [],
                "detections": [], "out_of_order": 0, "offset": start_offset,
                "line_no": line_no, "rotated": False, "partial_bytes": 0,
                "checkpoint": cp, "reached_eof": True}

    src = store.get_source(sid) or {}
    prev_last_ts = float(src.get("last_event_ts") or 0.0)
    max_ts = prev_last_ts
    dead_ids: list[str] = []
    all_events: list[dict] = []
    lines_count = 0
    malformed = 0
    for raw_chunk, _end in segments:
        text = raw_chunk.decode("utf-8", errors="replace").rstrip("\r\n")
        if not text.strip():
            continue
        lines_count += 1
        ref = f"{os.path.basename(p)}:{line_no + lines_count}"
        events, bad = _parse_isolated(store, text, kind=kind, sid=sid, host=host,
                                      raw_ref=ref, dead_letters=dead_ids)
        if bad:
            malformed += 1
        if events:
            all_events.extend(events)

    ooo, max_ts = _order_stats(all_events, prev_last_ts, max_ts)
    ids = [str(e.get("id")) for e in all_events]
    existing = _existing_event_ids(store, ids)
    new_ids = [i for i in ids if i not in existing]
    res = {"events": 0, "detections": [], "alerts": [], "out_of_scope": []}
    retries = 0
    failed_events = 0
    if all_events:
        res, retries, failed_events = _isolated_ingest(
            store, all_events, engine, sid, attempts=retry_attempts,
            base_delay=retry_delay, max_delay=max(retry_delay, 1.0),
            dead_letters=dead_ids, kind=kind)
    now = _now()
    new_line_no = line_no + lines_count
    save_cp = save_checkpoint(
        store, sid, path=p, inode=inode, offset=end_offset, line_no=new_line_no,
        fingerprint=_file_fingerprint(p, min(4096, end_offset)),
        last_error="" if not failed_events else "ingest failure",
        events_count=prev_events + len(all_events),
        malformed_count=prev_malformed + malformed)
    record_source_success(store, sid, now=now, added=0,
                          last_event_ts=max_ts if all_events else 0.0,
                          out_of_order=ooo, malformed=malformed,
                          kind=kind, name=os.path.basename(p))
    _record_run(store, sid, "tail", lines=lines_count, events=len(all_events),
                new_events=len(new_ids), malformed=malformed, retries=retries,
                out_of_order=ooo, lag_seconds=max(0.0, now - max_ts) if max_ts > 0 else 0.0,
                status="ok" if not failed_events else "partial",
                detail={"path": p, "offset": end_offset, "rotated": rotated,
                        "dead_letters": len(dead_ids), "failed_events": failed_events})
    out = {
        "source_id": sid, "path": p, "lines": lines_count, "events": len(all_events),
        "new_events": len(new_ids), "duplicates": len(all_events) - len(new_ids),
        "malformed": malformed, "dead_letter_ids": dead_ids,
        "alerts": res.get("alerts") or [], "detections": res.get("detections") or [],
        "out_of_order": ooo, "offset": end_offset, "line_no": new_line_no,
        "rotated": rotated, "partial_bytes": partial_bytes, "retries": retries,
        "failed_events": failed_events, "checkpoint": save_cp,
        "reached_eof": end_offset >= size,
    }
    return out


# ---------------------------------------------------------------------------
# source health / failure backoff / lag
# ---------------------------------------------------------------------------


def record_source_failure(store, source_id: str, error: str, *, now: float | None = None,
                          base_delay: float = 1.0, max_delay: float = 300.0,
                          kind: str = "", name: str = "",
                          actor: str = "ingestion_pipeline") -> dict:
    """Record a connector failure and schedule an exponential reconnect retry."""
    ts = _now() if now is None else float(now)
    _ensure_source(store, source_id, kind=kind, name=name or source_id)
    with store._lock:
        row = store.conn.execute(
            "SELECT consecutive_failures FROM telemetry_sources WHERE id=?",
            (source_id,)).fetchone()
        prev = int(row[0] or 0) if row else 0
        failures = prev + 1
        delay = min(float(max_delay), float(base_delay) * (2 ** (failures - 1)))
        next_retry = ts + delay
        store.conn.execute(
            "UPDATE telemetry_sources SET status='error', error=?, consecutive_failures=?, "
            "next_retry_at=?, last_ingest_ts=? WHERE id=?",
            (str(error or "")[:500], failures, next_retry, ts, source_id))
        store.conn.commit()
    try:
        store.append_audit(actor, "source_failure", source_id,
                           reasoning=str(error)[:300],
                           detail={"failures": failures, "next_retry_at": next_retry,
                                   "delay": delay})
    except Exception:
        pass
    return {"source_id": source_id, "consecutive_failures": failures,
            "next_retry_at": next_retry, "delay": delay, "status": "error"}


def record_source_success(store, source_id: str, *, now: float | None = None,
                          added: int = 0, last_event_ts: float = 0.0,
                          out_of_order: int = 0, malformed: int = 0,
                          lag_seconds: float | None = None, kind: str = "",
                          name: str = "", actor: str = "ingestion_pipeline",
                          prev_status: str | None = None) -> dict:
    """Mark a source healthy after a successful ingest cycle; resets backoff.

    ``prev_status`` lets a caller that already recorded an inner success (e.g.
    ``poll_source`` -> ``ingest_records``) still report ``recovered`` for the
    error/disconnected state observed before the cycle started.
    """
    ts = _now() if now is None else float(now)
    _ensure_source(store, source_id, kind=kind, name=name or source_id)
    row = store.get_source(source_id) or {}
    current_status = str(row.get("status") or "")
    prev_status = str(prev_status) if prev_status is not None else current_status
    prev_last_event_ts = float(row.get("last_event_ts") or 0.0)
    effective_last_ts = max(prev_last_event_ts, float(last_event_ts or 0.0))
    if lag_seconds is None:
        lag_seconds = max(0.0, ts - effective_last_ts) if effective_last_ts > 0 else 0.0
    with store._lock:
        store.conn.execute(
            "UPDATE telemetry_sources SET events_count=events_count+?, status='active', "
            "error='', consecutive_failures=0, next_retry_at=0, last_seen=?, "
            "last_ingest_ts=?, last_ok_ts=?, disconnected_at=0, last_event_ts=?, "
            "out_of_order_count=out_of_order_count+?, malformed_count=malformed_count+?, "
            "lag_seconds=? WHERE id=?",
            (int(added), ts, ts, ts, effective_last_ts, int(out_of_order), int(malformed),
             float(lag_seconds), source_id))
        store.conn.commit()
    recovered = prev_status in ("error", "disconnected", "stale")
    if recovered:
        try:
            store.append_audit(actor, "source_recovered", source_id,
                               reasoning=f"previous status={prev_status}",
                               detail={"previous_status": prev_status, "added": int(added)})
        except Exception:
            pass
    return {"source_id": source_id, "status": "active", "recovered": recovered,
            "last_event_ts": effective_last_ts, "lag_seconds": float(lag_seconds),
            "consecutive_failures": 0, "next_retry_at": 0.0}


def source_health(store, *, now: float | None = None, stale_after: float = 300.0) -> dict:
    """Compute per-source health without mutating stored state."""
    ts = _now() if now is None else float(now)
    rows = store.conn.execute("SELECT * FROM telemetry_sources ORDER BY id").fetchall()
    sources = []
    counts = {"healthy": 0, "stale": 0, "error": 0, "retrying": 0, "unknown": 0,
              "disabled": 0}
    for r in rows:
        d = dict(r)
        sid = str(d.get("id") or "")
        last_seen = float(d.get("last_seen") or 0.0)
        age = max(0.0, ts - last_seen) if last_seen > 0 else None
        failures = int(d.get("consecutive_failures") or 0)
        next_retry = float(d.get("next_retry_at") or 0.0)
        stored_status = str(d.get("status") or "")
        if stored_status == "disabled":
            health = "disabled"
        elif failures > 0 or stored_status == "error":
            health = "retrying" if next_retry > ts else "error"
        elif last_seen <= 0 or (
                float(d.get("last_ingest_ts") or 0.0) <= 0
                and int(d.get("events_count") or 0) == 0
                and float(d.get("last_event_ts") or 0.0) <= 0):
            # registered but has never completed an ingest cycle
            health = "unknown"
        elif stored_status == "disconnected" or age > float(stale_after):
            health = "stale"
        else:
            health = "healthy"
        counts[health] = counts.get(health, 0) + 1
        last_event_ts = float(d.get("last_event_ts") or 0.0)
        lag = max(0.0, ts - last_event_ts) if last_event_ts > 0 else None
        sources.append({
            "source_id": sid, "kind": d.get("kind") or "", "name": d.get("name") or "",
            "status": stored_status, "health": health, "last_seen": last_seen,
            "age_seconds": age, "last_event_ts": last_event_ts,
            "lag_seconds": lag, "events_count": int(d.get("events_count") or 0),
            "out_of_order_count": int(d.get("out_of_order_count") or 0),
            "malformed_count": int(d.get("malformed_count") or 0),
            "consecutive_failures": failures, "next_retry_at": next_retry,
            "error": d.get("error") or "", "last_ingest_ts": float(d.get("last_ingest_ts") or 0),
        })
    return {"generated_at": ts, "total": len(sources), "counts": counts,
            "sources": sources}


def mark_stale_sources(store, *, stale_after: float = 300.0, now: float | None = None,
                       actor: str = "ingestion_pipeline") -> dict:
    """Mark active sources with no data within ``stale_after`` as disconnected."""
    ts = _now() if now is None else float(now)
    rows = store.conn.execute(
        "SELECT id, status, last_seen FROM telemetry_sources").fetchall()
    disconnected: list[str] = []
    for r in rows:
        sid = str(r["id"])
        if str(r["status"]) == "disabled":
            continue
        last_seen = float(r["last_seen"] or 0.0)
        if last_seen <= 0:
            continue
        if ts - last_seen > float(stale_after) and str(r["status"]) not in (
                "disconnected", "error"):
            with store._lock:
                store.conn.execute(
                    "UPDATE telemetry_sources SET status='disconnected', disconnected_at=? "
                    "WHERE id=?", (ts, sid))
                store.conn.commit()
            disconnected.append(sid)
            try:
                store.append_audit(actor, "source_disconnected", sid,
                                   reasoning=f"no events for {int(ts - last_seen)}s",
                                   detail={"age_seconds": ts - last_seen,
                                           "stale_after": stale_after})
            except Exception:
                pass
    return {"disconnected": disconnected, "count": len(disconnected)}


def ingestion_lag(store, *, source_id: str = "", now: float | None = None,
                  warn_seconds: float = 300.0, critical_seconds: float = 900.0) -> dict:
    """Per-source ingestion lag (now - newest event timestamp) + severity level."""
    ts = _now() if now is None else float(now)
    if source_id:
        row = store.conn.execute(
            "SELECT * FROM telemetry_sources WHERE id=?", (source_id,)).fetchone()
        rows = [row] if row else []
    else:
        rows = store.conn.execute("SELECT * FROM telemetry_sources ORDER BY id").fetchall()
    rank = {"unknown": 0, "ok": 1, "warn": 2, "critical": 3}
    out = []
    worst_level = "unknown"
    worst_lag = 0.0
    for r in rows:
        d = dict(r)
        last_event_ts = float(d.get("last_event_ts") or 0.0)
        last_seen = float(d.get("last_seen") or 0.0)
        events_count = int(d.get("events_count") or 0)
        if last_event_ts > 0:
            lag = max(0.0, ts - last_event_ts)
        elif last_seen > 0 and events_count > 0:
            # a source that has ingested events but reports no event timestamp
            lag = max(0.0, ts - last_seen)
        else:
            # never ingested anything -> lag is not measurable yet
            lag = None
        if lag is None:
            level = "unknown"
        elif lag >= float(critical_seconds):
            level = "critical"
        elif lag >= float(warn_seconds):
            level = "warn"
        else:
            level = "ok"
        if rank[level] > rank[worst_level]:
            worst_level = level
        if lag is not None and lag > worst_lag:
            worst_lag = lag
        out.append({"source_id": str(d.get("id") or ""), "lag_seconds": lag,
                    "level": level, "status": str(d.get("status") or ""),
                    "last_event_ts": last_event_ts, "last_seen": last_seen})
    return {"generated_at": ts, "overall": {"lag_seconds": worst_lag, "level": worst_level},
            "warn_seconds": warn_seconds, "critical_seconds": critical_seconds,
            "sources": out}


def _record_run(store, source_id: str, mode: str, *, lines: int = 0, events: int = 0,
                new_events: int = 0, malformed: int = 0, retries: int = 0,
                out_of_order: int = 0, lag_seconds: float = 0.0, status: str = "ok",
                started: float | None = None, detail: dict | None = None) -> None:
    now = _now()
    try:
        with store._lock:
            store.conn.execute(
                "INSERT INTO ingest_runs(source_id, mode, started, finished, lines, events, "
                "new_events, malformed, retries, out_of_order, lag_seconds, status, "
                "detail_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (source_id or "", mode, float(started or now), now, int(lines), int(events),
                 int(new_events), int(malformed), int(retries), int(out_of_order),
                 float(lag_seconds), status, json.dumps(detail or {}, default=str)[:4000]))
            store.conn.commit()
    except Exception:
        pass


def list_ingest_runs(store, *, source_id: str = "", limit: int = 50) -> list[dict]:
    if source_id:
        rows = store.conn.execute(
            "SELECT * FROM ingest_runs WHERE source_id=? ORDER BY id DESC LIMIT ?",
            (source_id, int(limit or 50))).fetchall()
    else:
        rows = store.conn.execute(
            "SELECT * FROM ingest_runs ORDER BY id DESC LIMIT ?", (int(limit or 50),)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["detail"] = json.loads(d.pop("detail_json", "{}") or "{}")
        except Exception:
            d["detail"] = {}
        out.append(d)
    return out


# ---------------------------------------------------------------------------
# streaming ingestion with bounded queue + backpressure
# ---------------------------------------------------------------------------


def ingest_stream(store, iterable, *, kind: str = "auto", source_id: str = "",
                  engine=None, host: str = "", batch_size: int = 100,
                  queue_maxsize: int = 1000, backpressure: str = "block",
                  max_attempts: int = 1, retry_delay: float = 0.0,
                  max_retry_delay: float = 5.0, sleep=time.sleep) -> dict:
    """Incrementally ingest a stream of raw records through a bounded queue.

    A producer thread reads ``iterable`` into a :class:`BoundedQueue` (applying
    the chosen backpressure policy) while this thread batches, parses and
    ingests records.  Malformed records are isolated into dead letters; batch
    ingest errors are retried and then isolated per-event.
    """
    started = _now()
    if int(batch_size) < 1:
        raise ValueError("batch_size must be >= 1")
    if int(queue_maxsize) < 1:
        raise ValueError("queue_maxsize must be >= 1")
    sid = source_id or kind or "stream"
    _ensure_source(store, sid, kind=kind, name=sid)
    q = BoundedQueue(queue_maxsize, policy=backpressure)
    producer_state: dict = {"error": "", "items": 0}

    def _producer():
        try:
            for item in iterable:
                producer_state["items"] += 1
                q.put(item)
        except Exception as exc:  # producer failure must not kill consumer
            producer_state["error"] = str(exc)[:300]
        finally:
            q.close()

    t = threading.Thread(target=_producer, name=f"ingest-producer-{sid}", daemon=True)
    t.start()

    src = store.get_source(sid) or {}
    max_ts = float(src.get("last_event_ts") or 0.0)
    dead_ids: list[str] = []
    all_events: list[dict] = []
    lines = 0
    malformed = 0
    batches = 0
    retries = 0
    failed_batches = 0
    ingest_failures = 0
    alerts: list = []
    detections: list = []
    out_of_scope: list = []
    ooo_total = 0
    new_ids_seen: set[str] = set()

    def _flush(batch: list[tuple[int, object]]):
        nonlocal malformed, batches, retries, failed_batches, ingest_failures, max_ts, ooo_total
        if not batch:
            return
        batches += 1
        batch_events: list[dict] = []
        for idx, raw in batch:
            events, bad = _parse_isolated(
                store, raw, kind=kind, sid=sid, host=host,
                raw_ref=f"stream:{idx}", dead_letters=dead_ids)
            if bad:
                malformed += 1
            batch_events.extend(events)
        if not batch_events:
            return
        ooo, max_ts_new = _order_stats(batch_events, max_ts, max_ts)
        ooo_total += ooo
        # count genuinely new event ids *before* ingesting (insert dedupes on id)
        batch_ids = [str(e.get("id")) for e in batch_events]
        existing = _existing_event_ids(store, batch_ids)
        for i in batch_ids:
            if i not in existing and i not in new_ids_seen:
                new_ids_seen.add(i)
        res, r, failed = _isolated_ingest(
            store, batch_events, engine, sid, attempts=max_attempts,
            base_delay=retry_delay, max_delay=max_retry_delay, sleep=sleep,
            dead_letters=dead_ids, kind=kind)
        retries += r
        if r > int(max_attempts) - 1:
            pass
        if res.get("batch_error"):
            failed_batches += 1
        ingest_failures += failed
        max_ts = max_ts_new
        all_events.extend(batch_events)
        for key, bucket in (("alerts", alerts), ("detections", detections),
                            ("out_of_scope", out_of_scope)):
            if isinstance(res.get(key), list):
                bucket.extend(res[key])

    batch: list[tuple[int, object]] = []
    try:
        while True:
            try:
                item = q.get(timeout=0.2)
            except QueueEmpty:
                if not t.is_alive() and q.qsize() == 0:
                    break
                continue
            except QueueClosed:
                break
            lines += 1
            batch.append((lines, item))
            if len(batch) >= int(batch_size):
                _flush(batch)
                batch = []
        _flush(batch)
    finally:
        q.close()
        t.join(timeout=5.0)

    now = _now()
    new_ids = sorted(new_ids_seen)
    if all_events:
        last_event_ts = max_ts
    else:
        last_event_ts = float(src.get("last_event_ts") or 0.0)
    record_source_success(store, sid, now=now, added=0,
                          last_event_ts=last_event_ts, out_of_order=ooo_total,
                          malformed=malformed, kind=kind, name=sid)
    stats = q.stats()
    _record_run(store, sid, "stream", lines=lines, events=len(all_events),
                new_events=len(new_ids), malformed=malformed, retries=retries,
                out_of_order=ooo_total,
                lag_seconds=max(0.0, now - last_event_ts) if last_event_ts > 0 else 0.0,
                status="ok" if not producer_state["error"] and not ingest_failures else "partial",
                started=started,
                detail={"batches": batches, "failed_batches": failed_batches,
                        "producer_error": producer_state["error"],
                        "backpressure": stats["backpressure_events"],
                        "dropped": stats["dropped"], "rejected": stats["rejected"],
                        "dead_letters": len(dead_ids)})
    return {
        "source_id": sid, "lines": lines, "events": len(all_events),
        "new_events": len(new_ids), "duplicates": len(all_events) - len(new_ids),
        "malformed": malformed, "dead_letter_ids": dead_ids,
        "alerts": alerts, "detections": detections, "out_of_scope": out_of_scope,
        "batches": batches, "failed_batches": failed_batches, "retries": retries,
        "ingest_failures": ingest_failures, "out_of_order": ooo_total,
        "producer_error": producer_state["error"],
        "backpressure_events": stats["backpressure_events"],
        "dropped": stats["dropped"], "rejected": stats["rejected"],
        "max_queue_depth": stats["max_depth"], "enqueued": stats["enqueued"],
    }


def ingest_records(store, records, *, kind: str = "auto", source_id: str = "",
                   engine=None, host: str = "") -> dict:
    """Synchronous incremental ingest of a finite batch of raw records.

    Same isolation/retry semantics as :func:`ingest_stream` without threads.
    """
    sid = source_id or kind or "records"
    _ensure_source(store, sid, kind=kind, name=sid)
    src = store.get_source(sid) or {}
    prev_last_ts = float(src.get("last_event_ts") or 0.0)
    dead_ids: list[str] = []
    events_all: list[dict] = []
    malformed = 0
    lines = 0
    for raw in records or []:
        lines += 1
        evs, bad = _parse_isolated(store, raw, kind=kind, sid=sid, host=host,
                                   raw_ref=f"records:{lines}", dead_letters=dead_ids)
        if bad:
            malformed += 1
        events_all.extend(evs)
    ooo, max_ts = _order_stats(events_all, prev_last_ts, prev_last_ts)
    ids = [str(e.get("id")) for e in events_all]
    existing = _existing_event_ids(store, ids)
    new_ids = [i for i in ids if i not in existing]
    res, retries, failed = _isolated_ingest(store, events_all, engine, sid,
                                            dead_letters=dead_ids, kind=kind)
    now = _now()
    record_source_success(store, sid, now=now, added=0,
                          last_event_ts=max_ts if events_all else 0.0,
                          out_of_order=ooo, malformed=malformed, kind=kind, name=sid)
    _record_run(store, sid, "batch", lines=lines, events=len(events_all),
                new_events=len(new_ids), malformed=malformed, retries=retries,
                out_of_order=ooo,
                lag_seconds=max(0.0, now - max_ts) if max_ts > 0 else 0.0,
                status="ok" if not failed else "partial",
                detail={"dead_letters": len(dead_ids), "failed_events": failed})
    return {
        "source_id": sid, "lines": lines, "events": len(events_all),
        "new_events": len(new_ids), "duplicates": len(events_all) - len(new_ids),
        "malformed": malformed, "dead_letter_ids": dead_ids,
        "alerts": res.get("alerts") or [], "detections": res.get("detections") or [],
        "out_of_scope": res.get("out_of_scope") or [], "out_of_order": ooo,
        "retries": retries, "failed_events": failed,
    }


# ---------------------------------------------------------------------------
# connector polling with reconnect/backoff + recovery
# ---------------------------------------------------------------------------


def poll_source(store, source_id: str, fetcher, *, kind: str = "auto", engine=None,
                host: str = "", now_fn=time.time, max_attempts: int = 3,
                retry_delay: float = 0.0, retry_max_delay: float = 5.0,
                base_delay: float = 1.0, max_delay: float = 300.0,
                sleep=time.sleep, stream: bool = False, batch_size: int = 100,
                queue_maxsize: int = 1000, backpressure: str = "block") -> dict:
    """Run one connector pull cycle with retries, health tracking and recovery.

    ``fetcher`` is a zero-argument callable returning an iterable of records.
    If the source has a future ``next_retry_at`` (scheduled by a previous
    failure) the cycle is skipped.  Successful cycles reset the backoff and
    mark the source active; failures schedule the next attempt with
    exponential backoff.  Never raises for connector/parse failures.
    """
    now = float(now_fn())
    row = store.get_source(source_id) or {}
    next_retry = float(row.get("next_retry_at") or 0.0)
    if next_retry and next_retry > now:
        return {"status": "skipped_backoff", "source_id": source_id,
                "next_retry_at": next_retry, "retry_in": next_retry - now}
    retries = [0]

    def _on_retry(attempt_no, exc, delay):
        retries[0] += 1

    try:
        records = retry_call(fetcher, attempts=max(1, int(max_attempts)),
                             base_delay=retry_delay, max_delay=retry_max_delay,
                             sleep=sleep, on_retry=_on_retry)
    except Exception as exc:
        fail = record_source_failure(store, source_id, str(exc), now=now,
                                     base_delay=base_delay, max_delay=max_delay,
                                     kind=kind, name=source_id)
        out = {"status": "failure", "source_id": source_id, "error": str(exc),
               "retries": retries[0], "source_status": fail.get("status", "error")}
        for k, v in fail.items():
            if k != "status":
                out[k] = v
        return out
    if stream:
        res = ingest_stream(store, records, kind=kind, source_id=source_id, engine=engine,
                            host=host, batch_size=batch_size, queue_maxsize=queue_maxsize,
                            backpressure=backpressure)
    else:
        res = ingest_records(store, records, kind=kind, source_id=source_id, engine=engine,
                             host=host)
    health = record_source_success(
        store, source_id, now=float(now_fn()), added=0,
        kind=kind, name=source_id, prev_status=str(row.get("status") or ""))
    return {"status": "ok", "source_id": source_id, "retries": retries[0],
            "result": res, "health": health}


def source_due_for_retry(store, source_id: str, *, now: float | None = None) -> bool:
    ts = _now() if now is None else float(now)
    row = store.get_source(source_id)
    if not row:
        return True
    next_retry = float(row.get("next_retry_at") or 0.0)
    return next_retry <= ts


# ---------------------------------------------------------------------------
# aggregate metrics
# ---------------------------------------------------------------------------


def pipeline_metrics(store, *, now: float | None = None) -> dict:
    """One-shot aggregate view of ingestion health for CLI/WebUI/benchmarks."""
    ts = _now() if now is None else float(now)
    health = source_health(store, now=ts)
    lag = ingestion_lag(store, now=ts)
    with store._lock:
        events = int(store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        dl_total = int(store.conn.execute(
            "SELECT COUNT(*) FROM ingest_dead_letters").fetchone()[0])
        dl_open = int(store.conn.execute(
            "SELECT COUNT(*) FROM ingest_dead_letters WHERE status='open'").fetchone()[0])
        cps = int(store.conn.execute("SELECT COUNT(*) FROM ingest_checkpoints").fetchone()[0])
        runs = int(store.conn.execute("SELECT COUNT(*) FROM ingest_runs").fetchone()[0])
        totals = store.conn.execute(
            "SELECT COALESCE(SUM(out_of_order_count),0), COALESCE(SUM(malformed_count),0), "
            "COALESCE(MAX(last_event_ts),0) FROM telemetry_sources").fetchone()
    return {
        "generated_at": ts,
        "sources": {"total": health["total"], "counts": health["counts"]},
        "events": events,
        "dead_letters": {"open": dl_open, "total": dl_total},
        "checkpoints": cps,
        "ingest_runs": runs,
        "out_of_order_total": int(totals[0] or 0),
        "malformed_total": int(totals[1] or 0),
        "newest_event_ts": float(totals[2] or 0.0),
        "lag": lag["overall"],
        "source_health": health["sources"],
    }
