"""Production ingestion pipeline tests: checkpoints, streaming, backpressure,
retries/backoff, dead letters, source health and ingestion lag."""
import json
import time

import pytest

from agentic_kali.detect import pipeline as pl
from agentic_kali.detect.pipeline import (
    BackpressureError, BoundedQueue, QueueEmpty, backoff_delays, delete_checkpoint,
    get_checkpoint, get_dead_letter, ingest_records, ingest_stream, ingestion_lag,
    list_checkpoints, list_dead_letters, list_ingest_runs, mark_stale_sources,
    pipeline_metrics, poll_source, purge_dead_letters, record_dead_letter,
    record_source_failure, record_source_success, replay_dead_letter,
    replay_dead_letters, retry_call, save_checkpoint, source_due_for_retry,
    source_health, tail_file,
)
from agentic_kali.store import Store


def _store(tmp_path):
    return Store(tmp_path / "pipe.db")


def test_retry_call_exponential_backoff_and_attempts():
    assert backoff_delays(1, 0.5, 10, 2.0) == []
    assert backoff_delays(4, 0.5, 3.0, 2.0) == [0.5, 1.0, 2.0]
    assert backoff_delays(5, 1.0, 5.0, 3.0) == [1.0, 3.0, 5.0, 5.0]
    with pytest.raises(ValueError):
        backoff_delays(0)

    sleeps = []
    calls = {"n": 0}
    retries = []

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise ConnectionError("transient")
        return "ok"

    out = retry_call(flaky, attempts=4, base_delay=0.25, max_delay=1.0,
                     sleep=sleeps.append, on_retry=lambda n, e, d: retries.append((n, str(e), d)))
    assert out == "ok" and calls["n"] == 3
    assert sleeps == [0.25, 0.5]
    assert retries[0] == (1, "transient", 0.25) and retries[1][0] == 2

    # Exhausted retries re-raise the final error
    def always_fail():
        raise ValueError("boom")

    s2 = []
    with pytest.raises(ValueError):
        retry_call(always_fail, attempts=3, base_delay=1.0, max_delay=4.0, sleep=s2.append)
    assert s2 == [1.0, 2.0]

    # Non-matching exceptions are not retried
    n = {"c": 0}

    def type_err():
        n["c"] += 1
        raise TypeError("no retry")

    with pytest.raises(TypeError):
        retry_call(type_err, attempts=3, retry_on=(ValueError,), sleep=lambda x: None)
    assert n["c"] == 1


def test_bounded_queue_policies_and_stats():
    q = BoundedQueue(2, policy="reject")
    q.put("a")
    q.put("b")
    with pytest.raises(BackpressureError):
        q.put("c")
    st = q.stats()
    assert st["depth"] == 2 and st["max_depth"] == 2
    assert st["backpressure_events"] == 1 and st["rejected"] == 1
    assert q.get() == "a" and q.get() == "b"
    with pytest.raises(QueueEmpty):
        q.get(timeout=0.01)
    q.close()
    with pytest.raises(Exception):
        q.get(timeout=0.01)

    q2 = BoundedQueue(2, policy="drop_oldest")
    q2.put("a")
    q2.put("b")
    q2.put("c")
    assert q2.stats()["dropped"] == 1 and q2.stats()["backpressure_events"] == 1
    assert q2.get() == "b" and q2.get() == "c"

    # block policy waits for a consumer (bounded timeout releases pressure)
    q3 = BoundedQueue(1, policy="block")
    q3.put("x")
    with pytest.raises(BackpressureError):
        q3.put("y", timeout=0.03)
    assert q3.stats()["backpressure_events"] == 1
    assert q3.get() == "x"
    q3.put("y", timeout=0.01)
    assert q3.get() == "y"
    with pytest.raises(ValueError):
        BoundedQueue(0)
    with pytest.raises(ValueError):
        BoundedQueue(5, policy="nope")


def test_tail_file_checkpoint_resume_incremental_and_partial(tmp_path):
    st = _store(tmp_path)
    p = tmp_path / "events.jsonl"
    e1 = {"userPrincipalName": "alice@corp.test", "appDisplayName": "Azure",
          "ipAddress": "203.0.113.9", "status": {"errorCode": 50126},
          "createdDateTime": "2026-01-01T00:00:10Z"}
    e2 = {"EventID": 4625, "Computer": "dc01", "TargetUserName": "admin",
          "IpAddress": "203.0.113.9"}
    # first line + partial second line (no trailing newline yet)
    raw2 = json.dumps(e2)
    p.write_text(json.dumps(e1) + "\n" + raw2[:20])

    res = tail_file(st, p, source_id="tail-src", kind="auto")
    assert res["lines"] == 1 and res["events"] == 1 and res["new_events"] == 1
    assert res["offset"] == len(json.dumps(e1)) + 1
    assert res["partial_bytes"] == 20 and res["reached_eof"] is False
    cp = get_checkpoint(st, "tail-src")
    assert cp["line_no"] == 1 and cp["offset"] == res["offset"]
    assert cp["path"] == str(p.resolve())
    assert (st.get_source("tail-src") or {})["last_event_ts"] > 0

    # no new data -> no-op, checkpoint preserved
    res_same = tail_file(st, p, source_id="tail-src", kind="auto")
    assert res_same["lines"] == 0 and res_same["events"] == 0
    assert res_same["offset"] == res["offset"]

    # finish the partial line and append a third record; process one line at a time
    e3 = {"auditID": "k1", "verb": "get", "user": {"username": "bob"},
          "objectRef": {"resource": "secrets", "namespace": "prod", "name": "db"},
          "responseStatus": {"code": 200}}
    p.write_text(json.dumps(e1) + "\n" + raw2 + "\n" + json.dumps(e3) + "\n")
    r2 = tail_file(st, p, source_id="tail-src", kind="auto", max_lines=1)
    assert r2["lines"] == 1 and r2["events"] == 1
    assert r2["offset"] < p.stat().st_size and r2["reached_eof"] is False
    assert get_checkpoint(st, "tail-src")["line_no"] == 2
    r3 = tail_file(st, p, source_id="tail-src", kind="auto")
    assert r3["lines"] == 1 and r3["events"] == 1 and r3["reached_eof"] is True
    assert get_checkpoint(st, "tail-src")["line_no"] == 3
    # the three distinct events persisted once each
    evs = st.list_events(limit=20)
    assert len(evs) == 3
    kinds = {(e.get("normalized") or {}).get("source_kind") for e in evs}
    assert kinds == {"entra-signin", "windows-security", "k8s-audit"}

    # resetting the checkpoint re-reads the same lines but dedupe prevents duplicates
    assert delete_checkpoint(st, "tail-src") is True
    r4 = tail_file(st, p, source_id="tail-src", kind="auto")
    assert r4["lines"] == 3 and r4["events"] == 3
    assert r4["new_events"] == 0 and r4["duplicates"] == 3
    assert len(st.list_events(limit=20)) == 3
    assert list_checkpoints(st, limit=10)[0]["source_id"] == "tail-src"
    assert st.verify_audit_chain()["ok"]


def test_tail_file_rotation_truncation_and_malformed_dead_letter(tmp_path):
    st = _store(tmp_path)
    p = tmp_path / "entra.jsonl"
    good1 = {"userPrincipalName": "a@corp.test", "appDisplayName": "Portal",
             "ipAddress": "203.0.113.1", "status": {"errorCode": 0},
             "createdDateTime": "2026-01-01T00:00:00Z"}
    p.write_text(json.dumps(good1) + "\n")
    r1 = tail_file(st, p, source_id="entra-tail", kind="entra")
    assert r1["events"] == 1 and r1["rotated"] is False

    # append malformed record + another valid record: malformed isolated, tail continues
    bad = "{not-json"
    good2 = {"userPrincipalName": "b@corp.test", "appDisplayName": "Portal",
             "ipAddress": "203.0.113.2", "status": {"errorCode": 50126},
             "createdDateTime": "2026-01-01T00:00:05Z"}
    with open(p, "a") as f:
        f.write(bad + "\n" + json.dumps(good2) + "\n")
    r2 = tail_file(st, p, source_id="entra-tail", kind="entra")
    assert r2["lines"] == 2 and r2["events"] == 1 and r2["malformed"] == 1
    assert len(r2["dead_letter_ids"]) == 1
    dl = get_dead_letter(st, r2["dead_letter_ids"][0])
    assert dl["source_id"] == "entra-tail" and dl["status"] == "open"
    assert dl["error"] == "no event produced by parser"
    assert get_checkpoint(st, "entra-tail")["malformed_count"] == 1
    assert (st.get_source("entra-tail") or {})["malformed_count"] == 1

    # rotation: replace the file (new inode) -> offset resets and new content is read
    new_path = tmp_path / "entra.new"
    good3 = {"userPrincipalName": "c@corp.test", "appDisplayName": "Portal - Corp Dashboard",
             "ipAddress": "203.0.113.3", "status": {"errorCode": 0},
             "createdDateTime": "2026-01-01T00:00:10Z"}
    new_path.write_text(json.dumps(good3) + "\n")
    p.unlink()
    new_path.rename(p)
    r3 = tail_file(st, p, source_id="entra-tail", kind="entra")
    assert r3["rotated"] is True and r3["events"] == 1 and r3["lines"] == 1
    assert r3["offset"] == len(json.dumps(good3)) + 1

    # truncation of the same inode (size < offset) also resets
    cp = get_checkpoint(st, "entra-tail")
    with open(p, "w") as f:
        f.write(json.dumps(good1) + "\n")
    assert p.stat().st_size < cp["offset"]
    r4 = tail_file(st, p, source_id="entra-tail", kind="entra")
    assert r4["rotated"] is True and r4["new_events"] == 0 and r4["duplicates"] == 1


def test_tail_file_out_of_order_events_are_kept_and_counted(tmp_path):
    st = _store(tmp_path)
    p = tmp_path / "win.jsonl"
    lines = [
        {"EventID": 4624, "Computer": "dc01", "TargetUserName": "alice",
         "TimeCreated": "2026-01-01T00:10:00Z"},
        {"EventID": 4625, "Computer": "dc01", "TargetUserName": "bob",
         "TimeCreated": "2026-01-01T00:05:00Z"},
        {"EventID": 4625, "Computer": "dc01", "TargetUserName": "carol",
         "TimeCreated": "2026-01-01T00:12:00Z"},
    ]
    p.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    res = tail_file(st, p, source_id="win-ooo", kind="windows")
    assert res["events"] == 3 and res["out_of_order"] == 1
    src = st.get_source("win-ooo")
    assert src["out_of_order_count"] == 1
    assert src["last_event_ts"] == 1767226320.0  # 2026-01-01T00:12:00Z
    assert len(st.list_events(limit=10)) == 3


def test_ingest_stream_batches_malformed_and_auto_kinds(tmp_path):
    st = _store(tmp_path)
    records = [
        json.dumps({"userPrincipalName": "a@corp.test", "appDisplayName": "Azure",
                    "ipAddress": "203.0.113.1", "status": {"errorCode": 50126},
                    "createdDateTime": "2026-01-01T00:00:00Z"}),
        "not-json",
        json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": "admin",
                    "IpAddress": "203.0.113.9"}),
        json.dumps({"auditID": "z1", "verb": "get", "user": {"username": "bob"},
                    "objectRef": {"resource": "secrets", "namespace": "default", "name": "k"},
                    "responseStatus": {"code": 200}}),
    ]
    res = ingest_stream(st, iter(records), kind="auto", source_id="stream-1",
                        batch_size=2, queue_maxsize=2)
    assert res["lines"] == 4 and res["events"] == 3 and res["malformed"] == 1
    assert res["new_events"] == 3 and res["duplicates"] == 0
    assert res["producer_error"] == ""
    assert res["batches"] == 2 and res["failed_batches"] == 0
    assert len(res["dead_letter_ids"]) == 1
    assert len(st.list_events(limit=10)) == 3
    kinds = {(e.get("normalized") or {}).get("source_kind") for e in st.list_events(limit=10)}
    assert kinds == {"entra-signin", "windows-security", "k8s-audit"}
    src = st.get_source("stream-1")
    assert src["status"] == "active" and src["malformed_count"] == 1
    assert src["last_ingest_ts"] > 0

    # re-stream same records: dedupe means new_events == 0
    res2 = ingest_stream(st, iter(records), kind="auto", source_id="stream-1",
                         batch_size=10, queue_maxsize=4)
    assert res2["events"] == 3 and res2["new_events"] == 0 and res2["duplicates"] == 3
    assert len(st.list_events(limit=20)) == 3
    runs = list_ingest_runs(st, source_id="stream-1")
    assert len(runs) == 2 and runs[0]["mode"] == "stream"


def test_ingest_stream_retry_backoff_and_malformed_ingest_fallback(tmp_path, monkeypatch):
    st = _store(tmp_path)
    calls = {"n": 0}
    real = pl._ingest_events

    def flaky(store, events, engine=None, *, source_id=""):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise RuntimeError("transient store busy")
        return real(store, events, engine, source_id=source_id)

    monkeypatch.setattr(pl, "_ingest_events", flaky)
    recs = [json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": "x"}),
            json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": "y"})]
    sleeps = []
    res = ingest_stream(st, iter(recs), kind="windows", source_id="retry-src",
                        batch_size=5, max_attempts=3, retry_delay=0.1,
                        sleep=sleeps.append)
    assert calls["n"] == 3 and res["retries"] == 2
    assert sleeps == [0.1, 0.2]
    assert res["events"] == 2 and res["failed_batches"] == 0
    # 2 events ingested, no dead letters
    assert len(st.list_events(limit=10)) == 2

    # Always-failing batch falls back per event: good events still persist, bad get dead-lettered
    monkeypatch.setattr(pl, "_ingest_events",
                        lambda store, events, engine=None, *, source_id="": (_ for _ in ()).throw(
                            RuntimeError("persistent store failure"))
                        if any(e.get("user") == "bad" for e in events) else
                        real(store, events, engine, source_id=source_id))
    recs2 = [json.dumps({"EventID": 4625, "Computer": "dc02", "TargetUserName": "good"}),
             json.dumps({"EventID": 4625, "Computer": "dc02", "TargetUserName": "bad"})]
    res2 = pl.ingest_records(st, recs2, kind="windows", source_id="fallback-src")
    assert res2["failed_events"] == 1 and res2["events"] == 2
    assert len(res2["dead_letter_ids"]) == 1
    dl = get_dead_letter(st, res2["dead_letter_ids"][0])
    assert "ingest failed" in dl["error"]
    users = {e["user"] for e in st.list_events(limit=20)}
    assert "good" in users and "bad" not in users


def test_ingest_stream_backpressure_policy_and_producer_error(tmp_path, monkeypatch):
    st = _store(tmp_path)
    real_parse = pl.parse_record

    def slow_parse(*args, **kwargs):
        time.sleep(0.005)
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(pl, "parse_record", slow_parse)
    recs = [json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": f"u{i}"})
            for i in range(12)]
    res = ingest_stream(st, iter(recs), kind="windows", source_id="bp-drop",
                        batch_size=1, queue_maxsize=1, backpressure="drop_oldest")
    assert res["events"] >= 1 and res["dropped"] >= 1
    assert res["backpressure_events"] >= 1 and res["max_queue_depth"] == 1

    def exploding_iter():
        yield json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": "ok"})
        raise RuntimeError("upstream connection dropped")

    res2 = ingest_stream(st, exploding_iter(), kind="windows", source_id="bp-err",
                         batch_size=5, queue_maxsize=4)
    assert res2["producer_error"] == "upstream connection dropped"
    assert res2["events"] == 1

    # reject policy: producer raises on full queue; queued items are still processed
    monkeypatch.setattr(pl, "parse_record", real_parse)
    recs3 = [json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": f"v{i}"})
             for i in range(40)]
    res3 = ingest_stream(st, iter(recs3), kind="windows", source_id="bp-reject",
                         batch_size=1, queue_maxsize=1, backpressure="reject")
    assert res3["rejected"] >= 1 or res3["backpressure_events"] >= 1
    assert res3["producer_error"] != ""
    assert res3["events"] >= 1


def test_dead_letters_list_redact_replay_and_purge(tmp_path):
    st = _store(tmp_path)
    p = tmp_path / "bad.jsonl"
    secret = "Authorization: Bearer sk-supersecret123456"
    p.write_text(secret + "\n" + '{"broken": true}\n')
    res = tail_file(st, p, kind="entra", source_id="dl-src")
    assert res["malformed"] == 2 and len(res["dead_letter_ids"]) == 2
    listed = list_dead_letters(st, source_id="dl-src", status="open")
    assert len(listed) == 2
    assert all("raw_text" not in r for r in listed)
    previews = " ".join(r["raw_preview"] for r in listed)
    assert "supersecret" not in previews
    assert len(list_dead_letters(st, status="open", source_id="dl-src", limit=1)) == 1


def test_dead_letter_replay_and_purge(tmp_path):
    st = _store(tmp_path)
    # valid record manually recorded as dead letter, then replayed successfully
    rec = json.dumps({"EventID": 4626, "Computer": "dc01", "TargetUserName": "alice"})
    dl = record_dead_letter(st, "manual-src", rec, "manual isolation", kind="windows",
                            raw_ref="manual.jsonl:1")
    unresolved = record_dead_letter(st, "manual-src", "garbage", "bad", kind="windows")
    assert len(list_dead_letters(st, source_id="manual-src")) == 2
    r = replay_dead_letter(st, dl, engine=None)
    assert r["ok"] is True and r["events"] == 1
    assert get_dead_letter(st, dl)["status"] == "replayed"
    assert get_dead_letter(st, dl)["attempts"] == 2
    # replaying the failing dead letter increments attempts and stays open
    bad = replay_dead_letter(st, unresolved)
    assert bad["ok"] is False
    open_row = get_dead_letter(st, unresolved)
    assert open_row["status"] == "open" and open_row["attempts"] == 2
    assert replay_dead_letter(st, "DL-missing")["ok"] is False
    # batch replay only considers open letters
    summary = replay_dead_letters(st, source_id="manual-src")
    assert summary["attempted"] == 1 and summary["failed"] == 1
    purged = purge_dead_letters(st, source_id="manual-src", status="replayed")
    assert purged == 1
    assert len(list_dead_letters(st, source_id="manual-src")) == 1
    assert purge_dead_letters(st, source_id="manual-src") == 1
    assert st.verify_audit_chain()["ok"]


def test_source_health_failure_backoff_disconnect_and_recovery(tmp_path):
    st = _store(tmp_path)
    now = 1_800_000_000.0
    st.upsert_source("s-healthy", "syslog", "healthy")
    record_source_success(st, "s-healthy", now=now - 10, added=5,
                          last_event_ts=now - 15)
    st.upsert_source("s-stale", "syslog", "stale")
    record_source_success(st, "s-stale", now=now - 500, added=1,
                          last_event_ts=now - 500)
    st.upsert_source("s-unknown", "syslog", "unknown")
    record_source_failure(st, "s-flaky", "connection refused", now=now, base_delay=10,
                          max_delay=100)
    f1 = record_source_failure(st, "s-flaky", "timeout", now=now + 1, base_delay=10,
                               max_delay=100)
    assert f1["consecutive_failures"] == 2
    assert f1["delay"] == 20 and f1["next_retry_at"] == now + 21

    health = source_health(st, now=now + 2, stale_after=300)
    by_id = {s["source_id"]: s for s in health["sources"]}
    assert by_id["s-healthy"]["health"] == "healthy"
    assert by_id["s-stale"]["health"] == "stale"
    assert by_id["s-unknown"]["health"] == "unknown"
    assert by_id["s-flaky"]["health"] == "retrying"
    assert by_id["s-flaky"]["consecutive_failures"] == 2
    assert health["counts"]["healthy"] == 1 and health["counts"]["stale"] == 1
    assert health["counts"]["unknown"] == 1 and health["counts"]["retrying"] == 1

    # exponential backoff keeps growing and caps at max_delay
    f3 = record_source_failure(st, "s-flaky", "still down", now=now + 22, base_delay=10,
                               max_delay=30)
    assert f3["consecutive_failures"] == 3 and f3["delay"] == 30
    h2 = source_health(st, now=now + 60, stale_after=300)
    flaky = {s["source_id"]: s for s in h2["sources"]}["s-flaky"]
    assert flaky["health"] == "error" and flaky["next_retry_at"] == now + 52

    # recovery resets failures and emits an audit event
    rec = record_source_success(st, "s-flaky", now=now + 100, added=3,
                                last_event_ts=now + 95)
    assert rec["recovered"] is True and rec["status"] == "active"
    h3 = source_health(st, now=now + 101, stale_after=300)
    assert {s["source_id"]: s for s in h3["sources"]}["s-flaky"]["health"] == "healthy"

    # stale active sources are marked disconnected with audit
    out = mark_stale_sources(st, stale_after=300, now=now + 1000)
    assert "s-stale" in out["disconnected"]
    assert st.get_source("s-stale")["status"] == "disconnected"
    actions = [a["action"] for a in st.list_audit_log(limit=50)]
    assert "source_recovered" in actions and "source_disconnected" in actions
    assert st.verify_audit_chain()["ok"]


def test_ingestion_lag_levels_and_metrics(tmp_path):
    st = _store(tmp_path)
    now = 1_800_000_000.0
    record_source_success(st, "lag-ok", now=now - 5, last_event_ts=now - 10)
    record_source_success(st, "lag-warn", now=now - 400, last_event_ts=now - 400)
    record_source_success(st, "lag-critical", now=now - 1000, last_event_ts=now - 1000)
    st.upsert_source("lag-unknown", "syslog", "new")

    lag = ingestion_lag(st, now=now, warn_seconds=300, critical_seconds=900)
    by_id = {s["source_id"]: s for s in lag["sources"]}
    assert by_id["lag-ok"]["level"] == "ok" and by_id["lag-ok"]["lag_seconds"] == 10
    assert by_id["lag-warn"]["level"] == "warn"
    assert by_id["lag-critical"]["level"] == "critical"
    assert by_id["lag-unknown"]["level"] == "unknown"
    assert lag["overall"]["level"] == "critical" and lag["overall"]["lag_seconds"] == 1000

    one = ingestion_lag(st, source_id="lag-ok", now=now)
    assert one["overall"]["level"] == "ok" and len(one["sources"]) == 1

    # metrics aggregate sources, dead letters, checkpoints and runs
    record_dead_letter(st, "m-src", "bad", "err")
    p = tmp_path / "m.jsonl"
    p.write_text(json.dumps({"EventID": 4625, "Computer": "h", "UserName": "u",
                             "TimeCreated": "2026-01-01T00:00:00Z"}) + "\n")
    tail_file(st, p, source_id="m-src", kind="windows", from_checkpoint=False)
    m = pipeline_metrics(st, now=now)
    assert m["sources"]["total"] == 5
    assert m["dead_letters"]["open"] == 1
    assert m["events"] >= 1
    assert m["checkpoints"] >= 1 and m["ingest_runs"] >= 1
    assert m["lag"]["level"] == "critical"


def test_poll_source_backoff_skip_failure_and_recovery(tmp_path):
    st = _store(tmp_path)
    now = [1_800_000_000.0]
    out = {"fail": True, "calls": 0}

    def fetcher():
        out["calls"] += 1
        if out["fail"]:
            raise ConnectionError("upstream down")
        return [json.dumps({"EventID": 4625, "Computer": "dc01", "TargetUserName": "u"})]

    r = poll_source(st, "poll-src", fetcher, kind="windows", now_fn=lambda: now[0],
                    max_attempts=2, retry_delay=0.01, sleep=lambda x: None,
                    base_delay=10.0, max_delay=60.0)
    assert r["status"] == "failure" and r["consecutive_failures"] == 1
    assert r["retries"] == 1 and r["delay"] == 10.0 and r["next_retry_at"] == now[0] + 10
    assert out["calls"] == 2
    assert pl.source_due_for_retry(st, "poll-src", now=now[0] + 5) is False
    # skipped while backoff window is active
    skip = poll_source(st, "poll-src", fetcher, kind="windows",
                       now_fn=lambda: now[0] + 5, sleep=lambda x: None)
    assert skip["status"] == "skipped_backoff" and skip["retry_in"] == 5.0
    assert out["calls"] == 2

    # after backoff, upstream recovers -> source active + audit recovery
    out["fail"] = False
    now[0] += 20
    ok = poll_source(st, "poll-src", fetcher, kind="windows",
                     now_fn=lambda: now[0], sleep=lambda x: None)
    assert ok["status"] == "ok" and ok["health"]["recovered"] is True
    assert ok["result"]["events"] == 1
    src = st.get_source("poll-src")
    assert src["status"] == "active" and src["consecutive_failures"] == 0
    assert src["next_retry_at"] == 0 and src["last_ok_ts"] == now[0]
    assert st.verify_audit_chain()["ok"]

    # stream=True path works through poll_source as well
    ok2 = poll_source(st, "poll-stream", fetcher, kind="windows", stream=True,
                      now_fn=lambda: now[0], sleep=lambda x: None,
                      batch_size=1, queue_maxsize=2)
    assert ok2["status"] == "ok" and ok2["result"]["events"] == 1


def test_checkpoint_helpers_and_empty_tail(tmp_path):
    st = _store(tmp_path)
    cp = save_checkpoint(st, "cp1", path="/x", inode="1:2", offset=10, line_no=2,
                         fingerprint="abc", events_count=3, malformed_count=0)
    assert cp["offset"] == 10 and cp["line_no"] == 2
    cp2 = save_checkpoint(st, "cp1", path="/x", inode="1:2", offset=20, line_no=4,
                          fingerprint="abc", events_count=5, malformed_count=1)
    assert cp2["offset"] == 20 and cp2["events_count"] == 5
    assert delete_checkpoint(st, "cp1") is True and get_checkpoint(st, "cp1") is None
    assert delete_checkpoint(st, "cp1") is False

    p = tmp_path / "empty.log"
    p.write_text("")
    res = tail_file(st, p, kind="auto", source_id="empty-src")
    assert res["lines"] == 0 and res["events"] == 0 and res["offset"] == 0
    with pytest.raises(FileNotFoundError):
        tail_file(st, tmp_path / "missing.log", kind="auto")
