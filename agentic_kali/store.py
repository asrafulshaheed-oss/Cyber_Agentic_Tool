"""SQLite persistence (WAL, indexed, versioned schema v1).

Postgres-ready: all access goes through this class; SQL is standard.
Evidence rows are immutable once written (append-only API).
Indexes keep lookups O(log n); list APIs are paginated.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from pathlib import Path

SCHEMA_VERSION = 2

_DDL = """
CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, objective TEXT, scope_json TEXT, status TEXT, created REAL);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, assessment_id TEXT, agent_type TEXT, objective TEXT,
  status TEXT, payload_json TEXT, result_json TEXT, error TEXT, attempts INT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS tools(id TEXT PRIMARY KEY, name TEXT UNIQUE, manifest_json TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, assessment_id TEXT, asset TEXT, title TEXT, severity TEXT,
  confidence REAL, validation_status TEXT, evidence_json TEXT, created REAL);
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, assessment_id TEXT, kind TEXT, ref TEXT, body TEXT, created REAL);
CREATE TABLE IF NOT EXISTS research(id TEXT PRIMARY KEY, query TEXT, url TEXT, title TEXT, summary TEXT, source TEXT, confidence REAL, created REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, title TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT,
  content TEXT, created REAL);
CREATE TABLE IF NOT EXISTS session_meta(session_id TEXT, key TEXT, value TEXT, PRIMARY KEY(session_id, key));
CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, provider TEXT, model TEXT,
  prompt_tokens INT, completion_tokens INT, total_tokens INT, latency_ms REAL, purpose TEXT);
CREATE INDEX IF NOT EXISTS idx_tasks_assessment ON tasks(assessment_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_research_query ON research(query);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, id);
CREATE INDEX IF NOT EXISTS idx_assessments_created ON assessments(created);
CREATE INDEX IF NOT EXISTS idx_usage_provider ON usage(provider, ts);
"""


def _now() -> float:
    return time.time()


class Store:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(_DDL)
        self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # --- assessments / tasks ---
    def create_assessment(self, objective: str, scope: dict) -> str:
        aid = "A-" + uuid.uuid4().hex[:12]
        self.conn.execute("INSERT INTO assessments VALUES (?,?,?,?,?)",
                          (aid, objective, json.dumps(scope), "running", _now()))
        self.conn.commit()
        return aid

    def set_assessment_status(self, aid: str, status: str) -> None:
        self.conn.execute("UPDATE assessments SET status=? WHERE id=?", (status, aid))
        self.conn.commit()

    def put_task(self, aid: str, task: dict) -> None:
        now = _now()
        self.conn.execute(
            "INSERT INTO tasks (id, assessment_id, agent_type, objective, status, payload_json, "
            "result_json, error, attempts, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET assessment_id=excluded.assessment_id, "
            "agent_type=excluded.agent_type, objective=excluded.objective, status=excluded.status, "
            "payload_json=excluded.payload_json, result_json=excluded.result_json, "
            "error=excluded.error, attempts=excluded.attempts, updated=excluded.updated",
            (task["task_id"], aid, task.get("agent_type", ""), task.get("objective", ""),
             task.get("status", "pending"), json.dumps(task.get("payload", {})),
             json.dumps(task.get("result"), default=str) if task.get("result") is not None else None,
             task.get("error", ""), task.get("attempts", 0), now, now))
        self.conn.commit()

    def list_tasks(self, aid: str, limit: int = 200, offset: int = 0) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM tasks WHERE assessment_id=? ORDER BY created LIMIT ? OFFSET ?",
            (aid, limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def all_tasks(self, limit: int = 500) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM tasks ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # --- findings / evidence (evidence append-only) ---
    def add_finding(self, aid: str, finding: dict) -> str:
        """Upsert a finding. Stable ID = hash(assessment, asset, title, param) so
        re-validation / repeated runs never duplicate the same issue. O(1)."""
        d = finding.get("detail") or {}
        basis = f"{aid}|{finding.get('asset', '')}|{finding.get('title', '')}|{d.get('param', '')}"
        fid = finding.get("finding_id") or ("F-" + hashlib.sha1(basis.encode()).hexdigest()[:12])
        self.conn.execute(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
            (fid, aid, finding.get("asset", ""), finding.get("title", ""),
             finding.get("severity", "info"), float(finding.get("confidence", 0.0)),
             finding.get("validation_status", "pending"),
             json.dumps(finding, default=str), _now()))
        self.conn.commit()
        return fid

    def list_findings(self, aid: str) -> list[dict]:
        rows = self.conn.execute("SELECT evidence_json FROM findings WHERE assessment_id=? ORDER BY created",
                                 (aid,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def add_evidence(self, aid: str, kind: str, ref: str, body: str) -> str:
        eid = "EV-" + uuid.uuid4().hex[:12]
        self.conn.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?)",
                          (eid, aid, kind, ref, body[:200_000], _now()))
        self.conn.commit()
        return eid

    def list_evidence(self, aid: str, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM evidence WHERE assessment_id=? ORDER BY created LIMIT ?",
                                 (aid, limit)).fetchall()
        return [dict(r) for r in rows]

    # --- tools / research / audit ---
    def put_tool(self, manifest: dict) -> None:
        self.conn.execute("INSERT OR REPLACE INTO tools VALUES (?,?,?,?)",
                          (manifest["name"], manifest["name"], json.dumps(manifest), _now()))
        self.conn.commit()

    def list_tools(self) -> list[dict]:
        rows = self.conn.execute("SELECT manifest_json FROM tools ORDER BY name").fetchall()
        return [json.loads(r[0]) for r in rows]

    def add_research(self, note: dict) -> str:
        rid = "R-" + uuid.uuid4().hex[:12]
        self.conn.execute("INSERT INTO research VALUES (?,?,?,?,?,?,?,?)",
                          (rid, note.get("query", ""), note.get("url", ""), note.get("title", ""),
                           note.get("summary", "")[:4000], note.get("source", ""),
                           float(note.get("confidence", 0.5)), _now()))
        self.conn.commit()
        return rid

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        self.conn.execute("INSERT INTO audit(ts,actor,action,detail) VALUES (?,?,?,?)",
                          (_now(), actor, action, detail[:1000]))
        self.conn.commit()

    def recent_audit(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # --- sessions (Crush-style persistent conversations) ---
    def create_session(self, title: str = "New session") -> str:
        sid = "ses_" + uuid.uuid4().hex[:12]
        now = _now()
        self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)", (sid, title[:160], now, now))
        self.conn.commit()
        return sid

    def list_sessions(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT s.id, s.title, s.created, s.updated, "
            "(SELECT COUNT(*) FROM messages m WHERE m.session_id=s.id) AS messages "
            "FROM sessions s ORDER BY s.updated DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def latest_session(self) -> dict | None:
        rows = self.list_sessions(1)
        return rows[0] if rows else None

    def get_session(self, sid: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        if not row:
            return None
        msgs = self.conn.execute(
            "SELECT role, content, created FROM messages WHERE session_id=? ORDER BY id",
            (sid,)).fetchall()
        out = dict(row)
        out["messages"] = [dict(m) for m in msgs]
        return out

    def add_message(self, sid: str, role: str, content: str) -> None:
        now = _now()
        exists = self.conn.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone()
        if not exists:
            self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                              (sid, (content or "New session")[:60], now, now))
        self.conn.execute("INSERT INTO messages(session_id, role, content, created) VALUES (?,?,?,?)",
                          (sid, role, content, now))
        self.conn.execute("UPDATE sessions SET updated=? WHERE id=?", (now, sid))
        self.conn.commit()

    def rename_session(self, sid: str, title: str) -> bool:
        cur = self.conn.execute("UPDATE sessions SET title=? WHERE id=?", (title[:160], sid))
        self.conn.commit()
        return cur.rowcount > 0

    def delete_assessment(self, aid: str) -> None:
        for table in ("findings", "evidence", "tasks"):
            self.conn.execute(f"DELETE FROM {table} WHERE assessment_id=?", (aid,))
        self.conn.execute("DELETE FROM assessments WHERE id=?", (aid,))

    def _assessment_ids_for_session(self, sid: str) -> set[str]:
        ids: set[str] = set()
        row = self.conn.execute("SELECT value FROM session_meta WHERE session_id=? AND key='assessment_ids'",
                                (sid,)).fetchone()
        if row:
            try:
                v = json.loads(row[0])
                if isinstance(v, list):
                    ids.update(str(x) for x in v if x)
            except Exception:
                pass
        row = self.conn.execute("SELECT value FROM session_meta WHERE session_id=? AND key='last_assessment_id'",
                                (sid,)).fetchone()
        if row:
            try:
                v = json.loads(row[0])
                if isinstance(v, str) and v:
                    ids.add(v)
            except Exception:
                if row[0]:
                    ids.add(row[0])
        return ids

    def delete_session(self, sid: str) -> bool:
        """Delete a conversation, its messages and any assessments/findings that
        belong only to it (shared assessments are kept)."""
        aid_ids = self._assessment_ids_for_session(sid)
        cur = self.conn.execute("DELETE FROM sessions WHERE id=?", (sid,))
        self.conn.execute("DELETE FROM messages WHERE session_id=?", (sid,))
        self.conn.execute("DELETE FROM session_meta WHERE session_id=?", (sid,))
        # Assessments referenced by other sessions must survive.
        referenced_elsewhere: set[str] = set()
        for (other_sid,) in self.conn.execute("SELECT id FROM sessions").fetchall():
            referenced_elsewhere |= self._assessment_ids_for_session(other_sid)
        for aid in aid_ids - referenced_elsewhere:
            self.delete_assessment(aid)
        self.conn.commit()
        return cur.rowcount > 0

    def clear_history(self) -> dict:
        """Delete all conversations, assessments, findings, evidence and tasks."""
        counts = {t: self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                  for t in ("sessions", "assessments", "findings", "evidence", "tasks", "messages")}
        for table in ("findings", "evidence", "tasks", "assessments", "messages", "session_meta", "sessions"):
            self.conn.execute(f"DELETE FROM {table}")
        self.conn.commit()
        return counts

    def set_session_meta(self, sid: str, key: str, value) -> None:
        self.conn.execute("INSERT OR REPLACE INTO session_meta VALUES (?,?,?)",
                          (sid, key, json.dumps(value) if not isinstance(value, str) else value))
        self.conn.commit()

    def get_session_meta(self, sid: str, key: str, default=None):
        row = self.conn.execute("SELECT value FROM session_meta WHERE session_id=? AND key=?",
                                (sid, key)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except Exception:
            return row[0]

    def session_meta_all(self, sid: str) -> dict:
        rows = self.conn.execute("SELECT key, value FROM session_meta WHERE session_id=?",
                                 (sid,)).fetchall()
        out = {}
        for k, v in rows:
            try:
                out[k] = json.loads(v)
            except Exception:
                out[k] = v
        return out

    def list_assessments(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute(
            "SELECT id, objective, status, created FROM assessments ORDER BY created DESC LIMIT ?",
            (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_assessment(self, aid: str) -> dict | None:
        row = self.conn.execute("SELECT id, objective, scope_json, status, created FROM assessments "
                                "WHERE id=?", (aid,)).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["scope"] = json.loads(d.pop("scope_json") or "{}")
        except Exception:
            d["scope"] = {}
        return d

    def add_usage(self, provider: str, model: str, usage: dict | None, latency_ms: float = 0.0,
                  purpose: str = "") -> None:
        if not usage:
            return
        u = usage or {}
        self.conn.execute(
            "INSERT INTO usage(ts,provider,model,prompt_tokens,completion_tokens,total_tokens,latency_ms,purpose) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (_now(), provider or "", model or "", int(u.get("prompt_tokens") or 0),
             int(u.get("completion_tokens") or 0), int(u.get("total_tokens") or 0),
             float(latency_ms or 0), purpose or ""))
        self.conn.commit()

    def usage_summary(self) -> dict:
        rows = self.conn.execute(
            "SELECT provider, model, COUNT(*) AS calls, SUM(prompt_tokens) AS prompt_tokens, "
            "SUM(completion_tokens) AS completion_tokens, SUM(total_tokens) AS total_tokens, "
            "AVG(latency_ms) AS avg_latency_ms, MAX(latency_ms) AS max_latency_ms "
            "FROM usage GROUP BY provider, model ORDER BY calls DESC").fetchall()
        by_provider = {}
        for r in rows:
            d = dict(r)
            d["avg_latency_ms"] = round(float(d.get("avg_latency_ms") or 0), 1)
            d["max_latency_ms"] = round(float(d.get("max_latency_ms") or 0), 1)
            by_provider[f"{d.pop('provider')}/{d.pop('model')}"] = d
        purpose_rows = self.conn.execute(
            "SELECT purpose, COUNT(*) AS calls, SUM(total_tokens) AS total_tokens, "
            "AVG(latency_ms) AS avg_latency_ms FROM usage GROUP BY purpose ORDER BY calls DESC").fetchall()
        return {"by_model": by_provider,
                "by_purpose": [dict(r) | {"avg_latency_ms": round(float(r["avg_latency_ms"] or 0), 1)}
                               for r in purpose_rows],
                "total_tokens": self.conn.execute("SELECT COALESCE(SUM(total_tokens),0) FROM usage").fetchone()[0]}

    def counts(self) -> dict:
        out = {}
        for t in ("assessments", "tasks", "tools", "findings", "evidence", "research", "sessions"):
            out[t] = self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        return out
