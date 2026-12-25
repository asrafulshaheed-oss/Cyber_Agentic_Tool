"""SQLite persistence (WAL, indexed, versioned schema v1).

Postgres-ready: all access goes through this class; SQL is standard.
Evidence rows are immutable once written (append-only API).
Indexes keep lookups O(log n); list APIs are paginated.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from pathlib import Path

SCHEMA_VERSION = 1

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
CREATE INDEX IF NOT EXISTS idx_tasks_assessment ON tasks(assessment_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_research_query ON research(query);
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
        self.conn.execute(
            "INSERT OR REPLACE INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (task["task_id"], aid, task.get("agent_type", ""), task.get("objective", ""),
             task.get("status", "pending"), json.dumps(task.get("payload", {})),
             json.dumps(task.get("result")) if task.get("result") is not None else None,
             task.get("error", ""), task.get("attempts", 0), _now(), _now()))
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
        fid = finding.get("finding_id") or ("F-" + uuid.uuid4().hex[:12])
        self.conn.execute(
            "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
            (fid, aid, finding.get("asset", ""), finding.get("title", ""),
             finding.get("severity", "info"), float(finding.get("confidence", 0.0)),
             finding.get("validation_status", "pending"),
             json.dumps(finding), _now()))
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

    def counts(self) -> dict:
        out = {}
        for t in ("assessments", "tasks", "tools", "findings", "evidence", "research"):
            out[t] = self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        return out
