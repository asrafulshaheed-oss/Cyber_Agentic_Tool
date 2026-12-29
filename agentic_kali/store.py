"""SQLite persistence (WAL, indexed, versioned schema v3).

Single local database replaces PostgreSQL for everything the autonomous loop
needs: assessments/tasks, asset + exploration graphs, durable todolist and
typed intent queue, searchable execution traces (FTS5 when available),
content-addressed traffic/evidence blobs, approval queue, budgets, finding
lifecycle + retest state, auth sessions and per-target memory.

Concurrency: one connection guarded by an RLock (WAL + busy_timeout). All SQL
is standard SQLite; evidence rows are append-only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from .blue_state import BlueStoreMixin
from .cmdb import CmdbMixin
from .threat_intel_store import ThreatIntelStoreMixin

SCHEMA_VERSION = 8

_DDL = """
CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, objective TEXT, scope_json TEXT, status TEXT, created REAL);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, assessment_id TEXT, agent_type TEXT, objective TEXT,
  status TEXT, payload_json TEXT, result_json TEXT, error TEXT, attempts INT, created REAL, updated REAL,
  goal TEXT DEFAULT '', parent_id TEXT DEFAULT '', intent_id TEXT DEFAULT '', worker TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS tools(id TEXT PRIMARY KEY, name TEXT UNIQUE, manifest_json TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, assessment_id TEXT, asset TEXT, title TEXT, severity TEXT,
  confidence REAL, validation_status TEXT, evidence_json TEXT, created REAL,
  status TEXT DEFAULT '', retest_state TEXT DEFAULT '', verified INTEGER DEFAULT 0, updated REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, assessment_id TEXT, kind TEXT, ref TEXT, body TEXT, created REAL,
  sha256 TEXT DEFAULT '', trace_id TEXT DEFAULT '', finding_id TEXT DEFAULT '', path TEXT DEFAULT '');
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

-- ---- v3: knowledge graphs -------------------------------------------------
CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY, target TEXT, kind TEXT, key TEXT, data_json TEXT,
  first_seen REAL, last_seen REAL, UNIQUE(target, kind, key));
CREATE TABLE IF NOT EXISTS asset_edges(id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, src TEXT, dst TEXT,
  relation TEXT, evidence_id TEXT DEFAULT '', created REAL, UNIQUE(target, src, dst, relation));
-- Anchors link a per-assessment exploration node to a persistent asset node.
CREATE TABLE IF NOT EXISTS graph_anchors(id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT,
  node_id TEXT, asset_id TEXT, target TEXT, relation TEXT DEFAULT 'anchored_to', created REAL,
  UNIQUE(assessment_id, node_id, asset_id));
CREATE INDEX IF NOT EXISTS idx_anchors_aid ON graph_anchors(assessment_id);
CREATE INDEX IF NOT EXISTS idx_anchors_asset ON graph_anchors(asset_id);
CREATE TABLE IF NOT EXISTS graph_nodes(id TEXT PRIMARY KEY, assessment_id TEXT, kind TEXT, target TEXT,
  node_key TEXT, data_json TEXT, created REAL, UNIQUE(assessment_id, kind, node_key));
CREATE TABLE IF NOT EXISTS graph_edges(id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT, src TEXT, dst TEXT,
  relation TEXT, evidence_id TEXT DEFAULT '', created REAL, UNIQUE(assessment_id, src, dst, relation));
CREATE INDEX IF NOT EXISTS idx_graph_nodes_aid ON graph_nodes(assessment_id, kind);
CREATE INDEX IF NOT EXISTS idx_graph_edges_aid ON graph_edges(assessment_id);
CREATE INDEX IF NOT EXISTS idx_assets_target ON assets(target);

-- ---- v3: durable task state ----------------------------------------------
CREATE TABLE IF NOT EXISTS todolist(task_id TEXT, step_id TEXT, title TEXT, status TEXT, owner TEXT DEFAULT '',
  intent_id TEXT DEFAULT '', evidence_id TEXT DEFAULT '', ord INTEGER DEFAULT 0, created REAL, updated REAL,
  PRIMARY KEY(task_id, step_id));
CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, task_id TEXT, assessment_id TEXT, kind TEXT, target TEXT,
  objective TEXT, payload_json TEXT, status TEXT, priority INT DEFAULT 5, parent_id TEXT DEFAULT '',
  dedupe_key TEXT DEFAULT '', attempts INT DEFAULT 0, worker TEXT DEFAULT '', result_json TEXT, error TEXT,
  created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS idx_intents_task ON intents(task_id, status, priority);
CREATE UNIQUE INDEX IF NOT EXISTS idx_intents_active_dedupe ON intents(task_id, dedupe_key)
  WHERE status IN ('queued', 'running') AND dedupe_key != '';

-- ---- v3: execution traces + FTS ------------------------------------------
CREATE TABLE IF NOT EXISTS traces(id TEXT PRIMARY KEY, assessment_id TEXT, task_id TEXT, worker TEXT, kind TEXT,
  tool TEXT, argv_json TEXT, target TEXT, status TEXT, exit_code INT, start_ts REAL, end_ts REAL, duration_ms REAL,
  stdout_ref TEXT DEFAULT '', stderr_ref TEXT DEFAULT '', stdout_sha TEXT DEFAULT '', stderr_sha TEXT DEFAULT '',
  preview TEXT DEFAULT '', parent_trace_id TEXT DEFAULT '', meta_json TEXT);
CREATE INDEX IF NOT EXISTS idx_traces_aid ON traces(assessment_id, start_ts);
CREATE INDEX IF NOT EXISTS idx_traces_task ON traces(task_id, start_ts);

-- ---- v3: blobs, traffic exchanges, evidence links ------------------------
CREATE TABLE IF NOT EXISTS blobs(sha256 TEXT PRIMARY KEY, path TEXT, size INT, content_type TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS exchanges(id TEXT PRIMARY KEY, assessment_id TEXT, task_id TEXT, trace_id TEXT,
  kind TEXT DEFAULT 'http', method TEXT, url TEXT, host TEXT, status INT, req_headers_json TEXT, req_body_ref TEXT,
  req_sha TEXT, resp_headers_json TEXT, resp_body_ref TEXT, resp_sha TEXT, duration_ms REAL, error TEXT DEFAULT '',
  source TEXT DEFAULT '', created REAL);
CREATE INDEX IF NOT EXISTS idx_exchanges_aid ON exchanges(assessment_id, created);
CREATE TABLE IF NOT EXISTS evidence_links(finding_id TEXT, evidence_id TEXT, role TEXT DEFAULT 'proof',
  created REAL, PRIMARY KEY(finding_id, evidence_id, role));
CREATE INDEX IF NOT EXISTS idx_evidence_aid ON evidence(assessment_id, created);

-- ---- v3: governance ------------------------------------------------------
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, task_id TEXT, assessment_id TEXT, argv_prefix TEXT,
  argv_json TEXT, reason TEXT, tool TEXT, status TEXT DEFAULT 'pending', decided_by TEXT DEFAULT '',
  decided_at REAL DEFAULT 0, created REAL, used_count INT DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_approvals_task ON approvals(task_id, status);
CREATE TABLE IF NOT EXISTS budgets(task_id TEXT PRIMARY KEY, assessment_id TEXT, max_tokens INT DEFAULT 0,
  tokens_used INT DEFAULT 0, max_turns INT DEFAULT 0, turns_used INT DEFAULT 0, max_tool_calls INT DEFAULT 0,
  tool_calls_used INT DEFAULT 0, max_requests INT DEFAULT 0, requests_used INT DEFAULT 0,
  max_wall_s REAL DEFAULT 0, deadline REAL DEFAULT 0, rate_per_sec REAL DEFAULT 0, host_concurrency INT DEFAULT 0,
  updated REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS egress_denials(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, assessment_id TEXT,
  host TEXT, port INT, reason TEXT);

-- ---- v3: authenticated sessions, memory ----------------------------------
CREATE TABLE IF NOT EXISTS auth_sessions(id TEXT PRIMARY KEY, target TEXT, label TEXT, cookie_path TEXT DEFAULT '',
  headers_json TEXT DEFAULT '{}', created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS memory(id TEXT PRIMARY KEY, scope TEXT, mem_key TEXT, content TEXT, tags TEXT DEFAULT '',
  created REAL, updated REAL, UNIQUE(scope, mem_key));

-- ---- compatibility views (exploration graph == per-assessment graph) ------
CREATE VIEW IF NOT EXISTS exploration_nodes AS SELECT * FROM graph_nodes;
CREATE VIEW IF NOT EXISTS exploration_edges AS SELECT * FROM graph_edges;

-- ---- v4: blue-team / SIEM / detection / incident response ----------------
CREATE TABLE IF NOT EXISTS telemetry_sources(id TEXT PRIMARY KEY, kind TEXT, name TEXT,
  config_json TEXT DEFAULT '{}', status TEXT DEFAULT 'active', last_seen REAL DEFAULT 0,
  created REAL, events_count INT DEFAULT 0, error TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, source_id TEXT DEFAULT '', ts REAL,
  ingest_ts REAL, severity TEXT DEFAULT 'info', category TEXT DEFAULT '', host TEXT DEFAULT '',
  user_name TEXT DEFAULT '', process TEXT DEFAULT '', process_hash TEXT DEFAULT '',
  src_ip TEXT DEFAULT '', dst_ip TEXT DEFAULT '', src_port INT DEFAULT 0, dst_port INT DEFAULT 0,
  protocol TEXT DEFAULT '', technique TEXT DEFAULT '', asset TEXT DEFAULT '', raw_ref TEXT DEFAULT '',
  normalized_json TEXT DEFAULT '{}', confidence REAL DEFAULT 0.5, tenant TEXT DEFAULT '',
  provenance TEXT DEFAULT '', in_scope INTEGER DEFAULT 1, raw_preview TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_asset ON events(asset, ts);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_technique ON events(technique);
CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_name);
CREATE INDEX IF NOT EXISTS idx_events_srcip ON events(src_ip);
CREATE TABLE IF NOT EXISTS detections(id TEXT PRIMARY KEY, rule_id TEXT DEFAULT '', title TEXT DEFAULT '',
  event_ids_json TEXT DEFAULT '[]', asset TEXT DEFAULT '', confidence REAL DEFAULT 0.0,
  mitre_technique TEXT DEFAULT '', status TEXT DEFAULT 'new', severity TEXT DEFAULT 'medium',
  created REAL, kind TEXT DEFAULT 'signature', detail_json TEXT DEFAULT '{}', assessment_id TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_detections_asset ON detections(asset, created);
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, detection_id TEXT DEFAULT '', rule_id TEXT DEFAULT '',
  title TEXT DEFAULT '', asset TEXT DEFAULT '', severity TEXT DEFAULT 'medium', priority INT DEFAULT 5,
  status TEXT DEFAULT 'new', confidence REAL DEFAULT 0.0, mitre_technique TEXT DEFAULT '',
  in_scope INTEGER DEFAULT 1, incident_id TEXT DEFAULT '', event_ids_json TEXT DEFAULT '[]',
  evidence_json TEXT DEFAULT '{}', detail_json TEXT DEFAULT '{}', created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS idx_alerts_asset ON alerts(asset, created);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, priority);
CREATE TABLE IF NOT EXISTS detection_rules(id TEXT PRIMARY KEY, source TEXT DEFAULT 'local',
  rule_text TEXT DEFAULT '', language TEXT DEFAULT 'sigma', enabled INTEGER DEFAULT 1,
  version INT DEFAULT 1, mitre_technique TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
  description TEXT DEFAULT '', title TEXT DEFAULT '', auto_generated INTEGER DEFAULT 0,
  created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, title TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
  status TEXT DEFAULT 'new', confidence REAL DEFAULT 0.0, asset TEXT DEFAULT '',
  owner_agent TEXT DEFAULT 'defender', summary TEXT DEFAULT '', root_cause TEXT DEFAULT '',
  impact_json TEXT DEFAULT '{}', created_at REAL, updated_at REAL, closed_at REAL DEFAULT 0,
  evidence_ids_json TEXT DEFAULT '[]', related_alerts_json TEXT DEFAULT '[]',
  compliance_json TEXT DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_incidents_asset ON incidents(asset);
CREATE TABLE IF NOT EXISTS incident_events(incident_id TEXT, event_id TEXT, role TEXT DEFAULT 'observed',
  ts REAL, PRIMARY KEY(incident_id, event_id, role));
CREATE TABLE IF NOT EXISTS incident_timeline(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT,
  ts REAL, observed TEXT DEFAULT '', technique TEXT DEFAULT '', action TEXT DEFAULT '', tier TEXT DEFAULT '',
  reversal TEXT DEFAULT '', evidence_id TEXT DEFAULT '', actor TEXT DEFAULT 'defender');
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON incident_timeline(incident_id, id);
CREATE TABLE IF NOT EXISTS response_actions(id TEXT PRIMARY KEY, incident_id TEXT DEFAULT '',
  action TEXT, target TEXT DEFAULT '', argv_json TEXT DEFAULT '[]', risk_class TEXT DEFAULT 'SAFE',
  approval_id TEXT DEFAULT '', executed_at REAL DEFAULT 0, expires_at REAL DEFAULT 0,
  reversible INTEGER DEFAULT 1, rollback_ref TEXT DEFAULT '', outcome TEXT DEFAULT 'proposed',
  reasoning TEXT DEFAULT '', verified INTEGER DEFAULT 0, evidence_id TEXT DEFAULT '',
  detail_json TEXT DEFAULT '{}', created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS idx_response_incident ON response_actions(incident_id, created);
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT DEFAULT '',
  action TEXT DEFAULT '', target TEXT DEFAULT '', reasoning TEXT DEFAULT '', evidence_id TEXT DEFAULT '',
  prev_hash TEXT DEFAULT '', hash TEXT DEFAULT '', detail_json TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS autonomy_policies(asset_class TEXT PRIMARY KEY, level TEXT DEFAULT 'observe_only',
  confidence_threshold REAL DEFAULT 0.8, blast_radius INT DEFAULT 1, rapid_containment INTEGER DEFAULT 0,
  updated REAL, actor TEXT DEFAULT 'operator');
CREATE TABLE IF NOT EXISTS system_flags(key TEXT PRIMARY KEY, value TEXT DEFAULT '', updated REAL);
CREATE TABLE IF NOT EXISTS defensive_denies(host TEXT PRIMARY KEY, expires REAL, reason TEXT DEFAULT '',
  created REAL);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- ---- v5: unified planner campaigns + purple coverage matrix ---------------
CREATE TABLE IF NOT EXISTS campaigns(id TEXT PRIMARY KEY, objective TEXT DEFAULT '',
  mode TEXT DEFAULT 'red', status TEXT DEFAULT 'planned', targets_json TEXT DEFAULT '[]',
  asset_class TEXT DEFAULT 'default', plan_json TEXT DEFAULT '{}',
  result_json TEXT DEFAULT '{}', budget_json TEXT DEFAULT '{}', created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS idx_campaigns_created ON campaigns(created);
CREATE TABLE IF NOT EXISTS coverage_matrix(technique TEXT, asset TEXT, tested INTEGER DEFAULT 0,
  detected INTEGER DEFAULT 0, rule_id TEXT DEFAULT '', evidence_id TEXT DEFAULT '',
  updated REAL, PRIMARY KEY(technique, asset));

-- ---- v7: decoys, CMDB, persistent cases, blue workflows, integration policy ---
CREATE TABLE IF NOT EXISTS decoys(id TEXT PRIMARY KEY, kind TEXT DEFAULT '', label TEXT DEFAULT '',
  path TEXT DEFAULT '', user_name TEXT DEFAULT '', sha256 TEXT DEFAULT '', meta_json TEXT DEFAULT '{}',
  created REAL, updated REAL);
CREATE INDEX IF NOT EXISTS idx_decoys_kind ON decoys(kind);
CREATE TABLE IF NOT EXISTS cmdb_assets(asset TEXT PRIMARY KEY, name TEXT DEFAULT '', owner TEXT DEFAULT '',
  owner_team TEXT DEFAULT '', criticality INT DEFAULT 3, asset_class TEXT DEFAULT 'default',
  environment TEXT DEFAULT '', tags_json TEXT DEFAULT '[]', description TEXT DEFAULT '',
  created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS case_comments(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT,
  ts REAL, actor TEXT DEFAULT 'analyst', body TEXT DEFAULT '', kind TEXT DEFAULT 'note');
CREATE INDEX IF NOT EXISTS idx_case_comments ON case_comments(incident_id, id);
CREATE TABLE IF NOT EXISTS blue_workflows(id TEXT PRIMARY KEY, name TEXT DEFAULT '', task TEXT DEFAULT '',
  schedule_kind TEXT DEFAULT 'interval', schedule_expr TEXT DEFAULT '300', params_json TEXT DEFAULT '{}',
  enabled INTEGER DEFAULT 1, last_run REAL DEFAULT 0, next_run REAL DEFAULT 0, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS blue_workflow_runs(id TEXT PRIMARY KEY, workflow_id TEXT, started REAL,
  finished REAL, status TEXT DEFAULT 'running', attempts INT DEFAULT 0, result_json TEXT DEFAULT '{}',
  error TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_blue_runs_wf ON blue_workflow_runs(workflow_id, started);
CREATE TABLE IF NOT EXISTS integration_allowlist(system TEXT PRIMARY KEY, kind TEXT DEFAULT '',
  endpoint TEXT DEFAULT '', host TEXT DEFAULT '', capabilities_json TEXT DEFAULT '[]',
  direction TEXT DEFAULT 'egress', state_changing INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1,
  created REAL, updated REAL, added_by TEXT DEFAULT 'operator', note TEXT DEFAULT '');

-- ---- v6: threat intelligence (indicators, allowlist, feed registry) -------
CREATE TABLE IF NOT EXISTS threat_indicators(value TEXT, kind TEXT, source TEXT DEFAULT 'manual',
  confidence REAL DEFAULT 0.5, first_seen REAL, last_seen REAL, expires_at REAL DEFAULT 0,
  revoked INTEGER DEFAULT 0, tags_json TEXT DEFAULT '[]', techniques_json TEXT DEFAULT '[]',
  description TEXT DEFAULT '', updated REAL, PRIMARY KEY(value, kind, source));
CREATE INDEX IF NOT EXISTS idx_ti_lookup ON threat_indicators(value, kind);
CREATE INDEX IF NOT EXISTS idx_ti_source ON threat_indicators(source, updated);
CREATE TABLE IF NOT EXISTS ioc_allowlist(value TEXT PRIMARY KEY, kind TEXT DEFAULT '',
  reason TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS ti_feeds(source TEXT PRIMARY KEY, kind TEXT DEFAULT 'ioc_json',
  url TEXT DEFAULT '', enabled INTEGER DEFAULT 1, last_run REAL DEFAULT 0, status TEXT DEFAULT '',
  error TEXT DEFAULT '', count INT DEFAULT 0, config_json TEXT DEFAULT '{}', updated REAL);

-- ---- v8: production ingestion pipeline (checkpoints, dead letters, health) -
CREATE TABLE IF NOT EXISTS ingest_checkpoints(source_id TEXT PRIMARY KEY, path TEXT DEFAULT '',
  inode TEXT DEFAULT '', offset INTEGER DEFAULT 0, line_no INTEGER DEFAULT 0,
  fingerprint TEXT DEFAULT '', updated REAL DEFAULT 0, last_error TEXT DEFAULT '',
  events_count INTEGER DEFAULT 0, malformed_count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ingest_dead_letters(id TEXT PRIMARY KEY, source_id TEXT DEFAULT '',
  kind TEXT DEFAULT '', raw_ref TEXT DEFAULT '', raw_text TEXT DEFAULT '',
  error TEXT DEFAULT '', created REAL DEFAULT 0, updated REAL DEFAULT 0,
  status TEXT DEFAULT 'open', attempts INTEGER DEFAULT 1, replayed_at REAL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_dead_letters_source ON ingest_dead_letters(source_id, status);
CREATE INDEX IF NOT EXISTS idx_dead_letters_status ON ingest_dead_letters(status, created);
CREATE TABLE IF NOT EXISTS ingest_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_id TEXT DEFAULT '', mode TEXT DEFAULT '', started REAL DEFAULT 0,
  finished REAL DEFAULT 0, lines INT DEFAULT 0, events INT DEFAULT 0,
  new_events INT DEFAULT 0, malformed INT DEFAULT 0, retries INT DEFAULT 0,
  out_of_order INT DEFAULT 0, lag_seconds REAL DEFAULT 0, status TEXT DEFAULT 'ok',
  detail_json TEXT DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_ingest_runs_source ON ingest_runs(source_id, started);
"""

_NEW_COLUMNS = {
    "findings": {
        "status": "TEXT DEFAULT ''", "retest_state": "TEXT DEFAULT ''",
        "verified": "INTEGER DEFAULT 0", "updated": "REAL DEFAULT 0",
    },
    "evidence": {
        "sha256": "TEXT DEFAULT ''", "trace_id": "TEXT DEFAULT ''",
        "finding_id": "TEXT DEFAULT ''", "path": "TEXT DEFAULT ''",
    },
    "tasks": {
        "goal": "TEXT DEFAULT ''", "parent_id": "TEXT DEFAULT ''",
        "intent_id": "TEXT DEFAULT ''", "worker": "TEXT DEFAULT ''",
    },
    "memory": {
        "source": "TEXT DEFAULT ''", "confidence": "REAL DEFAULT 0.5",
        "expires_at": "REAL DEFAULT 0", "target": "TEXT DEFAULT ''",
        "use_count": "INTEGER DEFAULT 0", "last_used": "REAL DEFAULT 0",
        "content_hash": "TEXT DEFAULT ''", "client": "TEXT DEFAULT ''",
    },
    "detection_rules": {
        "tags_json": "TEXT DEFAULT '[]'", "atlas_json": "TEXT DEFAULT '[]'",
        "logsource_json": "TEXT DEFAULT '{}'", "provenance_json": "TEXT DEFAULT '{}'",
    },
    "incidents": {
        "owner": "TEXT DEFAULT ''", "campaign_id": "TEXT DEFAULT ''",
        "sla_due": "REAL DEFAULT 0", "tags_json": "TEXT DEFAULT '[]'",
        "priority": "INTEGER DEFAULT 4", "merged_into": "TEXT DEFAULT ''",
    },
    "autonomy_policies": {
        "shadow_mode": "INTEGER DEFAULT 1", "promoted_at": "REAL DEFAULT 0",
        "promoted_by": "TEXT DEFAULT ''", "promotion_expires_at": "REAL DEFAULT 0",
        "promotion_reason": "TEXT DEFAULT ''", "hourly_cap": "INTEGER DEFAULT 10",
    },
    "response_actions": {
        "asset_class": "TEXT DEFAULT ''", "shadow": "INTEGER DEFAULT 0",
    },
    "telemetry_sources": {
        "last_event_ts": "REAL DEFAULT 0", "last_ingest_ts": "REAL DEFAULT 0",
        "out_of_order_count": "INTEGER DEFAULT 0", "malformed_count": "INTEGER DEFAULT 0",
        "consecutive_failures": "INTEGER DEFAULT 0", "next_retry_at": "REAL DEFAULT 0",
        "lag_seconds": "REAL DEFAULT 0", "last_ok_ts": "REAL DEFAULT 0",
        "disconnected_at": "REAL DEFAULT 0", "checkpoint_offset": "INTEGER DEFAULT 0",
    },
}

# Finding lifecycle: every transition (except the initial 'suspected') needs
# an evidence row linked to the finding.
LIFECYCLE_STATES = ("suspected", "confirmed", "verified", "reported", "retested",
                    "fixed", "still_present", "regressed")
_LIFECYCLE_TRANSITIONS = {
    "suspected": {"confirmed"},
    "confirmed": {"verified", "reported"},
    "verified": {"reported", "retested"},
    "reported": {"retested", "verified"},
    "retested": {"fixed", "still_present", "regressed", "verified"},
    "fixed": {"regressed", "retested"},
    "still_present": {"retested", "fixed"},
    "regressed": {"retested"},
}
_RETEST_STATES = {"fixed", "still_present", "regressed"}
_VERIFIED_EVIDENCE_KINDS = ("exchange", "http_exchange", "request_response", "traffic",
                            "websec-proof", "proof")


def _now() -> float:
    return time.time()


def _jloads(raw, default=None):
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _sha(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()


class Store(BlueStoreMixin, ThreatIntelStoreMixin, CmdbMixin):
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.fts = False
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(_DDL)
            for table, cols in _NEW_COLUMNS.items():
                existing = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
                for name, decl in cols.items():
                    if name not in existing:
                        self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
            try:
                self.conn.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS traces_fts USING fts5("
                    "trace_id UNINDEXED, text, tokenize='porter unicode61')")
                self.fts = True
            except sqlite3.OperationalError:
                self.fts = False
            self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # ======================================================================
    # assessments / tasks
    # ======================================================================
    def create_assessment(self, objective: str, scope: dict) -> str:
        aid = "A-" + uuid.uuid4().hex[:12]
        with self._lock:
            self.conn.execute("INSERT INTO assessments VALUES (?,?,?,?,?)",
                              (aid, objective, json.dumps(scope), "running", _now()))
            self.conn.commit()
        return aid

    def set_assessment_status(self, aid: str, status: str) -> None:
        with self._lock:
            self.conn.execute("UPDATE assessments SET status=? WHERE id=?", (status, aid))
            self.conn.commit()

    def put_task(self, aid: str, task: dict) -> None:
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO tasks (id, assessment_id, agent_type, objective, status, payload_json, "
                "result_json, error, attempts, created, updated, goal, parent_id, intent_id, worker) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET assessment_id=excluded.assessment_id, "
                "agent_type=excluded.agent_type, objective=excluded.objective, status=excluded.status, "
                "payload_json=excluded.payload_json, result_json=excluded.result_json, "
                "error=excluded.error, attempts=excluded.attempts, updated=excluded.updated, "
                "goal=excluded.goal, parent_id=excluded.parent_id, intent_id=excluded.intent_id, "
                "worker=excluded.worker",
                (task["task_id"], aid, task.get("agent_type", ""), task.get("objective", ""),
                 task.get("status", "pending"), json.dumps(task.get("payload", {})),
                 json.dumps(task.get("result"), default=str) if task.get("result") is not None else None,
                 task.get("error", ""), task.get("attempts", 0), now, now,
                 task.get("goal", ""), task.get("parent_id", "") or "",
                 task.get("intent_id", "") or "", task.get("worker", "") or ""))
            self.conn.commit()

    def list_tasks(self, aid: str, limit: int = 200, offset: int = 0) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM tasks WHERE assessment_id=? ORDER BY created LIMIT ? OFFSET ?",
            (aid, limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def all_tasks(self, limit: int = 500) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM tasks ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_task(self, task_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return dict(r) if r else None

    # ======================================================================
    # findings / evidence (evidence append-only)
    # ======================================================================
    def add_finding(self, aid: str, finding: dict) -> str:
        """Upsert a finding. Stable ID = hash(assessment, asset, title, param) so
        re-validation / repeated runs never duplicate the same issue. O(1)."""
        d = finding.get("detail") or {}
        basis = f"{aid}|{finding.get('asset', '')}|{finding.get('title', '')}|{d.get('param', '')}"
        fid = finding.get("finding_id") or ("F-" + hashlib.sha1(basis.encode()).hexdigest()[:12])
        validation = finding.get("validation_status", "pending")
        status = str(finding.get("status") or
                     ("confirmed" if validation == "validated" else "suspected"))
        if status not in LIFECYCLE_STATES:
            status = "suspected"
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO findings(id, assessment_id, asset, title, severity, confidence, "
                "validation_status, evidence_json, created, status, retest_state, verified, updated) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET asset=excluded.asset, title=excluded.title, "
                "severity=excluded.severity, confidence=excluded.confidence, "
                "validation_status=excluded.validation_status, evidence_json=excluded.evidence_json, "
                "status=CASE WHEN findings.status IN ('verified','reported','retested','fixed',"
                "'still_present','regressed') AND excluded.status IN ('suspected','confirmed') "
                "THEN findings.status ELSE excluded.status END, "
                "retest_state=CASE WHEN excluded.retest_state != '' THEN excluded.retest_state "
                "ELSE findings.retest_state END, "
                "verified=MAX(findings.verified, excluded.verified), updated=excluded.updated",
                (fid, aid, finding.get("asset", ""), finding.get("title", ""),
                 finding.get("severity", "info"), float(finding.get("confidence", 0.0)),
                 validation, json.dumps(finding, default=str), now, status,
                 str(finding.get("retest_state") or ""), int(bool(finding.get("verified"))), now))
            self.conn.commit()
        return fid

    def list_findings(self, aid: str) -> list[dict]:
        rows = self.conn.execute("SELECT evidence_json FROM findings WHERE assessment_id=? ORDER BY created",
                                 (aid,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def get_finding(self, fid: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        blob = _jloads(d.pop("evidence_json", "{}"), {}) or {}
        out = {**blob, **{k: d[k] for k in ("id", "assessment_id", "status", "retest_state",
                                            "verified", "validation_status", "asset", "title",
                                            "severity", "confidence")}}
        out["verified"] = bool(out.get("verified"))
        out["finding_id"] = d["id"]
        out["evidence_links"] = self.finding_evidence(d["id"])
        return out

    def finding_records(self, aid: str, status: str | None = None,
                        include_suspected: bool = True) -> list[dict]:
        """Findings enriched with lifecycle columns (filterable)."""
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE assessment_id=? ORDER BY created", (aid,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            blob = _jloads(d.pop("evidence_json", "{}"), {}) or {}
            db_status = d.get("status") or "suspected"
            # Rows written before lifecycle tracking have no explicit status in
            # the blob: keep legacy "validated means verified" semantics instead
            # of surfacing the migration default ("confirmed") as unverified.
            if not blob.get("status") and db_status in ("suspected", "confirmed"):
                if d.get("verified") or str(d.get("validation_status") or "").lower() in (
                        "validated", "verified"):
                    st = "verified"
                else:
                    st = db_status
            else:
                st = db_status
            if status and st != status:
                continue
            if not include_suspected and st == "suspected":
                continue
            rec = {**blob, **d, "finding_id": d["id"], "status": st,
                   "lifecycle_status": db_status,
                   "retest_state": d.get("retest_state") or "",
                   "verified": bool(d.get("verified"))}
            links = self.finding_evidence(d["id"])
            rec["evidence_links"] = links
            rec["evidence_ids"] = [e["id"] for e in links]
            rec["trace_ids"] = sorted({e["trace_id"] for e in links if e.get("trace_id")})
            out.append(rec)
        return out

    def bind_finding_evidence(self, finding_id: str, evidence_id: str, role: str = "proof") -> None:
        with self._lock:
            if not self.conn.execute("SELECT 1 FROM findings WHERE id=?", (finding_id,)).fetchone():
                raise KeyError(f"finding not found: {finding_id}")
            if not self.conn.execute("SELECT 1 FROM evidence WHERE id=?", (evidence_id,)).fetchone():
                raise KeyError(f"evidence not found: {evidence_id}")
            self.conn.execute(
                "INSERT OR IGNORE INTO evidence_links(finding_id, evidence_id, role, created) "
                "VALUES (?,?,?,?)", (finding_id, evidence_id, role, _now()))
            self.conn.execute("UPDATE evidence SET finding_id=? WHERE id=? AND finding_id=''",
                              (finding_id, evidence_id))
            self.conn.commit()

    def finding_evidence(self, finding_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT e.*, l.role FROM evidence_links l JOIN evidence e ON e.id=l.evidence_id "
            "WHERE l.finding_id=? ORDER BY l.created", (finding_id,)).fetchall()
        return [dict(r) for r in rows]

    def _evidence_proves_verification(self, ev: dict) -> bool:
        if ev.get("trace_id"):
            return True
        if (ev.get("kind") or "") in _VERIFIED_EVIDENCE_KINDS:
            # A proof-kind row only counts when it carries raw bytes (sha256+path)
            # or an explicit trace binding; free text is not replayable evidence.
            return bool(ev.get("sha256") and ev.get("path"))
        return False

    def transition_finding(self, finding_id: str, status: str, evidence_id: str | None = None,
                           note: str = "") -> dict:
        """Move a finding through its lifecycle. Fail closed on missing evidence."""
        if status not in LIFECYCLE_STATES:
            raise ValueError(f"unknown finding status: {status}")
        with self._lock:
            row = self.conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
            if not row:
                raise KeyError(f"finding not found: {finding_id}")
            cur = row["status"] or "suspected"
            if cur == status:
                return self.get_finding(finding_id) or {}
            if status not in _LIFECYCLE_TRANSITIONS.get(cur, set()):
                raise ValueError(f"invalid lifecycle transition {cur} -> {status}")
            if not evidence_id:
                raise PermissionError(f"lifecycle transition {cur} -> {status} requires evidence")
            ev_row = self.conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
            if not ev_row:
                raise PermissionError(f"evidence not found: {evidence_id}")
            ev = dict(ev_row)
            linked = self.conn.execute(
                "SELECT 1 FROM evidence_links WHERE finding_id=? AND evidence_id=?",
                (finding_id, evidence_id)).fetchone()
            if not linked:
                raise PermissionError("evidence is not bound to this finding")
            if status == "verified" and not self._evidence_proves_verification(ev):
                raise PermissionError("verification requires replayable evidence (raw bytes or trace_id)")
            now = _now()
            verified = 1 if (row["verified"] or status in ("verified", "reported", "retested") or
                             status in _RETEST_STATES) else 0
            retest_state = status if status in _RETEST_STATES else (row["retest_state"] or "")
            blob = _jloads(row["evidence_json"], {}) or {}
            blob["status"] = status
            if retest_state:
                blob["retest_state"] = retest_state
            if note:
                blob["lifecycle_note"] = note[:500]
            self.conn.execute(
                "UPDATE findings SET status=?, verified=?, retest_state=?, evidence_json=?, updated=? "
                "WHERE id=?", (status, verified, retest_state, json.dumps(blob, default=str), now, finding_id))
            self.conn.commit()
        return self.get_finding(finding_id) or {}

    def add_evidence(self, aid: str, kind: str, ref: str, body: str) -> str:
        eid = "EV-" + uuid.uuid4().hex[:12]
        body = (body or "")[:200_000]
        digest = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
        with self._lock:
            self.conn.execute(
                "INSERT INTO evidence(id, assessment_id, kind, ref, body, created, sha256, trace_id, finding_id, path) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, aid, kind, ref, body, _now(), digest, "", "", ""))
            self.conn.commit()
        return eid

    def add_evidence_record(self, aid: str, kind: str, ref: str, *, sha256: str, path: str = "",
                            preview: str = "", trace_id: str = "", finding_id: str = "",
                            body_limit: int = 200_000) -> str:
        """Append an evidence row pointing at raw bytes (blob path / sha256)."""
        eid = "EV-" + uuid.uuid4().hex[:12]
        with self._lock:
            self.conn.execute(
                "INSERT INTO evidence(id, assessment_id, kind, ref, body, created, sha256, trace_id, finding_id, path) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, aid, kind, ref, (preview or "")[:body_limit], _now(), sha256,
                 trace_id or "", finding_id or "", path or ""))
            if finding_id:
                self.conn.execute(
                    "INSERT OR IGNORE INTO evidence_links(finding_id, evidence_id, role, created) "
                    "VALUES (?,?,?,?)", (finding_id, eid, "proof", _now()))
            self.conn.commit()
        return eid

    def get_evidence(self, eid: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        return dict(r) if r else None

    def list_evidence(self, aid: str, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM evidence WHERE assessment_id=? ORDER BY created LIMIT ?",
                                 (aid, limit)).fetchall()
        return [dict(r) for r in rows]

    def evidence_count(self, aid: str) -> int:
        r = self.conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE assessment_id=?", (aid,)).fetchone()
        return int(r[0] if r else 0)

    def hypothesis_counts(self, task_id: str) -> dict:
        """Counts of hypothesis (exploit_attempt) intents by terminal state."""
        rows = self.conn.execute(
            "SELECT status, COUNT(*) FROM intents WHERE task_id=? AND kind='exploit_attempt' "
            "GROUP BY status", (task_id,)).fetchall()
        return {r[0]: int(r[1]) for r in rows}

    def coverage_counts(self, aid: str) -> dict:
        """Distinct discovered coverage from the per-assessment exploration graph."""
        rows = self.conn.execute(
            "SELECT kind, COUNT(*) FROM graph_nodes WHERE assessment_id=? GROUP BY kind",
            (aid,)).fetchall()
        by_kind = {r[0]: int(r[1]) for r in rows}
        return {
            "targets": by_kind.get("target", 0) + by_kind.get("host", 0),
            "endpoints": by_kind.get("endpoint", 0) + by_kind.get("path", 0),
            "params": by_kind.get("param", 0),
            "services": by_kind.get("service", 0),
            "findings": by_kind.get("finding", 0),
        }

    # ======================================================================
    # knowledge graphs: per-assessment exploration + persistent assets
    # ======================================================================
    def ensure_node(self, aid: str, kind: str, key: str, *, target: str = "",
                    data: dict | None = None) -> str:
        nid = "N-" + _sha(f"{aid}|{kind}|{key}")[:12]
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO graph_nodes(id, assessment_id, kind, target, node_key, data_json, created) "
                "VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json, target=excluded.target",
                (nid, aid, kind, target, key, json.dumps(data or {}, default=str), now))
            self.conn.commit()
        return nid

    def add_graph_edge(self, aid: str, src: str, dst: str, relation: str,
                       evidence_id: str = "") -> bool:
        with self._lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO graph_edges(assessment_id, src, dst, relation, evidence_id, created) "
                "VALUES (?,?,?,?,?,?)", (aid, src, dst, relation, evidence_id or "", _now()))
            self.conn.commit()
            return cur.rowcount > 0

    def graph(self, aid: str) -> dict:
        nodes = [dict(r) for r in self.conn.execute(
            "SELECT * FROM graph_nodes WHERE assessment_id=? ORDER BY created", (aid,)).fetchall()]
        edges = [dict(r) for r in self.conn.execute(
            "SELECT * FROM graph_edges WHERE assessment_id=? ORDER BY id", (aid,)).fetchall()]
        for n in nodes:
            n["data"] = _jloads(n.pop("data_json", "{}"), {})
        return {"nodes": nodes, "edges": edges}

    def graph_stats(self, aid: str) -> dict:
        n = self.conn.execute("SELECT COUNT(*) FROM graph_nodes WHERE assessment_id=?", (aid,)).fetchone()[0]
        e = self.conn.execute("SELECT COUNT(*) FROM graph_edges WHERE assessment_id=?", (aid,)).fetchone()[0]
        return {"nodes": n, "edges": e}

    def upsert_asset(self, target: str, kind: str, key: str, data: dict | None = None) -> str:
        aid = "AS-" + _sha(f"{target}|{kind}|{key}")[:12]
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO assets(id, target, kind, key, data_json, first_seen, last_seen) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                "data_json=excluded.data_json, last_seen=excluded.last_seen",
                (aid, target, kind, key, json.dumps(data or {}, default=str), now, now))
            self.conn.commit()
        return aid

    def add_asset_edge(self, target: str, src: str, dst: str, relation: str,
                       evidence_id: str = "") -> bool:
        with self._lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO asset_edges(target, src, dst, relation, evidence_id, created) "
                "VALUES (?,?,?,?,?,?)", (target, src, dst, relation, evidence_id or "", _now()))
            self.conn.commit()
            return cur.rowcount > 0

    def list_assets(self, target: str | None = None, limit: int = 500) -> list[dict]:
        if target:
            rows = self.conn.execute(
                "SELECT * FROM assets WHERE target=? ORDER BY last_seen DESC LIMIT ?", (target, limit)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM assets ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = _jloads(d.pop("data_json", "{}"), {})
            out.append(d)
        return out

    def asset_edges(self, target: str) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM asset_edges WHERE target=? ORDER BY id", (target,)).fetchall()
        return [dict(r) for r in rows]

    def add_anchor(self, aid: str, node_id: str, asset_id: str, target: str = "",
                   relation: str = "anchored_to") -> bool:
        """Link an exploration-graph node to a persistent asset-graph node."""
        if not aid or not node_id or not asset_id:
            return False
        with self._lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO graph_anchors(assessment_id, node_id, asset_id, target, "
                "relation, created) VALUES (?,?,?,?,?,?)",
                (aid, node_id, asset_id, target or "", relation, _now()))
            self.conn.commit()
            return cur.rowcount > 0

    def list_anchors(self, aid: str | None = None, asset_id: str | None = None,
                     target: str | None = None, limit: int = 1000) -> list[dict]:
        sql = "SELECT * FROM graph_anchors WHERE 1=1"
        args: list = []
        if aid:
            sql += " AND assessment_id=?"
            args.append(aid)
        if asset_id:
            sql += " AND asset_id=?"
            args.append(asset_id)
        if target:
            sql += " AND target=?"
            args.append(target)
        sql += " ORDER BY id LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def asset_context(self, target: str, limit: int = 500) -> dict:
        """Persistent asset graph for a target joined to prior exploration nodes.

        Anchor-linked evidence answers *"what has been tried on this asset and
        what did it prove?"* across assessments: proved findings (anchored
        ``finding`` nodes joined to the findings table with their evidence),
        tested parameters, and prior typed intent attempts whose traces
        targeted this asset or one of its persistent nodes.
        """
        assets = self.list_assets(target, limit=limit)
        edges = self.asset_edges(target)
        anchors = self.list_anchors(target=target, limit=limit)
        node_ids = {a["node_id"] for a in anchors}
        nodes: list[dict] = []
        if node_ids:
            marks = ",".join("?" for _ in node_ids)
            rows = self.conn.execute(
                f"SELECT * FROM graph_nodes WHERE id IN ({marks}) ORDER BY created LIMIT ?",
                (*node_ids, limit)).fetchall()
            for r in rows:
                d = dict(r)
                d["data"] = _jloads(d.pop("data_json", "{}"), {})
                nodes.append(d)
        # --- proved findings: anchor -> finding node -> finding row + evidence ---
        proved_findings: list[dict] = []
        finding_ids = [str(n.get("node_key") or "") for n in nodes
                       if n.get("kind") == "finding" and n.get("node_key")]
        if finding_ids:
            marks = ",".join("?" for _ in finding_ids[:limit])
            try:
                rows = self.conn.execute(
                    f"SELECT id, assessment_id, asset, title, severity, status, created, updated "
                    f"FROM findings WHERE id IN ({marks}) ORDER BY created DESC LIMIT ?",
                    (*finding_ids[:limit], limit)).fetchall()
            except Exception:
                rows = []
            for r in rows:
                d = dict(r)
                try:
                    d["evidence_ids"] = [e["id"] for e in self.finding_evidence(d["id"])[-5:]]
                except Exception:
                    d["evidence_ids"] = []
                proved_findings.append(d)
        # --- tested parameters from the persistent asset graph ---
        tested_params: list[dict] = []
        seen_params: set[str] = set()
        for a in assets:
            if a.get("kind") != "param":
                continue
            key = str(a.get("key") or "")
            if not key or key in seen_params:
                continue
            seen_params.add(key)
            data = a.get("data") if isinstance(a.get("data"), dict) else {}
            url, _sep, param = key.rpartition("#")
            tested_params.append({"key": key, "url": url or key,
                                  "param": param or str(data.get("param") or ""),
                                  "method": str(data.get("method") or "GET")})
        # --- prior typed-intent attempts across assessments ---
        prior_attempts: list[dict] = []
        try:
            keys = {str(target or "")} | {str(a.get("key") or "") for a in assets if a.get("key")}
            keys.discard("")
            key_list = sorted(keys)[:200]
            if key_list:
                marks = ",".join("?" for _ in key_list)
                rows = self.conn.execute(
                    f"SELECT assessment_id, target, meta_json, start_ts FROM traces "
                    f"WHERE kind='intent' AND target IN ({marks}) ORDER BY start_ts DESC LIMIT ?",
                    (*key_list, min(int(limit), 300))).fetchall()
                for r in rows:
                    meta = _jloads(r["meta_json"] or "{}", {})
                    if not isinstance(meta, dict):
                        continue
                    prior_attempts.append({
                        "assessment_id": r["assessment_id"] or "",
                        "target": r["target"] or "",
                        "kind": str(meta.get("intent_kind") or ""),
                        "technique": str(meta.get("technique") or ""),
                        "param": str(meta.get("param") or ""),
                        "finding_id": str(meta.get("finding_id") or ""),
                        "ok": bool(meta.get("ok")),
                        "ts": r["start_ts"] or 0.0,
                    })
        except Exception:
            prior_attempts = []
        return {"target": target, "assets": assets, "asset_edges": edges,
                "anchors": anchors, "exploration_nodes": nodes,
                "proved_findings": proved_findings, "tested_params": tested_params,
                "prior_attempts": prior_attempts[:limit]}

    # ======================================================================
    # durable todolist + typed intent queue
    # ======================================================================
    def set_todo_item(self, task_id: str, step_id: str, title: str, status: str = "pending",
                      owner: str = "", intent_id: str = "", evidence_id: str = "",
                      order: int = 0) -> None:
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO todolist(task_id, step_id, title, status, owner, intent_id, evidence_id, ord, created, updated) "
                "VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(task_id, step_id) DO UPDATE SET title=excluded.title, status=excluded.status, "
                "owner=excluded.owner, intent_id=excluded.intent_id, evidence_id=excluded.evidence_id, "
                "ord=excluded.ord, updated=excluded.updated",
                (task_id, step_id, title[:300], status, owner, intent_id, evidence_id, int(order), now, now))
            self.conn.commit()

    def update_todo_status(self, task_id: str, step_id: str, status: str,
                           evidence_id: str = "") -> bool:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE todolist SET status=?, evidence_id=CASE WHEN ? != '' THEN ? ELSE evidence_id END, "
                "updated=? WHERE task_id=? AND step_id=?",
                (status, evidence_id, evidence_id, _now(), task_id, step_id))
            self.conn.commit()
            return cur.rowcount > 0

    def list_todo(self, task_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM todolist WHERE task_id=? ORDER BY ord, created", (task_id,)).fetchall()
        return [dict(r) for r in rows]

    def todo_counts(self, task_id: str) -> dict:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) FROM todolist WHERE task_id=? GROUP BY status", (task_id,)).fetchall()
        return {r[0]: r[1] for r in rows}

    def add_intent(self, task_id: str, aid: str, kind: str, target: str, objective: str, *,
                   payload: dict | None = None, priority: int = 5, parent_id: str = "",
                   status: str = "queued", dedupe_key: str | None = None) -> str | None:
        """Enqueue a typed intent. Returns None when an identical active intent exists."""
        if dedupe_key is None:
            dedupe_key = _sha(json.dumps([kind, target, objective, payload or {}], sort_keys=True,
                                         default=str))[:20]
        iid = "I-" + uuid.uuid4().hex[:12]
        now = _now()
        with self._lock:
            try:
                self.conn.execute(
                    "INSERT INTO intents(id, task_id, assessment_id, kind, target, objective, payload_json, "
                    "status, priority, parent_id, dedupe_key, attempts, worker, result_json, error, created, updated) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (iid, task_id, aid, kind, target, objective[:500], json.dumps(payload or {}, default=str),
                     status, int(priority), parent_id or "", dedupe_key, 0, "", None, "", now, now))
                self.conn.commit()
                return iid
            except sqlite3.IntegrityError:
                return None

    def claim_next_intent(self, task_id: str, worker: str = "") -> dict | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM intents WHERE task_id=? AND status='queued' "
                "ORDER BY priority, created LIMIT 1", (task_id,)).fetchone()
            if not row:
                return None
            iid = row["id"]
            self.conn.execute(
                "UPDATE intents SET status='running', worker=?, attempts=attempts+1, updated=? WHERE id=?",
                (worker, _now(), iid))
            self.conn.commit()
            return self.get_intent(iid)

    def finish_intent(self, intent_id: str, status: str, *, result: dict | None = None,
                      error: str = "", worker: str = "") -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE intents SET status=?, result_json=?, error=?, "
                "worker=CASE WHEN ? != '' THEN ? ELSE worker END, updated=? WHERE id=?",
                (status, json.dumps(result, default=str) if result is not None else None,
                 (error or "")[:1000], worker, worker, _now(), intent_id))
            self.conn.commit()

    def set_intent_status(self, intent_id: str, status: str, *, result: dict | None = None,
                          error: str = "", worker: str = "") -> None:
        """Low-level status update used by the planner for approval requeues."""
        with self._lock:
            self.conn.execute(
                "UPDATE intents SET status=?, "
                "result_json=COALESCE(?, result_json), error=?, "
                "worker=CASE WHEN ? != '' THEN ? ELSE worker END, updated=? WHERE id=?",
                (status, json.dumps(result, default=str) if result is not None else None,
                 (error or "")[:1000], worker, worker, _now(), intent_id))
            self.conn.commit()

    def get_intent(self, intent_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM intents WHERE id=?", (intent_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["payload"] = _jloads(d.pop("payload_json", "{}"), {})
        d["result"] = _jloads(d.pop("result_json", "null"), None)
        return d

    def list_intents(self, task_id: str | None = None, status: str | None = None,
                     limit: int = 500) -> list[dict]:
        sql = "SELECT * FROM intents WHERE 1=1"
        args: list = []
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY created DESC LIMIT ?"
        args.append(limit)
        out = []
        for r in self.conn.execute(sql, args).fetchall():
            d = dict(r)
            d["payload"] = _jloads(d.pop("payload_json", "{}"), {})
            d["result"] = _jloads(d.pop("result_json", "null"), None)
            out.append(d)
        return out

    def intent_counts(self, task_id: str) -> dict:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) FROM intents WHERE task_id=? GROUP BY status", (task_id,)).fetchall()
        return {r[0]: r[1] for r in rows}

    # ======================================================================
    # execution traces + full-text search
    # ======================================================================
    def add_trace(self, aid: str, *, task_id: str = "", worker: str = "", kind: str = "tool",
                  tool: str = "", argv: list | None = None, target: str = "", status: str = "ok",
                  exit_code: int = 0, start_ts: float = 0.0, end_ts: float = 0.0,
                  stdout_ref: str = "", stderr_ref: str = "", stdout_sha: str = "",
                  stderr_sha: str = "", preview: str = "", parent_trace_id: str = "",
                  meta: dict | None = None, trace_id: str | None = None) -> str:
        tid = trace_id or ("T-" + uuid.uuid4().hex[:16])
        st = float(start_ts or _now())
        en = float(end_ts or st)
        dur = round(max(0.0, (en - st) * 1000.0), 2)
        argv_list = [str(a) for a in (argv or [])]
        prev = (preview or "")[:4000]
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO traces(id, assessment_id, task_id, worker, kind, tool, argv_json, "
                "target, status, exit_code, start_ts, end_ts, duration_ms, stdout_ref, stderr_ref, stdout_sha, "
                "stderr_sha, preview, parent_trace_id, meta_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (tid, aid, task_id, worker, kind, tool, json.dumps(argv_list), target, status,
                 int(exit_code or 0), st, en, dur, stdout_ref, stderr_ref, stdout_sha, stderr_sha,
                 prev, parent_trace_id, json.dumps(meta or {}, default=str)))
            if self.fts:
                fts_text = " ".join([tool, target, worker, kind, " ".join(argv_list), prev])[:20000]
                self.conn.execute("DELETE FROM traces_fts WHERE trace_id=?", (tid,))
                self.conn.execute("INSERT INTO traces_fts(trace_id, text) VALUES (?,?)", (tid, fts_text))
            self.conn.commit()
        return tid

    def get_trace(self, trace_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM traces WHERE id=?", (trace_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["argv"] = _jloads(d.pop("argv_json", "[]"), [])
        d["meta"] = _jloads(d.pop("meta_json", "{}"), {})
        return d

    def list_traces(self, aid: str | None = None, limit: int = 100,
                    task_id: str | None = None) -> list[dict]:
        sql = "SELECT * FROM traces WHERE 1=1"
        args: list = []
        if aid:
            sql += " AND assessment_id=?"
            args.append(aid)
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        sql += " ORDER BY start_ts DESC LIMIT ?"
        args.append(limit)
        out = []
        for r in self.conn.execute(sql, args).fetchall():
            d = dict(r)
            d["argv"] = _jloads(d.pop("argv_json", "[]"), [])
            d["meta"] = _jloads(d.pop("meta_json", "{}"), {})
            out.append(d)
        return out

    def search_traces(self, query: str, aid: str | None = None, limit: int = 20) -> list[dict]:
        """Search traces across workers. FTS5 (O(log n) index) with LIKE fallback."""
        import re
        tokens = re.findall(r"[A-Za-z0-9_.\-]{2,}", query or "")
        if not tokens:
            return []
        rows: list = []
        if self.fts:
            fts_q = " AND ".join(f'"{t}"*' for t in tokens[:8])
            try:
                if aid:
                    rows = self.conn.execute(
                        "SELECT t.* FROM traces_fts f JOIN traces t ON t.id=f.trace_id "
                        "WHERE traces_fts MATCH ? AND t.assessment_id=? ORDER BY rank LIMIT ?",
                        (fts_q, aid, limit)).fetchall()
                else:
                    rows = self.conn.execute(
                        "SELECT t.* FROM traces_fts f JOIN traces t ON t.id=f.trace_id "
                        "WHERE traces_fts MATCH ? ORDER BY rank LIMIT ?", (fts_q, limit)).fetchall()
            except sqlite3.OperationalError:
                rows = []
        if not rows:
            like = "%" + tokens[0] + "%"
            sql = ("SELECT * FROM traces WHERE (tool LIKE ? OR target LIKE ? OR preview LIKE ? OR argv_json LIKE ?)")
            args: list = [like, like, like, like]
            if aid:
                sql += " AND assessment_id=?"
                args.append(aid)
            sql += " ORDER BY start_ts DESC LIMIT ?"
            args.append(limit)
            rows = self.conn.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["argv"] = _jloads(d.pop("argv_json", "[]"), [])
            d["meta"] = _jloads(d.pop("meta_json", "{}"), {})
            out.append(d)
        return out

    # ======================================================================
    # blobs / traffic exchanges
    # ======================================================================
    def register_blob(self, sha256: str, path: str, size: int, content_type: str = "") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO blobs(sha256, path, size, content_type, created) VALUES (?,?,?,?,?)",
                (sha256, path, int(size), content_type or "", _now()))
            self.conn.commit()

    def get_blob(self, sha256: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM blobs WHERE sha256=?", (sha256,)).fetchone()
        return dict(r) if r else None

    def add_exchange(self, exchange: dict) -> str:
        eid = exchange.get("id") or ("X-" + uuid.uuid4().hex[:12])
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO exchanges(id, assessment_id, task_id, trace_id, kind, method, url, host, "
                "status, req_headers_json, req_body_ref, req_sha, resp_headers_json, resp_body_ref, resp_sha, "
                "duration_ms, error, source, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (eid, exchange.get("assessment_id", ""), exchange.get("task_id", ""),
                 exchange.get("trace_id", ""), exchange.get("kind", "http"),
                 exchange.get("method", "GET"), exchange.get("url", ""), exchange.get("host", ""),
                 int(exchange.get("status", 0) or 0),
                 json.dumps(exchange.get("req_headers") or {}, default=str),
                 exchange.get("req_body_ref", ""), exchange.get("req_sha", ""),
                 json.dumps(exchange.get("resp_headers") or {}, default=str),
                 exchange.get("resp_body_ref", ""), exchange.get("resp_sha", ""),
                 float(exchange.get("duration_ms", 0) or 0), exchange.get("error", ""),
                 exchange.get("source", ""), _now()))
            self.conn.commit()
        return eid

    def _exchange_row(self, row) -> dict:
        d = dict(row)
        d["req_headers"] = _jloads(d.pop("req_headers_json", "{}"), {})
        d["resp_headers"] = _jloads(d.pop("resp_headers_json", "{}"), {})
        return d

    def get_exchange(self, exchange_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM exchanges WHERE id=?", (exchange_id,)).fetchone()
        return self._exchange_row(r) if r else None

    def list_exchanges(self, aid: str | None = None, limit: int = 100,
                       task_id: str | None = None) -> list[dict]:
        sql = "SELECT * FROM exchanges WHERE 1=1"
        args: list = []
        if aid:
            sql += " AND assessment_id=?"
            args.append(aid)
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        sql += " ORDER BY created DESC LIMIT ?"
        args.append(limit)
        return [self._exchange_row(r) for r in self.conn.execute(sql, args).fetchall()]

    def exchanges_for_trace(self, trace_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM exchanges WHERE trace_id=? ORDER BY created", (trace_id,)).fetchall()
        return [self._exchange_row(r) for r in rows]

    def update_exchange_response(self, exchange_id: str, *, status: int, resp_headers: dict,
                                 resp_body_ref: str, resp_sha: str, duration_ms: float = 0.0,
                                 error: str = "") -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE exchanges SET status=?, resp_headers_json=?, resp_body_ref=?, resp_sha=?, "
                "duration_ms=?, error=? WHERE id=?",
                (int(status or 0), json.dumps(resp_headers or {}, default=str), resp_body_ref,
                 resp_sha, float(duration_ms or 0), error or "", exchange_id))
            self.conn.commit()

    # ======================================================================
    # approvals queue
    # ======================================================================
    @staticmethod
    def argv_prefix(argv: list[str], n: int = 2) -> str:
        return " ".join(str(a) for a in (argv or [])[:n])

    def create_approval(self, task_id: str, aid: str, argv: list[str], reason: str = "",
                        tool: str = "") -> str:
        argv = [str(a) for a in (argv or [])]
        prefix = self.argv_prefix(argv)
        tool = tool or (argv[0] if argv else "")
        with self._lock:
            existing = self.conn.execute(
                "SELECT id FROM approvals WHERE task_id=? AND argv_json=? AND status='pending'",
                (task_id, json.dumps(argv))).fetchone()
            if existing:
                return existing["id"]
            aid_row = "AP-" + uuid.uuid4().hex[:12]
            self.conn.execute(
                "INSERT INTO approvals(id, task_id, assessment_id, argv_prefix, argv_json, reason, tool, "
                "status, decided_by, decided_at, created, used_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (aid_row, task_id, aid, prefix, json.dumps(argv), reason[:500], tool,
                 "pending", "", 0, _now(), 0))
            self.conn.commit()
            return aid_row

    def _approval_row(self, row) -> dict:
        d = dict(row)
        d["argv"] = _jloads(d.pop("argv_json", "[]"), [])
        return d

    def get_approval(self, approval_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return self._approval_row(r) if r else None

    def list_approvals(self, status: str | None = None, task_id: str | None = None,
                       limit: int = 200) -> list[dict]:
        sql = "SELECT * FROM approvals WHERE 1=1"
        args: list = []
        if status:
            sql += " AND status=?"
            args.append(status)
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        sql += " ORDER BY created DESC LIMIT ?"
        args.append(limit)
        return [self._approval_row(r) for r in self.conn.execute(sql, args).fetchall()]

    def decide_approval(self, approval_id: str, decision: str, actor: str = "user") -> dict:
        if decision not in ("approved", "denied"):
            raise ValueError("decision must be 'approved' or 'denied'")
        with self._lock:
            row = self.conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not row:
                raise KeyError(f"approval not found: {approval_id}")
            if row["status"] != "pending":
                raise ValueError(f"approval already decided: {row['status']}")
            self.conn.execute(
                "UPDATE approvals SET status=?, decided_by=?, decided_at=? WHERE id=?",
                (decision, actor[:80], _now(), approval_id))
            self.conn.commit()
        return self.get_approval(approval_id) or {}

    def match_approval(self, task_id: str, argv: list[str], *, prefix_tokens: int = 2) -> str | None:
        """Return 'approved' / 'denied' / None for argv using exact or prefix rules."""
        argv = [str(a) for a in (argv or [])]
        prefix = self.argv_prefix(argv, prefix_tokens)
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM approvals WHERE task_id=? AND status IN ('approved','denied') "
                "ORDER BY decided_at DESC", (task_id,)).fetchall()
            for r in rows:
                r_argv = _jloads(r["argv_json"], []) or []
                if r_argv == argv or (r["argv_prefix"] and r["argv_prefix"] == prefix):
                    if r["status"] == "approved":
                        self.conn.execute("UPDATE approvals SET used_count=used_count+1 WHERE id=?",
                                          (r["id"],))
                        self.conn.commit()
                    return r["status"]
        return None

    # ======================================================================
    # budgets
    # ======================================================================
    def create_budget(self, task_id: str, aid: str, *, max_tokens: int = 0, max_turns: int = 0,
                      max_tool_calls: int = 0, max_requests: int = 0, max_wall_s: float = 0.0,
                      rate_per_sec: float = 0.0, host_concurrency: int = 0) -> dict:
        now = _now()
        deadline = (now + float(max_wall_s)) if max_wall_s else 0.0
        with self._lock:
            self.conn.execute(
                "INSERT INTO budgets(task_id, assessment_id, max_tokens, tokens_used, max_turns, turns_used, "
                "max_tool_calls, tool_calls_used, max_requests, requests_used, max_wall_s, deadline, "
                "rate_per_sec, host_concurrency, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(task_id) DO UPDATE SET max_tokens=excluded.max_tokens, max_turns=excluded.max_turns, "
                "max_tool_calls=excluded.max_tool_calls, max_requests=excluded.max_requests, "
                "max_wall_s=excluded.max_wall_s, deadline=excluded.deadline, rate_per_sec=excluded.rate_per_sec, "
                "host_concurrency=excluded.host_concurrency, updated=excluded.updated",
                (task_id, aid, int(max_tokens), 0, int(max_turns), 0, int(max_tool_calls), 0,
                 int(max_requests), 0, float(max_wall_s), deadline, float(rate_per_sec),
                 int(host_concurrency), now))
            self.conn.commit()
        return self.get_budget(task_id) or {}

    def get_budget(self, task_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM budgets WHERE task_id=?", (task_id,)).fetchone()
        return dict(r) if r else None

    def increment_budget(self, task_id: str, *, tokens: int = 0, turns: int = 0,
                         tool_calls: int = 0, requests: int = 0) -> dict | None:
        with self._lock:
            self.conn.execute(
                "UPDATE budgets SET tokens_used=tokens_used+?, turns_used=turns_used+?, "
                "tool_calls_used=tool_calls_used+?, requests_used=requests_used+?, updated=? WHERE task_id=?",
                (int(tokens or 0), int(turns or 0), int(tool_calls or 0), int(requests or 0),
                 _now(), task_id))
            self.conn.commit()
        return self.get_budget(task_id)

    def try_reserve_budget(self, task_id: str, *, tool_calls: int = 0,
                           requests: int = 0) -> tuple[bool, str]:
        """Atomically reserve budget units before dispatching a parallel worker.

        This is the ceiling across ALL concurrent workers: if reserving would
        exceed a cap the worker must not start.  Returns (ok, reason).
        """
        tc, rq = int(tool_calls or 0), int(requests or 0)
        if tc <= 0 and rq <= 0:
            return True, ""
        with self._lock:
            row = self.conn.execute("SELECT * FROM budgets WHERE task_id=?", (task_id,)).fetchone()
            if not row:
                return True, ""
            b = dict(row)
            for cap_k, used_k, add, msg in (
                    ("max_tool_calls", "tool_calls_used", tc, "tool-call budget exhausted"),
                    ("max_requests", "requests_used", rq, "request budget exhausted")):
                cap = int(b.get(cap_k) or 0)
                used = int(b.get(used_k) or 0)
                if cap and used + add > cap:
                    return False, msg
            self.conn.execute(
                "UPDATE budgets SET tool_calls_used=tool_calls_used+?, requests_used=requests_used+?, "
                "updated=? WHERE task_id=?", (tc, rq, _now(), task_id))
            self.conn.commit()
        return True, ""

    def budget_exhausted(self, task_id: str) -> tuple[bool, str]:
        b = self.get_budget(task_id)
        if not b:
            return False, ""
        checks = [
            ("max_tokens", "tokens_used", "token budget exhausted"),
            ("max_turns", "turns_used", "planner turn budget exhausted"),
            ("max_tool_calls", "tool_calls_used", "tool-call budget exhausted"),
            ("max_requests", "requests_used", "request budget exhausted"),
        ]
        for cap_k, used_k, msg in checks:
            cap = b.get(cap_k) or 0
            if cap and (b.get(used_k) or 0) >= cap:
                return True, msg
        deadline = b.get("deadline") or 0
        if deadline and _now() >= deadline:
            return True, "wall-clock deadline exceeded"
        return False, ""

    def list_budgets(self, aid: str | None = None) -> list[dict]:
        if aid:
            rows = self.conn.execute("SELECT * FROM budgets WHERE assessment_id=?", (aid,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM budgets ORDER BY updated DESC LIMIT 200").fetchall()
        return [dict(r) for r in rows]

    # ======================================================================
    # authenticated sessions + memory + egress denials
    # ======================================================================
    def put_auth_session(self, target: str, label: str, *, cookie_path: str = "",
                         headers: dict | None = None) -> str:
        sid = "ASESS-" + uuid.uuid4().hex[:10]
        now = _now()
        with self._lock:
            self.conn.execute(
                "INSERT INTO auth_sessions(id, target, label, cookie_path, headers_json, created, updated) "
                "VALUES (?,?,?,?,?,?,?)",
                (sid, target, label[:120], cookie_path, json.dumps(headers or {}, default=str), now, now))
            self.conn.commit()
        return sid

    def list_auth_sessions(self, target: str | None = None) -> list[dict]:
        if target:
            rows = self.conn.execute(
                "SELECT * FROM auth_sessions WHERE target=? ORDER BY updated DESC", (target,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM auth_sessions ORDER BY updated DESC LIMIT 200").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["headers"] = _jloads(d.pop("headers_json", "{}"), {})
            out.append(d)
        return out

    def delete_auth_session(self, sid: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM auth_sessions WHERE id=?", (sid,))
            self.conn.commit()
            return cur.rowcount > 0

    def put_memory(self, scope: str, mem_key: str, content: str, tags: str = "", *,
                   source: str = "", confidence: float = 0.5, ttl_s: float = 0,
                   target: str = "", client: str = "", now: float | None = None) -> str:
        """Upsert a memory note with provenance, confidence, expiry and dedupe.

        Duplicate knowledge (same scope + normalized content hash) updates the
        existing row instead of creating a second copy.  ``scope`` remains the
        strict isolation boundary between targets/assessments/clients.
        """
        now = _now() if now is None else float(now)
        content = (content or "")[:20000]
        norm = " ".join(content.lower().split())
        chash = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()
        mid = "M-" + _sha(f"{scope}|{mem_key}")[:12]
        try:
            conf = max(0.0, min(1.0, float(confidence)))
        except (TypeError, ValueError):
            conf = 0.5
        exp = float(now + ttl_s) if float(ttl_s or 0) > 0 else 0.0
        tgt = target or (scope if str(scope).startswith(("http://", "https://")) else "")
        with self._lock:
            dup = self.conn.execute(
                "SELECT id, use_count FROM memory WHERE scope=? AND content_hash=? AND id != ? "
                "ORDER BY updated DESC LIMIT 1", (scope, chash, mid)).fetchone()
            if dup:
                # Duplicate observation: refresh provenance/timestamps, bump use.
                self.conn.execute(
                    "UPDATE memory SET tags=?, source=?, confidence=MAX(confidence, ?), "
                    "expires_at=CASE WHEN ?>0 THEN ? ELSE expires_at END, target=?, client=?, "
                    "use_count=use_count+1, updated=? WHERE id=?",
                    (tags[:500], source[:200], conf, exp, exp, tgt[:300], client[:120], now,
                     dup["id"]))
                self.conn.commit()
                return dup["id"]
            self.conn.execute(
                "INSERT INTO memory(id, scope, mem_key, content, tags, created, updated, source, "
                "confidence, expires_at, target, use_count, last_used, content_hash, client) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(scope, mem_key) DO UPDATE SET content=excluded.content, tags=excluded.tags, "
                "source=excluded.source, confidence=excluded.confidence, expires_at=excluded.expires_at, "
                "target=excluded.target, client=excluded.client, content_hash=excluded.content_hash, "
                "updated=excluded.updated",
                (mid, scope, mem_key, content, tags[:500], now, now, source[:200], conf,
                 exp, tgt[:300], 0, 0.0, chash, client[:120]))
            self.conn.commit()
        return mid

    def _memory_where(self, *, scope: str | None = None, target: str | None = None,
                      include_expired: bool = False, now: float | None = None) -> tuple[str, list]:
        now = _now() if now is None else float(now)
        clauses: list[str] = []
        args: list = []
        if not include_expired:
            clauses.append("(expires_at IS NULL OR expires_at = 0 OR expires_at > ?)")
            args.append(now)
        if scope:
            clauses.append("scope=?")
            args.append(scope)
        if target:
            clauses.append("target=?")
            args.append(target)
        return (" AND ".join(clauses) if clauses else "1=1"), args

    def search_memory(self, query: str, scope: str | None = None, limit: int = 10, *,
                      include_expired: bool = False, target: str | None = None,
                      touch: bool = False) -> list[dict]:
        import re
        tokens = re.findall(r"[A-Za-z0-9_.\-]{2,}", query or "")[:6]
        if not tokens:
            return []
        where = " AND ".join("(content LIKE ? OR mem_key LIKE ? OR tags LIKE ?)" for _ in tokens)
        args: list = []
        for t in tokens:
            like = f"%{t}%"
            args += [like, like, like]
        base, bargs = self._memory_where(scope=scope, target=target,
                                         include_expired=include_expired)
        sql = f"SELECT * FROM memory WHERE {where} AND {base} ORDER BY updated DESC LIMIT ?"
        args.extend(bargs)
        args.append(int(limit))
        rows = [dict(r) for r in self.conn.execute(sql, args).fetchall()]
        if touch and rows:
            now = _now()
            with self._lock:
                for r in rows:
                    self.conn.execute(
                        "UPDATE memory SET use_count=use_count+1, last_used=? WHERE id=?",
                        (now, r["id"]))
                self.conn.commit()
        return rows

    def list_memory(self, scope: str | None = None, limit: int = 200, *,
                    include_expired: bool = False, target: str | None = None) -> list[dict]:
        base, bargs = self._memory_where(scope=scope, target=target,
                                         include_expired=include_expired)
        sql = f"SELECT * FROM memory WHERE {base} ORDER BY updated DESC LIMIT ?"
        rows = self.conn.execute(sql, (*bargs, int(limit))).fetchall()
        return [dict(r) for r in rows]

    def purge_expired_memory(self, now: float | None = None) -> int:
        now = _now() if now is None else float(now)
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM memory WHERE expires_at IS NOT NULL AND expires_at > 0 AND expires_at <= ?",
                (now,))
            self.conn.commit()
            return cur.rowcount

    def record_egress_denial(self, aid: str, host: str, port: int, reason: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO egress_denials(ts, assessment_id, host, port, reason) VALUES (?,?,?,?,?)",
                (_now(), aid or "", host[:300], int(port or 0), reason[:400]))
            self.conn.commit()

    def list_egress_denials(self, aid: str | None = None, limit: int = 200) -> list[dict]:
        if aid:
            rows = self.conn.execute(
                "SELECT * FROM egress_denials WHERE assessment_id=? ORDER BY id DESC LIMIT ?",
                (aid, limit)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM egress_denials ORDER BY id DESC LIMIT ?",
                                     (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ======================================================================
    # tools / research / audit
    # ======================================================================
    def put_tool(self, manifest: dict) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO tools VALUES (?,?,?,?)",
                              (manifest["name"], manifest["name"], json.dumps(manifest), _now()))
            self.conn.commit()

    def list_tools(self) -> list[dict]:
        rows = self.conn.execute("SELECT manifest_json FROM tools ORDER BY name").fetchall()
        return [json.loads(r[0]) for r in rows]

    def add_research(self, note: dict) -> str:
        rid = "R-" + uuid.uuid4().hex[:12]
        with self._lock:
            self.conn.execute("INSERT INTO research VALUES (?,?,?,?,?,?,?,?)",
                              (rid, note.get("query", ""), note.get("url", ""), note.get("title", ""),
                               note.get("summary", "")[:4000], note.get("source", ""),
                               float(note.get("confidence", 0.5)), _now()))
            self.conn.commit()
        return rid

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        with self._lock:
            self.conn.execute("INSERT INTO audit(ts,actor,action,detail) VALUES (?,?,?,?)",
                              (_now(), actor, action, detail[:1000]))
            self.conn.commit()

    def recent_audit(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ======================================================================
    # sessions (Crush-style persistent conversations)
    # ======================================================================
    def create_session(self, title: str = "New session") -> str:
        sid = "ses_" + uuid.uuid4().hex[:12]
        now = _now()
        with self._lock:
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
        with self._lock:
            exists = self.conn.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone()
            if not exists:
                self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                                  (sid, (content or "New session")[:60], now, now))
            self.conn.execute("INSERT INTO messages(session_id, role, content, created) VALUES (?,?,?,?)",
                              (sid, role, content, now))
            self.conn.execute("UPDATE sessions SET updated=? WHERE id=?", (now, sid))
            self.conn.commit()

    def replace_messages(self, sid: str, messages: list[dict]) -> None:
        """Replace a session transcript with compacted messages (atomic, preserves order)."""
        now = _now()
        with self._lock:
            exists = self.conn.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone()
            if not exists:
                first = next((str(m.get("content") or "") for m in (messages or [])
                              if str(m.get("role") or "") == "user"), "New session")
                self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                                  (sid, first[:60] or "New session", now, now))
            self.conn.execute("DELETE FROM messages WHERE session_id=?", (sid,))
            for m in messages or []:
                if not isinstance(m, dict):
                    continue
                role = str(m.get("role") or "assistant")
                if role not in ("user", "assistant"):
                    role = "assistant"
                self.conn.execute(
                    "INSERT INTO messages(session_id, role, content, created) VALUES (?,?,?,?)",
                    (sid, role, str(m.get("content") or ""), now))
            self.conn.execute("UPDATE sessions SET updated=? WHERE id=?", (now, sid))
            self.conn.commit()

    def rename_session(self, sid: str, title: str) -> bool:
        with self._lock:
            cur = self.conn.execute("UPDATE sessions SET title=? WHERE id=?", (title[:160], sid))
            self.conn.commit()
            return cur.rowcount > 0

    def delete_assessment(self, aid: str) -> None:
        with self._lock:
            self.conn.execute(
                "DELETE FROM evidence_links WHERE finding_id IN (SELECT id FROM findings WHERE assessment_id=?) "
                "OR evidence_id IN (SELECT id FROM evidence WHERE assessment_id=?)", (aid, aid))
            for table in ("findings", "evidence", "tasks", "graph_nodes", "graph_edges",
                          "todolist", "intents", "traces", "exchanges", "approvals", "budgets",
                          "egress_denials"):
                col = "assessment_id"
                if table == "todolist":
                    col = "task_id"
                try:
                    if table == "todolist":
                        self.conn.execute(
                            "DELETE FROM todolist WHERE task_id IN (SELECT id FROM tasks WHERE assessment_id=?)",
                            (aid,))
                    else:
                        self.conn.execute(f"DELETE FROM {table} WHERE {col}=?", (aid,))
                except sqlite3.OperationalError:
                    pass
            self.conn.execute("DELETE FROM assessments WHERE id=?", (aid,))
            self.conn.commit()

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
        with self._lock:
            cur = self.conn.execute("DELETE FROM sessions WHERE id=?", (sid,))
            self.conn.execute("DELETE FROM messages WHERE session_id=?", (sid,))
            self.conn.execute("DELETE FROM session_meta WHERE session_id=?", (sid,))
            self.conn.commit()
        # Assessments referenced by other sessions must survive.
        referenced_elsewhere: set[str] = set()
        for (other_sid,) in self.conn.execute("SELECT id FROM sessions").fetchall():
            referenced_elsewhere |= self._assessment_ids_for_session(other_sid)
        for aid in aid_ids - referenced_elsewhere:
            self.delete_assessment(aid)
        return cur.rowcount > 0

    def clear_history(self) -> dict:
        """Delete all conversations, assessments, findings, evidence and tasks."""
        counts = {t: self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                  for t in ("sessions", "assessments", "findings", "evidence", "tasks", "messages")}
        with self._lock:
            for table in ("findings", "evidence", "tasks", "assessments", "messages",
                          "session_meta", "sessions", "evidence_links", "graph_nodes",
                          "graph_edges", "todolist", "intents", "traces", "exchanges",
                          "approvals", "budgets", "egress_denials", "assets", "asset_edges",
                          "blobs", "auth_sessions", "memory"):
                try:
                    self.conn.execute(f"DELETE FROM {table}")
                except sqlite3.OperationalError:
                    pass
            if self.fts:
                try:
                    self.conn.execute("DELETE FROM traces_fts")
                except sqlite3.OperationalError:
                    pass
            self.conn.commit()
        return counts

    def set_session_meta(self, sid: str, key: str, value) -> None:
        with self._lock:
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
        with self._lock:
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
        for t in ("assessments", "tasks", "tools", "findings", "evidence", "research",
                  "sessions", "traces", "intents", "exchanges", "approvals", "graph_nodes",
                  "events", "alerts", "detections", "incidents", "response_actions"):
            try:
                out[t] = self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.OperationalError:
                out[t] = 0
        return out
