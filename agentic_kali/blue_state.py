"""Blue-team / SIEM / incident-response persistence (SQLite schema v4 mixin).

One shared database and one shared asset graph serve both the red-team and the
blue-team sides:

    telemetry_sources -> events -> detections -> alerts -> incidents
    incidents -> incident_events / incident_timeline / response_actions
    audit_log is an append-only, hash-chained ledger (DB triggers block UPDATE).

Every detection/alert/response row is keyed by an asset that must resolve to
the confirmed scope/asset graph (enforced in ``detect``/``respond``; the store
records the ``in_scope`` flag so out-of-scope rows are auditable but inert).
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid

_INCIDENT_STATES = ("new", "triaging", "investigating", "contained",
                    "eradicated", "recovered", "closed", "false_positive")
_INCIDENT_TRANSITIONS = {
    "new": {"triaging", "false_positive"},
    "triaging": {"investigating", "contained", "false_positive"},
    "investigating": {"contained", "false_positive", "eradicated"},
    "contained": {"eradicated", "recovered", "investigating"},
    "eradicated": {"recovered"},
    "recovered": {"closed"},
    "closed": set(),
    "false_positive": set(),
}
_RESPONSE_OUTCOMES = ("proposed", "awaiting_approval", "approved", "denied", "executed",
                      "verified", "rolled_back", "failed", "refused", "shadow")


def _bnow() -> float:
    return time.time()


def _bjson(raw, default=None):
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


class BlueStoreMixin:
    """Defensive tables + methods mixed into ``store.Store``."""

    # ======================================================================
    # telemetry sources + events
    # ======================================================================
    def upsert_source(self, source_id: str, kind: str, name: str = "", config: dict | None = None,
                      status: str = "active", error: str = "") -> str:
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO telemetry_sources(id, kind, name, config_json, status, last_seen, created, "
                "events_count, error) VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, name=excluded.name, "
                "config_json=excluded.config_json, status=excluded.status, error=excluded.error",
                (source_id, kind or "", name or source_id, json.dumps(config or {}, default=str),
                 status or "active", now, now, 0, error or ""))
            self.conn.commit()
        return source_id

    def get_source(self, source_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM telemetry_sources WHERE id=?", (source_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["config"] = _bjson(d.pop("config_json", "{}"), {})
        return d

    def list_sources(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM telemetry_sources ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["config"] = _bjson(d.pop("config_json", "{}"), {})
            out.append(d)
        return out

    def touch_source(self, source_id: str, *, added: int = 0, error: str = "",
                     status: str | None = None) -> None:
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "UPDATE telemetry_sources SET last_seen=?, events_count=events_count+?, "
                "error=CASE WHEN ? != '' THEN ? ELSE error END, "
                "status=CASE WHEN ? IS NOT NULL THEN ? ELSE status END WHERE id=?",
                (now, int(added), error or "", (error or "")[:500], status, status, source_id))
            self.conn.commit()

    def add_event(self, event: dict) -> str:
        eid = str(event.get("id") or ("E-" + uuid.uuid4().hex[:14]))
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO events(id, source_id, ts, ingest_ts, severity, category, host, user_name, "
                "process, process_hash, src_ip, dst_ip, src_port, dst_port, protocol, technique, asset, "
                "raw_ref, normalized_json, confidence, tenant, provenance, in_scope, raw_preview) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO NOTHING",
                (eid, str(event.get("source_id") or ""), float(event.get("ts") or now), now,
                 str(event.get("severity") or "info"), str(event.get("category") or ""),
                 str(event.get("host") or ""), str(event.get("user") or event.get("user_name") or ""),
                 str(event.get("process") or ""), str(event.get("process_hash") or ""),
                 str(event.get("src_ip") or ""), str(event.get("dst_ip") or ""),
                 int(event.get("src_port") or 0), int(event.get("dst_port") or 0),
                 str(event.get("protocol") or ""), str(event.get("technique") or ""),
                 str(event.get("asset") or ""), str(event.get("raw_ref") or ""),
                 json.dumps(event, default=str), float(event.get("confidence", 0.5) or 0.0),
                 str(event.get("tenant") or ""), str(event.get("provenance") or ""),
                 int(bool(event.get("in_scope", True))), str(event.get("raw_preview") or "")[:2000]))
            self.conn.commit()
        return eid

    def add_events(self, events: list[dict]) -> list[str]:
        """Batch insert (one transaction) for high-throughput ingestion."""
        ids: list[str] = []
        now = _bnow()
        rows = []
        for event in events or []:
            eid = str(event.get("id") or ("E-" + uuid.uuid4().hex[:14]))
            ids.append(eid)
            rows.append((
                eid, str(event.get("source_id") or ""), float(event.get("ts") or now), now,
                str(event.get("severity") or "info"), str(event.get("category") or ""),
                str(event.get("host") or ""), str(event.get("user") or event.get("user_name") or ""),
                str(event.get("process") or ""), str(event.get("process_hash") or ""),
                str(event.get("src_ip") or ""), str(event.get("dst_ip") or ""),
                int(event.get("src_port") or 0), int(event.get("dst_port") or 0),
                str(event.get("protocol") or ""), str(event.get("technique") or ""),
                str(event.get("asset") or ""), str(event.get("raw_ref") or ""),
                json.dumps(event, default=str), float(event.get("confidence", 0.5) or 0.0),
                str(event.get("tenant") or ""), str(event.get("provenance") or ""),
                int(bool(event.get("in_scope", True))), str(event.get("raw_preview") or "")[:2000]))
        if not rows:
            return ids
        with self._lock:
            self.conn.executemany(
                "INSERT OR IGNORE INTO events(id, source_id, ts, ingest_ts, severity, category, host, "
                "user_name, process, process_hash, src_ip, dst_ip, src_port, dst_port, protocol, "
                "technique, asset, raw_ref, normalized_json, confidence, tenant, provenance, in_scope, "
                "raw_preview) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            self.conn.commit()
        return ids

    def _event_row(self, row) -> dict:
        d = dict(row)
        norm = _bjson(d.pop("normalized_json", "{}"), {}) or {}
        d["normalized"] = norm
        d["user"] = d.get("user_name") or norm.get("user") or ""
        return d

    def get_event(self, event_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return self._event_row(r) if r else None

    def list_events(self, *, asset: str = "", source: str = "", category: str = "",
                    severity: str = "", technique: str = "", host: str = "", user: str = "",
                    src_ip: str = "", query: str = "", since: float = 0.0, until: float = 0.0,
                    limit: int = 200, offset: int = 0) -> list[dict]:
        clauses, params = [], []
        if asset:
            clauses.append("asset=?"); params.append(asset)
        if source:
            clauses.append("source_id=?"); params.append(source)
        if category:
            clauses.append("category=?"); params.append(category)
        if severity:
            clauses.append("severity=?"); params.append(severity)
        if technique:
            clauses.append("technique LIKE ?"); params.append(f"%{technique}%")
        if host:
            clauses.append("host=?"); params.append(host)
        if user:
            clauses.append("user_name=?"); params.append(user)
        if src_ip:
            clauses.append("src_ip=?"); params.append(src_ip)
        if since:
            clauses.append("ts>=?"); params.append(float(since))
        if until:
            clauses.append("ts<=?"); params.append(float(until))
        if query:
            like = f"%{query}%"
            clauses.append("(normalized_json LIKE ? OR raw_preview LIKE ? OR host LIKE ? OR "
                           "user_name LIKE ? OR process LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)")
            params.extend([like] * 7)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM events {where} ORDER BY ts DESC LIMIT ? OFFSET ?",
            (*params, int(limit), int(offset))).fetchall()
        return [self._event_row(r) for r in rows]

    def events_by_ids(self, ids: list[str]) -> list[dict]:
        ids = [str(x) for x in (ids or []) if x]
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        rows = self.conn.execute(f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY ts", ids).fetchall()
        return [self._event_row(r) for r in rows]

    def event_count(self, **filters) -> int:
        asset = filters.get("asset", "")
        if asset:
            r = self.conn.execute("SELECT COUNT(*) FROM events WHERE asset=?", (asset,)).fetchone()
        else:
            r = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()
        return int(r[0] if r else 0)

    def event_stats(self) -> dict:
        by_sev = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT severity, COUNT(*) FROM events GROUP BY severity").fetchall()}
        by_cat = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT category, COUNT(*) FROM events GROUP BY category ORDER BY COUNT(*) DESC LIMIT 20").fetchall()}
        by_asset = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT asset, COUNT(*) FROM events WHERE asset!='' GROUP BY asset ORDER BY COUNT(*) DESC LIMIT 50").fetchall()}
        by_tech = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT technique, COUNT(*) FROM events WHERE technique!='' GROUP BY technique "
            "ORDER BY COUNT(*) DESC LIMIT 50").fetchall()}
        total = int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        return {"total": total, "by_severity": by_sev, "by_category": by_cat,
                "by_asset": by_asset, "by_technique": by_tech}

    # ======================================================================
    # detections + alerts
    # ======================================================================
    def add_detection(self, detection: dict) -> str:
        did = str(detection.get("id") or ("D-" + uuid.uuid4().hex[:12]))
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO detections(id, rule_id, title, event_ids_json, asset, confidence, "
                "mitre_technique, status, severity, created, kind, detail_json, assessment_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (did, str(detection.get("rule_id") or ""), str(detection.get("title") or ""),
                 json.dumps(detection.get("event_ids") or [], default=str),
                 str(detection.get("asset") or ""), float(detection.get("confidence", 0.0) or 0.0),
                 str(detection.get("mitre_technique") or ""), str(detection.get("status") or "new"),
                 str(detection.get("severity") or "medium"), float(detection.get("created") or now),
                 str(detection.get("kind") or "signature"),
                 json.dumps(detection.get("detail") or {}, default=str),
                 str(detection.get("assessment_id") or "")))
            self.conn.commit()
        return did

    def list_detections(self, *, status: str = "", asset: str = "", limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if status:
            clauses.append("status=?"); params.append(status)
        if asset:
            clauses.append("asset=?"); params.append(asset)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM detections {where} ORDER BY created DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["event_ids"] = _bjson(d.pop("event_ids_json", "[]"), [])
            d["detail"] = _bjson(d.pop("detail_json", "{}"), {})
            out.append(d)
        return out

    def get_detection(self, detection_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM detections WHERE id=?", (detection_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["event_ids"] = _bjson(d.pop("event_ids_json", "[]"), [])
        d["detail"] = _bjson(d.pop("detail_json", "{}"), {})
        return d

    def add_alert(self, alert: dict) -> str:
        aid = str(alert.get("id") or ("AL-" + uuid.uuid4().hex[:12]))
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO alerts(id, detection_id, rule_id, title, asset, severity, priority, status, "
                "confidence, mitre_technique, in_scope, incident_id, event_ids_json, evidence_json, "
                "detail_json, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET title=excluded.title, severity=excluded.severity, "
                "priority=MAX(alerts.priority, excluded.priority), confidence=excluded.confidence, "
                "mitre_technique=excluded.mitre_technique, in_scope=excluded.in_scope, "
                "event_ids_json=excluded.event_ids_json, detail_json=excluded.detail_json, "
                "updated=excluded.updated",
                (aid, str(alert.get("detection_id") or ""), str(alert.get("rule_id") or ""),
                 str(alert.get("title") or ""), str(alert.get("asset") or ""),
                 str(alert.get("severity") or "medium"), int(alert.get("priority", 5) or 5),
                 str(alert.get("status") or "new"), float(alert.get("confidence", 0.0) or 0.0),
                 str(alert.get("mitre_technique") or ""), int(bool(alert.get("in_scope", True))),
                 str(alert.get("incident_id") or ""),
                 json.dumps(alert.get("event_ids") or [], default=str),
                 json.dumps(alert.get("evidence") or {}, default=str),
                 json.dumps(alert.get("detail") or {}, default=str), now, now))
            self.conn.commit()
        return aid

    def _alert_row(self, row) -> dict:
        d = dict(row)
        d["event_ids"] = _bjson(d.pop("event_ids_json", "[]"), [])
        d["evidence"] = _bjson(d.pop("evidence_json", "{}"), {})
        d["detail"] = _bjson(d.pop("detail_json", "{}"), {})
        return d

    def get_alert(self, alert_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert_row(r) if r else None

    def list_alerts(self, *, status: str = "", asset: str = "", incident_id: str = "",
                    in_scope: int | None = None, limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if status:
            clauses.append("status=?"); params.append(status)
        if asset:
            clauses.append("asset=?"); params.append(asset)
        if incident_id:
            clauses.append("incident_id=?"); params.append(incident_id)
        if in_scope is not None:
            clauses.append("in_scope=?"); params.append(int(bool(in_scope)))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY priority ASC, created DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._alert_row(r) for r in rows]

    def update_alert(self, alert_id: str, **fields) -> dict:
        allowed = {"status", "priority", "incident_id", "severity", "evidence_json", "detail_json"}
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k in ("evidence_json", "detail_json") and not isinstance(v, str):
                v = json.dumps(v, default=str)
            sets.append(f"{k}=?")
            params.append(v)
        if not sets:
            return self.get_alert(alert_id) or {}
        sets.append("updated=?")
        params.append(_bnow())
        params.append(alert_id)
        with self._lock:
            self.conn.execute(f"UPDATE alerts SET {', '.join(sets)} WHERE id=?", params)
            self.conn.commit()
        return self.get_alert(alert_id) or {}

    def alert_counts(self) -> dict:
        by_status = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT status, COUNT(*) FROM alerts GROUP BY status").fetchall()}
        by_sev = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall()}
        out_of_scope = int(self.conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE in_scope=0").fetchone()[0])
        return {"total": int(self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]),
                "by_status": by_status, "by_severity": by_sev, "out_of_scope": out_of_scope}

    # ======================================================================
    # detection rules
    # ======================================================================
    def upsert_rule(self, rule: dict) -> str:
        rid = str(rule.get("id") or "")
        if not rid:
            basis = f"{rule.get('source', 'local')}|{rule.get('title', '')}|{rule.get('rule_text', '')[:400]}"
            rid = "R-" + hashlib.sha1(basis.encode("utf-8", errors="replace")).hexdigest()[:12]
        now = _bnow()
        tags = rule.get("tags")
        if tags is None:
            tags = rule.get("tags_json")
        if isinstance(tags, str):
            tags_json = tags
        else:
            tags_json = json.dumps(list(tags or []), default=str)
        atlas = rule.get("atlas")
        if atlas is None:
            atlas = rule.get("atlas_json")
        atlas_json = atlas if isinstance(atlas, str) else json.dumps(list(atlas or []), default=str)
        ls = rule.get("logsource")
        if ls is None:
            ls = rule.get("logsource_json")
        logsource_json = ls if isinstance(ls, str) else json.dumps(ls or {}, default=str)
        prov = rule.get("provenance")
        if prov is None:
            prov = rule.get("provenance_json")
        provenance_json = prov if isinstance(prov, str) else json.dumps(prov or {}, default=str)
        with self._lock:
            existing = self.conn.execute(
                "SELECT version, created FROM detection_rules WHERE id=?", (rid,)).fetchone()
            ver = int(rule.get("version") or ((existing["version"] + 1) if existing else 1))
            created = float(existing["created"]) if existing else now
            self.conn.execute(
                "INSERT INTO detection_rules(id, source, rule_text, language, enabled, version, "
                "mitre_technique, severity, description, title, auto_generated, created, updated, "
                "tags_json, atlas_json, logsource_json, provenance_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET source=excluded.source, rule_text=excluded.rule_text, "
                "language=excluded.language, enabled=excluded.enabled, version=excluded.version, "
                "mitre_technique=excluded.mitre_technique, severity=excluded.severity, "
                "description=excluded.description, title=excluded.title, "
                "auto_generated=excluded.auto_generated, updated=excluded.updated, "
                "tags_json=excluded.tags_json, atlas_json=excluded.atlas_json, "
                "logsource_json=excluded.logsource_json, provenance_json=excluded.provenance_json",
                (rid, str(rule.get("source") or "local"), str(rule.get("rule_text") or ""),
                 str(rule.get("language") or "sigma"), int(bool(rule.get("enabled", True))), ver,
                 str(rule.get("mitre_technique") or ""), str(rule.get("severity") or "medium"),
                 str(rule.get("description") or ""), str(rule.get("title") or ""),
                 int(bool(rule.get("auto_generated", False))), created, now,
                 tags_json, atlas_json, logsource_json, provenance_json))
            self.conn.commit()
        return rid

    def _table_exists(self, name: str) -> bool:
        r = self.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        return bool(r)

    def _rule_row(self, row) -> dict:
        d = dict(row)
        for src, dst, default in (("tags_json", "tags", []), ("atlas_json", "atlas", []),
                                  ("logsource_json", "logsource", {}),
                                  ("provenance_json", "provenance", {})):
            raw = d.pop(src, None)
            d[dst] = _bjson(raw, default) if raw not in (None, "") else default
        return d

    def list_rules(self, *, enabled: bool | None = None, limit: int = 500) -> list[dict]:
        if enabled is None:
            rows = self.conn.execute(
                "SELECT * FROM detection_rules ORDER BY created LIMIT ?", (int(limit),)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM detection_rules WHERE enabled=? ORDER BY created LIMIT ?",
                (int(bool(enabled)), int(limit))).fetchall()
        return [self._rule_row(r) for r in rows]

    def get_rule(self, rule_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM detection_rules WHERE id=?", (rule_id,)).fetchone()
        return self._rule_row(r) if r else None

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        with self._lock:
            cur = self.conn.execute("UPDATE detection_rules SET enabled=?, updated=? WHERE id=?",
                                    (int(bool(enabled)), _bnow(), rule_id))
            self.conn.commit()
            return cur.rowcount > 0

    # ======================================================================
    # incidents + timeline
    # ======================================================================
    _CASE_PRIORITY = {"critical": 1, "high": 2, "medium": 4, "low": 6, "info": 8}
    _SLA_HOURS = {"critical": 4.0, "high": 8.0, "medium": 24.0, "low": 72.0, "info": 168.0}

    def create_incident(self, incident: dict) -> str:
        iid = str(incident.get("id") or ("INC-" + uuid.uuid4().hex[:10]))
        now = _bnow()
        severity = str(incident.get("severity") or "medium")
        priority = int(incident.get("priority") or self._CASE_PRIORITY.get(severity.lower(), 4))
        sla_due = float(incident.get("sla_due") or 0.0)
        if not sla_due:
            sla_due = now + 3600.0 * float(self._SLA_HOURS.get(severity.lower(), 24.0))
        tags = incident.get("tags")
        if tags is None:
            tags = []
        if isinstance(tags, str):
            try:
                tags = json.loads(tags)
            except Exception:
                tags = [t.strip() for t in tags.split(",") if t.strip()]
        with self._lock:
            self.conn.execute(
                "INSERT INTO incidents(id, title, severity, status, confidence, asset, owner_agent, "
                "summary, root_cause, impact_json, created_at, updated_at, closed_at, "
                "evidence_ids_json, related_alerts_json, compliance_json, owner, campaign_id, "
                "sla_due, tags_json, priority, merged_into) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (iid, str(incident.get("title") or ""), severity,
                 str(incident.get("status") or "new"), float(incident.get("confidence", 0.0) or 0.0),
                 str(incident.get("asset") or ""), str(incident.get("owner_agent") or "defender"),
                 str(incident.get("summary") or ""), str(incident.get("root_cause") or ""),
                 json.dumps(incident.get("impact") or {}, default=str), now, now, 0.0,
                 json.dumps(incident.get("evidence_ids") or [], default=str),
                 json.dumps(incident.get("related_alerts") or [], default=str),
                 json.dumps(incident.get("compliance") or {}, default=str),
                 str(incident.get("owner") or ""), str(incident.get("campaign_id") or ""),
                 sla_due, json.dumps(list(tags or []), default=str), priority,
                 str(incident.get("merged_into") or "")))
            self.conn.commit()
        return iid

    def _incident_row(self, row) -> dict:
        d = dict(row)
        for k, dst in (("impact_json", "impact"), ("evidence_ids_json", "evidence_ids"),
                       ("related_alerts_json", "related_alerts"), ("compliance_json", "compliance"),
                       ("tags_json", "tags")):
            d[dst] = _bjson(d.pop(k, None), [] if "ids" in k or "alerts" in k or k == "tags_json" else {})
        # convenience aliases for the persistent case model
        d.setdefault("owner", "")
        d.setdefault("campaign_id", "")
        d.setdefault("sla_due", 0.0)
        d.setdefault("priority", 4)
        d.setdefault("merged_into", "")
        return d

    def get_incident(self, incident_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not r:
            return None
        out = self._incident_row(r)
        out["timeline"] = self.list_timeline(incident_id)
        out["events"] = self.list_incident_events(incident_id)
        out["response_actions"] = self.list_response_actions(incident_id=incident_id)
        out["comments"] = self.list_case_comments(incident_id)
        return out

    def list_incidents(self, *, status: str = "", asset: str = "", owner: str = "",
                       tag: str = "", campaign_id: str = "", include_merged: bool = False,
                       limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if status:
            clauses.append("status=?"); params.append(status)
        if asset:
            clauses.append("asset=?"); params.append(asset)
        if owner:
            clauses.append("owner=?"); params.append(owner)
        if campaign_id:
            clauses.append("campaign_id=?"); params.append(campaign_id)
        if tag:
            clauses.append("tags_json LIKE ?"); params.append(f'%"{tag}"%')
        if not include_merged:
            clauses.append("COALESCE(merged_into,'')=''")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM incidents {where} ORDER BY priority ASC, updated_at DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._incident_row(r) for r in rows]

    def update_incident(self, incident_id: str, **fields) -> dict:
        allowed = {"title", "severity", "confidence", "asset", "owner_agent", "summary",
                   "root_cause", "impact_json", "evidence_ids_json", "related_alerts_json",
                   "compliance_json", "closed_at", "owner", "campaign_id", "sla_due",
                   "tags_json", "priority", "merged_into"}
        if "tags" in fields and "tags_json" not in fields:
            fields = dict(fields)
            fields["tags_json"] = fields.pop("tags")
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k.endswith("_json") and not isinstance(v, str):
                v = json.dumps(v, default=str)
            sets.append(f"{k}=?")
            params.append(v)
        if not sets:
            return self.get_incident(incident_id) or {}
        sets.append("updated_at=?")
        params.append(_bnow())
        params.append(incident_id)
        with self._lock:
            self.conn.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id=?", params)
            self.conn.commit()
        return self.get_incident(incident_id) or {}

    # ==================================================================
    # persistent case management (owner, comments, merge, SLA)
    # ==================================================================
    def add_case_comment(self, incident_id: str, body: str, *, actor: str = "analyst",
                         kind: str = "note") -> dict:
        if not self.conn.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone():
            raise KeyError(f"incident not found: {incident_id}")
        text = str(body or "").strip()
        if not text:
            raise ValueError("comment body is required")
        now = _bnow()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO case_comments(incident_id, ts, actor, body, kind) VALUES (?,?,?,?,?)",
                (incident_id, now, str(actor or "analyst"), text[:4000], str(kind or "note")))
            self.conn.execute("UPDATE incidents SET updated_at=? WHERE id=?", (now, incident_id))
            self.conn.commit()
            cid = cur.lastrowid
        try:
            self.append_audit(actor, "case_comment_added", incident_id, text[:200],
                              detail={"comment_id": cid, "kind": kind})
        except Exception:
            pass
        return {"id": cid, "incident_id": incident_id, "ts": now, "actor": str(actor or "analyst"),
                "body": text[:4000], "kind": str(kind or "note")}

    def list_case_comments(self, incident_id: str, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM case_comments WHERE incident_id=? ORDER BY id LIMIT ?",
            (incident_id, int(limit))).fetchall()
        return [dict(r) for r in rows]

    def assign_case(self, incident_id: str, owner: str, *, actor: str = "analyst") -> dict:
        inc = self.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        out = self.update_incident(incident_id, owner=str(owner or ""))
        self.add_case_comment(incident_id, f"assigned to {owner or 'unassigned'} by {actor}",
                              actor=actor, kind="assignment")
        return out

    def merge_case(self, source_id: str, target_id: str, *, actor: str = "analyst",
                   evidence_id: str = "", note: str = "") -> dict:
        """Merge a duplicate case into another persistent case (append-only trail)."""
        if source_id == target_id:
            raise ValueError("cannot merge a case into itself")
        src = self.get_incident(source_id)
        dst = self.get_incident(target_id)
        if not src or not dst:
            raise KeyError("both source and target incidents must exist")
        if src.get("merged_into"):
            raise ValueError(f"incident already merged into {src.get('merged_into')}")
        if dst.get("merged_into"):
            raise ValueError(f"target incident is itself merged into {dst.get('merged_into')}")
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "UPDATE incidents SET merged_into=?, updated_at=? WHERE id=?",
                (target_id, now, source_id))
            self.conn.commit()
        self.add_case_comment(
            target_id, f"merged case {source_id} into {target_id} by {actor}" +
            (f": {note}" if note else ""), actor=actor, kind="merge")
        self.add_case_comment(
            source_id, f"case merged into {target_id} by {actor}", actor=actor, kind="merge")
        closed = False
        if evidence_id:
            for st_name in ("closed",):
                try:
                    self.transition_incident(source_id, st_name, evidence_id=evidence_id,
                                             note=note or f"merged into {target_id}")
                    closed = True
                except Exception:
                    closed = False
        try:
            self.append_audit(actor, "case_merged", source_id,
                              f"merged into {target_id}" + (f": {note}" if note else ""),
                              evidence_id=evidence_id, detail={"source": source_id, "target": target_id})
        except Exception:
            pass
        return {"ok": True, "source": self.get_incident(source_id),
                "target": self.get_incident(target_id), "closed_source": closed}

    def close_merged_cases(self, *, actor: str = "analyst") -> int:
        """Optional lifecycle helper: close duplicate cases whose target is closed."""
        closed = 0
        rows = self.conn.execute(
            "SELECT id, merged_into FROM incidents WHERE COALESCE(merged_into,'')!='' "
            "AND status NOT IN ('closed','false_positive')").fetchall()
        for r in rows:
            tgt = self.conn.execute("SELECT status FROM incidents WHERE id=?",
                                    (r["merged_into"],)).fetchone()
            if tgt and tgt["status"] in ("closed", "false_positive"):
                ev_id = self.add_evidence("", "case_merge", f"{r['id']}->{r['merged_into']}",
                                          json.dumps({"source": r["id"], "target": r["merged_into"],
                                                      "actor": actor}))
                now = _bnow()
                with self._lock:
                    row = self.conn.execute(
                        "SELECT evidence_ids_json FROM incidents WHERE id=?", (r["id"],)).fetchone()
                    eids = _bjson(row["evidence_ids_json"], []) if row else []
                    if ev_id not in eids:
                        eids.append(ev_id)
                    self.conn.execute(
                        "UPDATE incidents SET status='closed', closed_at=?, updated_at=?, "
                        "evidence_ids_json=? WHERE id=?",
                        (now, now, json.dumps(eids), r["id"]))
                    self.conn.commit()
                self.add_case_comment(r["id"], f"duplicate case auto-closed (target "
                                               f"{r['merged_into']} is closed) by {actor}",
                                      actor=actor, kind="merge")
                try:
                    self.add_timeline(r["id"], observed="merged duplicate case",
                                      action=f"closed duplicate merged into {r['merged_into']}",
                                      evidence_id=ev_id, actor=actor)
                    self.append_audit(actor, "case_merged_closed", r["id"],
                                      f"duplicate closed because target {r['merged_into']} is closed",
                                      evidence_id=ev_id)
                except Exception:
                    pass
                closed += 1
        return closed

    def case_sla_metrics(self, now: float | None = None) -> dict:
        now = float(now if now is not None else time.time())
        rows = self.conn.execute(
            "SELECT id, severity, priority, owner, status, sla_due, created_at FROM incidents "
            "WHERE COALESCE(merged_into,'')='' AND status NOT IN ('closed','false_positive')"
        ).fetchall()
        open_cases = [dict(r) for r in rows]
        overdue, due_soon, unassigned = [], [], 0
        by_priority: dict[str, int] = {}
        by_owner: dict[str, int] = {}
        for c in open_cases:
            due = float(c.get("sla_due") or 0)
            if due and due <= now:
                overdue.append(c["id"])
            elif due and due - now <= 3600:
                due_soon.append(c["id"])
            if not c.get("owner"):
                unassigned += 1
            else:
                by_owner[c["owner"]] = by_owner.get(c["owner"], 0) + 1
            p = str(c.get("priority") or 4)
            by_priority[p] = by_priority.get(p, 0) + 1
        return {"open": len(open_cases), "overdue": len(overdue),
                "due_soon": len(due_soon), "unassigned": unassigned,
                "overdue_ids": overdue, "due_soon_ids": due_soon,
                "by_priority": by_priority, "by_owner": by_owner, "now": now}

    def transition_incident(self, incident_id: str, status: str, *,
                            evidence_id: str = "", note: str = "") -> dict:
        """Move an incident through its lifecycle. Fail closed: every transition
        requires an evidence row (append-only) so the state change is auditable."""
        if status not in _INCIDENT_STATES:
            raise ValueError(f"unknown incident status: {status}")
        if not evidence_id:
            raise PermissionError(f"incident transition to {status} requires evidence")
        ev = self.conn.execute("SELECT 1 FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        if not ev:
            raise PermissionError(f"evidence not found: {evidence_id}")
        with self._lock:
            row = self.conn.execute("SELECT status, evidence_ids_json FROM incidents WHERE id=?",
                                    (incident_id,)).fetchone()
            if not row:
                raise KeyError(f"incident not found: {incident_id}")
            cur = row["status"] or "new"
            if cur == status:
                return self.get_incident(incident_id) or {}
            if status not in _INCIDENT_TRANSITIONS.get(cur, set()):
                raise ValueError(f"invalid incident transition {cur} -> {status}")
            eids = _bjson(row["evidence_ids_json"], []) or []
            if evidence_id not in eids:
                eids.append(evidence_id)
            closed = _bnow() if status in ("closed", "false_positive") else 0.0
            self.conn.execute(
                "UPDATE incidents SET status=?, updated_at=?, closed_at=?, evidence_ids_json=? WHERE id=?",
                (status, _bnow(), closed, json.dumps(eids), incident_id))
            self.conn.commit()
        return self.get_incident(incident_id) or {}

    def link_incident_event(self, incident_id: str, event_id: str, role: str = "observed") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO incident_events(incident_id, event_id, role, ts) VALUES (?,?,?,?)",
                (incident_id, event_id, role or "observed", _bnow()))
            self.conn.commit()

    def list_incident_events(self, incident_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT ie.role, ie.ts AS linked_at, e.* FROM incident_events ie "
            "JOIN events e ON e.id=ie.event_id WHERE ie.incident_id=? ORDER BY e.ts",
            (incident_id,)).fetchall()
        out = []
        for r in rows:
            d = self._event_row(r)
            out.append(d)
        return out

    def add_timeline(self, incident_id: str, *, observed: str = "", technique: str = "",
                     action: str = "", tier: str = "", reversal: str = "",
                     evidence_id: str = "", actor: str = "defender") -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO incident_timeline(incident_id, ts, observed, technique, action, tier, "
                "reversal, evidence_id, actor) VALUES (?,?,?,?,?,?,?,?,?)",
                (incident_id, _bnow(), observed[:2000], technique or "", action[:1000], tier or "",
                 reversal[:2000], evidence_id or "", actor or "defender"))
            self.conn.commit()
            return int(cur.lastrowid)

    def list_timeline(self, incident_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM incident_timeline WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()
        return [dict(r) for r in rows]

    def incident_counts(self) -> dict:
        by_status = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT status, COUNT(*) FROM incidents GROUP BY status").fetchall()}
        by_sev = {r[0]: int(r[1]) for r in self.conn.execute(
            "SELECT severity, COUNT(*) FROM incidents GROUP BY severity").fetchall()}
        return {"total": int(self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]),
                "by_status": by_status, "by_severity": by_sev}

    # ======================================================================
    # response actions
    # ======================================================================
    def add_response_action(self, action: dict) -> str:
        rid = str(action.get("id") or ("RA-" + uuid.uuid4().hex[:12]))
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO response_actions(id, incident_id, action, target, argv_json, risk_class, "
                "approval_id, executed_at, expires_at, reversible, rollback_ref, outcome, reasoning, "
                "verified, evidence_id, detail_json, created, updated, asset_class, shadow) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, str(action.get("incident_id") or ""), str(action.get("action") or ""),
                 str(action.get("target") or ""), json.dumps(action.get("argv") or [], default=str),
                 str(action.get("risk_class") or "SAFE"), str(action.get("approval_id") or ""),
                 float(action.get("executed_at") or 0.0), float(action.get("expires_at") or 0.0),
                 int(bool(action.get("reversible", True))), str(action.get("rollback_ref") or ""),
                 str(action.get("outcome") or "proposed"), str(action.get("reasoning") or ""),
                 int(bool(action.get("verified", False))), str(action.get("evidence_id") or ""),
                 json.dumps(action.get("detail") or {}, default=str), now, now,
                 str(action.get("asset_class") or "default"), int(bool(action.get("shadow", False)))))
            self.conn.commit()
        return rid

    def _response_row(self, row) -> dict:
        d = dict(row)
        d["argv"] = _bjson(d.pop("argv_json", "[]"), [])
        d["detail"] = _bjson(d.pop("detail_json", "{}"), {})
        d["reversible"] = bool(d.get("reversible"))
        d["verified"] = bool(d.get("verified"))
        return d

    def get_response_action(self, action_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM response_actions WHERE id=?", (action_id,)).fetchone()
        return self._response_row(r) if r else None

    def update_response_action(self, action_id: str, **fields) -> dict:
        allowed = {"approval_id", "executed_at", "expires_at", "rollback_ref", "outcome",
                   "verified", "evidence_id", "detail_json", "reasoning", "risk_class", "target",
                   "asset_class", "shadow"}
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k == "detail_json" and not isinstance(v, str):
                v = json.dumps(v, default=str)
            if k in ("verified", "shadow"):
                v = int(bool(v))
            sets.append(f"{k}=?")
            params.append(v)
        if not sets:
            return self.get_response_action(action_id) or {}
        sets.append("updated=?")
        params.append(_bnow())
        params.append(action_id)
        with self._lock:
            self.conn.execute(f"UPDATE response_actions SET {', '.join(sets)} WHERE id=?", params)
            self.conn.commit()
        return self.get_response_action(action_id) or {}

    def list_response_actions(self, *, incident_id: str = "", outcome: str = "",
                              limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if incident_id:
            clauses.append("incident_id=?"); params.append(incident_id)
        if outcome:
            clauses.append("outcome=?"); params.append(outcome)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM response_actions {where} ORDER BY created DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._response_row(r) for r in rows]

    # ======================================================================
    # append-only, hash-chained audit ledger
    # ======================================================================
    def append_audit(self, actor: str, action: str, target: str = "", reasoning: str = "",
                     evidence_id: str = "", detail: dict | None = None) -> dict:
        now = _bnow()
        detail_s = json.dumps(detail or {}, default=str, sort_keys=True)
        with self._lock:
            last = self.conn.execute(
                "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = str(last[0]) if last and last[0] else "GENESIS"
            material = f"{prev}|{now}|{actor}|{action}|{target}|{reasoning}|{evidence_id}|{detail_s}"
            h = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()
            cur = self.conn.execute(
                "INSERT INTO audit_log(ts, actor, action, target, reasoning, evidence_id, "
                "prev_hash, hash, detail_json) VALUES (?,?,?,?,?,?,?,?,?)",
                (now, actor or "system", action or "", target or "", reasoning or "",
                 evidence_id or "", prev, h, detail_s))
            self.conn.commit()
            return {"id": int(cur.lastrowid), "ts": now, "actor": actor, "action": action,
                    "target": target, "reasoning": reasoning, "evidence_id": evidence_id,
                    "prev_hash": prev, "hash": h, "detail": detail or {}}

    def list_audit_log(self, *, limit: int = 200, action: str = "", target: str = "") -> list[dict]:
        clauses, params = [], []
        if action:
            clauses.append("action=?"); params.append(action)
        if target:
            clauses.append("target=?"); params.append(target)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ?", (*params, int(limit))).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = _bjson(d.pop("detail_json", "{}"), {})
            out.append(d)
        return out

    def verify_audit_chain(self) -> dict:
        """Recompute the hash chain; any tamper/gap is reported (fail closed)."""
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        prev = "GENESIS"
        bad: list[int] = []
        for r in rows:
            detail_s = json.dumps(_bjson(r["detail_json"], {}) or {}, default=str, sort_keys=True)
            material = (f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['target']}|"
                        f"{r['reasoning']}|{r['evidence_id']}|{detail_s}")
            h = hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != h:
                bad.append(int(r["id"]))
            prev = r["hash"]
        return {"entries": len(rows), "ok": not bad, "bad_ids": bad}

    # ======================================================================
    # autonomy policy + system flags (kill switch)
    # ======================================================================
    def set_autonomy_policy(self, asset_class: str, level: str = "observe_only", *,
                            confidence_threshold: float = 0.8, blast_radius: int = 1,
                            rapid_containment: bool = False, actor: str = "operator",
                            shadow_mode: bool | None = None, hourly_cap: int | None = None,
                            promoted_at: float | None = None, promoted_by: str | None = None,
                            promotion_expires_at: float | None = None,
                            promotion_reason: str | None = None) -> dict:
        if level not in ("observe_only", "approve_each", "autonomous_low_risk"):
            raise ValueError(f"unknown autonomy level: {level}")
        cls = asset_class or "default"
        cur = self.get_autonomy_policy(cls)
        shadow = int(bool(cur.get("shadow_mode", 1))) if shadow_mode is None else int(bool(shadow_mode))
        cap = int(cur.get("hourly_cap", 10) if hourly_cap is None else hourly_cap)
        if cap < 1:
            raise ValueError("hourly_cap must be >= 1")
        pat = float(cur.get("promoted_at", 0.0) or 0.0) if promoted_at is None else float(promoted_at)
        pby = str(cur.get("promoted_by", "") or "") if promoted_by is None else str(promoted_by)
        pexp = (float(cur.get("promotion_expires_at", 0.0) or 0.0)
                if promotion_expires_at is None else float(promotion_expires_at))
        preason = (str(cur.get("promotion_reason", "") or "") if promotion_reason is None
                   else str(promotion_reason))
        with self._lock:
            self.conn.execute(
                "INSERT INTO autonomy_policies(asset_class, level, confidence_threshold, blast_radius, "
                "rapid_containment, updated, actor, shadow_mode, hourly_cap, promoted_at, promoted_by, "
                "promotion_expires_at, promotion_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(asset_class) DO UPDATE SET level=excluded.level, "
                "confidence_threshold=excluded.confidence_threshold, blast_radius=excluded.blast_radius, "
                "rapid_containment=excluded.rapid_containment, updated=excluded.updated, "
                "actor=excluded.actor, shadow_mode=excluded.shadow_mode, hourly_cap=excluded.hourly_cap, "
                "promoted_at=excluded.promoted_at, promoted_by=excluded.promoted_by, "
                "promotion_expires_at=excluded.promotion_expires_at, "
                "promotion_reason=excluded.promotion_reason",
                (cls, level, float(confidence_threshold), int(blast_radius),
                 int(bool(rapid_containment)), _bnow(), actor or "operator", shadow, cap,
                 pat, pby, pexp, preason))
            self.conn.commit()
        return self.get_autonomy_policy(cls)

    def promote_autonomy_policy(self, asset_class: str = "default", *, ttl_seconds: float = 3600.0,
                                actor: str = "operator", reason: str = "") -> dict:
        """Promote an asset-class policy out of shadow mode for a bounded TTL."""
        ttl = float(ttl_seconds or 0.0)
        if ttl <= 0:
            raise ValueError("promotion TTL must be positive (bounded live promotion)")
        cls = asset_class or "default"
        cur = self.get_autonomy_policy(cls)
        now = _bnow()
        updated = self.set_autonomy_policy(
            cls, str(cur.get("level") or "observe_only"),
            confidence_threshold=float(cur.get("confidence_threshold", 0.8) or 0.8),
            blast_radius=int(cur.get("blast_radius", 1) or 1),
            rapid_containment=bool(cur.get("rapid_containment", 0)),
            actor=actor, shadow_mode=False, hourly_cap=int(cur.get("hourly_cap", 10) or 10),
            promoted_at=now, promoted_by=actor, promotion_expires_at=now + ttl,
            promotion_reason=str(reason or ""))
        try:
            self.append_audit(actor, "autonomy_policy_promoted", cls,
                              f"promoted to live for {ttl:.0f}s (expires {now + ttl:.0f}): {reason}",
                              detail={"asset_class": cls, "ttl_seconds": ttl,
                                      "promotion_expires_at": now + ttl,
                                      "policy": updated})
        except Exception:
            pass
        return updated

    def enable_shadow_mode(self, asset_class: str = "default", *, actor: str = "operator",
                           reason: str = "") -> dict:
        """Return a policy to shadow mode and revoke any live promotion."""
        cls = asset_class or "default"
        cur = self.get_autonomy_policy(cls)
        updated = self.set_autonomy_policy(
            cls, str(cur.get("level") or "observe_only"),
            confidence_threshold=float(cur.get("confidence_threshold", 0.8) or 0.8),
            blast_radius=int(cur.get("blast_radius", 1) or 1),
            rapid_containment=bool(cur.get("rapid_containment", 0)),
            actor=actor, shadow_mode=True, hourly_cap=int(cur.get("hourly_cap", 10) or 10),
            promoted_at=0.0, promoted_by="", promotion_expires_at=0.0,
            promotion_reason=str(reason or ""))
        try:
            self.append_audit(actor, "autonomy_policy_shadowed", cls,
                              f"shadow mode re-enabled: {reason}", detail={"policy": updated})
        except Exception:
            pass
        return updated

    def get_autonomy_policy(self, asset_class: str = "default") -> dict:
        r = self.conn.execute("SELECT * FROM autonomy_policies WHERE asset_class=?",
                              (asset_class or "default",)).fetchone()
        if r:
            d = dict(r)
            d.setdefault("shadow_mode", 1)
            d.setdefault("hourly_cap", 10)
            d.setdefault("promoted_at", 0.0)
            d.setdefault("promoted_by", "")
            d.setdefault("promotion_expires_at", 0.0)
            d.setdefault("promotion_reason", "")
            return d
        return {"asset_class": asset_class or "default", "level": "observe_only",
                "confidence_threshold": 0.8, "blast_radius": 1, "rapid_containment": 0,
                "updated": 0.0, "actor": "", "shadow_mode": 1, "hourly_cap": 10,
                "promoted_at": 0.0, "promoted_by": "", "promotion_expires_at": 0.0,
                "promotion_reason": ""}

    def list_autonomy_policies(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM autonomy_policies ORDER BY asset_class").fetchall()
        out = [dict(r) for r in rows]
        if not any(p.get("asset_class") == "default" for p in out):
            out.insert(0, self.get_autonomy_policy("default"))
        return out

    def set_flag(self, key: str, value) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO system_flags(key, value, updated) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
                (str(key), json.dumps(value, default=str), _bnow()))
            self.conn.commit()

    def get_flag(self, key: str, default=None):
        r = self.conn.execute("SELECT value FROM system_flags WHERE key=?", (str(key),)).fetchone()
        if not r:
            return default
        try:
            return json.loads(r[0])
        except Exception:
            return r[0]

    def set_kill_switch(self, engaged: bool, actor: str = "operator", reason: str = "") -> dict:
        self.set_flag("kill_switch", bool(engaged))
        self.append_audit(actor, "kill_switch", "autonomous_actions",
                          reason or ("engaged" if engaged else "released"),
                          detail={"engaged": bool(engaged)})
        return {"engaged": bool(engaged), "updated": _bnow()}

    def kill_switch_engaged(self) -> bool:
        return bool(self.get_flag("kill_switch", False))

    # ======================================================================
    # persistent defensive deny-rules (egress blocklist with TTL)
    # ======================================================================
    def put_defensive_deny(self, host: str, expires: float, reason: str = "") -> None:
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO defensive_denies(host, expires, reason, created) VALUES (?,?,?,?) "
                "ON CONFLICT(host) DO UPDATE SET expires=excluded.expires, "
                "reason=excluded.reason, created=excluded.created",
                (str(host), float(expires), str(reason or "")[:500], now))
            self.conn.commit()

    def list_defensive_denies(self) -> list[dict]:
        now = _bnow()
        rows = self.conn.execute(
            "SELECT host, expires, reason, created FROM defensive_denies WHERE expires>?",
            (now,)).fetchall()
        with self._lock:
            self.conn.execute("DELETE FROM defensive_denies WHERE expires<=?", (now,))
            self.conn.commit()
        return [dict(r) for r in rows]

    def delete_defensive_deny(self, host: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM defensive_denies WHERE host=?", (str(host),))
            self.conn.commit()
            return cur.rowcount > 0

    # ======================================================================
    # unified-planner campaigns + purple coverage matrix (schema v5)
    # ======================================================================
    def create_campaign(self, objective: str, *, mode: str = "red", targets=None,
                        asset_class: str = "default", plan: dict | None = None,
                        budget: dict | None = None) -> str:
        cid = "C-" + uuid.uuid4().hex[:12]
        now = _bnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO campaigns(id, objective, mode, status, targets_json, asset_class, "
                "plan_json, result_json, budget_json, created, updated) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (cid, str(objective or "")[:2000], str(mode or "red"), "planned",
                 json.dumps(list(targets or []), default=str), str(asset_class or "default"),
                 json.dumps(plan or {}, default=str), "{}",
                 json.dumps(budget or {}, default=str), now, now))
            self.conn.commit()
        return cid

    def update_campaign(self, campaign_id: str, **fields) -> dict:
        # Friendly alias -> column names (callers may pass plan=/result=/...).
        aliases = {"plan": "plan_json", "result": "result_json", "budget": "budget_json",
                   "targets": "targets_json"}
        allowed = {"status", "mode", "objective", "targets_json", "plan_json", "result_json",
                   "budget_json", "asset_class"}
        sets, params = [], []
        for k, v in fields.items():
            col = aliases.get(k, k)
            if col not in allowed:
                continue
            if col.endswith("_json") and not isinstance(v, str):
                v = json.dumps(v, default=str)
            sets.append(f"{col}=?")
            params.append(v)
        if not sets:
            return self.get_campaign(campaign_id) or {}
        sets.append("updated=?")
        params.append(_bnow())
        params.append(campaign_id)
        with self._lock:
            self.conn.execute(f"UPDATE campaigns SET {', '.join(sets)} WHERE id=?", params)
            self.conn.commit()
        return self.get_campaign(campaign_id) or {}

    def _campaign_row(self, row) -> dict:
        d = dict(row)
        d["targets"] = _bjson(d.pop("targets_json", "[]"), []) or []
        d["plan"] = _bjson(d.pop("plan_json", "{}"), {}) or {}
        d["result"] = _bjson(d.pop("result_json", "{}"), {}) or {}
        d["budget"] = _bjson(d.pop("budget_json", "{}"), {}) or {}
        return d

    def get_campaign(self, campaign_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM campaigns WHERE id=?", (str(campaign_id),)).fetchone()
        return self._campaign_row(r) if r else None

    def list_campaigns(self, *, status: str = "", limit: int = 100) -> list[dict]:
        clauses, params = [], []
        if status:
            clauses.append("status=?")
            params.append(status)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM campaigns {where} ORDER BY created DESC LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._campaign_row(r) for r in rows]

    def upsert_coverage_test(self, technique: str, asset: str, *, tested: bool = True,
                             detected: bool = False, rule_id: str = "",
                             evidence_id: str = "") -> None:
        """Persist the latest purple-team test outcome per (technique, asset)."""
        with self._lock:
            self.conn.execute(
                "INSERT INTO coverage_matrix(technique, asset, tested, detected, rule_id, "
                "evidence_id, updated) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(technique, asset) DO UPDATE SET tested=excluded.tested, "
                "detected=excluded.detected, rule_id=excluded.rule_id, "
                "evidence_id=excluded.evidence_id, updated=excluded.updated",
                (str(technique), str(asset), int(bool(tested)), int(bool(detected)),
                 str(rule_id or ""), str(evidence_id or ""), _bnow()))
            self.conn.commit()

    def list_coverage_matrix(self, *, technique: str = "", asset: str = "") -> list[dict]:
        clauses, params = [], []
        if technique:
            clauses.append("technique=?")
            params.append(str(technique))
        if asset:
            clauses.append("asset=?")
            params.append(str(asset))
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.conn.execute(
            f"SELECT technique, asset, tested, detected, rule_id, evidence_id, updated "
            f"FROM coverage_matrix {where} ORDER BY technique, asset", params).fetchall()
        return [dict(r) for r in rows]
