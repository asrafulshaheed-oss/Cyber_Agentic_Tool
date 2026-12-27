"""Incident lifecycle + blue-team specialist agents.

Lifecycle (every transition requires an append-only evidence row):

    new -> triaging -> investigating -> contained -> eradicated -> recovered -> closed
                                  \\-> false_positive (from new/triaging/investigating)

Blue specialist agents (deterministic, evidence-bound; optional LLM enrichment
never bypasses the deterministic policy/scope layer):

  TriageAgent         classify, dedupe, assign severity, suggest response
  InvestigationAgent  pivot events/host/network/identity, build timeline, map ATT&CK
  ThreatIntelAgent    local IOC enrichment with confidence (never auto-trusted)
  ForensicsAgent      capture volatile evidence before containment
  ResponseAgent       propose/execute the governed response plan
  ComplianceAgent     map incident to NIST/ISO/PCI-DSS/GDPR controls
"""
from __future__ import annotations

import json
import time

from ..detect.mitre import normalize_technique
from ..detect.scope import ScopeResolver
from . import compliance as compliance_mod
from .actions import ResponseExecutor


class TriageAgent:
    @staticmethod
    def run(store, incident: dict, *, executor: ResponseExecutor | None = None) -> dict:
        events = incident.get("events") or []
        alerts = [store.get_alert(a) for a in (incident.get("related_alerts") or []) if a]
        alerts = [a for a in alerts if a]
        techs = sorted({normalize_technique(str(e.get("technique") or "")) for e in events
                        if e.get("technique")})
        techs += [normalize_technique(str(a.get("mitre_technique") or "")) for a in alerts
                  if a.get("mitre_technique")]
        techs = sorted({t for t in techs if t})
        max_conf = max([float(a.get("confidence") or 0) for a in alerts] +
                       [float(incident.get("confidence") or 0)])
        sevs = [str(e.get("severity") or "info") for e in events] + \
               [str(a.get("severity") or "info") for a in alerts]
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        severity = max(sevs, key=lambda s: rank.get(s, 0)) if sevs else "medium"
        if max_conf >= 0.9 and severity in ("low", "medium"):
            severity = "high"
        # Dedupe: open incident on the same asset with overlapping techniques?
        duplicate_of = ""
        for other in store.list_incidents(limit=200):
            if other.get("id") == incident.get("id"):
                continue
            if other.get("asset") != incident.get("asset"):
                continue
            if other.get("status") in ("closed", "false_positive"):
                continue
            otechs = {normalize_technique(str(e.get("technique") or ""))
                      for e in (store.get_incident(other["id"]) or {}).get("events") or []}
            if techs and otechs & set(techs):
                duplicate_of = other["id"]
                break
        plan = executor.propose_plan(incident=incident) if executor is not None else []
        summary = (f"Incident on {incident.get('asset')}: techniques {', '.join(techs) or 'unmapped'}; "
                   f"severity {severity}; confidence {max_conf:.2f}; {len(events)} event(s).")
        return {"incident_id": incident.get("id"), "severity": severity,
                "confidence": round(max_conf, 4), "techniques": techs,
                "affected_assets": sorted({str(e.get("asset") or e.get("host") or "")
                                           for e in events if e.get("asset") or e.get("host")}),
                "affected_identities": sorted({str(e.get("user_name") or e.get("user") or "")
                                               for e in events if e.get("user_name") or e.get("user")}),
                "duplicate_of": duplicate_of, "summary": summary,
                "suggested_actions": [{"action": p["action"], "risk": p["risk"]["level"],
                                       "why": p["why"]} for p in plan],
                "facts": [f"{e.get('category')}/{e.get('action')} on {e.get('asset')} "
                          f"by {e.get('user_name') or e.get('user') or '-'}" for e in events[:20]],
                "hypotheses": []}


class InvestigationAgent:
    @staticmethod
    def run(store, incident: dict, *, scope: ScopeResolver | None = None) -> dict:
        events = sorted(incident.get("events") or [], key=lambda e: float(e.get("ts") or 0))
        alerts = [store.get_alert(a) for a in (incident.get("related_alerts") or []) if a]
        alerts = [a for a in alerts if a]
        techniques = sorted({normalize_technique(str(e.get("technique") or "")) for e in events
                             if e.get("technique")} |
                            {normalize_technique(str(a.get("mitre_technique") or "")) for a in alerts
                             if a.get("mitre_technique")})
        techniques = sorted(t for t in techniques if t)
        users = sorted({str(e.get("user_name") or e.get("user") or "") for e in events
                        if e.get("user_name") or e.get("user")})
        hosts = sorted({str(e.get("host") or "") for e in events if e.get("host")})
        assets = sorted({str(e.get("asset") or e.get("host") or "") for e in events
                         if e.get("asset") or e.get("host")})
        src_ips = sorted({str(e.get("src_ip") or "") for e in events if e.get("src_ip")})
        dst_ips = sorted({str(e.get("dst_ip") or "") for e in events if e.get("dst_ip")})
        timeline = [{"ts": e.get("ts"), "event_id": e.get("id"), "category": e.get("category"),
                     "action": e.get("action"), "host": e.get("host"),
                     "user": e.get("user_name") or e.get("user"),
                     "src_ip": e.get("src_ip"), "dst_ip": e.get("dst_ip"),
                     "technique": e.get("technique"),
                     "message": str(e.get("raw_preview") or e.get("message") or "")[:240]}
                    for e in events[:200]]
        # Root-cause hypothesis from the technique chain.
        tset = set(techniques)
        if {"T1486"} & tset:
            root = "Ransomware-like encryption behavior on the affected host"
        elif {"T1110"} & tset and ({"T1078"} & tset or any(
                e.get("action") in ("ssh_accepted", "session_opened") for e in events)):
            root = "Successful credential compromise following an authentication brute-force burst"
        elif {"T1110"} & tset:
            root = "Credential brute-force attempt against authentication service"
        elif {"T1071", "T1071.001", "T1071.004"} & tset:
            root = "Command-and-control or DNS-tunneling communication from a protected asset"
        elif {"T1190"} & tset:
            root = "Exploitation attempt against a public-facing application"
        elif {"T1548"} & tset:
            root = "Privilege escalation via elevation mechanism (sudo/su)"
        else:
            root = "Suspicious activity requiring analyst review"
        impact = {
            "affected_assets": assets, "affected_identities": users,
            "source_ips": src_ips, "destination_ips": dst_ips,
            "event_count": len(events), "techniques": techniques,
            "red_findings": [],
        }
        # Shared graph: verified red findings on the same asset raise the picture.
        try:
            from ..detect.engine import DetectionEngine
            eng = DetectionEngine(store, scope=scope)
            for a in assets:
                rf = eng.red_context(a)
                for r in rf:
                    if r["id"] not in [x.get("id") for x in impact["red_findings"]]:
                        impact["red_findings"].append(r)
        except Exception:
            pass
        facts = [f"{t.get('ts')}: {t.get('action')} on {t.get('host')} by {t.get('user')} "
                 f"({t.get('technique') or 'no technique'})" for t in timeline[:20]]
        hypotheses = [{"hypothesis": root, "confidence": round(
            max([float(incident.get("confidence") or 0)] +
                [float(a.get("confidence") or 0) for a in alerts]), 4),
            "supporting_techniques": techniques}]
        return {"incident_id": incident.get("id"), "timeline": timeline,
                "techniques": techniques, "affected_assets": assets,
                "affected_identities": users, "source_ips": src_ips,
                "destination_ips": dst_ips, "root_cause": root,
                "impact": impact, "facts": facts, "hypotheses": hypotheses,
                "evidence_event_ids": [e.get("id") for e in events[:200]]}


class ThreatIntelAgent:
    @staticmethod
    def enrich(indicators: list[str], *, iocs: set[str] | None = None) -> dict:
        known = {str(x).strip().lower() for x in (iocs or set()) if str(x).strip()}
        out = []
        for ind in indicators or []:
            s = str(ind or "").strip()
            if not s:
                continue
            matched = s.lower() in known
            out.append({"indicator": s, "source": "local-feed",
                        "matched": matched, "confidence": 0.8 if matched else 0.1,
                        "note": "never auto-trusted; confidence marked"})
        return {"indicators": out, "matches": sum(1 for x in out if x["matched"]),
                "source": "local-feed"}


class ForensicsAgent:
    @staticmethod
    def capture(store, incident: dict, *, enforcer=None) -> dict:
        asset = str(incident.get("asset") or "")
        events = incident.get("events") or []
        enforcer = enforcer or _DefaultForensics()
        snapshot = {
            "kind": "forensic_snapshot", "incident_id": incident.get("id"),
            "asset": asset, "captured_at": time.time(),
            "events": [{k: e.get(k) for k in ("id", "ts", "category", "action", "severity",
                                              "host", "user_name", "src_ip", "dst_ip",
                                              "dst_port", "technique", "raw_preview")}
                       for e in events[:500]],
            "incident_timeline": store.list_timeline(incident.get("id") or ""),
            "process_state": enforcer.process_snapshot(),
            "network_state": enforcer.network_snapshot(),
        }
        body = json.dumps(snapshot, default=str)
        ev_id = store.add_evidence("", "forensic_snapshot", asset or str(incident.get("id")),
                                   body)
        return {"evidence_id": ev_id, "events_preserved": len(events),
                "process_count": (snapshot["process_state"] or {}).get("process_count", 0),
                "captured_at": snapshot["captured_at"]}


class _DefaultForensics:
    @staticmethod
    def process_snapshot():
        from .actions import SystemEnforcer
        return SystemEnforcer.process_snapshot()

    @staticmethod
    def network_snapshot():
        from .actions import SystemEnforcer
        return SystemEnforcer.network_snapshot()


class ResponseAgent:
    @staticmethod
    def plan(executor: ResponseExecutor, incident: dict) -> list[dict]:
        return executor.propose_plan(incident=incident)


class ComplianceAgent:
    @staticmethod
    def map(incident: dict) -> dict:
        return compliance_mod.map_incident(incident)


class IncidentManager:
    def __init__(self, store, ctx=None, *, scope: ScopeResolver | None = None,
                 executor: ResponseExecutor | None = None):
        self.store = store
        self.ctx = ctx
        self.scope = scope or ScopeResolver(ctx=ctx, store=store)
        self.executor = executor or ResponseExecutor(store, ctx, scope=self.scope)

    # ------------------------------------------------------------------
    # open
    # ------------------------------------------------------------------
    def open_from_alert(self, alert_id: str, *, group: dict | None = None,
                        actor: str = "defender") -> dict | None:
        alert = self.store.get_alert(alert_id)
        if not alert:
            raise KeyError(f"alert not found: {alert_id}")
        asset = str(alert.get("asset") or "")
        scope_res = self.scope.resolve(asset)
        if not alert.get("in_scope", True) or not scope_res.get("in_scope"):
            self.store.append_audit(actor, "incident_refused_out_of_scope", asset,
                                    "out of scope, no action taken",
                                    detail={"alert_id": alert_id, "scope": scope_res})
            try:
                self.store.update_alert(alert_id, status="out_of_scope")
            except Exception:
                pass
            return None
        if alert.get("incident_id"):
            existing = self.store.get_incident(alert["incident_id"])
            if existing:
                return existing
        events = self.store.events_by_ids(alert.get("event_ids") or [])
        evidence_body = json.dumps({
            "alert": alert, "events": [{k: e.get(k) for k in (
                "id", "ts", "category", "action", "severity", "host", "asset", "user_name",
                "process", "src_ip", "dst_ip", "dst_port", "technique", "raw_preview")}
                for e in events], "group": group or {},
        }, default=str)
        ev_id = self.store.add_evidence("", "alert_evidence", alert_id, evidence_body)
        tech = normalize_technique(str(alert.get("mitre_technique") or ""))
        summary = (f"{alert.get('title')} on {alert.get('asset')} "
                   f"(technique {tech or 'unmapped'}, confidence "
                   f"{float(alert.get('confidence') or 0):.2f})")
        iid = self.store.create_incident({
            "title": str(alert.get("title") or "Security alert"),
            "severity": str(alert.get("severity") or "medium"),
            "status": "new", "confidence": float(alert.get("confidence") or 0),
            "asset": str(alert.get("asset") or ""), "owner_agent": "defender",
            "summary": summary, "evidence_ids": [ev_id],
            "related_alerts": [alert_id],
        })
        for e in events:
            if e.get("id"):
                self.store.link_incident_event(iid, e["id"], role="observed")
        self.store.update_alert(alert_id, incident_id=iid, status="in_incident")
        self.store.add_timeline(iid, observed=summary, technique=tech,
                                action="alert triaged -> incident opened", tier="SAFE",
                                reversal="", evidence_id=ev_id, actor="triage_agent")
        try:
            inc = self.store.transition_incident(iid, "triaging", evidence_id=ev_id,
                                                 note="auto-opened from alert")
        except Exception:
            inc = self.store.get_incident(iid)
        self.store.append_audit(actor, "incident_opened", str(alert.get("asset") or ""),
                                summary, ev_id, detail={"incident_id": iid, "alert_id": alert_id,
                                                        "technique": tech})
        return self.store.get_incident(iid)

    def open_manual(self, *, target: str, title: str = "Manual incident", severity: str = "medium",
                    summary: str = "", observed: str = "", actor: str = "operator") -> dict:
        if not self.scope.is_in_scope(target):
            self.store.append_audit(actor, "incident_refused_out_of_scope", target,
                                    "out of scope, no action taken")
            raise PermissionError("out of scope, no action taken")
        body = json.dumps({"title": title, "target": target, "summary": summary,
                           "observed": observed, "ts": time.time()}, default=str)
        ev_id = self.store.add_evidence("", "incident_evidence", target, body)
        iid = self.store.create_incident({
            "title": title, "severity": severity, "status": "new", "confidence": 0.5,
            "asset": target, "summary": summary, "evidence_ids": [ev_id]})
        self.store.add_timeline(iid, observed=observed or summary or title, technique="",
                                action="incident opened manually", tier="SAFE",
                                reversal="", evidence_id=ev_id, actor=actor)
        self.store.transition_incident(iid, "triaging", evidence_id=ev_id, note="manual open")
        self.store.append_audit(actor, "incident_opened", target, title, ev_id,
                                detail={"incident_id": iid, "manual": True})
        return self.store.get_incident(iid)

    # ------------------------------------------------------------------
    # blue agents / lifecycle
    # ------------------------------------------------------------------
    def triage(self, incident_id: str, *, actor: str = "triage_agent") -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        res = TriageAgent.run(self.store, inc, executor=self.executor)
        ev_id = self.store.add_evidence("", "triage", incident_id,
                                        json.dumps(res, default=str))
        self.store.update_incident(incident_id, severity=res["severity"],
                                   confidence=res["confidence"], summary=res["summary"])
        self.store.add_timeline(incident_id, observed=res["summary"],
                                technique=", ".join(res["techniques"]),
                                action="triaged: " + ", ".join(
                                    f"{a['action']}({a['risk']})" for a in res["suggested_actions"]),
                                tier="SAFE", reversal="", evidence_id=ev_id, actor=actor)
        if inc.get("status") == "new":
            self.store.transition_incident(incident_id, "triaging", evidence_id=ev_id,
                                           note="triage completed")
        res["evidence_id"] = ev_id
        self.store.append_audit(actor, "incident_triaged", str(inc.get("asset") or ""),
                                res["summary"], ev_id, detail={"incident_id": incident_id})
        return res

    def investigate(self, incident_id: str, *, actor: str = "investigation_agent") -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        res = InvestigationAgent.run(self.store, inc, scope=self.scope)
        ev_id = self.store.add_evidence("", "investigation", incident_id,
                                        json.dumps(res, default=str))
        for item in res["timeline"][:25]:
            self.store.add_timeline(
                incident_id,
                observed=f"{item.get('action')} on {item.get('host') or '-'} "
                         f"by {item.get('user') or '-'} ({item.get('message', '')[:120]})",
                technique=str(item.get("technique") or ""),
                action="investigated event", tier="SAFE", reversal="",
                evidence_id=ev_id, actor=actor)
        self.store.add_timeline(incident_id, observed=res["root_cause"],
                                technique=", ".join(res["techniques"]),
                                action="root-cause hypothesis established",
                                tier="SAFE", reversal="", evidence_id=ev_id, actor=actor)
        comp = compliance_mod.map_incident(inc)
        self.store.update_incident(incident_id, root_cause=res["root_cause"],
                                   impact_json=res["impact"], compliance_json=comp,
                                   summary=(inc.get("summary") or "") + f" Root cause: {res['root_cause']}.")
        status = inc.get("status")
        if status == "triaging":
            self.store.transition_incident(incident_id, "investigating", evidence_id=ev_id,
                                           note="investigation completed")
        res["evidence_id"] = ev_id
        res["compliance"] = comp
        self.store.append_audit(actor, "incident_investigated", str(inc.get("asset") or ""),
                                res["root_cause"], ev_id,
                                detail={"incident_id": incident_id,
                                        "techniques": res["techniques"]})
        return res

    def snapshot(self, incident_id: str, *, actor: str = "forensics_agent") -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        res = ForensicsAgent.capture(self.store, inc,
                                     enforcer=self.executor.enforcer if self.executor else None)
        self.store.add_timeline(incident_id,
                                observed=f"volatile evidence captured ({res['events_preserved']} events, "
                                         f"{res['process_count']} processes)",
                                technique="", action="forensic snapshot preserved", tier="SAFE",
                                reversal="", evidence_id=res["evidence_id"], actor=actor)
        self.store.append_audit(actor, "forensic_snapshot", str(inc.get("asset") or ""),
                                "pre-containment evidence preserved", res["evidence_id"],
                                detail={"incident_id": incident_id})
        return res

    def contain(self, incident_id: str, *, plan: list[dict] | None = None,
                confidence: float = 0.9, actor: str = "response_agent") -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        if inc.get("status") in ("new",):
            self.triage(incident_id)
            inc = self.store.get_incident(incident_id) or inc
        if inc.get("status") == "triaging":
            self.investigate(incident_id)
            inc = self.store.get_incident(incident_id) or inc
        # Snapshot evidence BEFORE any containment step touches state.
        snap = self.snapshot(incident_id, actor="forensics_agent")
        if plan is None:
            plan = self.executor.propose_plan(incident=inc)
        results = self.executor.execute_plan(plan, incident_id=incident_id,
                                             confidence=confidence, actor=actor)
        executed = [r for r in results if r.get("ok") and r.get("outcome") in ("executed", "verified")
                    and r.get("action") not in ("snapshot_evidence", "notify_user", "raise_priority",
                                                "enrich_ioc", "increase_logging")]
        ev_id = self.store.add_evidence(
            "", "containment", incident_id,
            json.dumps({"plan": plan, "results": results, "snapshot": snap}, default=str))
        if executed and inc.get("status") == "investigating":
            ev_for_transition = next((r.get("evidence_id") for r in executed if r.get("evidence_id")),
                                     ev_id) or ev_id
            try:
                self.store.transition_incident(incident_id, "contained",
                                               evidence_id=ev_for_transition,
                                               note="containment action verified")
            except Exception:
                pass
        awaiting = [r for r in results if r.get("outcome") == "awaiting_approval"]
        proposed = [r for r in results if r.get("outcome") == "proposed"]
        self.store.append_audit(actor, "incident_containment_attempted",
                                str(inc.get("asset") or ""),
                                f"executed={len(executed)} awaiting_approval={len(awaiting)} "
                                f"proposed={len(proposed)}", ev_id,
                                detail={"incident_id": incident_id})
        return {"incident_id": incident_id, "results": results,
                "executed": len(executed), "awaiting_approval": len(awaiting),
                "proposed": len(proposed), "evidence_id": ev_id,
                "snapshot_evidence_id": snap.get("evidence_id"),
                "status": (self.store.get_incident(incident_id) or {}).get("status")}

    def approve_response(self, approval_id: str, *, decision: str = "approved",
                         actor: str = "operator") -> dict:
        """Operator approves/denies a queued CAUTION response, then executes it."""
        ap = self.executor.approve(approval_id, decision, actor=actor)
        if decision != "approved":
            return {"ok": True, "decision": decision, "approval": ap}
        pending = [ra for ra in self.store.list_response_actions(limit=500)
                   if ra.get("approval_id") == approval_id and
                   ra.get("outcome") in ("awaiting_approval", "approved")]
        results = []
        for ra in pending:
            detail = ra.get("detail") or {}
            params = detail.get("params") or {}
            res = self.executor.execute(
                ra["action"], incident_id=ra.get("incident_id") or "",
                target=ra.get("target") or "", params=params,
                confidence=float(detail.get("risk", {}).get("confidence", 0.9) or 0.9),
                actor=actor, reasoning=ra.get("reasoning") or "",
                approval_id=approval_id)
            results.append(res)
            inc_id = ra.get("incident_id") or ""
            if res.get("ok") and inc_id:
                inc = self.store.get_incident(inc_id)
                if inc and inc.get("status") == "investigating":
                    ev_id = res.get("evidence_id") or self.store.add_evidence(
                        "", "containment", inc_id, json.dumps(res, default=str))
                    try:
                        self.store.transition_incident(inc_id, "contained",
                                                       evidence_id=ev_id,
                                                       note="approved containment executed")
                    except Exception:
                        pass
        return {"ok": any(r.get("ok") for r in results) if results else False,
                "decision": decision, "approval": ap, "results": results}

    def _transition_with_evidence(self, incident_id: str, target: str, note: str,
                                  kind: str, actor: str, evidence_id: str = "") -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        ev_id = evidence_id
        if not ev_id:
            ev_id = self.store.add_evidence(
                "", kind, incident_id,
                json.dumps({"incident_id": incident_id, "target": target, "note": note,
                            "actor": actor, "ts": time.time()}, default=str))
        else:
            if not self.store.get_evidence(ev_id):
                raise PermissionError(f"evidence not found: {ev_id}")
        self.store.add_timeline(incident_id, observed=note, technique="",
                                action=f"status -> {target}", tier="SAFE", reversal="",
                                evidence_id=ev_id, actor=actor)
        updated = self.store.transition_incident(incident_id, target, evidence_id=ev_id, note=note)
        self.store.append_audit(actor, f"incident_{target}", str(inc.get("asset") or ""),
                                note, ev_id, detail={"incident_id": incident_id})
        return updated

    def eradicate(self, incident_id: str, *, note: str = "root cause eradicated",
                  evidence_id: str = "", actor: str = "response_agent") -> dict:
        return self._transition_with_evidence(incident_id, "eradicated", note, "eradication",
                                              actor, evidence_id)

    def recover(self, incident_id: str, *, note: str = "service restored and verified",
                evidence_id: str = "", actor: str = "recovery_agent") -> dict:
        return self._transition_with_evidence(incident_id, "recovered", note, "recovery",
                                              actor, evidence_id)

    def close(self, incident_id: str, *, note: str = "post-incident review complete",
              evidence_id: str = "", actor: str = "operator") -> dict:
        return self._transition_with_evidence(incident_id, "closed", note, "closure",
                                              actor, evidence_id)

    def mark_false_positive(self, incident_id: str, *, note: str = "reviewed as false positive",
                            evidence_id: str = "", actor: str = "operator") -> dict:
        return self._transition_with_evidence(incident_id, "false_positive", note,
                                              "false_positive_review", actor, evidence_id)

    # ------------------------------------------------------------------
    # views
    # ------------------------------------------------------------------
    def timeline(self, incident_id: str) -> list[dict]:
        return self.store.list_timeline(incident_id)

    def compliance(self, incident_id: str) -> dict:
        inc = self.store.get_incident(incident_id)
        if not inc:
            raise KeyError(f"incident not found: {incident_id}")
        alerts = [self.store.get_alert(a) for a in (inc.get("related_alerts") or []) if a]
        return compliance_mod.map_incident(inc, alerts=[a for a in alerts if a],
                                           actions=inc.get("response_actions") or [])

    def board(self) -> dict:
        incidents = self.store.list_incidents(limit=200)
        columns = {s: [] for s in ("new", "triaging", "investigating", "contained",
                                   "eradicated", "recovered", "closed", "false_positive")}
        for inc in incidents:
            columns.setdefault(inc.get("status") or "new", []).append(inc)
        return {"columns": columns, "counts": self.store.incident_counts(),
                "alerts": self.store.alert_counts()}
