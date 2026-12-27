"""Closed-loop, event-driven autonomous planner (replaces the one-shot DAG).

Each wake-up reads durable state (goal, assessment graph, todolist, recent
traces, findings + lifecycle, budgets, approvals), optionally enriched with
relevant skills and target memory, and emits typed intents:

    recon, probe, exploit_attempt, verify, retest, escalate_chain,
    seek_alternative, conclude

Workers execute intents concurrently. Every completion writes back a trace,
graph edges, evidence links, todolist updates and budgets. Findings follow the
fail-closed lifecycle:

    suspected -> confirmed -> verified -> retested -> fixed | still_present | regressed

A finding only becomes ``verified`` through replay of trace/raw-byte-bound
evidence; retests replay the same proof and diff the response. When a finding
is confirmed the planner schedules ``verify``; when verified it schedules
``retest`` (and one ``escalate_chain`` over the asset graph).

Resume: all state lives in SQLite. ``resume(assessment_id)`` requeues any
intent left ``running`` by a killed process and wakes the planner again.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.parse
from dataclasses import dataclass, field

from .agents import HANDLERS, Context, _capture_evidence_for_finding, _validate_host_arg
from .dag import Task, TaskGraph, TaskStatus
from .execution import RAW_SOCKET_TOOLS
from .progress import HYPOTHESIS_TERMINAL, ProgressMetrics, progress_reasons
from .security import wrap_untrusted

INTENT_KINDS = ("recon", "probe", "exploit_attempt", "verify", "retest",
                "escalate_chain", "seek_alternative", "conclude")
ACTIVE_INTENT_STATUSES = ("queued", "running", "awaiting_approval")
VERIFIED_LIFECYCLE = ("verified", "reported", "retested", "fixed", "still_present", "regressed")
TERMINAL_LIFECYCLE = ("fixed", "still_present", "regressed")
TECHNIQUES = ("xss", "sqli", "open_redirect", "path_traversal", "api_exposure")
# Tool classes that need an explicit HITL approval before a probe may run even
# in autonomous ("auto") mode. Passive recon / normal HTTP checks stay on the
# existing scope + policy + sandbox path.
ACTIVE_TOOLS = {"sqlmap", "hydra", "medusa", "john", "hashcat", "dalfox", "wpscan",
                "nikto", "ffuf", "gobuster", "nuclei", "masscan"}
_DANGEROUS_FLAGS = ("--os-shell", "--os-pwn", "--file-read", "--file-write", "--sql-shell",
                    "--script", "--script=vuln", "--script=exploit", "--risk", "--level")


def planner_task_id(aid: str) -> str:
    return "P-" + str(aid or "")


def graph_from_store(store, aid: str) -> TaskGraph:
    """Rebuild a TaskGraph view from durable task rows (for legacy consumers)."""
    g = TaskGraph()
    for row in store.list_tasks(aid, limit=2000):
        try:
            payload = json.loads(row.get("payload_json") or "{}")
        except Exception:
            payload = {}
        result = None
        raw = row.get("result_json")
        if raw:
            try:
                result = json.loads(raw) if isinstance(raw, str) else raw
            except Exception:
                result = None
        try:
            st = TaskStatus(row.get("status") or "pending")
        except Exception:
            st = TaskStatus.PENDING
        t = Task(objective=row.get("objective") or "", agent_type=row.get("agent_type") or "",
                 task_id=row["id"], scope_id=aid, status=st,
                 payload=payload if isinstance(payload, dict) else {}, result=result,
                 error=row.get("error") or "", attempts=int(row.get("attempts") or 0))
        g.tasks[t.task_id] = t
    return g


def _safe_json(raw, default):
    try:
        v = json.loads(raw) if isinstance(raw, str) else raw
        return v if v is not None else default
    except Exception:
        return default


@dataclass
class WakeSnapshot:
    """Evidence-only view of durable state at one planner wake-up."""
    assessment_id: str
    task_id: str
    objective: str
    targets: list[str]
    graph: dict
    todolist: list[dict]
    intents: list[dict]
    traces: list[dict]
    findings: list[dict]
    budget: dict
    approvals: list[dict]
    memory: list[dict] = field(default_factory=list)
    skills: list[dict] = field(default_factory=list)
    evidence_count: int = 0
    completed_hypotheses: int = 0
    coverage: dict = field(default_factory=dict)
    assets: list[dict] = field(default_factory=list)
    prior_proofs: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "assessment_id": self.assessment_id, "task_id": self.task_id,
            "objective": self.objective, "targets": list(self.targets),
            "graph_stats": {"nodes": len(self.graph.get("nodes") or []),
                            "edges": len(self.graph.get("edges") or [])},
            "todolist": self.todolist, "intents": [
                {"id": i.get("id"), "kind": i.get("kind"), "status": i.get("status"),
                 "target": i.get("target")} for i in self.intents],
            "recent_traces": len(self.traces), "findings": [
                {"id": f.get("id"), "title": f.get("title"), "status": f.get("status"),
                 "retest_state": f.get("retest_state")} for f in self.findings],
            "budget": self.budget, "approvals_pending": sum(
                1 for a in self.approvals if a.get("status") == "pending"),
            "memory_notes": len(self.memory), "skills": [s.get("name") for s in self.skills],
            "evidence_count": self.evidence_count,
            "completed_hypotheses": self.completed_hypotheses,
            "coverage": dict(self.coverage),
            "asset_count": len(self.assets),
            "prior_proofs": [
                {"target": p.get("target"),
                 "proved_findings": len(p.get("proved_findings") or []),
                 "tested_params": len(p.get("tested_params") or []),
                 "prior_attempts": len(p.get("prior_attempts") or [])}
                for p in (self.prior_proofs or [])],
        }


class AutonomousLoop:
    """Closed-loop planner + bounded parallel workers with durable resume."""

    def __init__(self, ctx: Context, *, max_parallel: int = 4, on_event=None,
                 max_wakeups: int = 16, max_no_progress: int = 2, summary_fn=None,
                 worker_timeout: float = 0.0):
        self.ctx = ctx
        self.max_parallel = max(1, int(max_parallel or 4))
        self.on_event = on_event or (lambda *a: None)
        self.max_wakeups = max(1, int(max_wakeups))
        self.max_no_progress = max(1, int(max_no_progress))
        self._summary_fn = summary_fn
        # Per-worker wall-clock cap (0 = rely on the task wall-clock budget).
        self.worker_timeout = max(0.0, float(worker_timeout or 0.0))
        self.stop_reason = ""
        self._chief_planner = None
        try:
            self.ctx.on_event = self.on_event
        except Exception:
            pass

    # ------------------------------------------------------------------
    # public entry points
    # ------------------------------------------------------------------
    async def run(self, objective: str, targets: list[str], *, max_turns: int = 0,
                  max_tool_calls: int = 0, max_tokens: int = 0, max_requests: int = 0,
                  max_wall_s: float = 0.0, no_bootstrap: bool = False,
                  rate_per_sec: float = 0.0, host_concurrency: int = 0) -> dict:
        targets = [str(t).strip() for t in (targets or []) if str(t).strip()]
        if not targets:
            raise ValueError("at least one target is required")
        aid = self.ctx.store.create_assessment(objective, {"targets": targets})
        proxy = await self._start_recording_proxy(aid)
        try:
            return await self._drive(aid, objective, targets, max_turns=max_turns,
                                     max_tool_calls=max_tool_calls, max_tokens=max_tokens,
                                     max_requests=max_requests, max_wall_s=max_wall_s,
                                     no_bootstrap=no_bootstrap, rate_per_sec=rate_per_sec,
                                     host_concurrency=host_concurrency, fresh=True)
        finally:
            await self._stop_recording_proxy(proxy)

    async def resume(self, aid: str, *, no_bootstrap: bool = True, **budget) -> dict:
        """Continue a persisted assessment after restart / approval decision."""
        a = self.ctx.store.get_assessment(aid)
        if not a:
            raise KeyError(f"assessment not found: {aid}")
        ptid = planner_task_id(aid)
        row = self.ctx.store.get_task(ptid)
        if not row:
            raise KeyError(f"no planner state for assessment {aid}")
        payload = _safe_json(row.get("payload_json"), {})
        objective = payload.get("objective") or a.get("objective") or "assessment"
        targets = payload.get("targets") or (a.get("scope") or {}).get("targets") or []
        # Crash recovery: any intent left running is requeued (idempotent workers).
        requeued = 0
        for it in self.ctx.store.list_intents(ptid, status="running"):
            self.ctx.store.set_intent_status(it["id"], "queued", error="requeued after restart")
            requeued += 1
        if requeued:
            payload["recoveries"] = int(payload.get("recoveries") or 0) + requeued
            self.ctx.store.put_task(aid, {
                "task_id": ptid, "agent_type": "planner", "objective": objective[:400],
                "status": "running", "payload": payload, "attempts": 0, "goal": objective[:400]})
        self.ctx.store.set_assessment_status(aid, "running")
        proxy = await self._start_recording_proxy(aid)
        try:
            return await self._drive(aid, objective, list(targets), no_bootstrap=no_bootstrap,
                                     fresh=False, **budget)
        finally:
            await self._stop_recording_proxy(proxy)

    async def _start_recording_proxy(self, aid: str):
        """Start a per-assessment recording egress proxy for sandboxed tools."""
        sup = getattr(self.ctx, "supervisor", None)
        traffic = getattr(self.ctx, "traffic", None)
        egress = getattr(self.ctx, "egress", None)
        if sup is None or traffic is None or egress is None:
            return None
        try:
            from .traffic import RecordingProxy
            proxy = RecordingProxy(traffic, egress, getattr(self.ctx, "governor", None),
                                   assessment_id=aid, task_id=planner_task_id(aid),
                                   source="sandbox-proxy", mitm=True)
            await proxy.start()
            if hasattr(sup, "set_proxy"):
                sup.set_proxy(proxy.url, ca_bundle=getattr(proxy, "ca_cert_path", ""))
            self._recording_proxy = proxy
            self._emit("egress_proxy", f"recording proxy on {proxy.url}")
            return proxy
        except Exception as e:
            self._emit("egress_proxy", f"recording proxy unavailable: {type(e).__name__}: {e}"[:200])
            return None

    async def _stop_recording_proxy(self, proxy) -> None:
        if proxy is None:
            return
        try:
            sup = getattr(self.ctx, "supervisor", None)
            if hasattr(sup, "set_proxy"):
                sup.set_proxy("")
        except Exception:
            pass
        try:
            await proxy.close()
        except Exception:
            pass

    @staticmethod
    def task_id_for(aid: str) -> str:
        return planner_task_id(aid)

    # ------------------------------------------------------------------
    # driver
    # ------------------------------------------------------------------
    async def _drive(self, aid: str, objective: str, targets: list[str], *,
                     max_turns: int = 0, max_tool_calls: int = 0, max_tokens: int = 0,
                     max_requests: int = 0, max_wall_s: float = 0.0, no_bootstrap: bool = False,
                     rate_per_sec: float = 0.0, host_concurrency: int = 0, fresh: bool = False) -> dict:
        store = self.ctx.store
        ptid = planner_task_id(aid)
        row = store.get_task(ptid)
        payload: dict = {}
        if row:
            payload = _safe_json(row.get("payload_json"), {})
            objective = payload.get("objective") or objective
            targets = payload.get("targets") or targets
        else:
            payload = {"planner": True, "objective": objective, "targets": list(targets),
                       "wakeups": 0, "no_progress": 0, "last_sig": ""}
            store.put_task(aid, {"task_id": ptid, "agent_type": "planner",
                                 "objective": objective[:400], "status": "running",
                                 "payload": payload, "attempts": 0, "goal": objective[:400]})
        # Budgets: created once, never reset by resume.
        budget = store.get_budget(ptid)
        if budget is None:
            s = getattr(self.ctx, "settings", None)
            default_req = int(getattr(s, "request_budget", 450) or 450)
            # Default turn cap covers every wake-up plus the final conclude wake.
            default_turns = int(max_turns or max(12, self.max_wakeups + 2))
            budget = store.create_budget(
                ptid, aid,
                max_turns=default_turns,
                max_tool_calls=int(max_tool_calls or 24),
                max_tokens=int(max_tokens or 0),
                max_requests=int(max_requests or default_req),
                max_wall_s=float(max_wall_s or 0.0),
                rate_per_sec=float(rate_per_sec or 0.0),
                host_concurrency=int(host_concurrency or 0))
            payload["budget_requested"] = True
        # Global governance knobs: rate + per-host concurrency are ceilings
        # shared by ALL concurrent workers (never per-worker unbounded).
        try:
            gov = getattr(self.ctx, "governor", None)
            if gov is not None:
                rate = float(budget.get("rate_per_sec") or rate_per_sec or 0.0)
                hc = int(budget.get("host_concurrency") or host_concurrency or 0)
                if rate > 0:
                    gov.rate = max(0.05, rate)
                if hc > 0:
                    gov.concurrency = max(1, hc)
        except Exception:
            pass

        # Bootstrap context (environment, tool discovery, research) once.
        if not payload.get("bootstrapped"):
            if not no_bootstrap:
                await self._bootstrap(aid, objective, targets)
            payload["bootstrapped"] = True
            store.put_task(aid, {"task_id": ptid, "agent_type": "planner",
                                 "objective": objective[:400], "status": "running",
                                 "payload": payload, "attempts": 0, "goal": objective[:400]})
        self._ensure_todo(aid, ptid, objective, targets)

        wakeups = int(payload.get("wakeups") or 0)
        no_progress = int(payload.get("no_progress") or 0)
        last_sig = str(payload.get("last_sig") or "")
        self.stop_reason = ""
        concluded_reason = ""
        while True:
            exhausted, why = store.budget_exhausted(ptid)
            if exhausted:
                self.stop_reason = f"budget: {why}"
                break
            if wakeups >= self.max_wakeups:
                self.stop_reason = "max_wakeups"
                break
            wakeups += 1
            store.increment_budget(ptid, turns=1)
            self._resolve_approval_waiters(aid, ptid)

            snap = self._snapshot(aid, ptid, objective, targets)
            metrics = self._progress_metrics(snap)
            sig = metrics.signature()
            prev_metrics = None
            raw_prev = payload.get("last_metrics")
            if isinstance(raw_prev, dict):
                try:
                    prev_metrics = ProgressMetrics(**raw_prev)
                except Exception:
                    prev_metrics = None
            if sig == last_sig:
                no_progress += 1
                self._emit("planner_progress", f"wake {wakeups}: no durable progress "
                                               f"(stall {no_progress}/{self.max_no_progress})")
            else:
                no_progress = 0
                last_sig = sig
                reasons = progress_reasons(prev_metrics, metrics)
                if reasons and reasons != ["initial-snapshot"]:
                    self._emit("planner_progress", f"wake {wakeups}: progress " + ", ".join(reasons))
            self._sync_todo(snap)
            payload.update({"wakeups": wakeups, "no_progress": no_progress, "last_sig": last_sig,
                            "last_metrics": metrics.to_dict()})
            self._persist_state(aid, ptid, objective, payload)
            self._emit("planner_wake", f"wake {wakeups}: {len(snap.findings)} finding(s), "
                                       f"{len(snap.graph.get('nodes') or [])} node(s), "
                                       f"budget {self._budget_line(snap.budget)}")

            specs = await self._plan_async(snap, no_progress, aid=aid, ptid=ptid)
            for spec in specs:
                if spec.get("kind") not in INTENT_KINDS:
                    continue
                iid = store.add_intent(
                    ptid, aid, spec["kind"], spec.get("target", ""), spec.get("objective", ""),
                    payload=spec.get("payload") or {}, priority=int(spec.get("priority", 5)),
                    parent_id=spec.get("parent_id", ""))
                if iid:
                    self._emit("planner_intent", f"queued {spec['kind']} for {spec.get('target', '')} "
                                                f"({spec.get('objective', '')[:120]})")
                    step_id = str((spec.get("payload") or {}).get("step_id") or "")
                    if step_id.startswith("exploit:"):
                        try:
                            store.set_todo_item(ptid, step_id, spec.get("objective", step_id)[:300],
                                                "pending", owner="planner", order=60)
                        except Exception:
                            pass

            self._resolve_approval_waiters(aid, ptid)
            active = store.list_intents(ptid, status="running")
            if active:
                # A previous run left running intents only if resume missed them; reset.
                for it in active:
                    store.set_intent_status(it["id"], "queued", error="requeued")
            queued = store.list_intents(ptid, status="queued", limit=1000)
            queued.sort(key=lambda i: (int(i.get("priority") or 0), float(i.get("created") or 0)))
            claiming = queued[: self.max_parallel]
            if not claiming:
                waiting = store.list_intents(ptid, status="awaiting_approval")
                if waiting:
                    self.stop_reason = "awaiting_approval"
                    self._emit("planner_wait", f"{len(waiting)} intent(s) await human approval")
                    break
                # No work queued or waiting. If the planner emitted nothing and
                # progress is stalled, loop wake-ups until exhaustion threshold.
                if no_progress >= self.max_no_progress:
                    # Planner should have emitted conclude; be defensive.
                    store.add_intent(ptid, aid, "conclude", "", "exhausted: no progress",
                                     payload={"reason": "exhausted: no new graph edges or evidence",
                                              "proved": False}, priority=9)
                    continue
                # Breathe: persist and wake again to check for exhaustion.
                await asyncio.sleep(0.01)
                continue

            # Claim + approval gate + execute claimed batch concurrently.
            claimed: list[dict] = []
            for it in claiming:
                claimed_it = store.claim_next_intent(ptid, worker="planner")
                if not claimed_it or claimed_it["id"] != it["id"]:
                    # Another intent with equal priority got claimed instead; fetch it.
                    claimed_it = claimed_it or None
                if not claimed_it:
                    break
                decision, approval_id = self._approval_gate(claimed_it, aid, ptid)
                if decision == "parked":
                    store.set_intent_status(claimed_it["id"], "awaiting_approval",
                                            result={"approval_id": approval_id, "parked": True},
                                            error="awaiting human approval")
                    self._update_todo_for_intent(claimed_it, "blocked")
                    self._emit("approval_needed", f"{claimed_it['kind']} {claimed_it['target']} "
                                                  f"awaits approval {approval_id}")
                    continue
                if decision == "denied":
                    store.finish_intent(claimed_it["id"], "denied", result=None,
                                        error="approval denied")
                    self._update_todo_for_intent(claimed_it, "failed")
                    self._record_intent_trace(aid, ptid, claimed_it, "denied",
                                              {"intent_id": claimed_it["id"], "ok": False,
                                               "error": "approval denied"})
                    continue
                claimed.append(claimed_it)

            if not claimed:
                # Everything claimed was parked/denied; loop again to inspect.
                continue

            self._persist_state(aid, ptid, objective, payload)
            self._update_todo_for_intent_batch(claimed, "in_progress")
            concluded_reason = await self._run_batch(claimed, aid, ptid, objective)
            if concluded_reason:
                self.stop_reason = concluded_reason
                break
            # Persist after batch; next wake reads fresh evidence.
            self._persist_state(aid, ptid, objective, payload)

        # Mark any still-queued/running work when stopping.
        terminal_status = "complete" if (
            self.stop_reason.startswith(("proved", "exhausted", "max_wakeups")) or
            "proved" in self.stop_reason or "exhausted" in self.stop_reason) else (
            "awaiting_approval" if self.stop_reason == "awaiting_approval" else "paused")
        store.set_assessment_status(aid, "complete" if terminal_status == "complete" else "running")
        payload["stop_reason"] = self.stop_reason
        self._persist_state(aid, ptid, objective, payload)
        # Planner task final row (keeps planning state discoverable).
        planner_row = store.get_task(ptid) or {}
        planner_payload = _safe_json((planner_row or {}).get("payload_json"), payload)
        planner_payload["stop_reason"] = self.stop_reason
        store.put_task(aid, {
            "task_id": ptid, "agent_type": "planner", "objective": objective[:400],
            "status": "completed" if terminal_status == "complete" else "paused",
            "payload": planner_payload,
            "result": {"stop_reason": self.stop_reason, "state": terminal_status,
                       "wakeups": wakeups, "no_progress": no_progress,
                       "goal_proved": "proved" in self.stop_reason,
                       "todo_counts": store.todo_counts(ptid),
                       "intents": store.intent_counts(ptid)},
            "attempts": 0, "goal": objective[:400]})
        return await self._finalize(aid, ptid, objective, targets, terminal_status)

    async def _run_batch(self, claimed: list[dict], aid: str, ptid: str,
                         objective: str) -> str:
        """Run claimed intents concurrently with per-completion write-back.

        * Every completion writes its trace/evidence/graph edges to SQLite
          IMMEDIATELY, so sibling workers still running can consume the new
          knowledge (shared exploration graph) without waiting for the batch.
        * A failing/timed-out worker only ends its own branch (status
          ``exhausted`` + reason); siblings keep running.
        * The aggregate task budget (tool calls, requests, tokens, wall-clock
          deadline) is a ceiling across ALL concurrent workers combined:
          units are atomically reserved before dispatch, and remaining
          siblings are cancelled + marked exhausted if the ceiling is reached.
        """
        store = self.ctx.store
        concluded_reason = ""
        tasks: dict[asyncio.Task, dict] = {}
        for it in claimed:
            ex, why = store.budget_exhausted(ptid)
            if ex:
                self._write_back(aid, ptid, objective, it,
                                 {"ok": False, "exhausted": True,
                                  "error": f"budget exhausted before dispatch: {why}",
                                  "requests": 0})
                continue
            t = asyncio.create_task(self._run_intent_guarded(it, aid, ptid, objective))
            tasks[t] = it
        pending = set(tasks)
        while pending:
            deadline = float((store.get_budget(ptid) or {}).get("deadline") or 0.0)
            timeout = max(0.0, deadline - time.time()) if deadline else None
            done, pending = await asyncio.wait(pending, timeout=timeout,
                                               return_when=asyncio.FIRST_COMPLETED)
            if not done:
                for t in list(pending):
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for t in pending:
                    self._write_back(aid, ptid, objective, tasks[t],
                                     {"ok": False, "exhausted": True,
                                      "error": "wall-clock budget exhausted while worker running",
                                      "requests": 0})
                break
            for t in done:
                it = tasks[t]
                try:
                    res = t.result()
                except asyncio.CancelledError:
                    res = {"ok": False, "exhausted": True, "error": "worker cancelled", "requests": 0}
                except Exception as e:
                    res = {"ok": False, "exhausted": True,
                           "error": f"{type(e).__name__}: {e}", "requests": 0}
                if not isinstance(res, dict):
                    res = {"ok": False, "exhausted": True,
                           "error": "worker returned an invalid result", "requests": 0}
                # Immediate shared write-back (trace, evidence, graph, todo).
                self._write_back(aid, ptid, objective, it, res)
                if res.get("concluded"):
                    concluded_reason = str(res.get("reason") or "concluded")
            if pending:
                # Units for already-dispatched workers were atomically reserved
                # before they started, so let them finish.  Only a wall-clock
                # deadline or an unreservable token ceiling cancels siblings.
                b = store.get_budget(ptid) or {}
                deadline = float(b.get("deadline") or 0.0)
                tok_cap = int(b.get("max_tokens") or 0)
                tok_used = int(b.get("tokens_used") or 0)
                if (deadline and time.time() >= deadline) or (tok_cap and tok_used >= tok_cap):
                    why = "wall-clock deadline exceeded" if deadline and time.time() >= deadline else "token budget exhausted"
                    for t in list(pending):
                        t.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                    for t in pending:
                        self._write_back(aid, ptid, objective, tasks[t],
                                         {"ok": False, "exhausted": True,
                                          "error": f"global budget exhausted while siblings running: {why}",
                                          "requests": 0})
                    break
        return concluded_reason

    # ------------------------------------------------------------------
    # snapshot / planner
    # ------------------------------------------------------------------
    def _snapshot(self, aid: str, ptid: str, objective: str, targets: list[str]) -> WakeSnapshot:
        store = self.ctx.store
        graph = store.graph(aid)
        findings = store.finding_records(aid, include_suspected=True)
        mem: list[dict] = []
        skills: list[dict] = []
        try:
            from .extensibility import relevant_memory, load_planner_skills
            mem = relevant_memory(store, objective, targets, limit=5)
            skills = load_planner_skills(getattr(self.ctx, "settings", None), objective, targets, limit=5)
        except Exception:
            pass
        try:
            hyp = store.hypothesis_counts(ptid)
            completed_hyp = sum(v for k, v in hyp.items() if k in HYPOTHESIS_TERMINAL)
        except Exception:
            completed_hyp = 0
        try:
            evidence_count = store.evidence_count(aid)
        except Exception:
            evidence_count = 0
        try:
            coverage = store.coverage_counts(aid)
        except Exception:
            coverage = {}
        assets: list[dict] = []
        seen_assets: set[str] = set()
        prior_proofs: list[dict] = []
        for t in targets:
            try:
                ac = store.asset_context(t, limit=300)
            except Exception:
                ac = {}
            try:
                for a in store.list_assets(t, limit=200):
                    if a.get("id") not in seen_assets:
                        seen_assets.add(a.get("id"))
                        assets.append(a)
            except Exception:
                pass
            # Anchor-linked prior knowledge: what was already tried/proved on
            # this asset by previous assessments (never re-discovered from zero).
            prior_proofs.append({
                "target": t,
                "proved_findings": [
                    {"id": f.get("id"), "title": f.get("title"),
                     "severity": f.get("severity"), "status": f.get("status"),
                     "evidence_ids": f.get("evidence_ids") or []}
                    for f in (ac.get("proved_findings") or [])][:20],
                "tested_params": (ac.get("tested_params") or [])[:50],
                "prior_attempts": [
                    a for a in (ac.get("prior_attempts") or [])
                    if str(a.get("assessment_id") or "") != str(aid)][:100],
            })
        return WakeSnapshot(
            assessment_id=aid, task_id=ptid, objective=objective, targets=list(targets),
            graph=graph, todolist=store.list_todo(ptid),
            intents=store.list_intents(ptid, limit=1000),
            traces=store.list_traces(aid, limit=25), findings=findings,
            budget=store.get_budget(ptid) or {},
            approvals=store.list_approvals(task_id=ptid, limit=200),
            memory=mem, skills=skills,
            evidence_count=evidence_count,
            completed_hypotheses=completed_hyp,
            coverage=coverage,
            assets=assets,
            prior_proofs=prior_proofs)

    @staticmethod
    def _progress_metrics(snap: WakeSnapshot) -> ProgressMetrics:
        return ProgressMetrics.from_snapshot(snap)

    @staticmethod
    def _progress_signature(snap: WakeSnapshot) -> str:
        """Only durable knowledge counts as progress: exploration graph
        nodes/edges, evidence rows, finding lifecycle advancement, completed
        hypotheses and coverage growth (never traces/todos/retries)."""
        return ProgressMetrics.from_snapshot(snap).signature()

    def _budget_line(self, b: dict) -> str:
        if not b:
            return "none"
        return (f"turns {b.get('turns_used', 0)}/{b.get('max_turns', 0)} "
                f"tools {b.get('tool_calls_used', 0)}/{b.get('max_tool_calls', 0)} "
                f"requests {b.get('requests_used', 0)}/{b.get('max_requests', 0)} "
                f"tokens {b.get('tokens_used', 0)}/{b.get('max_tokens', 0)}")

    async def _plan_async(self, snap: WakeSnapshot, no_progress: int, *,
                          aid: str = "", ptid: str = "") -> list[dict]:
        """Deterministic plan + advisory LLM Chief Planner (validated)."""
        det = self._plan(snap, no_progress)
        planner = self._chief_planner
        if planner is None:
            try:
                from .chief_planner import ChiefPlanner
                planner = ChiefPlanner.from_context(self.ctx)
            except Exception:
                planner = None
            self._chief_planner = planner
        if planner is None:
            return det
        store = self.ctx.store
        try:
            usage_before = int((store.usage_summary() or {}).get("total_tokens") or 0)
        except Exception:
            usage_before = 0
        try:
            decision = await planner.propose(snap, det, no_progress=no_progress)
        except Exception as e:
            self._emit("planner_llm_fallback", f"LLM planner error: {type(e).__name__}: {e}"[:240])
            return det
        if decision.source == "llm":
            self._emit("planner_llm",
                       f"LLM chief planner ({decision.provider}/{decision.model}) proposed "
                       f"{len(decision.intents)} intent(s), dropped {len(decision.dropped)}")
        attempted = (decision.source == "llm" or bool(decision.dropped) or
                     decision.reason in ("llm timeout", "llm error", "llm invalid json",
                                         "llm proposed no valid new intents"))
        if attempted:
            if decision.source != "llm":
                self._emit("planner_llm_fallback", f"deterministic fallback: {decision.reason}")
            if decision.dropped:
                self._emit("planner_llm_rejected",
                           "rejected LLM proposals: " + ", ".join(
                               f"{d.get('kind') or '?'}:{d.get('reason')}" for d in decision.dropped[:6]))
            try:
                store.add_trace(
                    aid, task_id=ptid, worker="chief-planner", kind="planner",
                    tool="llm_chief_planner" if decision.source == "llm" else "deterministic_fallback",
                    target=", ".join(snap.targets or [])[:300],
                    status="ok" if decision.source == "llm" else "fallback",
                    preview=(decision.reasoning or decision.reason)[:500],
                    meta={"source": decision.source, "reason": decision.reason,
                          "provider": decision.provider, "model": decision.model,
                          "tokens": decision.tokens, "no_progress": no_progress,
                          "intent_kinds": [s.get("kind") for s in decision.intents],
                          "dropped": decision.dropped[:20]})
            except Exception:
                pass
        try:
            usage_after = int((store.usage_summary() or {}).get("total_tokens") or 0)
            delta = usage_after - usage_before
            if delta > 0:
                store.increment_budget(ptid, tokens=delta)
            elif decision.tokens:
                store.increment_budget(ptid, tokens=decision.tokens)
        except Exception:
            pass
        return decision.intents

    def _plan(self, snap: WakeSnapshot, no_progress: int) -> list[dict]:
        """Deterministic evidence-driven planner. Emits typed intents only."""
        store = self.ctx.store
        aid, ptid = snap.assessment_id, snap.task_id
        todo = {t["step_id"]: t for t in snap.todolist}
        active = [i for i in snap.intents if i.get("status") in ACTIVE_INTENT_STATUSES]
        active_steps = {str((i.get("payload") or {}).get("step_id") or "") for i in active}
        out: list[dict] = []
        targets = snap.targets
        findings = snap.findings
        recon_done: set[str] = set()

        for target in targets:
            step = f"recon:{target}"
            if self._intent_attempted(aid, "recon", target):
                recon_done.add(target)
                continue
            if step in active_steps:
                continue
            td = todo.get(step)
            if td and td.get("status") in ("done", "failed"):
                recon_done.add(target)
                continue
            payload = {"target": target, "url": target, "step_id": step,
                       "tools": ["curl", "dig", "nmap", "openssl", "nuclei"],
                       "prior_traces": len(store.search_traces(target, aid=aid, limit=5)),
                       "prior_assets": len([a for a in (getattr(snap, "assets", None) or [])
                                            if a.get("target") == target])}
            out.append({"kind": "recon", "target": target,
                        "objective": f"Recon and assess {target}",
                        "priority": 1, "payload": payload})

        for f in findings:
            fid = f.get("finding_id") or f.get("id") or ""
            if not fid:
                continue
            st = f.get("status") or "suspected"
            asset = str(f.get("asset") or "")
            if st in ("suspected", "confirmed"):
                step = f"verify:{fid}"
                if step not in active_steps and not self._intent_attempted(aid, "verify", asset, fid):
                    td = todo.get(step)
                    if not (td and td.get("status") in ("done", "failed")):
                        detail = f.get("detail") or {}
                        out.append({
                            "kind": "verify", "target": asset or fid,
                            "objective": f"Verify '{str(f.get('title') or '')[:90]}' with exact reproduction",
                            "priority": 2,
                            "payload": {"finding_id": fid, "step_id": step, "asset": asset,
                                        "exact_reproduction": {
                                            "url": detail.get("url") or asset,
                                            "method": detail.get("method") or "GET",
                                            "param": detail.get("param"),
                                            "payload": detail.get("payload")},
                                        "prior_traces": len(store.search_traces(
                                            f"{asset} {fid}".strip(), aid=aid, limit=5))}})
            elif st in ("verified", "reported"):
                step = f"retest:{fid}"
                if step not in active_steps and not self._intent_attempted(aid, "retest", asset, fid):
                    td = todo.get(step)
                    if not (td and td.get("status") in ("done", "failed")):
                        out.append({
                            "kind": "retest", "target": asset or fid,
                            "objective": f"Retest '{str(f.get('title') or '')[:90]}' by replaying proof",
                            "priority": 3,
                            "payload": {"finding_id": fid, "step_id": step, "asset": asset}})
                estep = f"escalate:{fid}"
                if estep not in active_steps and not self._intent_attempted(aid, "escalate_chain", asset, fid):
                    td = todo.get(estep)
                    if not (td and td.get("status") in ("done", "failed")):
                        out.append({
                            "kind": "escalate_chain", "target": asset or fid,
                            "objective": f"Look for related parameters/chains for '{str(f.get('title') or '')[:80]}'",
                            "priority": 4,
                            "payload": {"finding_id": fid, "step_id": estep, "asset": asset}})

        # Parallel hypothesis fan-out: every discovered endpoint parameter with
        # no finding yet is decomposed into independent technique workers
        # (e.g. XSS / SQLi / open-redirect / traversal) dispatched concurrently.
        # Each technique is its own typed intent so one dead-end never blocks
        # or cancels its siblings.
        if len(out) < self.max_parallel:
            covered_params: set[tuple[str, str]] = set()
            for f in findings:
                detail = f.get("detail") or {}
                furl = str(detail.get("url") or f.get("asset") or "")
                fparam = detail.get("param")
                if furl and fparam:
                    base_u = furl.split("?", 1)[0]
                    covered_params.add((base_u, str(fparam)))
                    covered_params.add((furl.split("?", 1)[0].rstrip("/"), str(fparam)))
            seen_params: set[tuple[str, str]] = set()
            # Cross-assessment anchor knowledge: (url_base, param, technique)
            # already successfully attempted before -> do not duplicate work.
            prior_tested: set[tuple[str, str, str]] = set()
            for pp in (getattr(snap, "prior_proofs", None) or []):
                for pa in (pp.get("prior_attempts") or []):
                    if pa.get("kind") == "exploit_attempt" and pa.get("ok") and pa.get("technique"):
                        purl = str(pa.get("target") or "").split("?", 1)[0].rstrip("/")
                        prior_tested.add((purl, str(pa.get("param") or ""), str(pa.get("technique") or "")))
            graph_nodes = (snap.graph.get("nodes") or [])
            param_nodes = [n for n in graph_nodes if n.get("kind") == "param"]
            # Reuse persistent asset-graph knowledge from prior assessments:
            # parameters discovered for this target before are proposed even
            # if the current exploration graph has not rediscovered them yet.
            known_keys = {str(n.get("node_key") or "") for n in param_nodes}
            for a in (getattr(snap, "assets", None) or []):
                if a.get("kind") == "param":
                    k = str(a.get("key") or "")
                    if k and k not in known_keys:
                        param_nodes.append({"kind": "param", "node_key": k,
                                            "data": a.get("data") or {},
                                            "prior_asset": True})
                        known_keys.add(k)
            budget_left = self.max_parallel - len(out)
            for pn in param_nodes:
                key = str(pn.get("node_key") or "")
                if "#" not in key:
                    continue
                url, param = key.rsplit("#", 1)
                if not url.startswith(("http://", "https://")) or not param:
                    continue
                pkey = (url.split("?", 1)[0].rstrip("/"), param)
                if pkey in covered_params or pkey in seen_params:
                    continue
                seen_params.add(pkey)
                method = str((pn.get("data") or {}).get("method") or "GET")
                for tech in TECHNIQUES:
                    step = f"exploit:{url}#{param}:{tech}"
                    if step in active_steps:
                        continue
                    if self._intent_attempted(aid, "exploit_attempt", url,
                                              technique=tech, require_ok=False):
                        continue
                    if (pkey[0], str(param), tech) in prior_tested:
                        continue  # already proved/tried on this asset before (anchor knowledge)
                    out.append({
                        "kind": "exploit_attempt", "target": url,
                        "objective": f"Test {tech} hypothesis on parameter '{param}' at {url}",
                        "priority": 5,
                        "payload": {"target": url, "url": url, "param": param,
                                    "method": method, "technique": tech, "techniques": [tech],
                                    "tool": "manual", "step_id": step},
                    })
                    budget_left -= 1
                    if budget_left <= 0:
                        break
                if budget_left <= 0:
                    break

        # No actionable intent and nothing running: prove or exhaust (explicit).
        if not out and not active:
            has_findings = bool(findings)
            verified = [f for f in findings if f.get("status") in VERIFIED_LIFECYCLE]
            actionable_todo = [t for t in snap.todolist
                               if t.get("status") not in ("done", "failed") and
                               not t["step_id"].startswith("conclude")]
            all_recon_done = all(t in recon_done for t in targets)
            # Goal proved only when every recorded finding is verified and has
            # completed its retest (terminal lifecycle) and no step is pending.
            if (verified and len(verified) == len(findings) and
                    all(f.get("status") in TERMINAL_LIFECYCLE for f in findings) and
                    not actionable_todo):
                return [{"kind": "conclude", "target": "", "priority": 9,
                         "objective": "Goal proved: verified findings are evidence-bound and retested",
                         "payload": {"step_id": "conclude", "reason": "proved: verified findings retested",
                                     "proved": True}}]
            # Before declaring exhaustion with no findings, try one alternative
            # technique/endpoint, chosen by consulting the trace index.
            if not has_findings and all_recon_done:
                for target in targets:
                    step = f"seek:{target}"
                    td = todo.get(step)
                    if td and td.get("status") in ("done", "failed", "in_progress", "blocked"):
                        continue
                    if step in active_steps:
                        continue
                    if self._intent_attempted(aid, "seek_alternative", target):
                        continue
                    out.append({
                        "kind": "seek_alternative", "target": target,
                        "objective": f"Seek alternative technique for {target} via trace index",
                        "priority": 6,
                        "payload": {"step_id": step, "target": target,
                                    "prior_traces": len(store.search_traces(target, aid=aid, limit=10))}})
                    break
                if out:
                    return out
            if not has_findings and all_recon_done and no_progress >= self.max_no_progress:
                return [{"kind": "conclude", "target": "", "priority": 9,
                         "objective": "Goal exhausted: no new graph edges or evidence",
                         "payload": {"step_id": "conclude",
                                     "reason": f"exhausted: no new graph edges or evidence across "
                                               f"{self.max_no_progress} wake-ups",
                                     "proved": False}}]
            if has_findings and not any(
                    f.get("status") in ("suspected", "confirmed") for f in findings) and not actionable_todo:
                return [{"kind": "conclude", "target": "", "priority": 9,
                         "objective": "Goal exhausted: no actionable steps remain",
                         "payload": {"step_id": "conclude",
                                     "reason": f"exhausted: no actionable steps "
                                               f"({len(verified)} verified, "
                                               f"{len(findings) - len(verified)} unverified)",
                                     "proved": False}}]
            if no_progress >= self.max_no_progress:
                return [{"kind": "conclude", "target": "", "priority": 9,
                         "objective": "Goal exhausted: no new graph edges or evidence",
                         "payload": {"step_id": "conclude",
                                     "reason": f"exhausted: no new graph edges or evidence across "
                                               f"{self.max_no_progress} wake-ups",
                                     "proved": False}}]
            # otherwise return [] and let the loop count another stalled wake.
        return out

    def _intent_attempted(self, aid: str, kind: str, target: str = "", finding_id: str = "",
                          technique: str = "", require_ok: bool = True) -> bool:
        """Trace-index consultation: has this typed intent already run?

        Uses FTS ``search_traces`` first, then a bounded scan of recent intent
        traces because ``finding_id`` lives in ``meta_json`` (not FTS-indexed).
        ``technique`` narrows to one hypothesis/technique worker.
        """
        store = self.ctx.store
        query = " ".join(x for x in (kind, finding_id or target, technique) if x)
        try:
            hits = store.search_traces(query, aid=aid, limit=40)
        except Exception:
            hits = []
        for tr in hits:
            if tr.get("kind") != "intent":
                continue
            m = tr.get("meta") or {}
            if m.get("intent_kind") != kind:
                continue
            if require_ok and not m.get("ok"):
                continue
            if technique and str(m.get("technique") or "") != technique:
                continue
            if finding_id:
                if str(m.get("finding_id") or "") != finding_id:
                    continue
            elif target and str(tr.get("target") or "") != target:
                continue
            return True
        try:
            recent = store.list_traces(aid, limit=400)
        except Exception:
            recent = []
        for tr in recent:
            if tr.get("kind") != "intent":
                continue
            m = tr.get("meta") or {}
            if m.get("intent_kind") != kind:
                continue
            if require_ok and not m.get("ok"):
                continue
            if technique and str(m.get("technique") or "") != technique:
                continue
            if finding_id:
                if str(m.get("finding_id") or "") != finding_id:
                    continue
            elif target and str(tr.get("target") or "") != target:
                continue
            return True
        return False

    # ------------------------------------------------------------------
    # todolist
    # ------------------------------------------------------------------
    def _ensure_todo(self, aid: str, ptid: str, objective: str, targets: list[str]) -> None:
        store = self.ctx.store
        existing = {t["step_id"] for t in store.list_todo(ptid)}
        for i, target in enumerate(targets):
            step = f"recon:{target}"
            if step not in existing:
                store.set_todo_item(ptid, step, f"Recon and assess {target}", "pending",
                                    owner="planner", order=i + 1)
                existing.add(step)
            sstep = f"seek:{target}"
            if sstep not in existing:
                store.set_todo_item(ptid, sstep, f"Seek alternative technique for {target}", "pending",
                                    owner="planner", order=100 + i + 1)
                existing.add(sstep)
        if "conclude" not in existing:
            store.set_todo_item(ptid, "conclude", "Conclude with evidence-bound report", "pending",
                                owner="planner", order=999)

    def _sync_todo(self, snap: WakeSnapshot) -> None:
        store = self.ctx.store
        ptid, aid = snap.task_id, snap.assessment_id
        todo = {t["step_id"]: t for t in snap.todolist}
        order = 50
        # Findings -> verify / retest steps (escalate only once verified).
        for f in snap.findings:
            fid = f.get("finding_id") or f.get("id") or ""
            if not fid:
                continue
            title = str(f.get("title") or "finding")[:70]
            fst = f.get("status") or "suspected"
            items = [("verify", f"Verify: {title}"), ("retest", f"Retest: {title}")]
            if fst in ("verified", "reported") or f"escalate:{fid}" in todo:
                items.append(("escalate", f"Escalate: {title}"))
            for prefix, label in items:
                step = f"{prefix}:{fid}"
                if step not in todo:
                    store.set_todo_item(ptid, step, label, "pending",
                                        owner="planner", order=order)
                    todo[step] = {"step_id": step, "status": "pending"}
                    order += 1
        # Recon / seek completion from the trace index; no seek needed once a
        # finding exists for the assessment.
        for target in snap.targets:
            step = f"recon:{target}"
            td = todo.get(step)
            if td and td.get("status") not in ("done", "failed") and self._intent_attempted(
                    aid, "recon", target):
                store.update_todo_status(ptid, step, "done")
                td["status"] = "done"
            sstep = f"seek:{target}"
            sdt = todo.get(sstep)
            if sdt and sdt.get("status") not in ("done", "failed"):
                if snap.findings or self._intent_attempted(aid, "seek_alternative", target):
                    store.update_todo_status(ptid, sstep, "done")
                    sdt["status"] = "done"
        # Reflect active intents and natural completion.
        findings_by_id = {(x.get("finding_id") or x.get("id")): x for x in snap.findings}
        for td in store.list_todo(ptid):
            step = td["step_id"]
            status = td["status"]
            if status in ("done", "failed"):
                continue
            active = next((i for i in snap.intents
                           if (i.get("payload") or {}).get("step_id") == step and
                           i.get("status") in ACTIVE_INTENT_STATUSES), None)
            if active:
                st = {"queued": "pending", "running": "in_progress",
                      "awaiting_approval": "blocked"}.get(active["status"], "pending")
                if st != status:
                    store.update_todo_status(ptid, step, st)
                continue
            if step.startswith(("verify:", "retest:", "escalate:")):
                prefix, fid = step.split(":", 1)
                f = findings_by_id.get(fid)
                if not f:
                    continue
                fst = f.get("status") or "suspected"
                if prefix == "verify" and fst not in ("suspected", "confirmed"):
                    store.update_todo_status(ptid, step, "done")
                elif prefix == "retest" and fst in TERMINAL_LIFECYCLE:
                    store.update_todo_status(ptid, step, "done")
                elif prefix == "escalate" and (
                        fst in TERMINAL_LIFECYCLE or
                        (fst not in ("verified", "reported") and
                         self._intent_attempted(aid, "escalate_chain", "", fid))):
                    store.update_todo_status(ptid, step, "done")

    def _update_todo_for_intent(self, intent: dict, status: str, evidence_id: str = "") -> None:
        step = (intent.get("payload") or {}).get("step_id") or ""
        if not step:
            return
        ptid = intent.get("task_id", "")
        if not self.ctx.store.update_todo_status(ptid, step, status, evidence_id):
            # Keep the durable todolist complete even for intents that were
            # queued directly (e.g. plugins/approvals/tests).
            self.ctx.store.set_todo_item(
                ptid, step, str(intent.get("objective") or step)[:300], status,
                owner="planner", intent_id=str(intent.get("id") or ""),
                evidence_id=evidence_id or "")

    def _update_todo_for_intent_batch(self, intents: list[dict], status: str) -> None:
        for it in intents:
            self._update_todo_for_intent(it, status)

    # ------------------------------------------------------------------
    # state persistence helpers
    # ------------------------------------------------------------------
    def _persist_state(self, aid: str, ptid: str, objective: str, payload: dict) -> None:
        self.ctx.store.put_task(aid, {
            "task_id": ptid, "agent_type": "planner", "objective": objective[:400],
            "status": "running", "payload": payload, "attempts": 0, "goal": objective[:400]})

    def _emit(self, ev: str, msg: str) -> None:
        try:
            self.on_event(ev, msg)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # approvals
    # ------------------------------------------------------------------
    def _approval_required(self, intent: dict) -> bool:
        payload = intent.get("payload") or {}
        if payload.get("requires_approval") or payload.get("needs_root") or payload.get("use_sudo"):
            return True
        argv = [str(x) for x in (payload.get("argv") or [])]
        if not argv:
            return False
        prog = argv[0].rsplit("/", 1)[-1]
        if prog in ACTIVE_TOOLS or prog in RAW_SOCKET_TOOLS:
            return True
        if any(tok in _DANGEROUS_FLAGS for tok in argv[1:]):
            return True
        try:
            d = self.ctx.policy.guard.classify(argv)
            return bool(d.needs_approval or d.level in ("P3", "P4"))
        except Exception:
            return True

    def _approval_gate(self, intent: dict, aid: str, ptid: str) -> tuple[str, str]:
        if not self._approval_required(intent):
            return "ok", ""
        payload = intent.get("payload") or {}
        argv = [str(x) for x in (payload.get("argv") or [])]
        if payload.get("requires_approval") and not argv:
            argv = [str(intent.get("kind") or "intent"), str(intent.get("target") or "")]
        store = self.ctx.store
        decision = store.match_approval(ptid, argv) if argv else None
        if decision == "approved":
            payload["_approval_granted"] = True
            return "ok", ""
        if decision == "denied":
            return "denied", ""
        apid = store.create_approval(ptid, aid, argv, reason=str(intent.get("objective") or "")[:500],
                                     tool=(argv[0] if argv else intent.get("kind", "")))
        return "parked", apid

    def _resolve_approval_waiters(self, aid: str, ptid: str) -> None:
        store = self.ctx.store
        for it in store.list_intents(ptid, status="awaiting_approval", limit=500):
            res = it.get("result") or {}
            apid = res.get("approval_id") or ""
            ap = store.get_approval(apid) if apid else None
            if not ap:
                # Approval row disappeared: keep parked (fail closed).
                continue
            if ap.get("status") == "approved":
                store.set_intent_status(it["id"], "queued", error="")
                self._emit("approval_granted", f"{it['kind']} {it['target']} unblocked by approval {apid}")
            elif ap.get("status") == "denied":
                store.finish_intent(it["id"], "denied", error="approval denied")
                self._update_todo_for_intent(it, "failed")
                self._record_intent_trace(aid, ptid, it, "denied",
                                          {"intent_id": it["id"], "ok": False,
                                           "error": "approval denied"})

    # ------------------------------------------------------------------
    # bootstrap
    # ------------------------------------------------------------------
    async def _bootstrap(self, aid: str, objective: str, targets: list[str]) -> None:
        store = self.ctx.store
        specs = [("BT-env-" + aid, "environment", "Detect environment", {}),
                 ("BT-tools-" + aid, "tool_discovery", "Discover installed and portable tools", {}),
                 ("BT-research-" + aid, "research", f"Research methodology: {objective}",
                  {"query": objective})]

        async def one(tid: str, agent_type: str, obj: str, payload: dict):
            row = {"task_id": tid, "agent_type": agent_type, "objective": obj, "status": "running",
                   "payload": dict(payload, assessment_id=aid), "attempts": 1, "goal": objective[:400]}
            store.put_task(aid, row)
            try:
                t = Task(task_id=tid, agent_type=agent_type, objective=obj, scope_id=aid,
                         payload=dict(payload, assessment_id=aid))
                handler = HANDLERS.get(agent_type)
                if handler is None:
                    raise ValueError(f"no handler {agent_type}")
                res = await handler(t, self.ctx)
                row.update({"status": "completed", "result": res})
            except Exception as e:
                row.update({"status": "failed", "error": f"{type(e).__name__}: {e}"[:500]})
            store.put_task(aid, row)

        await asyncio.gather(*(one(*s) for s in specs), return_exceptions=True)
        # Record the actual isolation level + startup sandbox self-test and the
        # pinned tool manifest hash so the run is reproducible/auditable.
        try:
            sandbox = getattr(getattr(self.ctx, "supervisor", None), "sandbox", None)
            if sandbox is not None:
                from .sandbox import self_test as _sbx_self_test
                st = await _sbx_self_test(sandbox)
                store.add_trace(
                    aid, task_id=planner_task_id(aid), worker="sandbox", kind="isolation",
                    tool="sandbox_self_test", target=", ".join(targets)[:300],
                    status="ok" if st.get("ok") else "degraded",
                    preview=(f"backend={st.get('backend')} isolation={st.get('isolation')} "
                             f"degraded={st.get('degraded')} checks={st.get('checks')}"),
                    meta={"isolation": st})
                self._emit("sandbox_isolation",
                           f"isolation={st.get('isolation')} backend={st.get('backend')} "
                           f"degraded={st.get('degraded')} self_test={'ok' if st.get('ok') else 'FAIL'}")
        except Exception as e:
            self._emit("sandbox_isolation", f"self-test unavailable: {type(e).__name__}")
        try:
            tm = getattr(self.ctx, "tool_manager", None)
            if tm is not None:
                snap = tm.manifest_snapshot()
                store.add_trace(
                    aid, task_id=planner_task_id(aid), worker="planner", kind="tool_manifest",
                    tool="manifest", target="", status="ok",
                    preview=f"manifest_sha256={snap.get('manifest_sha256')} tools={len(snap.get('tools') or [])}",
                    meta=snap)
        except Exception:
            pass
        try:
            store.upsert_asset(",".join(targets), "assessment", aid,
                               {"objective": objective, "targets": targets})
        except Exception:
            pass

    # ------------------------------------------------------------------
    # intent execution
    # ------------------------------------------------------------------
    async def _run_intent_guarded(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        store = self.ctx.store
        iid = intent["id"]
        kind = intent["kind"]
        target = intent.get("target") or ""
        fid = str((intent.get("payload") or {}).get("finding_id") or "")
        t0 = time.time()
        usage_before = 0
        try:
            usage_before = int((store.usage_summary() or {}).get("total_tokens") or 0)
        except Exception:
            pass
        self._emit("intent_start", f"{kind} {target} {('[' + fid + ']') if fid else ''}".strip())
        # Global ceiling check + atomic reservation BEFORE any work starts:
        # concurrent workers share one task budget and cannot overrun it.
        try:
            ex, why = store.budget_exhausted(ptid)
            if not ex:
                ok_res, why = store.try_reserve_budget(ptid, tool_calls=1, requests=1)
                ex = not ok_res
            if ex:
                res = {"ok": False, "exhausted": True, "requests": 0,
                       "error": f"budget exhausted: {why}", "duration_s": 0.0,
                       "intent_id": iid, "intent_kind": kind}
                self._emit("intent_exhausted", f"{kind} {target}: budget exhausted ({why})")
                return res
        except Exception:
            pass
        try:
            if self.worker_timeout > 0:
                try:
                    res = await asyncio.wait_for(
                        self._execute_intent(intent, aid, ptid, objective),
                        timeout=self.worker_timeout)
                except asyncio.TimeoutError:
                    res = {"ok": False, "exhausted": True, "requests": 0,
                           "error": f"worker timeout after {self.worker_timeout}s"}
            else:
                res = await self._execute_intent(intent, aid, ptid, objective)
            if not isinstance(res, dict):
                res = {"value": res}
            err = ""
        except asyncio.CancelledError:
            raise
        except Exception as e:
            res = {"ok": False, "exhausted": True, "error": f"{type(e).__name__}: {e}"}
            err = res["error"]
        # Budgets: requests (1 already reserved) + token delta. Tool calls were
        # reserved atomically before dispatch.
        try:
            reqs = int(res.get("requests") or 0)
            if res.get("route") == "recon":
                reqs = int((res.get("statistics") or {}).get("http_requests") or 0)
            extra_reqs = max(0, reqs - 1)
            if extra_reqs:
                store.increment_budget(ptid, requests=extra_reqs)
            usage_after = int((store.usage_summary() or {}).get("total_tokens") or 0)
            if usage_after > usage_before:
                store.increment_budget(ptid, tokens=usage_after - usage_before)
        except Exception:
            pass
        if res.get("error"):
            res.setdefault("exhausted", True)
        res["duration_s"] = round(time.time() - t0, 3)
        res["intent_id"] = iid
        res["intent_kind"] = kind
        return res

    def _write_back(self, aid: str, ptid: str, objective: str, intent: dict, res: dict) -> None:
        store = self.ctx.store
        iid = intent["id"]
        ok = bool(res.get("ok", "error" not in res or not res.get("error")))
        if res.get("error"):
            ok = False
        # A dead-end/failed/timed-out/budget-exhausted worker ends ONLY its own
        # branch and is recorded as `exhausted` with its reason; siblings are
        # untouched.
        status = "completed" if ok else "exhausted"
        if not ok and not res.get("error"):
            res["error"] = "worker exhausted without reaching its sub-goal"
        summary = {k: v for k, v in res.items() if k not in ("findings", "pages", "stdout", "stderr")}
        try:
            summary["summary"] = json.dumps(res, default=str)[:1200]
        except Exception:
            summary["summary"] = ""
        store.finish_intent(iid, status, result=summary, error=str(res.get("error") or "")[:1000],
                            worker="planner")
        self._update_todo_for_intent(intent, "done" if ok else "failed")
        trace = self._record_intent_trace(aid, ptid, intent, "ok" if ok else "error", {
            "intent_id": iid, "intent_kind": intent["kind"], "ok": ok,
            "finding_id": (intent.get("payload") or {}).get("finding_id", ""),
            "worker_trace": res.get("trace_id") or res.get("worker_trace") or "",
            "error": res.get("error", ""), "technique": (intent.get("payload") or {}).get("technique", ""),
            "param": (intent.get("payload") or {}).get("param", ""),
        }, preview=str(summary.get("summary") or "")[:1500])
        res["intent_trace_id"] = trace
        # Graph write-back from result (worker may have added nodes already).
        try:
            self._graph_write_back(aid, intent, res)
        except Exception:
            pass
        # Rung 5: a missing/unavailable tool is fed back to the planner as a
        # typed seek_alternative intent carrying the capability to substitute.
        if (intent["kind"] in ("exploit_attempt", "probe") and res.get("resolution")
                and not res.get("substituted")):
            r = res.get("resolution") or {}
            if r.get("rung") == 5 or res.get("alternatives"):
                p = intent.get("payload") or {}
                cap = str(r.get("capability") or p.get("capability") or "")
                missing = str(p.get("tool") or r.get("name") or "")
                tgt = str(intent.get("target") or "")
                store.add_intent(
                    ptid, aid, "seek_alternative", tgt,
                    f"Tool {missing or cap} unavailable — substitute alternative technique for {tgt}",
                    payload={"step_id": f"seek:{tgt}", "target": tgt, "capability": cap,
                             "missing_tool": missing, "param": p.get("param")},
                    priority=6, parent_id=iid)
        # escalate_chain requeues follow-up probes for candidate params.
        if intent["kind"] == "escalate_chain" and ok:
            for cand in (res.get("candidates") or [])[:2]:
                if not cand.get("url"):
                    continue
                store.add_intent(
                    ptid, aid, "probe", str(cand["url"]),
                    f"Probe discovered candidate {cand.get('param') or ''} on {cand.get('url')}",
                    payload={"url": cand["url"], "param": cand.get("param"),
                             "method": cand.get("method") or "GET",
                             "techniques": cand.get("techniques") or list(TECHNIQUES[:4]),
                             "step_id": f"probe:{cand.get('url')}#{cand.get('param') or ''}",
                             "parent_intent": iid, "tool": "http"},
                    priority=6, parent_id=iid)
        # seek_alternative can requeue one probe on a previously unprobed asset
        # or substitute an alternative technique when a tool was unavailable.
        if intent["kind"] == "seek_alternative" and ok and res.get("next_target"):
            store.add_intent(
                ptid, aid, "probe", str(res["next_target"]),
                f"Alternative probe on {res['next_target']} (chosen outside prior traces)",
                payload={"url": res["next_target"], "technique": "http_probe",
                         "step_id": f"seek:{intent.get('target')}", "parent_intent": iid,
                         "tool": "http"},
                priority=6, parent_id=iid)
        if intent["kind"] == "seek_alternative" and ok and res.get("alternative"):
            alt = res.get("alternative") or {}
            tech = str(alt.get("alternative_technique") or "")
            target = str(intent.get("target") or "")
            payload = intent.get("payload") or {}
            chosen = ""
            for t in TECHNIQUES:
                if t in tech.lower():
                    chosen = t
                    break
            if target.startswith(("http://", "https://")) and chosen:
                param = str(payload.get("param") or "")
                if param:
                    store.add_intent(
                        ptid, aid, "exploit_attempt", target,
                        f"Substitute technique '{chosen}' ({alt.get('alternative_tool', 'internal')}) for {target}",
                        payload={"target": target, "url": target, "param": param,
                                 "technique": chosen, "techniques": [chosen],
                                 "tool": "manual", "substituted_for": payload.get("missing_tool", ""),
                                 "step_id": f"exploit:{target}#{param}:{chosen}"},
                        priority=6, parent_id=iid)
            elif target.startswith(("http://", "https://")):
                store.add_intent(
                    ptid, aid, "probe", target,
                    f"Substitute manual probe for missing tool {payload.get('missing_tool', '')}".strip(),
                    payload={"url": target, "technique": "http_probe", "tool": "http",
                             "substituted_for": payload.get("missing_tool", ""),
                             "step_id": f"seek:{target}"},
                    priority=6, parent_id=iid)
        self._emit("intent_done", f"{intent['kind']} {intent.get('target', '')} -> {status}")

    def _record_intent_trace(self, aid: str, ptid: str, intent: dict, status: str,
                             meta: dict, preview: str = "") -> str:
        payload = intent.get("payload") or {}
        argv = [intent.get("kind") or "", str(intent.get("target") or "")]
        if payload.get("finding_id"):
            argv.append(str(payload["finding_id"]))
        try:
            return self.ctx.store.add_trace(
                aid, task_id=ptid, worker="planner", kind="intent", tool=str(intent.get("kind") or ""),
                argv=argv, target=str(intent.get("target") or ""), status=status,
                exit_code=0 if status in ("ok", "completed") else 1,
                start_ts=time.time(), end_ts=time.time(),
                preview=(preview or str(intent.get("objective") or ""))[:4000], meta=meta)
        except Exception:
            return ""

    def _graph_write_back(self, aid: str, intent: dict, res: dict) -> None:
        store = self.ctx.store
        kind = intent["kind"]
        target = str(intent.get("target") or "")
        if kind == "recon":
            self._graph_recon(aid, target, res)
        elif kind in ("verify", "retest"):
            fid = str((intent.get("payload") or {}).get("finding_id") or "")
            f = store.get_finding(fid) if fid else None
            if not f:
                return
            fnode = store.ensure_node(aid, "finding", fid, target=str(f.get("asset") or target),
                                      data={"title": f.get("title"), "status": f.get("status"),
                                            "retest_state": f.get("retest_state")})
            for ev in store.finding_evidence(fid)[-3:]:
                enode = store.ensure_node(aid, "evidence", ev["id"], target=str(f.get("asset") or target),
                                          data={"kind": ev.get("kind"), "trace_id": ev.get("trace_id", "")})
                store.add_graph_edge(aid, fnode, enode, "proven_by", evidence_id=ev["id"])
            if kind == "verify" and res.get("verified"):
                # verified finding is attached to the persistent asset graph
                try:
                    tgt = ",".join(json.loads(store.get_assessment(aid)["scope_json"]).get("targets") or [])
                except Exception:
                    tgt = target
                aid_asset = tgt or target
                root = store.upsert_asset(aid_asset, "target", aid_asset, {})
                find_asset = store.upsert_asset(aid_asset, "finding", fid,
                                                {"title": f.get("title"), "severity": f.get("severity")})
                store.add_asset_edge(aid_asset, root, find_asset, "confirmed_finding")
        elif kind in ("probe", "exploit_attempt"):
            self._graph_recon(aid, target, {"pages": [], **res})

    def _graph_recon(self, aid: str, target: str, res: dict) -> None:
        store = self.ctx.store
        root = store.ensure_node(aid, "target", target, target=target,
                                 data={"url": res.get("url") or target})
        assets_target = target
        root_asset = store.upsert_asset(assets_target, "target", target, {"url": res.get("url") or target})
        store.add_anchor(aid, root, root_asset, assets_target)
        pages = res.get("pages") or []
        for p in pages[:80]:
            url = str(p.get("url") or "")
            if not url:
                continue
            ep = store.ensure_node(aid, "endpoint", url, target=target,
                                   data={"status": p.get("status"), "title": p.get("title", "")})
            store.add_graph_edge(aid, root, ep, "discovers")
            a_ep = store.upsert_asset(assets_target, "endpoint", url,
                                      {"status": p.get("status"), "title": p.get("title", "")})
            store.add_asset_edge(assets_target, root_asset, a_ep, "discovers")
            store.add_anchor(aid, ep, a_ep, assets_target)
        for fid in res.get("finding_ids") or []:
            f = store.get_finding(fid)
            if not f:
                continue
            detail = f.get("detail") or {}
            url = str(detail.get("url") or f.get("asset") or target)
            ep_key = str(f.get("asset") or url)
            ep = store.ensure_node(aid, "endpoint", ep_key, target=target, data={"url": ep_key})
            store.add_graph_edge(aid, root, ep, "discovers")
            parent = ep
            param = detail.get("param")
            a_ep0 = store.upsert_asset(assets_target, "endpoint", ep_key, {"url": ep_key})
            store.add_anchor(aid, ep, a_ep0, assets_target)
            if param:
                pnode = store.ensure_node(aid, "param", f"{ep_key}#{param}", target=target,
                                          data={"param": param, "method": detail.get("method", "GET")})
                store.add_graph_edge(aid, ep, pnode, "has_parameter")
                a_param = store.upsert_asset(assets_target, "param", f"{ep_key}#{param}",
                                             {"param": param, "url": ep_key,
                                              "method": detail.get("method", "GET")})
                store.add_asset_edge(assets_target, a_ep0, a_param, "has_parameter")
                store.add_anchor(aid, pnode, a_param, assets_target)
                parent = pnode
            fnode = store.ensure_node(aid, "finding", fid, target=str(f.get("asset") or target),
                                      data={"title": f.get("title"), "severity": f.get("severity"),
                                            "status": f.get("status")})
            ev_id = str(f.get("evidence_reference") or "")
            store.add_graph_edge(aid, parent, fnode, "has_finding", evidence_id=ev_id)
            a_ep = store.upsert_asset(assets_target, "endpoint", ep_key, {"url": ep_key})
            a_f = store.upsert_asset(assets_target, "finding", fid,
                                     {"title": f.get("title"), "severity": f.get("severity")})
            store.add_asset_edge(assets_target, a_ep, a_f, "has_finding", evidence_id=ev_id)
            store.add_anchor(aid, fnode, a_f, assets_target)

    # ------------------------------------------------------------------
    # workers
    # ------------------------------------------------------------------
    async def _execute_intent(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        plugin_name = str(payload.get("plugin") or "").strip()
        if plugin_name:
            # Custom workers are opt-in entry points; they run inside the same
            # typed-intent guard/budget/write-back path and cannot self-verify.
            from .extensibility import load_worker_plugins, run_worker_plugin
            plugins = load_worker_plugins(getattr(self.ctx, "settings", None))
            fn = plugins.get(plugin_name)
            if fn is None:
                raise PermissionError(f"worker plugin {plugin_name!r} is not enabled or installed")
            res = await run_worker_plugin(fn, intent, self.ctx)
            res.setdefault("ok", True)
            res["plugin"] = plugin_name
            return res
        kind = intent["kind"]
        handler = getattr(self, f"_intent_{kind}", None)
        if handler is None:
            raise ValueError(f"unsupported intent kind: {kind}")
        return await handler(intent, aid, ptid, objective)

    async def _intent_recon(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        store = self.ctx.store
        payload = dict(intent.get("payload") or {})
        target = str(payload.get("target") or intent.get("target") or "")
        if not target:
            raise ValueError("recon intent has no target")
        self.ctx.policy.check_target(target)
        is_web = target.startswith(("http://", "https://"))
        agent_type = "web" if is_web else "server"
        handler = HANDLERS.get(agent_type)
        if handler is None:
            raise ValueError(f"no handler for {agent_type}")
        tid = "WT-" + str(intent["id"])[:24]
        task_payload = {"assessment_id": aid, "target": target, "url": target,
                        "intent_id": intent["id"],
                        "tools": payload.get("tools") or ["curl", "dig", "nmap", "openssl"],
                        "objective": objective}
        try:
            if self.ctx.tool_manager is not None:
                task_payload["tool_manifest_sha256"] = self.ctx.tool_manager.manifest_hash()
        except Exception:
            pass
        t = Task(task_id=tid, agent_type=agent_type, objective=f"{agent_type} assessment of {target}",
                 scope_id=aid, payload=task_payload)
        row = {"task_id": tid, "agent_type": agent_type, "objective": t.objective,
               "status": "running", "payload": task_payload, "attempts": 1,
               "goal": objective[:400], "intent_id": intent["id"], "worker": "planner"}
        store.put_task(aid, row)
        try:
            res = await handler(t, self.ctx)
            row.update({"status": "completed", "result": res})
            store.put_task(aid, row)
        except Exception as e:
            row.update({"status": "failed", "error": f"{type(e).__name__}: {e}"[:500]})
            store.put_task(aid, row)
            raise
        finding_ids = self._persist_findings(aid, res.get("findings") or [], default_target=target)
        return {"ok": True, "route": "recon", "worker": agent_type, "url": res.get("url", target),
                "pages": res.get("pages") or [], "statistics": res.get("statistics") or {},
                "llm_summary": res.get("llm_summary", ""), "next_steps": res.get("next_steps") or [],
                "finding_ids": finding_ids, "requests": int((res.get("statistics") or {}).get("http_requests") or 1),
                "worker_task_id": tid}

    def _persist_findings(self, aid: str, findings: list[dict], default_target: str = "") -> list[str]:
        """Persist worker findings; bind captured evidence; lifecycle starts
        suspected -> confirmed only when an evidence row is bound. Verification
        is always a separate planner intent (never auto-promoted here)."""
        store = self.ctx.store
        out: list[str] = []
        for raw in findings:
            if not isinstance(raw, dict):
                continue
            f = dict(raw)
            proof = str(f.pop("proof", "") or "")
            f.setdefault("source_tool", "websec")
            f["evidence_reference"] = str(f.get("evidence_reference") or "")
            if aid and not f["evidence_reference"]:
                ev = _capture_evidence_for_finding(self.ctx, aid, f, proof)
                if ev:
                    f["evidence_reference"] = ev
            # Preserve lifecycle: work on blob with no status, then fail-closed transition.
            f["status"] = "suspected"
            f["validation_status"] = "potential"
            f["verified"] = False
            f.pop("evidence_links", None)
            fid = store.add_finding(aid, f)
            ev_id = f.get("evidence_reference") or ""
            if ev_id and store.get_evidence(ev_id):
                try:
                    store.bind_finding_evidence(fid, ev_id, role="proof")
                    store.transition_finding(fid, "confirmed", ev_id,
                                             note="evidence bound by planner worker")
                except Exception:
                    pass
            out.append(fid)
            # Publish to the shared exploration/asset graph immediately so
            # sibling workers running concurrently can consume the discovery
            # without waiting for this worker's batch to finish.
            try:
                self._publish_finding_graph(aid, fid, store.get_finding(fid) or f, target_hint=default_target)
            except Exception:
                pass
            # Red -> blue bridge: existing alerts on the same asset get a
            # priority boost and the finding is linked in the shared graph.
            try:
                from .detect.engine import link_finding_to_blue
                link_finding_to_blue(store, store.get_finding(fid) or f)
            except Exception:
                pass
        return out

    def _publish_finding_graph(self, aid: str, fid: str, f: dict, *, target_hint: str = "") -> None:
        store = self.ctx.store
        if not fid or not f:
            return
        detail = f.get("detail") or {}
        asset = str(f.get("asset") or target_hint or "")
        url = str(detail.get("url") or asset)
        root_target = target_hint or asset or url
        if not root_target:
            return
        root = store.ensure_node(aid, "target", root_target, target=root_target,
                                 data={"url": root_target})
        root_asset = store.upsert_asset(root_target, "target", root_target, {"url": root_target})
        store.add_anchor(aid, root, root_asset, root_target)
        ep_key = asset or url
        ep = store.ensure_node(aid, "endpoint", ep_key, target=root_target, data={"url": ep_key})
        store.add_graph_edge(aid, root, ep, "discovers")
        a_ep = store.upsert_asset(root_target, "endpoint", ep_key, {"url": ep_key})
        store.add_asset_edge(root_target, root_asset, a_ep, "discovers")
        store.add_anchor(aid, ep, a_ep, root_target)
        parent = ep
        param = detail.get("param")
        if param:
            pkey = f"{ep_key}#{param}"
            pnode = store.ensure_node(aid, "param", pkey, target=root_target,
                                      data={"param": param, "method": detail.get("method", "GET")})
            store.add_graph_edge(aid, ep, pnode, "has_parameter")
            a_param = store.upsert_asset(root_target, "param", pkey,
                                         {"param": param, "url": ep_key,
                                          "method": detail.get("method", "GET")})
            store.add_asset_edge(root_target, a_ep, a_param, "has_parameter")
            store.add_anchor(aid, pnode, a_param, root_target)
            parent = pnode
        fnode = store.ensure_node(aid, "finding", fid, target=str(f.get("asset") or root_target),
                                  data={"title": f.get("title"), "severity": f.get("severity"),
                                        "status": f.get("status")})
        ev_id = str(f.get("evidence_reference") or "")
        store.add_graph_edge(aid, parent, fnode, "has_finding", evidence_id=ev_id)
        a_f = store.upsert_asset(root_target, "finding", fid,
                                 {"title": f.get("title"), "severity": f.get("severity")})
        store.add_asset_edge(root_target, a_ep, a_f, "has_finding", evidence_id=ev_id)
        store.add_anchor(aid, fnode, a_f, root_target)

    def _scratch_dir(self) -> str:
        try:
            d = self.ctx.settings.data_dir / "runs"
            d.mkdir(parents=True, exist_ok=True)
            return str(d)
        except Exception:
            return ""

    def _resolver(self):
        r = getattr(self.ctx, "tool_resolver", None)
        if r is not None:
            return r
        from .privilege_gate import SudoSafetyGate
        from .tool_resolver import ToolResolver
        sup = getattr(self.ctx, "supervisor", None)
        sandbox = getattr(sup, "sandbox", None)
        gate = getattr(self.ctx, "sudo_gate", None)
        if gate is None:
            gate = SudoSafetyGate(runner=sandbox, log=lambda ev, msg: self._emit(ev, msg))
            try:
                self.ctx.sudo_gate = gate
            except Exception:
                pass
        r = ToolResolver(tool_manager=getattr(self.ctx, "tool_manager", None),
                         sudo_gate=gate, runner=sandbox, store=self.ctx.store)
        try:
            self.ctx.tool_resolver = r
        except Exception:
            pass
        return r

    async def _intent_probe(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        target = str(payload.get("target") or intent.get("target") or "")
        if payload.get("argv"):
            return await self._run_argv_intent(intent, aid, ptid, payload)
        if not target.startswith(("http://", "https://")):
            # Non-web probe without argv: use server engine recon worker.
            return await self._intent_recon(intent, aid, ptid, objective)
        self.ctx.policy.check_target(target)
        url = str(payload.get("url") or target)
        param = payload.get("param")
        if param and payload.get("techniques"):
            findings = await self._probe_param(
                aid, ptid, url, str(param), str(payload.get("method") or "GET"),
                list(payload.get("techniques") or []), extra_params=payload.get("params") or {})
            ids = self._persist_findings(aid, findings, default_target=url)
            return {"ok": True, "url": url, "param": param, "finding_ids": ids,
                    "requests": max(1, len(findings) + 3),
                    "note": f"{len(findings)} finding(s) from targeted parameters"}
        ex = await self._http_probe_exchange(aid, ptid, url, method=str(payload.get("method") or "GET"),
                                             data=payload.get("data"), headers=payload.get("headers"))
        return {"ok": not ex.get("error"), "url": url, "exchange_id": ex.get("exchange_id"),
                "trace_id": ex.get("trace_id"), "status": ex.get("status"),
                "error": ex.get("error", ""), "requests": 1,
                "notes": (ex.get("body") or "")[:400]}

    async def _intent_exploit_attempt(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        if payload.get("argv"):
            return await self._run_argv_intent(intent, aid, ptid, payload)
        target = str(payload.get("target") or intent.get("target") or "")
        url = str(payload.get("url") or target)
        if not url.startswith(("http://", "https://")):
            raise ValueError("exploit_attempt requires an http(s) URL or argv")
        self.ctx.policy.check_target(url)
        fid = str(payload.get("finding_id") or "")
        if fid:
            f = self.ctx.store.get_finding(fid)
            if not f:
                raise KeyError(f"finding not found: {fid}")
            detail = f.get("detail") or {}
            url = str(detail.get("url") or f.get("asset") or url)
            param = detail.get("param")
            if param:
                self.ctx.policy.check_target(url)
                findings = await self._probe_param(aid, ptid, str(f.get("asset") or url),
                                                   str(param), str(detail.get("method") or "GET"),
                                                   [str(f.get("category") or "xss")])
                ids = self._persist_findings(aid, findings, default_target=url)
                return {"ok": True, "url": url, "finding_id": fid, "finding_ids": ids,
                        "reproduced": bool(ids), "requests": 4,
                        "note": "re-ran exact probe for the finding parameter"}
        param = payload.get("param")
        techniques = payload.get("techniques") or (
            ["xss", "sqli"] if not payload.get("technique") else [str(payload["technique"])])
        techniques = [t for t in techniques if t in TECHNIQUES]
        # External-tool worker path (e.g. sqlmap / dalfox) goes through the
        # deterministic resolution ladder.  When the tool is unavailable the
        # worker substitutes the capability map's alternative technique instead
        # of stalling, and reports the rung in its result/trace.
        tool = str(payload.get("tool") or "manual").strip()
        resolution: dict | None = None
        if tool and tool not in ("manual", "internal", "http", "python"):
            resolver = self._resolver()
            cap = str(payload.get("capability") or "")
            if not cap:
                try:
                    from .tool_resolver import capability_for_tool
                    cap = capability_for_tool(tool, resolver.capabilities)
                except Exception:
                    cap = ""
            if not cap:
                cap = {"xss": "xss", "sqli": "sqli"}.get(techniques[0] if techniques else "", "web_fuzz")
            scope_check = lambda h: self.ctx.scope_manager.is_allowed(h)[0]  # noqa: E731
            resolution = await resolver.resolve(
                tool, capability=cap, argv=payload.get("argv"),
                approved_install=bool(payload.get("approved_install")),
                approved_sudo=bool(payload.get("_approval_granted") or payload.get("approved_sudo")),
                scratch_dir=self._scratch_dir(), scope_check=scope_check,
                timeout=float(payload.get("timeout") or 60.0),
                needs_root=bool(payload.get("needs_root")),
                aid=aid, task_id=ptid)
            if resolution.get("status") == "resolved" and resolution.get("sudo"):
                sudo = resolution.get("sudo") or {}
                return {"ok": bool(resolution.get("ok")), "url": url,
                        "exit_code": sudo.get("exit_code"), "requests": 0,
                        "resolution": {k: v for k, v in resolution.items() if k != "attempts"},
                        "error": "" if resolution.get("ok") else str(sudo.get("error") or "sudo tool failed")}
            if resolution.get("status") == "resolved" and resolution.get("executable"):
                if payload.get("argv"):
                    new_payload = dict(payload)
                    argv = [str(a) for a in payload["argv"]]
                    argv[0] = resolution["executable"]
                    new_payload["argv"] = argv
                    res = await self._run_argv_intent(intent, aid, ptid, new_payload)
                    res["resolution"] = {k: v for k, v in resolution.items() if k != "attempts"}
                    return res
                # No rendered argv was supplied; continue with manual technique
                # fallback while recording that the tool resolved.
            # Not resolved (unpinned/no-TTY/no candidates/rung 5): fall back to
            # the internal manual technique so this worker still contributes;
            # the planner may also schedule seek_alternative.
            if resolution.get("status") != "resolved":
                if not (param and techniques):
                    return {"ok": False, "exhausted": True, "url": url, "requests": 0,
                            "resolution": {k: v for k, v in resolution.items() if k != "attempts"},
                            "alternatives": resolution.get("alternatives") or {},
                            "error": f"tool {tool!r} unavailable: {resolution.get('reason', '')}"[:400]}
                self._emit("tool_alternative",
                           f"{tool} unavailable (rung {resolution.get('rung')}); "
                           f"using manual {techniques[0]} probe")
        if param and techniques:
            findings = await self._probe_param(aid, ptid, url, str(param),
                                               str(payload.get("method") or "GET"), techniques)
            ids = self._persist_findings(aid, findings, default_target=url)
            out = {"ok": True, "url": url, "param": param, "techniques": techniques,
                   "finding_ids": ids, "requests": max(2, len(findings) + 2)}
            if resolution is not None:
                out["resolution"] = {k: v for k, v in resolution.items() if k != "attempts"}
                out["alternative"] = resolution.get("alternatives") or {}
                out["substituted"] = True
            return out
        ex = await self._http_probe_exchange(aid, ptid, url, method=str(payload.get("method") or "GET"),
                                             data=payload.get("data"), headers=payload.get("headers"))
        out = {"ok": not ex.get("error"), "url": url, "exchange_id": ex.get("exchange_id"),
               "trace_id": ex.get("trace_id"), "status": ex.get("status"),
               "error": ex.get("error", ""), "requests": 1}
        if resolution is not None:
            out["resolution"] = {k: v for k, v in resolution.items() if k != "attempts"}
        return out

    async def _intent_verify(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        fid = str((intent.get("payload") or {}).get("finding_id") or "")
        if not fid:
            raise ValueError("verify intent requires finding_id")
        store = self.ctx.store
        f = store.get_finding(fid)
        if not f:
            raise KeyError(f"finding not found: {fid}")
        if f.get("status") in VERIFIED_LIFECYCLE:
            return {"ok": True, "finding_id": fid, "verified": True, "already": True,
                    "status": f.get("status"), "requests": 0}
        traffic = getattr(self.ctx, "traffic", None)
        if traffic is None:
            return {"ok": False, "finding_id": fid, "verified": False, "reproduced": False,
                    "error": "traffic store unavailable: cannot verify without replayable evidence"}
        from .evidence_validator import EvidenceValidator
        from .traffic import advance_finding
        verdict = await EvidenceValidator.validate(traffic, self.ctx, fid)
        try:
            store.add_trace(
                aid, task_id=ptid, worker="evidence-validator", kind="evidence_validation",
                tool="EvidenceValidator", target=str(f.get("asset") or "")[:300],
                status="verified" if verdict.get("verified") else "rejected",
                preview=("; ".join(verdict.get("reasons") or []) or
                         f"reproduced={verdict.get('checks', {}).get('replay_reproduced')}")[:500],
                meta={k: v for k, v in verdict.items() if k != "replays"})
        except Exception:
            pass
        replays = verdict.get("replays") or []
        if not verdict.get("verified"):
            err = "; ".join(verdict.get("reasons") or [])
            if verdict.get("checks", {}).get("exchange_bound") and not verdict.get("checks", {}).get("replay_reproduced"):
                err = "reproduction did not match the recorded proof"
            return {"ok": False, "finding_id": fid, "verified": False,
                    "status": f.get("status"), "reproduced": False,
                    "replays": replays[:3], "requests": len(replays),
                    "validator": {k: v for k, v in verdict.items() if k != "replays"},
                    "error": err or "evidence validation failed"}
        new_eids = [traffic.evidence_from_exchange(rp["exchange_id"], finding_id=fid)
                    for rp in replays if rp.get("exchange_id")]
        eid = new_eids[0] if new_eids else ""
        if not eid:
            return {"ok": False, "finding_id": fid, "verified": False,
                    "error": "could not bind replay evidence"}
        blob = {k: v for k, v in f.items()
                if k not in ("id", "assessment_id", "finding_id", "status", "retest_state",
                             "verified", "evidence_links", "validation_status")}
        blob["finding_id"] = fid
        blob["validation_status"] = "validated"
        blob["status"] = f.get("status") or "confirmed"
        blob["evidence_reference"] = blob.get("evidence_reference") or eid
        try:
            store.add_finding(aid, blob)
            advance_finding(store, fid, "verified", eid,
                            note="verified by independent EvidenceValidator replay")
        except Exception as e:
            return {"ok": False, "finding_id": fid, "verified": False,
                    "error": f"lifecycle transition failed: {type(e).__name__}: {e}"}
        final = store.get_finding(fid) or {}
        # Purple-team loop: a verified finding emits a Sigma detection rule and
        # links into the shared blue graph (best-effort; never blocks verify).
        try:
            from .detect.engine import DetectionEngine, link_finding_to_blue
            eng = getattr(self, "_blue_engine", None)
            if eng is None:
                eng = DetectionEngine(store, self.ctx)
                self._blue_engine = eng
            link_finding_to_blue(store, final)
            if final.get("status") == "verified":
                eng.rule_from_finding(final)
        except Exception:
            pass
        return {"ok": bool(final.get("status") == "verified"), "finding_id": fid, "verified": True,
                "status": final.get("status"), "reproduced": True,
                "evidence_ids": new_eids[:3], "requests": len(replays),
                "validator": {k: v for k, v in verdict.items() if k != "replays"},
                "replays": replays[:3]}

    async def _intent_retest(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        fid = str((intent.get("payload") or {}).get("finding_id") or "")
        if not fid:
            raise ValueError("retest intent requires finding_id")
        traffic = getattr(self.ctx, "traffic", None)
        if traffic is None:
            raise RuntimeError("traffic store unavailable")
        from .traffic import retest_finding
        res = await retest_finding(traffic, self.ctx, fid)
        out = {k: v for k, v in res.items() if k != "replays"}
        out.update({"ok": True, "requests": max(1, len(res.get("replays") or [])),
                    "replays": [{k: v for k, v in rp.items() if k != "request_body"}
                                for rp in (res.get("replays") or [])[:3]]})
        return out

    async def _intent_escalate_chain(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        fid = str(payload.get("finding_id") or "")
        f = self.ctx.store.get_finding(fid) if fid else None
        if not f:
            return {"ok": True, "candidates": [], "requests": 0}
        store = self.ctx.store
        graph = store.graph(aid)
        asset = str(f.get("asset") or "")
        detail = f.get("detail") or {}
        current_param = detail.get("param")
        base = asset.rstrip("/")
        known_params = set()
        for other in store.finding_records(aid, include_suspected=True):
            if other.get("asset") == asset:
                p = (other.get("detail") or {}).get("param")
                if p:
                    known_params.add(str(p))
        candidates: list[dict] = []
        # Find endpoint + parameter nodes in the exploration graph discovered by recon.
        nodes = graph.get("nodes") or []
        ep_nodes = [n for n in nodes if n.get("kind") == "endpoint" and
                    base and str(n.get("node_key") or "").startswith(base)]
        param_nodes = [n for n in nodes if n.get("kind") == "param"]
        param_by_ep: dict[str, list[str]] = {}
        for pn in param_nodes:
            key = str(pn.get("node_key") or "")
            if "#" in key:
                ep, p = key.rsplit("#", 1)
                param_by_ep.setdefault(ep, []).append(p)
        for ep in ep_nodes:
            ep_url = str(ep.get("node_key") or "")
            for p in sorted(set(param_by_ep.get(ep_url, []))):
                if p == current_param or p in known_params:
                    continue
                candidates.append({"url": ep_url, "param": p, "method": "GET",
                                   "techniques": ["xss", "sqli", "open_redirect", "path_traversal"]})
                if len(candidates) >= 2:
                    break
            if len(candidates) >= 2:
                break
        return {"ok": True, "finding_id": fid, "candidates": candidates, "requests": 0}

    async def _intent_seek_alternative(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        target = str(payload.get("target") or intent.get("target") or "")
        store = self.ctx.store
        # Rung 5 substitution: a tool/capability could not be resolved, so
        # consult the deterministic capability map for an alternative.
        missing_tool = str(payload.get("missing_tool") or "")
        capability = str(payload.get("capability") or "")
        if missing_tool or capability:
            from .tool_resolver import alternatives_for, capability_for_tool
            cap = capability or capability_for_tool(missing_tool)
            alt = alternatives_for(cap)
            return {"ok": True, "target": target, "missing_tool": missing_tool,
                    "capability": cap, "alternative": alt,
                    "note": (f"substitute {alt.get('alternative_technique') or 'internal technique'} "
                             f"for unavailable tool {missing_tool or cap}"),
                    "requests": 0}
        hits = []
        try:
            hits = store.search_traces(target, aid=aid, limit=20)
        except Exception:
            pass
        traced_targets = {str(t.get("target") or "") for t in hits}
        graph = store.graph(aid)
        next_target = ""
        for n in graph.get("nodes") or []:
            if n.get("kind") != "endpoint":
                continue
            url = str(n.get("node_key") or "")
            if not url.startswith(("http://", "https://")):
                continue
            try:
                ok = self.ctx.scope_manager.is_allowed(url)[0]
            except Exception:
                ok = False
            if not ok:
                continue
            if url in traced_targets:
                continue
            if not (url.startswith(target.rstrip("/")) or target in url or url in target):
                continue
            next_target = url
            break
        # Record consulted trace index in the intent's result/meta.
        return {"ok": True, "target": target, "trace_hits": len(hits),
                "search_query": target, "next_target": next_target,
                "note": ("no untraced in-scope endpoint left; technique exhausted"
                         if not next_target else f"alternate endpoint selected: {next_target}"),
                "requests": 0}

    async def _intent_conclude(self, intent: dict, aid: str, ptid: str, objective: str) -> dict:
        payload = intent.get("payload") or {}
        return {"ok": True, "concluded": True, "proved": bool(payload.get("proved")),
                "reason": str(payload.get("reason") or "concluded"), "requests": 0}

    async def _run_argv_intent(self, intent: dict, aid: str, ptid: str, payload: dict) -> dict:
        argv = [str(a) for a in (payload.get("argv") or [])]
        if not argv:
            raise ValueError("argv probe requires a non-empty argv")
        target = str(payload.get("target") or intent.get("target") or "")
        if target:
            self.ctx.policy.check_target(target)
        approved = self._approval_was_granted(intent, aid, ptid, argv)
        decision = self.ctx.policy.check_argv(argv, approved=approved or bool(payload.get("_approval_granted")))
        if not decision.allowed:
            raise PermissionError(f"policy denied {argv[0]}: {decision.reason}")
        if payload.get("use_sudo") or payload.get("needs_root"):
            # Native-TTY sudo path: risk classifier holds the veto, the OS
            # prompts the user, this process never touches the password.
            gate = getattr(self.ctx, "sudo_gate", None)
            if gate is None:
                from .privilege_gate import SudoSafetyGate
                sandbox = getattr(getattr(self.ctx, "supervisor", None), "sandbox", None)
                gate = SudoSafetyGate(runner=sandbox, log=lambda ev, msg: self._emit(ev, msg))
                try:
                    self.ctx.sudo_gate = gate
                except Exception:
                    pass
            scope_check = lambda h: self.ctx.scope_manager.is_allowed(h)[0]  # noqa: E731
            gres = await gate.execute(argv, scratch_dir=self._scratch_dir(),
                                      scope_check=scope_check,
                                      approved=bool(approved or payload.get("_approval_granted")),
                                      reason=str(intent.get("objective") or ""),
                                      timeout=float(payload.get("timeout") or 120.0),
                                      network=bool(payload.get("network", True)))
            out = {"ok": bool(gres.get("ok")), "argv": gres.get("argv") or argv,
                   "exit_code": int(gres.get("exit_code", -1) if gres.get("exit_code") is not None else -1),
                   "timed_out": bool(gres.get("timed_out")), "stdout": "", "stderr": "",
                   "trace_id": "", "requests": 0, "sudo": gres,
                   "risk": gres.get("risk"), "resolution_rung": 3,
                   "error": "" if gres.get("ok") else str(gres.get("error") or gres.get("status") or "sudo failed")}
            return out
        trace = {"aid": aid, "task_id": ptid, "worker": "planner", "kind": "tool",
                 "tool": argv[0], "target": target, "intent_id": intent["id"],
                 "parent_trace_id": str(payload.get("parent_trace_id") or "")}
        res = await self.ctx.supervisor.run(
            argv, timeout=float(payload.get("timeout") or 60.0),
            network=bool(payload.get("network", True)),
            tool_names=payload.get("tools"), trace=trace,
            env=payload.get("env") if isinstance(payload.get("env"), dict) else None)
        return {"ok": res.exit_code == 0 and not res.timed_out, "argv": argv,
                "exit_code": res.exit_code, "timed_out": res.timed_out,
                "stdout": (res.stdout or "")[:4000], "stderr": (res.stderr or "")[:2000],
                "trace_id": getattr(res, "trace_id", ""), "requests": 0,
                "error": ("" if res.exit_code == 0 else (res.stderr or f"exit {res.exit_code}")[:400])}

    def _approval_was_granted(self, intent: dict, aid: str, ptid: str, argv: list[str]) -> bool:
        try:
            ap = self.ctx.store.match_approval(ptid, argv)
            return ap == "approved"
        except Exception:
            return False

    async def _http_probe_exchange(self, aid: str, ptid: str, url: str, *, method: str = "GET",
                                   data=None, headers: dict | None = None,
                                   timeout: float = 15.0) -> dict:
        from .websec_http import HttpSession, normalize_url
        norm = normalize_url(url)
        if not norm:
            raise ValueError(f"invalid http(s) URL: {url!r}")
        self.ctx.policy.check_target(norm)
        try:
            from .auth_sessions import auth_headers_for
            auth_headers = auth_headers_for(getattr(self.ctx, "store", None), norm)
        except Exception:
            auth_headers = {}
        sess = HttpSession(
            self.ctx.scope_manager, norm,
            timeout=min(float(timeout), float(getattr(self.ctx.settings, "web_timeout", 12) or 12)),
            rate=float(getattr(self.ctx.settings, "scan_rate", 8.0) or 8.0),
            capture=getattr(self.ctx, "traffic", None), assessment_id=aid, task_id=ptid,
            egress=getattr(self.ctx, "egress", None), governor=getattr(self.ctx, "governor", None),
            source="planner", extra_headers=auth_headers)
        resp = await sess.request(norm, method=method.upper(), data=data, headers=headers or {},
                                  follow=False, timeout=min(float(timeout), 15.0))
        eid = sess.exchanges[-1] if sess.exchanges else ""
        tid = ""
        if eid and getattr(self.ctx, "traffic", None) is not None:
            ex = self.ctx.traffic.store.get_exchange(eid) or {}
            tid = ex.get("trace_id") or ""
        return {"exchange_id": eid, "trace_id": tid, "status": resp.status,
                "error": resp.error or "", "body": (resp.body or "")[:4000],
                "headers": resp.headers}

    async def _probe_param(self, aid: str, ptid: str, url: str, param: str, method: str,
                           techniques: list[str], extra_params: dict | None = None) -> list[dict]:
        """Run targeted proof-of-concept probes for one parameter via the normal
        scope + egress + capture HTTP session. Returns finding dicts (with proof)."""
        from .websec_active import (Point, _send, probe_open_redirect, probe_path_traversal,
                                    probe_sqli, probe_xss)
        from .websec_http import HttpSession, normalize_url
        base = normalize_url(url)
        if not base:
            raise ValueError(f"invalid URL for probe: {url!r}")
        self.ctx.policy.check_target(base)
        try:
            from .auth_sessions import auth_headers_for
            auth_headers = auth_headers_for(getattr(self.ctx, "store", None), base)
        except Exception:
            auth_headers = {}
        sess = HttpSession(
            self.ctx.scope_manager, base,
            timeout=min(float(getattr(self.ctx.settings, "web_timeout", 12) or 12), 15.0),
            rate=float(getattr(self.ctx.settings, "scan_rate", 8.0) or 8.0),
            capture=getattr(self.ctx, "traffic", None), assessment_id=aid, task_id=ptid,
            egress=getattr(self.ctx, "egress", None), governor=getattr(self.ctx, "governor", None),
            source="planner-probe", extra_headers=auth_headers)
        params = {str(k): str(v) for k, v in (extra_params or {}).items()}
        expected = (url.split("?", 1)[1] if "?" in url else "")
        if not params and expected:
            for pair in expected.split("&"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    params[urllib.parse.unquote(k)] = urllib.parse.unquote(v)
        params.setdefault(param, "1")
        point = Point(url=url.split("?", 1)[0], method=(method or "GET").upper(), params=params,
                      source="planner")
        baseline = await _send(sess, point, {param: "1"})
        if baseline.status == 0:
            return []
        findings: list[dict] = []
        tech = [t for t in techniques if t in ("xss", "sqli", "open_redirect", "path_traversal")]
        if "xss" in tech:
            findings.extend(await probe_xss(sess, point, param))
        if "open_redirect" in tech:
            findings.extend(await probe_open_redirect(sess, point, param))
        if "path_traversal" in tech:
            findings.extend(await probe_path_traversal(sess, point, param))
        if "sqli" in tech:
            findings.extend(await probe_sqli(sess, point, param, baseline))
        return findings

    # ------------------------------------------------------------------
    # finalization
    # ------------------------------------------------------------------
    async def _finalize(self, aid: str, ptid: str, objective: str, targets: list[str],
                        terminal_status: str) -> dict:
        store = self.ctx.store
        tasks = store.list_tasks(aid, limit=2000)
        tg = graph_from_store(store, aid)
        summary, next_steps = "", []
        if terminal_status == "complete":
            if self._summary_fn is not None:
                try:
                    summary, next_steps = await self._summary_fn(aid, objective, targets, tg)
                except Exception:
                    summary, next_steps = "", []
            if not summary:
                findings = store.finding_records(aid, include_suspected=True)
                verified = [f for f in findings if f.get("status") in VERIFIED_LIFECYCLE]
                parts = ", ".join(f"{f.get('severity')} {f.get('title')}" for f in verified[:5])
                summary = (f"Autonomous assessment of {', '.join(targets)} completed with "
                           f"{len(verified)} verified finding(s) and {len(findings)} total observation(s)."
                           + (f" Top: {parts}." if parts else ""))
            if summary or next_steps:
                store.add_evidence(aid, "summary", "executive",
                                   json.dumps({"summary": summary, "next_steps": next_steps},
                                              ensure_ascii=False))
        from .reporting import build_report
        all_findings = store.finding_records(aid, include_suspected=True)
        evidence = store.list_evidence(aid, limit=100000)
        report = build_report({"id": aid, "objective": objective, "status": terminal_status},
                              all_findings, evidence, tasks, include_suspected=False)
        try:
            from .metrics import collect_run_metrics
            prow = store.get_task(ptid) or {}
            ppayload = _safe_json(prow.get("payload_json"), {})
            metrics = collect_run_metrics(
                store, aid, ptid, recoveries=int(ppayload.get("recoveries") or 0))
        except Exception:
            metrics = {}
        try:
            store.add_trace(
                aid, task_id=ptid, worker="planner", kind="metrics", tool="metrics",
                target=", ".join(targets)[:300], status="ok",
                preview=json.dumps(metrics, default=str)[:800], meta=metrics)
        except Exception:
            pass
        # Cross-session continuity: persist a compact, redacted session summary
        # so the next campaign against this target starts from prior knowledge.
        try:
            from .continuity import remember_session
            remember_session(store, aid, objective, targets, all_findings,
                             extra=f"verified={sum(1 for f in all_findings if f.get('status') in VERIFIED_LIFECYCLE)}")
        except Exception:
            pass
        return {
            "assessment_id": aid, "graph": tg, "tasks": tasks,
            "findings": all_findings, "report": report,
            "model_summary": summary, "next_steps": next_steps,
            "planner_task_id": ptid, "stop_reason": self.stop_reason or terminal_status,
            "intents": store.list_intents(ptid, limit=1000),
            "budget": store.get_budget(ptid) or {},
            "todo": store.list_todo(ptid),
            "metrics": metrics,
        }
