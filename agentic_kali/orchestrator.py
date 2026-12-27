"""Chief Orchestrator: objective -> structured DAG -> bounded parallel run.

Workflow: environment + tool-discovery + research (parallel) ->
web/recon per target (depend on tool-discovery) -> validation -> reporting.
One worker failing blocks only its dependents (scheduler isolation).

Web targets run the full WebSecEngine (crawl, passive checks, DeepSeek
planner, active probes, analyst). A final LLM summary explains findings in
plain language and is stored as evidence for reports/CLI.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json

from .agents import HANDLERS, Context
from .dag import Task, TaskGraph


def _target_kind(target: str) -> tuple[str, str]:
    """Return (agent_type, normalized target).
    URLs -> web engine; IPs/CIDRs/hostnames -> server pentest swarm (which also runs
    the web swarm when web ports are found)."""
    t = (target or "").strip()
    if t.startswith(("http://", "https://")):
        return "web", t
    if t.startswith(("server://", "host://")):
        return "server", t.split("://", 1)[1]
    return "server", t


class Orchestrator:
    def __init__(self, ctx: Context, *, max_parallel: int = 4, on_event=None):
        self.ctx = ctx
        self.max_parallel = max_parallel
        self.on_event = on_event or (lambda *a: None)
        try:
            self.ctx.on_event = self.on_event  # lets deep agents stream stage events
        except Exception:
            pass
        self.last_graph: TaskGraph | None = None

    def plan(self, objective: str, targets: list[str], scope_id: str = "") -> TaskGraph:
        g = TaskGraph()
        env_t = Task(objective="Detect environment", agent_type="environment", scope_id=scope_id, priority=1)
        tool_t = Task(objective="Discover installed tools", agent_type="tool_discovery", scope_id=scope_id, priority=1)
        research_t = Task(objective=f"Research methodology: {objective}", agent_type="research",
                          scope_id=scope_id, priority=2, payload={"query": objective})
        g.add(env_t); g.add(tool_t); g.add(research_t)
        recon_ids = []
        for target in targets:
            kind, tgt = _target_kind(target)
            t = Task(objective=f"{kind} assessment of {tgt}", agent_type=kind,
                     scope_id=scope_id, priority=3, dependencies=[tool_t.task_id],
                     payload={"target": target, "url": tgt, "assessment_id": scope_id})
            if g.add(t):
                recon_ids.append(t.task_id)
        val_t = Task(objective="Validate findings against evidence", agent_type="validation",
                     scope_id=scope_id, priority=4, dependencies=recon_ids,
                     payload={"findings": [], "assessment_id": scope_id})
        g.add(val_t)
        rep_t = Task(objective="Generate evidence-backed report", agent_type="reporting",
                     scope_id=scope_id, priority=5, dependencies=[val_t.task_id],
                     payload={"assessment_id": scope_id, "objective": objective})
        g.add(rep_t)
        g.validate()
        return g

    async def _handler(self, task: Task) -> dict:
        handler = HANDLERS.get(task.agent_type)
        if handler is None:
            raise ValueError(f"no handler for agent_type {task.agent_type}")
        # validation consumes findings produced by upstream recon/web tasks
        if task.agent_type == "validation" and self.last_graph is not None:
            collected = []
            for t in self.last_graph.tasks.values():
                if t.result and t.result.get("findings"):
                    collected.extend(t.result["findings"])
            task.payload["findings"] = collected
        result = await handler(task, self.ctx)
        # persist findings from recon/web (validation re-checks the same rows)
        aid = task.payload.get("assessment_id", "")
        if aid and result.get("findings") and task.agent_type != "validation":
            for f in result["findings"]:
                self._persist_finding(aid, f)
        self.ctx.store.put_task(aid, task.to_dict() | {"result": result})
        return result

    def _persist_finding(self, aid: str, f: dict) -> str:
        """Upsert finding, bind its evidence and auto-verify only when the
        evidence is replayable (trace-bound capture or raw blob)."""
        st = self.ctx.store
        fid = st.add_finding(aid, f)
        ev_id = str(f.get("evidence_reference") or "")
        ev = st.get_evidence(ev_id) if ev_id else None
        if not ev:
            return fid
        try:
            st.bind_finding_evidence(fid, ev_id, role="proof")
        except Exception:
            return fid
        replayable = bool(ev.get("trace_id") or (ev.get("sha256") and ev.get("path")))
        if replayable and f.get("validation_status") == "validated":
            try:
                from .traffic import advance_finding
                advance_finding(st, fid, "verified", ev_id, note="auto-verified: replayable evidence bound")
            except Exception:
                pass
        try:
            from .detect.engine import link_finding_to_blue
            link_finding_to_blue(st, st.get_finding(fid) or f)
        except Exception:
            pass
        return fid

    async def _final_summary(self, aid: str, objective: str, targets: list[str],
                             graph: TaskGraph) -> tuple[str, list[str]]:
        findings = self.ctx.store.list_findings(aid)
        web_stats = {}
        for t in graph.tasks.values():
            if t.agent_type in ("web", "server", "host", "code") and isinstance(t.result, dict):
                web_stats = t.result.get("statistics") or web_stats
        # Keep the prompt a complete, valid JSON list (never cut mid-record):
        # short fields + top findings by severity, trimmed further if needed.
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ordered = sorted(findings, key=lambda f: (
            sev_rank.get(str(f.get("severity", "info")).lower(), 9),
            -float(f.get("confidence", 0) or 0)))
        compact = []
        for f in ordered[:14]:
            d = f.get("detail") or {}
            compact.append({
                "title": str(f.get("title") or "")[:120], "severity": f.get("severity"),
                "asset": str(f.get("asset") or "")[:160], "validation": f.get("validation_status"),
                "param": d.get("param"),
                "explanation": str(f.get("explanation") or "")[:180],
                "impact": str(f.get("impact") or "")[:130],
                "remediation": str(f.get("remediation") or "")[:150],
                "poc": str(f.get("poc") or "")[:110],
            })
        payload = json.dumps(compact, ensure_ascii=False)
        while len(payload) > 9000 and len(compact) > 8:
            compact.pop()
            payload = json.dumps(compact, ensure_ascii=False)
        summary, next_steps = "", []
        try:
            from .models_gateway import RouteRequest
            from .websec_engine import extract_json
            sys_msg = ("You are the lead cybersecurity analyst writing the final assessment summary for a "
                       "complete beginner (zero cybersecurity knowledge). Be concise, accurate, never invent "
                       "findings. Return ONLY strict JSON: "
                       '{"summary": "plain-language executive summary", "next_steps": ["..."]}.')
            user = (f"Objective: {objective}\nTargets: {', '.join(targets)}\n"
                    f"Total findings recorded: {len(findings)}. "
                    f"Findings JSON ({len(compact)} most important, complete records): {payload}\n"
                    f"Scan metrics: {json.dumps(web_stats)[:1200]}\nReturn strict JSON only.")
            r = await self.ctx.router.chat(
                [{"role": "system", "content": sys_msg}, {"role": "user", "content": user}],
                req=RouteRequest(complexity="complex", purpose="summary"), temperature=0.1,
                max_tokens=1400)
            rsn = str(getattr(r, "reasoning", "") or "").strip()
            if rsn:
                try:
                    self.on_event("llm_reasoning", f"[summary] {rsn[:3000]}")
                except Exception:
                    pass
            if r.provider != "mock":
                obj = extract_json(r.text)
                if isinstance(obj, dict):
                    summary = str(obj.get("summary") or "")[:2500]
                    next_steps = [str(x)[:240] for x in (obj.get("next_steps") or [])[:6]]
                elif r.text.strip():
                    summary = r.text.strip()[:1500]
        except Exception as e:
            summary = ""
            next_steps = []
        if not summary:
            sev: dict[str, int] = {}
            for f in findings:
                sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1
            parts = ", ".join(f"{n} {s}" for s, n in sev.items())
            summary = (f"Assessment of {', '.join(targets)} completed with {len(findings)} finding(s)"
                       + (f" ({parts})" if parts else "") + ". Review the findings below for evidence and fixes.")
        return summary, next_steps

    async def run_assessment(self, objective: str, targets: list[str], *, legacy: bool = False,
                             loop_options: dict | None = None, **loop_kwargs) -> dict:
        """Run the closed-loop autonomous planner (default).

        The previous fixed-DAG pipeline remains available via ``legacy=True``
        or ``AGENTIC_KALI_PLANNER=legacy`` for comparison and rollback.
        """
        import os
        if legacy or str(os.environ.get("AGENTIC_KALI_PLANNER", "")).strip().lower() == "legacy":
            return await self.run_legacy_assessment(objective, targets)
        from .planner_loop import AutonomousLoop
        loop = AutonomousLoop(self.ctx, max_parallel=self.max_parallel,
                              on_event=self.on_event,
                              summary_fn=self._final_summary,
                              **(loop_options or {}))
        self.last_loop = loop
        res = await loop.run(objective, targets, **loop_kwargs)
        self.last_graph = res.get("graph")
        return res

    async def run_legacy_assessment(self, objective: str, targets: list[str]) -> dict:
        from .scheduler import Scheduler
        aid = self.ctx.store.create_assessment(objective, {"targets": targets})
        graph = self.plan(objective, targets, scope_id=aid)
        self.last_graph = graph
        # stamp assessment id into env/tool/research payloads for persistence
        for t in graph.tasks.values():
            t.payload.setdefault("assessment_id", aid)
            self.ctx.store.put_task(aid, t.to_dict())
        def _sched_event(ev, d):
            detail = str(d or "")
            if str(ev).startswith("task_"):
                tid = detail.split(":", 1)[0].strip()
                t = graph.tasks.get(tid)
                if t is not None:
                    extra = detail.split(":", 1)[1].strip() if ":" in detail else ""
                    detail = f"{t.agent_type}: {t.objective}" + (f" — {extra}" if extra else "")
            self.on_event(ev, detail)

        sched = Scheduler(graph, self._handler, max_parallel=self.max_parallel,
                          on_event=_sched_event)
        await sched.run()
        # Re-persist FINAL statuses (handlers saved a mid-run snapshot).
        for t in graph.tasks.values():
            self.ctx.store.put_task(aid, t.to_dict())
        self.ctx.store.set_assessment_status(aid, "complete")
        summary, next_steps = await self._final_summary(aid, objective, targets, graph)
        if aid and (summary or next_steps):
            self.ctx.store.add_evidence(
                aid, "summary", "executive",
                json.dumps({"summary": summary, "next_steps": next_steps}, ensure_ascii=False))
        tasks = self.ctx.store.list_tasks(aid)
        findings = self.ctx.store.list_findings(aid)
        evidence = self.ctx.store.list_evidence(aid)
        from .reporting import build_report
        report = build_report({"id": aid, "objective": objective, "status": "complete"},
                              findings, evidence, tasks)
        return {"assessment_id": aid, "graph": graph, "tasks": tasks,
                "findings": findings, "report": report, "model_summary": summary,
                "next_steps": next_steps}


def run_sync(coro_factory):
    return asyncio.run(coro_factory())
