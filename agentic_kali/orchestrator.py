"""Chief Orchestrator: objective -> structured DAG -> bounded parallel run.

Workflow: environment + tool-discovery + research (parallel) ->
recon/web per target (depend on tool-discovery) -> validation -> reporting.
One worker failing blocks only its dependents (scheduler isolation).
"""
from __future__ import annotations

import asyncio

from .agents import HANDLERS, Context
from .dag import Task, TaskGraph
class Orchestrator:
    def __init__(self, ctx: Context, *, max_parallel: int = 4, on_event=None):
        self.ctx = ctx
        self.max_parallel = max_parallel
        self.on_event = on_event or (lambda *a: None)
        self.last_graph: TaskGraph | None = None

    def plan(self, objective: str, targets: list[str], scope_id: str = "") -> TaskGraph:
        g = TaskGraph()
        env_t = Task(objective="Detect environment", agent_type="environment", scope_id=scope_id, priority=1)
        tool_t = Task(objective="Discover installed tools", agent_type="tool_discovery", scope_id=scope_id, priority=1)
        research_t = Task(objective=f"Research methodology: {objective}", agent_type="research",
                          scope_id=scope_id, priority=2,
                          payload={"query": objective})
        g.add(env_t); g.add(tool_t); g.add(research_t)
        recon_ids = []
        for target in targets:
            kind = "web" if target.startswith(("http://", "https://")) else "recon"
            t = Task(objective=f"{kind} assessment of {target}", agent_type=kind,
                     scope_id=scope_id, priority=3, dependencies=[tool_t.task_id],
                     payload={"target": target, "url": target, "assessment_id": scope_id})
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
        # persist findings from recon/web/validation
        aid = task.payload.get("assessment_id", "")
        if aid and result.get("findings"):
            for f in result["findings"]:
                self.ctx.store.add_finding(aid, f)
        self.ctx.store.put_task(aid, task.to_dict() | {"result": result})
        return result

    async def run_assessment(self, objective: str, targets: list[str]) -> dict:
        from .scheduler import Scheduler
        aid = self.ctx.store.create_assessment(objective, {"targets": targets})
        graph = self.plan(objective, targets, scope_id=aid)
        self.last_graph = graph
        # stamp assessment id into env/tool/research payloads for persistence
        for t in graph.tasks.values():
            t.payload.setdefault("assessment_id", aid)
            self.ctx.store.put_task(aid, t.to_dict())
        sched = Scheduler(graph, self._handler, max_parallel=self.max_parallel,
                          on_event=self.on_event)
        await sched.run()
        # Re-persist FINAL statuses (handlers saved a mid-run snapshot).
        for t in graph.tasks.values():
            self.ctx.store.put_task(aid, t.to_dict())
        self.ctx.store.set_assessment_status(aid, "complete")
        # model summary (mock-safe; sensitive data wrapped/redacted upstream)
        summary = ""
        try:
            from .models_gateway import RouteRequest
            r = await self.ctx.router.chat(
                [{"role": "user", "content": f" objective={objective} targets={targets} "
                                             f"tasks={len(graph.tasks)} Reply with JSON summary."}],
                req=RouteRequest(complexity="simple", privacy_local_only=True))
            summary = r.text[:500]
        except Exception as e:
            summary = f"model summary unavailable: {e}"
        tasks = self.ctx.store.list_tasks(aid)
        findings = self.ctx.store.list_findings(aid)
        evidence = self.ctx.store.list_evidence(aid)
        from .reporting import build_report
        report = build_report({"id": aid, "objective": objective, "status": "complete"},
                              findings, evidence, tasks)
        return {"assessment_id": aid, "graph": graph, "tasks": tasks,
                "findings": findings, "report": report, "model_summary": summary}


def run_sync(coro_factory):
    return asyncio.run(coro_factory())
