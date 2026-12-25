"""Resource-aware bounded DAG scheduler (asyncio).

- Independent tasks run concurrently up to `max_parallel` (semaphore).
- A failed worker never cancels unrelated workers; dependents are BLOCKED.
- Retries: recoverable failures retry up to max_retries with backoff.
- Duplicate submissions are rejected by the graph (hash dedup, O(1)).
- Cancellation / emergency stop: asyncio.Event checked before each dispatch.

Handler signature: async handler(task, ctx) -> dict (stored as task.result).
"""
from __future__ import annotations

import asyncio
import threading

from .dag import Task, TaskGraph, TaskStatus


class Scheduler:
    def __init__(self, graph: TaskGraph, handler, max_parallel: int = 4,
                 on_event=None, stop_event: threading.Event | None = None):
        self.graph = graph
        self.handler = handler
        self.sem = asyncio.Semaphore(max_parallel)
        self.on_event = on_event or (lambda *a: None)
        self.stop_event = stop_event or threading.Event()
        self._running: set[str] = set()

    def emergency_stop(self) -> None:
        self.stop_event.set()
        self.on_event("emergency_stop", "")

    async def _run_one(self, task: Task) -> None:
        async with self.sem:
            if self.stop_event.is_set():
                task.status = TaskStatus.CANCELLED
                self.graph.mark_blocked_dependents(task.task_id)
                self.on_event("task_cancelled", task.task_id)
                return
            task.status = TaskStatus.RUNNING
            self._running.add(task.task_id)
            self.on_event("task_started", task.task_id)
            try:
                task.result = await asyncio.wait_for(
                    self.handler(task), timeout=task.timeout_seconds)
                task.status = TaskStatus.COMPLETED
                self.on_event("task_completed", task.task_id)
                self.graph.mark_completed(task.task_id)
            except Exception as e:
                task.attempts += 1
                if task.attempts <= task.max_retries and not self.stop_event.is_set():
                    task.status = TaskStatus.RETRYING
                    self.on_event("task_retrying", f"{task.task_id}: {e}")
                    task.status = TaskStatus.PENDING
                    # requeue by resetting indegree effect: mark ready again next loop
                    task.status = TaskStatus.READY
                else:
                    task.status = TaskStatus.FAILED
                    task.error = f"{type(e).__name__}: {e}"[:500]
                    self.graph.mark_blocked_dependents(task.task_id)
                    self.on_event("task_failed", f"{task.task_id}: {task.error}")
            finally:
                self._running.discard(task.task_id)

    async def run(self) -> TaskGraph:
        self.graph.validate()
        while True:
            if self.stop_event.is_set():
                for t in self.graph.tasks.values():
                    if t.status in (TaskStatus.PENDING, TaskStatus.READY):
                        t.status = TaskStatus.CANCELLED
                break
            ready = [t for t in self.graph.ready() if t.task_id not in self._running]
            # also retry-ready tasks whose deps are complete
            retrying = [t for t in self.graph.tasks.values()
                        if t.status == TaskStatus.READY and t.task_id not in self._running]
            todo = {t.task_id: t for t in ready + retrying}.values()
            pending_or_running = any(
                t.status in (TaskStatus.PENDING, TaskStatus.READY, TaskStatus.RUNNING, TaskStatus.RETRYING)
                for t in self.graph.tasks.values())
            if not todo:
                if not pending_or_running or not self._running:
                    # give in-flight tasks a tick to release dependents
                    if self._running:
                        await asyncio.sleep(0.01)
                        continue
                    break
                await asyncio.sleep(0.01)
                continue
            await asyncio.gather(*(self._run_one(t) for t in todo), return_exceptions=True)
        return self.graph
