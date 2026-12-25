"""Task model + dependency DAG.

Graph ops use Kahn topological sort: O(V+E) time, O(V+E) space.
Readiness is tracked with in-degree counters + adjacency lists, so completing
a task releases dependents in O(out-degree) — never rescans all tasks.
Deduplication is a hash set: O(n) expected.
"""
from __future__ import annotations

import enum
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field


class TaskStatus(str, enum.Enum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    RETRYING = "retrying"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


@dataclass
class Task:
    objective: str
    agent_type: str = "recon"
    task_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    parent_task_id: str | None = None
    scope_id: str = ""
    dependencies: list[str] = field(default_factory=list)
    status: TaskStatus = TaskStatus.PENDING
    priority: int = 5  # lower = sooner
    timeout_seconds: float = 120.0
    payload: dict = field(default_factory=dict)
    result: dict | None = None
    error: str = ""
    attempts: int = 0
    max_retries: int = 1

    def dedup_key(self) -> str:
        import hashlib, json
        raw = json.dumps([self.agent_type, self.objective,
                          sorted(self.payload.items())], sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()[:24]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


class DagError(ValueError):
    pass


class TaskGraph:
    def __init__(self):
        self.tasks: dict[str, Task] = {}
        self._children: dict[str, list[str]] = {}   # adjacency list
        self._indegree: dict[str, int] = {}
        self._seen: set[str] = set()

    def add(self, task: Task) -> bool:
        """False if duplicate (same dedup key). O(1) expected."""
        key = task.dedup_key()
        if key in self._seen:
            return False
        for dep in task.dependencies:
            if dep not in self.tasks:
                raise DagError(f"unknown dependency {dep} for task {task.task_id}")
        self._seen.add(key)
        self.tasks[task.task_id] = task
        self._children.setdefault(task.task_id, [])
        self._indegree[task.task_id] = len(task.dependencies)
        for dep in task.dependencies:
            self._children[dep].append(task.task_id)
        return True

    def validate(self) -> None:
        """Cycle check via Kahn: O(V+E). Recomputes from task.dependencies
        (authoritative), so post-add edits cannot smuggle in a cycle."""
        indeg = {tid: 0 for tid in self.tasks}
        children: dict[str, list[str]] = {tid: [] for tid in self.tasks}
        for tid, t in self.tasks.items():
            for dep in t.dependencies:
                if dep not in self.tasks:
                    raise DagError(f"unknown dependency {dep} for task {tid}")
                indeg[tid] += 1
                children[dep].append(tid)
        q = deque([t for t, d in indeg.items() if d == 0])
        seen = 0
        while q:
            n = q.popleft(); seen += 1
            for c in children[n]:
                indeg[c] -= 1
                if indeg[c] == 0:
                    q.append(c)
        if seen != len(self.tasks):
            raise DagError("dependency cycle detected")

    def ready(self) -> list[Task]:
        return [t for t in self.tasks.values()
                if t.status in (TaskStatus.PENDING, TaskStatus.READY) and self._indegree[t.task_id] == 0]

    def mark_completed(self, task_id: str) -> list[str]:
        """Release dependents. O(out-degree)."""
        released = []
        for c in self._children.get(task_id, []):
            self._indegree[c] -= 1
            if self._indegree[c] == 0 and self.tasks[c].status == TaskStatus.PENDING:
                self.tasks[c].status = TaskStatus.READY
                released.append(c)
        return released

    def mark_blocked_dependents(self, task_id: str) -> None:
        """DFS over transitive dependents: O(V+E) worst case, only on failure."""
        stack = list(self._children.get(task_id, []))
        visited: set[str] = set()
        while stack:
            n = stack.pop()
            if n in visited:
                continue
            visited.add(n)
            t = self.tasks[n]
            if t.status == TaskStatus.PENDING:
                t.status = TaskStatus.BLOCKED
            stack.extend(self._children.get(n, []))
