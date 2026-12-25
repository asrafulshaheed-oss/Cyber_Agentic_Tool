#!/usr/bin/env python3
"""Reproducible scheduler / swarm benchmark (no network, stdlib only).

Runs N simulated I/O-bound agent tasks through the real DAG Scheduler at
different max_parallel limits, verifying fault isolation and measuring wall
time, speedup and parallel efficiency. Usage:
    python3 scripts/benchmark_swarm.py
"""
from __future__ import annotations

import asyncio
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.dag import Task, TaskGraph, TaskStatus
from agentic_kali.scheduler import Scheduler
from agentic_kali.swarm import SwarmAgent, SwarmRunner

N_TASKS = 12
IO_SECONDS = 0.25
REPEATS = 3


async def run_once(max_parallel: int, io_seconds: float = IO_SECONDS) -> float:
    g = TaskGraph()
    for i in range(N_TASKS):
        g.add(Task(objective=f"sim-task-{i}", agent_type="research"))

    async def handler(task: Task):
        await asyncio.sleep(io_seconds)
        return {"ok": task.objective}
    t0 = time.perf_counter()
    await Scheduler(g, handler, max_parallel=max_parallel).run()
    elapsed = time.perf_counter() - t0
    assert all(t.status == TaskStatus.COMPLETED for t in g.tasks.values())
    return elapsed


async def fault_isolation() -> dict:
    g = TaskGraph()
    good = Task(objective="good")
    bad = Task(objective="bad")
    child = Task(objective="child-of-bad", dependencies=[bad.task_id])
    sibling = Task(objective="independent")
    for t in (good, bad, child, sibling):
        g.add(t)

    async def handler(task: Task):
        await asyncio.sleep(0.05)
        if task.objective == "bad":
            raise RuntimeError("simulated tool failure")
        return {"ok": True}
    t0 = time.perf_counter()
    await Scheduler(g, handler, max_parallel=4).run()
    return {"elapsed_s": round(time.perf_counter() - t0, 3),
            "good": good.status.value, "bad": bad.status.value,
            "child": child.status.value, "sibling": sibling.status.value,
            "isolated": good.status == TaskStatus.COMPLETED and
                        sibling.status == TaskStatus.COMPLETED and
                        bad.status == TaskStatus.FAILED and
                        child.status == TaskStatus.BLOCKED}


async def main() -> int:
    print(f"# Scheduler swarm benchmark: {N_TASKS} tasks x {IO_SECONDS}s simulated I/O, "
          f"median of {REPEATS} runs")
    print(f"{'max_parallel':>12} | {'median_s':>9} | {'speedup':>8} | {'efficiency':>10}")
    baseline = None
    for mp in (1, 2, 4, 6, 8):
        times = [await run_once(mp) for _ in range(REPEATS)]
        med = statistics.median(times)
        if baseline is None:
            baseline = med
        print(f"{mp:>12} | {med:>9.3f} | {baseline / med:>7.2f}x | {(baseline / med) / mp * 100:>9.1f}%")
    fi = await fault_isolation()
    print("\n# Fault isolation check (scheduler dependency graph)")
    print(fi)

    # --- heterogeneous specialist sub-agent swarm (different jobs per agent) ---
    print("\n# Specialist sub-agent swarm: 24 heterogeneous jobs (0.05s..0.35s), median of 3 runs")
    print(f"{'swarm width':>12} | {'median_s':>9} | {'speedup':>8} | {'efficiency':>10} | {'max_conc':>8}")
    durations = [0.05 + 0.30 * ((i * 7) % 11) / 10.0 for i in range(24)]
    base_sw = None

    async def swarm_once(width: int) -> tuple[float, int]:
        agents = []
        for i, d in enumerate(durations):
            async def job(delay=d, idx=i):
                await asyncio.sleep(delay)
                if idx == 5:
                    raise RuntimeError("simulated specialist failure")
                return {"findings": [{"i": idx}]}
            agents.append(SwarmAgent(f"specialist-{i + 1}", f"role-{i % 6}",
                                     f"different job #{i + 1}", job))
        t0 = time.perf_counter()
        out = await SwarmRunner(width=width).run(agents)
        return time.perf_counter() - t0, out["max_concurrent"]

    for width in (1, 2, 4, 8, 12, 24):
        runs = [await swarm_once(width) for _ in range(REPEATS)]
        med = statistics.median(r[0] for r in runs)
        maxc = max(r[1] for r in runs)
        if base_sw is None:
            base_sw = med
        print(f"{width:>12} | {med:>9.3f} | {base_sw / med:>7.2f}x | {(base_sw / med) / width * 100:>9.1f}% | {maxc:>8}")
    return 0 if fi["isolated"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
