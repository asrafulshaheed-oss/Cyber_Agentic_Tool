"""Bounded heterogeneous sub-agent swarm runner.

A *swarm* here is a set of named specialist agents that each perform a
different job for one goal, run concurrently under a semaphore width, record
their own timing/findings/errors, and never let one failure abort the others.

Complexity: O(A) scheduling, memory O(A + total results), A = #agents.
The width bounds simultaneous in-flight jobs (backpressure for CPU, memory,
network rate limits and model API limits).
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Awaitable, Callable


@dataclass
class SwarmAgent:
    name: str          # unique short id, e.g. "xss-agent-1"
    role: str          # human role, e.g. "XSS specialist"
    job: str           # what this sub-agent is responsible for
    run: Callable[[], Awaitable[dict]]  # async callable -> {"findings": [...], ...}
    phase: str = "active"


class SwarmRunner:
    def __init__(self, width: int = 8):
        self.width = max(1, int(width or 1))

    async def run(self, agents: list[SwarmAgent]) -> dict:
        """Run all agents concurrently (bounded by width). Failures are isolated."""
        t0 = time.monotonic()
        sem = asyncio.Semaphore(self.width)
        records: list[dict] = [
            {"name": a.name, "role": a.role, "job": a.job, "phase": a.phase,
             "status": "pending", "elapsed_s": 0.0, "findings": 0, "requests": 0,
             "error": "", "started": 0.0, "finished": 0.0}
            for a in agents
        ]
        results: list[dict] = [{} for _ in agents]
        active_now = 0
        max_active = 0

        async def one(i: int, agent: SwarmAgent):
            nonlocal active_now, max_active
            rec = records[i]
            async with sem:
                active_now += 1
                max_active = max(max_active, active_now)
                rec["status"] = "running"
                rec["started"] = round(time.monotonic() - t0, 3)
                st = time.monotonic()
                try:
                    res = await agent.run()
                    if not isinstance(res, dict):
                        res = {"findings": []}
                    rec["status"] = "completed"
                    rec["findings"] = len(res.get("findings") or [])
                    rec["requests"] = int(res.get("requests") or 0)
                    results[i] = res
                except Exception as e:  # fault isolation: one agent failing never stops the swarm
                    rec["status"] = "failed"
                    rec["error"] = f"{type(e).__name__}: {e}"[:240]
                    results[i] = {"findings": [], "error": rec["error"]}
                finally:
                    rec["elapsed_s"] = round(time.monotonic() - st, 3)
                    rec["finished"] = round(time.monotonic() - t0, 3)
                    active_now -= 1

        await asyncio.gather(*(one(i, a) for i, a in enumerate(agents)))
        elapsed = round(time.monotonic() - t0, 3)
        serial_sum = round(sum(r["elapsed_s"] for r in records), 3)
        findings = []
        for res in results:
            findings.extend(res.get("findings") or [])
        return {
            "results": results,
            "agents": records,
            "width": self.width,
            "elapsed_s": elapsed,
            "serial_sum_s": serial_sum,
            "speedup": round(serial_sum / elapsed, 2) if elapsed > 0 else 0.0,
            "max_concurrent": max_active,
            "completed": sum(1 for r in records if r["status"] == "completed"),
            "failed": sum(1 for r in records if r["status"] == "failed"),
            "findings": findings,
        }
