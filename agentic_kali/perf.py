"""Performance instrumentation: timings, memory, reproducible micro-benchmarks.

Measurement, not intuition (performance.md section 10/14).
"""
from __future__ import annotations

import cProfile
import io
import pstats
import time
import tracemalloc
from dataclasses import dataclass, field


@dataclass
class Metrics:
    timings: dict[str, list[float]] = field(default_factory=dict)

    def record(self, name: str, seconds: float) -> None:
        self.timings.setdefault(name, []).append(seconds)

    def summary(self) -> dict:
        out = {}
        for k, v in self.timings.items():
            s = sorted(v)
            out[k] = {"count": len(v), "total_s": round(sum(v), 4),
                      "median_s": round(s[len(s) // 2], 6),
                      "p95_s": round(s[min(len(s) - 1, int(len(s) * 0.95))], 6)}
        return out


def bench(fn, repeats: int = 5) -> dict:
    """Run fn `repeats` times; report median/p95 and peak traced memory."""
    times = []
    tracemalloc.start()
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    s = sorted(times)
    return {"repeats": repeats, "median_s": round(s[len(s) // 2], 6),
            "min_s": round(s[0], 6), "peak_traced_bytes": peak}


def profile_text(fn, top: int = 15) -> str:
    pr = cProfile.Profile()
    pr.enable()
    fn()
    pr.disable()
    buf = io.StringIO()
    pstats.Stats(pr, stream=buf).sort_stats("cumulative").print_stats(top)
    return buf.getvalue()
