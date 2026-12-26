# Benchmark Results

Environment: Kali Linux x86_64, 4 CPU cores, Python 3.14.11, SQLite (stdlib, WAL),
bubblewrap `/usr/bin/bwrap` available. Measured 2026-12-26 with `perf.bench`
(`time.perf_counter` median over repeats; `tracemalloc` peak traced bytes).
Reproduce: `python3 -m agentic_kali.cli benchmarks` and `python3 -m pytest -q`.

| Benchmark | Repeats | Median | Peak traced |
|---|---|---|---|
| Cache 2000 set/get ops | 5 | 0.0076 s | 183,345 B |
| DAG build 1000-task chain | 3 | 0.0147 s | 686,341 B |
| Store graph: 500 nodes + 499 edges (upsert + ignore) | 3 | 0.0248 s | 27,113 B |
| Store todolist: 500 upserts + 500 status updates | 3 | 0.0157 s | 22,199 B |
| Store traces: 500 inserts + FTS5 search (incl. DB open) | 3 | 0.0509 s | 24,910 B |
| Store traffic: 100 masked exchanges + 100 evidence rows | 3 | 0.0587 s | 165,491 B |

## Notes / honest limitations
- The store benchmarks include creating a fresh SQLite database and schema per repeat, so
  per-operation cost is lower than the total implies; they measure end-to-end local overhead
  for a realistic batch size rather than isolated SQL latency.
- Full offline test suite (2026-12-26): **123 passed in 64.52 s** (`AGENTIC_KALI_OFFLINE=1 python3 -m pytest -q`).
- Earlier baseline (2026-12-25, same host): cache 0.0073 s, DAG 0.0127 s; current numbers are
  within run-to-run noise (DAG slightly higher due to machine load during measurement).
- Not benchmarked here: live multi-target network scans (host/network dependent), LLM latency
  (provider dependent), and end-to-end planner integration wall time (covered functionally by
  `tests/test_planner_loop.py`, which runs a local mock target offline).
