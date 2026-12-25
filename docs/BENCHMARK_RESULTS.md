# Benchmark Results (2026-12-25, Kali x86_64, 4 cores, Python 3.14)
Reproduce: `python3 cyber-agent.py benchmarks` and `python3 -m pytest tests -q`
| Benchmark | Median | Peak traced |
|---|---|---|
| Cache 2000 set/get ops (x5) | 0.0073 s | 180,777 B |
| DAG build 1000-task chain (x3) | 0.0127 s | 686,621 B |
| Test suite (16 tests) | 0.38 s total | — |
| E2E offline assess (127.0.0.1, mock model, real nmap) | ~2 s, 6/6 tasks completed in parallel waves | DB ~96 KB |
Tool discovery: 15/15 catalog tools installed+version-validated on this Kali host.
Note: numbers are host-specific micro-benchmarks (perf_counter + tracemalloc), not guarantees.
