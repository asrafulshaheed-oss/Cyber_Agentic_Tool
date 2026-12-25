# Performance Decisions
- Biggest wins targeted first: parallel independent tasks, dedup/coalescing, context truncation (avoid sending huge pages/outputs to small models) — per performance.md guidance, not exotic data structures.
- LRU+TTL over LFU (recency dominates research/tool metadata freshness); TTL differs per key class (search/fetch 900s default).
- Heap/priority only where sorting is intrinsic (rank, router score — P,n small, sorted() fine).
- No Rust/C++/process pools without profiler evidence. Supervisor subprocess = real tool cost dominates Python overhead.
- Benchmarks reproducible: `agentic-kali benchmarks` (cache 2000 ops, DAG 1000-chain) with tracemalloc peaks; see BENCHMARK_RESULTS.md.
