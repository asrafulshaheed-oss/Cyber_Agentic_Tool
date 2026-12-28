# Performance Benchmarks (reproducible, stdlib only)

Measurements are taken on the local host with the real pipeline and a temporary SQLite database.
No thresholds are hard-coded into the product; this document records measured results and exact
commands so regressions can be reproduced. See also `docs/BENCHMARK_RESULTS.md` (red/blue live
benchmark round) and `docs/ALGORITHM_COMPLEXITY.md` (asymptotic analysis).

## 1. Blue-team benchmark (`benchmarks/bench_blue.py`)

```bash
python3 benchmarks/bench_blue.py --events 2000 --iocs 2000 --lookups 2000 --alerts 200 --json
```

Measured on Kali Linux, Python 3.14.11 (single CPU-only process, offline):

| Metric | Workload | Result |
|---|---|---|
| Streaming ingestion (`ingest_stream`, auth lines) | 2,000 lines / 100-line batches | 0.258 s wall -> **7,757 events/s**; 1,000 new events (rest deduped); 0 malformed; 3.46 MB DB growth |
| Detection evaluation (`engine.evaluate`, 27 rules + baselines) | 2,000 canonical process events | 1.064 s -> **0.532 ms/event** (1,880 events/s), 0 signals on benign set |
| IOC enrichment (`ThreatIntel.enrich_event`) | 2,000 indicators, hot match | **82.5 us/lookup** hot, **79.8 us/lookup** cold (~12,100 lookups/s); 4,000 hits over 2,000 hot lookups |
| IOC enrichment cold miss | 2,000 lookups | 79.8 us/lookup; 0 hits |
| Alert burst (`engine.ingest`, critical reverse-shell events) | 200 events | 0.096 s -> **2,080 events/s**; 1 deduped alert (96 ms for the alerting burst) |
| Process memory | end of run | ~42 MB RSS (peak host process includes all four workloads) |
| CPU time | all workloads | ~1.96 s process CPU |

Notes:
- The alert burst demonstrates duplicate suppression: 200 identical-asset events within the
  correlation window collapse to one alert/incident-worthy detection. `ms_per_alert` in the JSON
  is therefore the burst-to-single-alert latency, not per-unique-asset alerting.
- Hot vs cold IOC lookup is nearly identical because candidate extraction + revision check
  dominate once indicators are cached in O(1) dict form.

## 2. Existing local micro-benchmarks (`cyber-agent.py benchmarks`)

Measured medians from the earlier round (still runnable):

| Benchmark | Result |
|---|---|
| Cache 2000 ops | 0.0074 s |
| 1000-task DAG | 0.0129–0.0147 s |
| Store graph 500 nodes+edges | 0.0248–0.029 s |
| 500 todolist set+update | 0.0157 s |
| 500 traces + FTS5 search | 0.0509–0.055 s |
| 100 masked traffic exchanges + evidence | 0.0587–0.062 s |
| Purple harness 27 techniques | 0.043 s (~1.59 ms/technique) |

## 3. Algorithmic properties verified

- IOC matching: O(1) hash lookups per candidate value; bounded parent-domain suffix expansion;
  revision-keyed cache avoids repeated SQLite loads.
- Detection: rules parsed once and held in memory; event-window correlation is bounded by
  `window_s`; alert dedupe prevents repeated writes.
- Ingestion: bounded queue (`queue_maxsize`) with backpressure; batch DB transactions; deterministic
  IDs dedupe before insert.
- Graph/traces: indexed SQLite queries; FTS5 with LIKE fallback.
- Planner: bounded parallel intents, atomic budget reservation (`try_reserve_budget`), per-worker
  timeouts and wall-clock deadline; failure isolation prevents stragglers from blocking siblings.

## 4. Reproduce / compare

Run both commands before and after a change and compare the JSON fields. Reports must include host
CPU/memory and Python version; numbers above are from one run on the host described and will vary
with hardware load. No performance claim is made without a reproduced measurement.
