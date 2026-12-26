# Performance Architecture

Flow: objective -> closed-loop planner (`planner_loop.py`) -> snapshot (graph + todolist +
recent traces + findings + budgets + relevant memory/skills) -> typed intents -> priority
claim queue -> bounded parallel worker pool -> sandboxed Supervisor / HTTP session ->
structured write-back (trace + evidence + graph edge + todolist) -> wake planner -> checkpoint.

## Design rules
- **No sequential waits for independent work**: asyncio semaphore-bounded scheduler, swarm,
  research fetches, provider probes; bounded `max_parallel`; per-host HTTP semaphore + token bucket.
- **Dedup before work**: active-intent partial unique index, intent dedupe key, graph node/edge
  `INSERT OR IGNORE`, trace lookup before dispatch (`search_traces`), cache `get_or_set` coalescing.
- **Bounded memory**: output caps (Supervisor 1MB, evidence 200KB/row, fetch 2MB, HTTP body cap),
  blob store content-addressed on disk, paginated SQLite lists (`LIMIT`/`OFFSET`), bounded context
  excerpts (memory 5 notes, skills 5, research 6000 chars, tool preview 4000 chars).
- **Fast indexed lookups**: WAL + busy timeout, indexes on assessment/task/target/status/created,
  FTS5 trace index with `LIKE` fallback, hash IDs for O(1) upserts (`findings`, `assets`, `memory`).
- **Streaming/process control**: sandbox output drained incrementally with sha256; process-group
  kill on timeout; no shell string construction (argv arrays only).
- **Interrupt safety**: every planner wake-up persists state (intent statuses, todolist, graph,
  traces, budgets) so `resume()` requeues only `running` intents without repeating completed work.

## Measured hot paths (Kali x86_64, 4 cores, Python 3.14.11)
See `docs/BENCHMARK_RESULTS.md` for the exact run. All numbers are medians of 3–5 repeats via
`perf.bench` (perf_counter + tracemalloc peak).
