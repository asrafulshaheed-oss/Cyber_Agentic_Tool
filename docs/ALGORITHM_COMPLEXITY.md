# Algorithm Complexity (hot paths)

| Component | Time | Space | Notes |
|---|---|---|---|
| DAG validate (Kahn) | O(V+E) | O(V+E) | recomputes adjacency from dependencies |
| Task release (mark_completed) | O(out-degree) | O(1) aux | indegree counters, no rescans |
| Blocked propagation | O(V+E) worst | O(V) visited | only on failure paths |
| Planner snapshot | O(N+E+T) bounded | O(limit) | graph nodes/edges, todolist, bounded recent traces/findings/memory/skills |
| Intent claim (priority queue) | O(log Q) with index | O(1) aux | `ORDER BY priority, created LIMIT 1` on `(task_id,status)` index; active dedupe via partial unique index |
| Intent dedupe / graph edge dedupe | O(1) expected | O(1) | SHA-256 key + `INSERT OR IGNORE` unique index |
| Trace search | O(log n) FTS5 | O(k) | `traces_fts` MATCH; `LIKE` fallback O(n) only if FTS5 unavailable |
| Trace append | O(1) row + O(len(text)) FTS | O(text cap 20k) | preview capped 4000 chars |
| Graph node/edge write | O(1) upsert/ignore | O(1) | hash node ID `N-<sha12>` |
| Todolist sync | O(steps) per wake-up | O(steps) | upsert by `(task_id, step_id)` |
| Budget check | O(1) | O(1) | single row lookup |
| Approval match | O(A) indexed by task | O(A) | prefix reuse bounded; exact-argv for MCP |
| Traffic record + evidence | O(body) hashing + 2 blob writes | O(body cap 2MB) | masked before hash/write; blob content-addressed |
| Evidence verify | O(E × blob) | O(1) aux | streaming sha256 |
| Replay/retest | O(1) HTTP + O(diff len) | O(body) | diff uses difflib on masked bodies |
| Noise governor token bucket | O(1) avg | O(hosts) | per-host slots + backoff timestamps |
| Cache get/set/evict | O(1) avg | O(cap) | OrderedDict LRU + TTL timestamps |
| Tool discovery | O(T) probes parallel | O(T) | asyncio.to_thread fan-out |
| Provider routing | O(P) score + O(P log P) sort | O(P) | P = #providers (small) |
| Search rank | O(n log n) | O(n) | official-domain bonus sort |
| HTML extract | O(page cap) | O(cap) | streaming parser, capped feed |
| Scope check / egress | O(#scope entries) + DNS | O(#nets) | ipaddress membership; resolved IP pinned per host |
| Store lookups | O(log n) indexed | — | WAL, paginated lists |
