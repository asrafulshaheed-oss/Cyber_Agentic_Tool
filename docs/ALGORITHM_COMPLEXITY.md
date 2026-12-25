# Algorithm Complexity (hot paths)
| Component | Time | Space | Notes |
|---|---|---|---|
| DAG validate (Kahn) | O(V+E) | O(V+E) | recomputes adjacency from dependencies |
| Task release (mark_completed) | O(out-degree) | O(1) aux | indegree counters, no rescans |
| Blocked propagation | O(V+E) worst | O(V) visited | only on failure paths |
| Dedup (graph/cache) | O(n) expected | O(n)/O(cap) | sha256 keys, hash sets |
| Cache get/set/evict | O(1) avg | O(cap) | OrderedDict LRU + TTL timestamps |
| Scheduler dispatch | O(log n) heap-equiv via ready list | O(V) | semaphore-bounded; gather over ready set only |
| Tool discovery | O(T) probes parallel | O(T) | asyncio.to_thread fan-out |
| Provider routing | O(P) score+sort O(P log P) | O(P) | P=#providers (small) |
| Search rank | O(n log n) | O(n) | official-domain bonus sort |
| HTML extract | O(page cap) | O(cap) | streaming parser, capped feed |
| Scope check | O(#scope entries) | O(#nets) | ipaddress membership |
| Store lookups | O(log n) indexed | — | WAL, paginated lists |
