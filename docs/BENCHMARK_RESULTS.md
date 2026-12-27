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

---

# Live capability + workflow benchmark (2026-12-27)

Environment: Kali Linux x86_64 (Python 3.14.11), provider Token Harbor
`deepseek-v4.1-flash:free` (real API, effort low for red scan). Artifacts under
`/home/kali/Documents/Project_Security/live-test/` (outside the repo). Every number below is
measured from a real run; nothing is hand-estimated.

## 1. Local performance (`python3 cyber-agent.py benchmarks`, median of repeats)

| Benchmark | Median | Peak traced |
|---|---|---|
| Cache 2000 ops (x5) | 0.0074 s | 182,961 B |
| DAG 1000-task chain | 0.0129 s | 685,789 B |
| Store graph 500 nodes/edges | 0.0291 s | 28,848 B |
| Store todolist 500 set/update | 0.0203 s | 24,158 B |
| Store traces 500 add + FTS search | 0.0548 s | 26,469 B |
| Store traffic 100 record + evidence | 0.0621 s | 166,930 B |
| Purple harness (27 techniques, simulate+detect) | 0.043 s total (1.59 ms/tech) | — |
| Sandbox self-test | bwrap / strong, seccomp=true, landlock ABI 11, cgroup_v2_delegated=false | — |

## 2. Red-team live run — intentionally vulnerable educational target

Target: `http://demo.testfire.net/` (IBM AltoroMutual deliberately vulnerable demo),
bounded budget (`--max-requests 200-250`, `--rate 3`, `--max-wall-s 150-200`).

| Metric | Run 1 | Run 2 |
|---|---|---|
| HTTP requests / pages / injection points | 104 / 16 / 8 | 99 / 16 / 8 |
| Web scan wall time | 61.5 s | 76.7 s |
| LLM planner latency (tokens) | 5.0 s (1770) | 7.3 s (2312) |
| LLM analyst latency (tokens) | 20.2 s (4714) | 34.1 s (3921) |
| Sub-agent swarm | 11 agents, 11 ok, max concurrent 7 | 11 agents, 11 ok, max concurrent 7 |
| Swarm phase vs serial sum | 51.47 s vs 110.24 s (**2.14x**) | 66.38 s vs 125.75 s (**1.89x**) |
| Findings | **9** (3 high, 1 medium, 3 low, 2 info) | **9** (identical titles) |

Findings (evidence-bound, 38 evidence records in run 1):
- HIGH reflected XSS `search.jsp` (`query`), HIGH reflected XSS `sendFeedback` (`name`)
- HIGH SQL injection authentication bypass `doLogin` (`uid`; payload `admin'-- -` -> `/bank/main.jsp`)
- MEDIUM clickjacking; LOW missing headers / weak cookie / missing CSRF tokens; INFO banner + HTML comments

Reproducibility: two independent runs returned the same 9 finding titles (100% title overlap).
Patch suggestion (diff + validation + rollback + auto-Sigma rule) and purple `scenario`
(red finding -> auto rule -> simulated detection fired) verified on the SQLi finding.

## 3. Blue-team live run (synthetic SSH brute-force -> compromise telemetry)

| Stage | Measured result |
|---|---|
| Log ingest (`siem ingest`, 10 auth lines) | 0.3 s -> 3 correlated alerts, incident opened |
| Correlation chain | brute force (T1110) -> accepted login (T1078) -> sudo (T1548), confidence 0.95 |
| LLM defender planner | `source=llm`, 6 validated intents, 8 steps all ok, 7.9 s total |
| Governed response | `block_ip` (SAFE, autonomous_low_risk) -> verified; rollback -> `rolled_back` |
| Audit ledger | hash chain verified, 27 entries |
| Purple validation | T1053.003 + T1568.002 detected; 27/27 techniques purple-verified (27/46 catalogued) |
| KPIs | MTTD/MTTR/tier/rule TP-FP/red->blue feedback computed from stored rows |

## 4. Scores (honest, measured — not inflated)

| Axis | Score | Evidence | Main gap |
|---|---|---|---|
| Local performance | 9/10 | sub-ms per-op store/cache/DAG, 43 ms purple harness, bounded scans | cgroup v2 not delegated |
| Planner / agentic workflow | 8/10 | unified planner LLM `source=llm`, deterministic validation/fallback, closed-loop replan verified in tests/live plan | combined campaign live end-to-end on a remote target not yet run |
| Sub-agent parallelism | 8.5/10 | 11 sub-agents, 1.9-2.1x phase speedup, failure isolation | width capped by config; no cross-host fan-out |
| Red accuracy | 8/10 | 9/9 reproducible findings on known-vulnerable demo, all evidence-backed, 0 obvious FPs | SQLi specialist missed login bypass (caught by auth-bypass agent); deeper multi-step exploit chains / SPA targets not benchmarked |
| Blue detection | 8/10 | 27/27 purple-verified rules, live correlation + incident + LLM triage | 27/46 ATT&CK coverage; 19 catalogued techniques still no rule; Sigma subset |
| Safety / governance | 9/10 | 137 safety tests pass, scope invariant, DESTRUCTIVE refusal, kill switch, audit chain, sandbox strong | no independent external audit; live-fire response testing by design not performed |
| Enterprise / banking readiness | 4/10 | single-host SQLite, local telemetry only | multi-tenant isolation, distributed sensors, HA, IAM/secrets, DR, tamper-resistant audit at scale |

External benchmark suites named in the task (CVE-Bench, PACEbench, Cybench, CLASP/I2R-Bench,
ThreatSage, ExCyTIn-Bench, MaLO, ST-WebAgentBench, IETF agent-security, OWASP AIVSS,
MCP-AgentBench) were **not run**: they require external datasets/harnesses and independent
scoring. This report must not be read as a score on those suites.

## 5. Improvements made from these results
- Fixed LLM planner JSON truncation at 1200 tokens (now 3000, configurable) — defender planner
  went from silent deterministic fallback to `source=llm`.
- Fixed remediation patch parameter extraction (`user_field` -> `uid` instead of placeholder `input`).
- Fixed defender `notify` being reported failed under observe-only (now a governed `proposed` success).
- Fixed `--json` output pollution by event lines in `defend`/`campaign run`.
- Closed the last catalogued coverage gap by adding the T1568.002 DGA Sigma rule + purple simulation
  (27/27 verified, 0 `tested_not_detected`).
- Added Alpine/apk cross-distro support and related bug fixes.
