# Benchmarks

Reproducible, offline, stdlib-only benchmarks for Cyber_Agentic_Tool.

## Blue-team pipeline — `bench_blue.py`

```bash
python3 benchmarks/bench_blue.py --events 2000 --iocs 2000 --lookups 2000 --alerts 200 --json
```

Measures real pipeline components on a temporary SQLite database:

- streaming auth-log ingestion (`detect/pipeline.py::ingest_stream`) — events/s, dedupe, DB growth
- detection evaluation (`DetectionEngine.evaluate`) — ms/event over 27 Sigma rules + baselines
- IOC enrichment (`ThreatIntel.enrich_event`) — hot/cold lookup latency with 2,000 indicators
- alert burst (`DetectionEngine.ingest`) — burst-to-alert latency and dedupe behaviour
- process RSS / CPU time

Options: `--events N`, `--iocs N`, `--lookups N`, `--alerts N`, `--json`.
No thresholds are enforced; results are documented in `docs/PERFORMANCE_BENCHMARKS.md`.

## Existing benchmarks

- `python3 scripts/benchmark_swarm.py` — scheduler parallelism + fault isolation.
- `python3 cyber-agent.py benchmarks` — cache, DAG, store graph/todolist/traces/traffic micro-benchmarks.
- `python3 scripts/generate_defense_coverage.py` / `generate_atlas_coverage.py` — purple simulation
  pass (also a rough latency check for detection-rule evaluation).

External suites named in the task brief (CVE-Bench, PACEbench, Cybench, CLASP/I2R-Bench,
ThreatSage, ExCyTIn-Bench, MaLO, ST-WebAgentBench, IETF 64-metric agent security benchmark, OWASP
AIVSS, MCP-AgentBench) require external datasets/harnesses and are not bundled; see
`docs/BENCHMARK_RESULTS.md` for the honest status.
