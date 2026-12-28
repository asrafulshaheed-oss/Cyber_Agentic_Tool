# Telemetry Integrations

Ingestion is pluggable and offline-first. Every parser normalizes to the canonical event schema
(`agentic_kali/detect/schema.py`) and can be fed through the durable pipeline
(`agentic_kali/detect/pipeline.py`). No connector requires Docker, PostgreSQL or a cloud SDK.

## 1. Supported source kinds

| Family | Kinds / parser | Module |
|---|---|---|
| Linux host | `auth`/`auth.log`/`secure`, `syslog`, `auditd`, `journald` (JSON), `osquery` (JSON) | `detect/connectors.py` |
| Network detection | `suricata`/`eve` (alert/flow/dns/http/tls/fileinfo/ssh), `zeek` (`#fields` TSV: conn/dns/http/ssl/files/notice/ssh/weird) | `detect/connectors.py` |
| SIEM formats | `cef`, `leef`, `wazuh`, `elastic`/`ecs`, `splunk` (HEC JSON), `sentinel` record shape | `connectors.py`, `connectors_ext.py` |
| Cloud | `cloudtrail`, `azure-activity`, `gcp-audit`, `m365-audit` | `connectors.py`, `connectors_ext.py` |
| Windows | `windows`/WEF XML, `sysmon`, `powershell`, `windows-defender`, `defender-xdr` | `detect/connectors_ext.py` |
| Identity | `entra-id` (sign-in), `entra-audit` | `detect/connectors_ext.py` |
| Containers | `k8s-audit`, `docker-events` | `detect/connectors_ext.py` |
| Cyber capture | `traffic` (HTTP exchange -> web event) | `detect/connectors.py` |
| Generic | `json`/webhook, `auto` (detects structured kinds, dead-letters unstructured garbage) | `detect/connectors.py` |

Kind aliases are normalized in `connectors_ext.py::EXT_KIND_ALIASES`; unknown kinds fall back to
syslog-style parsing or generic JSON. `parse_record` / `parse_ext_record` return canonical events
or an empty list (so malformed input is dead-lettered by the pipeline).

## 2. Pipeline (durable, production-quality)

| Feature | Function / table |
|---|---|
| Incremental file tailing with checkpoint | `tail_file`, `ingest_checkpoints` (device:inode + prefix fingerprint over `min(4096, offset)` bytes; safe on growth/rotation/truncation) |
| Streaming ingest with backpressure | `ingest_stream` + `BoundedQueue` (`block` / `drop_oldest` / `reject`, configurable `queue_maxsize`, `batch_size`) |
| Retry + exponential backoff | `retry_call`, `_isolated_ingest` (`max_attempts`, `retry_delay`, `max_retry_delay`) |
| Per-event fallback | failed batch re-ingested event-by-event; bad events dead-lettered |
| Duplicate prevention | deterministic event ID dedupe in `Store.add_events` + pre-count `new_events` |
| Timestamp/order tolerance | `parse_timestamp` ms/us/ns/ISO/syslog; `_order_stats` out-of-order counters |
| Dead-letter queue | `ingest_dead_letters`; `record_dead_letter`, `list_dead_letters`, `replay_dead_letter(s)`, `purge_dead_letters` (redacted previews) |
| Source health / disconnect | `source_health` (`healthy`/`stale`/`error`/`retrying`/`unknown`), `mark_stale_sources`, `record_source_failure/success` |
| Ingestion lag | `ingestion_lag` (per-source and aggregate; `unknown` when no event timestamp exists) |
| Polling with recovery | `poll_source` (retry/backoff around a caller fetcher, recovery audit) |
| Run ledger | `ingest_runs` (`list_ingest_runs`) |

## 3. Usage

```bash
# Tail a local file with checkpointing
python3 cyber-agent.py ingest tail /var/log/auth.log --kind auth --source auth-main

# Check health / lag / dead letters
python3 cyber-agent.py ingest health --stale-after 300
python3 cyber-agent.py ingest lag
python3 cyber-agent.py ingest dead-letters list
python3 cyber-agent.py ingest dead-letters replay <id>

# Programmatic stream
from agentic_kali.detect.pipeline import ingest_stream
stats = ingest_stream(store, lines, kind="auth", source_id="auth-main", engine=engine)
```

WebUI equivalents: `GET /api/soc/ingest/health`, `POST /api/soc/ingest/tail`,
`GET/POST /api/soc/ingest/dead-letters`, plus the SOC Operations card.

## 4. Read-only external peers and allowlist

- **Wazuh**: `fetch_wazuh_alerts(base_url, username, password)` performs a read-only HTTPS pull
  with TLS verification always enabled (no "verify off" switch).
- **Argus / Wazuh / Suricata / Zeek / Splunk / Elastic**: data can be ingested as JSON lines or
  pulled by an operator fetcher passed to `poll_source`. Cyber runs natively and does not require
  any of these services.
- **External integration policy** (`integration_policy.py`): default-deny allowlist. Before any
  external system/tool call, register the exact system + endpoint/host + capabilities + direction
  (`integration register ...`), then call `authorize(...)`. State-changing capabilities require
  explicit approval and must be permitted by the allowlist entry; endpoint/host drift is flagged;
  when a local command is involved, `privilege_gate.classify_command` must also pass. Every
  decision is written to the audit ledger.
- **MCP**: existing `extensibility.py` MCP stdio/HTTP clients are allowlisted and approval-gated;
  server-side input schemas should be enforced by the MCP server and callers.

## 5. Tests

`tests/test_pipeline.py` (tail checkpoints/rotation, backpressure, retries, dead letters,
the ingest run ledger, source health/staleness/lag, malformed isolation),
`tests/test_connectors_ext.py` (every new parser + auto-detection + garbage rejection),
`tests/test_detect.py` (existing connectors/normalization), `tests/test_integration_policy.py`
(allowlist/default-deny/drift/approval/combined privilege gate).

## 6. Known limits

- Credentialed live cloud API polling is not implemented; CloudTrail/Azure/GCP/M365 parsers are
  validated on documented JSON record shapes.
- Windows/macOS *hosts* are not supported; Windows/identity/cloud telemetry is parsed on Linux.
- Tailer follows single files; directory globbing/watch fan-out is left to the operator/scheduler.
