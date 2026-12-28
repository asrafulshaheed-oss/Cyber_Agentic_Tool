# Threat Intelligence

Local IOC store + O(1) matching engine, stdlib only. Fixes the original `.items()`-on-list bug
in `detect/engine.py::_threat_intel_signals` and extends it into a full subsystem.

## 1. Modules

| Module | Responsibility |
|---|---|
| `agentic_kali/threat_intel_store.py` | Normalization (`ip`, `domain`, `url`, `hash`), JSON + STIX 2.1 feed parsing, SQLite persistence (`threat_indicators`, `ioc_allowlist`, `ti_feeds`), dedupe/merge, expiry/revocation, feed metadata, audit |
| `agentic_kali/detect/threat_intel.py` | `ThreatIntel`: revision-keyed cache, candidate extraction from canonical events, parent-domain suffix lookup, allowlist suppression, `match_event`/`enrich_event`/`match_value`, feed `ingest` |
| `agentic_kali/detect/engine.py` | `_threat_intel_signals`: enrichment hooked into `DetectionEngine.evaluate`; errors contained so signature/baseline/correlation detection continues |
| CLI / WebUI | `intel import|list|delete|purge`; `/api/soc/intel` |

## 2. Indicator model

Each row stores: normalized `value`, `kind` (`ip`/`domain`/`url`/`hash`), `source`, `confidence`
(0–1), `first_seen`, `last_seen`, `expires_at` (0 = never), `revoked`, tags, ATT&CK techniques,
description, updated timestamp. Unique per `(value, kind, source)`; duplicate entries in one feed
merge (max confidence, union tags/techniques) instead of downgrading.

Normalization:
- IP via `ipaddress` canonical form (IPv4-mapped IPv6 unwrapped).
- Domains lowercase, trailing dot stripped, validated labels.
- URLs lowercase scheme/host, default ports removed, fragments dropped.
- Hashes hex lowercased, length 32/40/64/128 -> md5/sha1/sha256/sha512.

## 3. Feed ingestion

- Formats: `ioc_json` (list of strings/objects; keys like `ioc`, `indicator`, `value`, `ip`,
  `domain`, `url`, `hash`, `sha256`, `md5`, `sha1`, `type`, `confidence`, `source`,
  `expires_at`, `valid_until`, `tags`, `techniques`, `description`, `revoked`) and STIX 2.1
  bundles (`indicator` objects with `pattern`, `valid_from`, `valid_until`, `revoked`,
  `confidence`, `labels`, `external_references`), plus plain line-oriented IOC lists via CLI.
- Malformed entries are isolated and reported (`malformed`, `error_count`, `errors`), never crash.
- `ti_feeds` records feed metadata (kind, last ingest, counts, enabled); feed scheduling can use
  `workflow_scheduler` tasks.
- Expired (`expires_at > 0 and <= now`) and `revoked` indicators are excluded from active matching
  (`list_threat_indicators(active_only=True)`).

## 4. Matching and enrichment

- `candidates_for_event` extracts src/dst IP, host/asset, process hash, metadata hashes, DNS
  query/domain fields, URL/URI and its hostname -> O(1) dictionary lookups (`_by_key`).
- Domain matching checks the exact domain plus parent suffixes (never a bare TLD); URL matching
  also checks host IP / parent domains.
- `ioc_allowlist` (trusted infrastructure) suppresses exact value, parent/child domain, or URL
  host matches; suppressed count is reported.
- Cache is keyed by store threat-intel revision (counts/max updated) + static IOC list, so
  repeated lookups are dictionary-only; `refresh()` reloads only when the store changes.
- `enrich_event` never raises: failures set `last_error` and return no hits; detection pipeline
  continuity is explicitly tested.
- Detection alert receives `risk_score`/confidence contribution with provenance (sources,
  confidence, tags, techniques); never auto-blocks solely on one weak feed signal.

## 5. Tests (`tests/test_threat_intel.py`, `tests/test_detect.py`)

IP/domain/URL/file-hash matching; source and destination indicators; empty/malformed feeds;
expired indicators; duplicates and merge confidence; provenance/tags/techniques; trusted
allowlists; enrichment failures and pipeline continuity; plus engine-level regression that
signature detection still fires when enrichment fails.

## 6. Known limits

- No live TAXII/MISP/OpenCTI network client; feeds are imported from local JSON/STIX files or
  plain IOC lists (the operator can schedule pulls with their own fetcher).
- Hash/certificate intelligence is value-based; certificate metadata parsing is not implemented.
- IOC matching uses event fields/metadata; no deep packet payload scanning.
