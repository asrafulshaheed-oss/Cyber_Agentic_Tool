"""Blue-team detection subsystem (telemetry ingestion -> detections -> alerts)."""
from .connectors import (fetch_wazuh_alerts, ingest_file, ingest_lines, ingest_traffic,
                         parse_auth_line, parse_auditd_line, parse_cef_line,
                         parse_cloudtrail_record, parse_elastic_ecs, parse_generic_json,
                         parse_journald_json, parse_leef_line, parse_osquery_json,
                         parse_record, parse_suricata_eve, parse_syslog_line,
                         parse_traffic_exchange, parse_wazuh_alert, parse_zeek_log)
from .engine import DetectionEngine, fuse_confidence, link_finding_to_blue
from .mitre import TECHNIQUES, coverage_table, map_rule_to_attack, normalize_technique
from .schema import canonical_event, event_dedupe_id, normalize_severity, parse_timestamp
from .scope import ScopeResolver
from .sigma import SigmaRule, eval_condition, parse_sigma_yaml

__all__ = [
    "DetectionEngine", "ScopeResolver", "SigmaRule", "parse_sigma_yaml",
    "eval_condition", "canonical_event", "event_dedupe_id", "normalize_severity", "parse_timestamp",
    "TECHNIQUES", "coverage_table", "map_rule_to_attack", "normalize_technique",
    "fuse_confidence", "link_finding_to_blue",
    "ingest_file", "ingest_lines", "ingest_traffic", "parse_record",
    "parse_auth_line", "parse_syslog_line", "parse_auditd_line", "parse_journald_json",
    "parse_osquery_json", "parse_suricata_eve", "parse_zeek_log", "parse_cef_line",
    "parse_leef_line", "parse_generic_json", "parse_wazuh_alert", "parse_elastic_ecs",
    "parse_cloudtrail_record", "parse_traffic_exchange", "fetch_wazuh_alerts",
]
