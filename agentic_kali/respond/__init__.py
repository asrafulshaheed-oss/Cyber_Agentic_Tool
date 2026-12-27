"""Incident response / active defense subsystem."""
from .actions import ResponseExecutor, SystemEnforcer
from .compliance import map_incident
from .incident import (ComplianceAgent, ForensicsAgent, IncidentManager, InvestigationAgent,
                       ResponseAgent, ThreatIntelAgent, TriageAgent)
from .policy import AutonomyPolicy, PolicyDecision
from .purple import (coverage_matrix, defense_coverage_markdown, run_red_finding_scenario,
                     simulate_attack, synthetic_events)
from .remediation import (apply_to_staging, cvss_for, list_patch_suggestions, parse_cve,
                          suggest_patch, tag_finding_cve)
from .risk import (CATALOG, CAUTION, DESTRUCTIVE, SAFE, RiskDecision, catalog,
                   classify_response_action)

__all__ = [
    "ResponseExecutor", "SystemEnforcer", "AutonomyPolicy", "PolicyDecision",
    "RiskDecision", "classify_response_action", "catalog", "CATALOG",
    "SAFE", "CAUTION", "DESTRUCTIVE",
    "IncidentManager", "TriageAgent", "InvestigationAgent", "ThreatIntelAgent",
    "ForensicsAgent", "ResponseAgent", "ComplianceAgent", "map_incident",
    "simulate_attack", "run_red_finding_scenario", "coverage_matrix",
    "defense_coverage_markdown", "synthetic_events",
    "suggest_patch", "list_patch_suggestions", "apply_to_staging", "tag_finding_cve",
    "parse_cve", "cvss_for",
]
