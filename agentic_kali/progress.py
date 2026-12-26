"""Durable progress measurement for the closed-loop planner.

The planner must distinguish a *productive* investigation from one that is
spinning without producing new knowledge.  Only durable, externally checkable
artefacts count as progress:

* exploration graph changes (nodes / edges),
* evidence records written (raw traffic proofs, tool evidence),
* findings advancing through the lifecycle (verified / terminal),
* hypotheses that reached a terminal state (completed or exhausted),
* meaningful coverage growth (targets, endpoints, params, services, assets).

Traces, todolist churn, retries, and bare intent queue churn are deliberately
excluded: a worker re-running the same failing tool must not be able to mask
a stalled investigation, and a new evidence row must not be invisible (the
previous implementation hard-coded the evidence counter to zero, which caused
false "exhausted" conclusions).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

VERIFIED_LIFECYCLE = ("verified", "reported", "retested", "fixed", "still_present", "regressed")
TERMINAL_LIFECYCLE = ("fixed", "still_present", "regressed")
HYPOTHESIS_TERMINAL = ("completed", "exhausted")


@dataclass(frozen=True)
class ProgressMetrics:
    graph_nodes: int = 0
    graph_edges: int = 0
    evidence: int = 0
    findings: int = 0
    verified_findings: int = 0
    terminal_findings: int = 0
    completed_hypotheses: int = 0
    coverage_targets: int = 0
    coverage_endpoints: int = 0
    coverage_params: int = 0
    coverage_services: int = 0
    assets: int = 0

    @classmethod
    def from_snapshot(cls, snap) -> "ProgressMetrics":
        graph = snap.graph or {}
        findings = snap.findings or []
        coverage = getattr(snap, "coverage", None) or {}
        verified = sum(1 for f in findings
                       if (f.get("status") or "") in VERIFIED_LIFECYCLE)
        terminal = sum(1 for f in findings
                       if (f.get("status") or "") in TERMINAL_LIFECYCLE)
        return cls(
            graph_nodes=len(graph.get("nodes") or []),
            graph_edges=len(graph.get("edges") or []),
            evidence=int(getattr(snap, "evidence_count", 0) or 0),
            findings=len(findings),
            verified_findings=verified,
            terminal_findings=terminal,
            completed_hypotheses=int(getattr(snap, "completed_hypotheses", 0) or 0),
            coverage_targets=int(coverage.get("targets", 0) or 0),
            coverage_endpoints=int(coverage.get("endpoints", 0) or 0),
            coverage_params=int(coverage.get("params", 0) or 0),
            coverage_services=int(coverage.get("services", 0) or 0),
            assets=len(getattr(snap, "assets", None) or []),
        )

    def signature(self) -> str:
        # Stable field order (dataclass declaration order).
        return ":".join(str(v) for v in asdict(self).values())

    def to_dict(self) -> dict:
        return asdict(self)


def progress_reasons(prev: ProgressMetrics | None, cur: ProgressMetrics) -> list[str]:
    """Human-readable list of counters that increased since ``prev``."""
    if prev is None:
        return ["initial-snapshot"]
    out: list[str] = []
    for key in ("graph_nodes", "graph_edges", "evidence", "findings",
                "verified_findings", "terminal_findings", "completed_hypotheses",
                "coverage_targets", "coverage_endpoints", "coverage_params",
                "coverage_services", "assets"):
        before = int(getattr(prev, key, 0) or 0)
        after = int(getattr(cur, key, 0) or 0)
        if after > before:
            out.append(f"{key}+{after - before}")
    return out
