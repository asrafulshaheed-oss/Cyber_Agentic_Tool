"""Evidence-backed reporting: markdown / JSON / HTML from store rows."""
from __future__ import annotations

import html
import json


def build_report(assessment: dict, findings: list[dict], evidence: list[dict], tasks: list[dict]) -> dict:
    return {"assessment": assessment, "findings": findings,
            "evidence_count": len(evidence),
            "task_summary": {s: sum(1 for t in tasks if t.get("status") == s)
                             for s in ("completed", "failed", "blocked", "cancelled", "pending")},
            "tasks": [{"id": t.get("id"), "agent": t.get("agent_type"),
                       "status": t.get("status"), "objective": t.get("objective")} for t in tasks]}


def to_markdown(report: dict) -> str:
    a = report["assessment"]
    lines = [f"# Assessment Report — {a.get('id', '')}", "",
             f"- Objective: {a.get('objective', '')}", f"- Status: {a.get('status', '')}", "",
             "## Findings", "",
             "| Title | Severity | Confidence | Validation | Asset |",
             "|---|---|---|---|---|"]
    for f in report["findings"]:
        lines.append(f"| {f.get('title','')} | {f.get('severity','')} | {f.get('confidence','')} "
                     f"| {f.get('validation_status','')} | {f.get('asset','')} |")
    if not report["findings"]:
        lines.append("| (none) | | | | |")
    lines += ["", "## Tasks", ""]
    for t in report["tasks"]:
        lines.append(f"- `{t.get('id')}` [{t.get('status')}] ({t.get('agent')}) {t.get('objective')}")
    lines += ["", f"Evidence records: {report['evidence_count']}",
              "", "_Findings are evidence-backed; tool output alone is never 'confirmed'._"]
    return "\n".join(lines) + "\n"


def to_html(report: dict) -> str:
    md_rows = "".join(
        f"<tr><td>{html.escape(str(f.get('title','')))}</td><td>{html.escape(str(f.get('severity','')))}</td>"
        f"<td>{html.escape(str(f.get('confidence','')))}</td><td>{html.escape(str(f.get('validation_status','')))}</td></tr>"
        for f in report["findings"]) or "<tr><td colspan=4>(none)</td></tr>"
    return ("<!doctype html><html><head><title>Assessment Report</title></head><body>"
            f"<h1>Assessment {html.escape(str(report['assessment'].get('id','')))}</h1>"
            f"<p>{html.escape(str(report['assessment'].get('objective','')))}</p>"
            f"<table border=1><tr><th>Title</th><th>Severity</th><th>Confidence</th><th>Validation</th></tr>{md_rows}</table>"
            f"<p>Evidence records: {report['evidence_count']}</p></body></html>")


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)
