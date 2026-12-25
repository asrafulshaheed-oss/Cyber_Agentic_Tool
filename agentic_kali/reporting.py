"""Evidence-backed reporting: markdown / JSON / HTML from store rows.

Beginner-friendly: executive summary, plain-language explanation, impact,
proof-of-concept, evidence, and concrete remediation for every finding.
"""
from __future__ import annotations

import html
import json

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
              "low": "LOW", "info": "INFO"}


def _summary_from_evidence(evidence: list[dict]) -> tuple[str, list[str]]:
    for ev in reversed(evidence or []):
        if (ev.get("kind") or "") == "summary":
            try:
                data = json.loads(ev.get("body") or "{}")
                return str(data.get("summary") or ""), [str(x) for x in (data.get("next_steps") or [])]
            except Exception:
                continue
    return "", []


def _metrics_from_tasks(tasks: list[dict]) -> list[dict]:
    rows = []
    for t in tasks or []:
        raw = t.get("result_json")
        if not raw or t.get("agent_type") not in ("web", "server", "host", "code"):
            continue
        try:
            res = json.loads(raw) if isinstance(raw, str) else raw
        except Exception:
            continue
        stats = (res or {}).get("statistics") or {}
        if stats:
            rows.append(stats)
    return rows


def build_report(assessment: dict, findings: list[dict], evidence: list[dict], tasks: list[dict]) -> dict:
    summary, next_steps = _summary_from_evidence(evidence)
    findings = sorted(findings or [], key=lambda f: (
        _SEV_ORDER.get(str(f.get("severity", "info")).lower(), 9), -float(f.get("confidence", 0) or 0),
        str(f.get("title", ""))))
    sev_counts: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity", "info")).lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    metrics = _metrics_from_tasks(tasks)
    return {
        "assessment": assessment,
        "summary": summary,
        "next_steps": next_steps,
        "findings": findings,
        "severity_counts": sev_counts,
        "metrics": metrics,
        "evidence_count": len(evidence or []),
        "task_summary": {s: sum(1 for t in (tasks or []) if t.get("status") == s)
                         for s in ("completed", "failed", "blocked", "cancelled", "pending")},
        "tasks": [{"id": t.get("id"), "agent": t.get("agent_type"),
                   "status": t.get("status"), "objective": t.get("objective")} for t in (tasks or [])],
    }


def _finding_location(f: dict) -> str:
    d = f.get("detail") or {}
    parts = []
    if d.get("method"):
        parts.append(str(d["method"]))
    if d.get("param"):
        parts.append(f"parameter `{d['param']}`")
    if f.get("asset"):
        parts.append(str(f["asset"]))
    return " · ".join(parts)


def to_markdown(report: dict) -> str:
    a = report.get("assessment", {})
    findings = report.get("findings") or []
    lines = [f"# Security Assessment Report — {a.get('id', '')}", "",
             f"- **Objective:** {a.get('objective', '')}",
             f"- **Status:** {a.get('status', '')}",
             f"- **Findings:** {len(findings)}"]
    counts = report.get("severity_counts") or {}
    if counts:
        order = ["critical", "high", "medium", "low", "info"]
        lines.append("- **Breakdown:** " + ", ".join(f"{counts[s]} {s}" for s in order if counts.get(s)))
    lines += ["", "## Executive Summary", ""]
    lines.append(report.get("summary") or "_No summary was generated._")
    if report.get("next_steps"):
        lines += ["", "### Recommended next steps", ""]
        lines += [f"{i + 1}. {s}" for i, s in enumerate(report["next_steps"])]

    lines += ["", f"## Findings ({len(findings)})", ""]
    if not findings:
        lines.append("No vulnerabilities or security issues were confirmed during this assessment.")
    for i, f in enumerate(findings, 1):
        sev = str(f.get("severity", "info")).lower()
        d = f.get("detail") or {}
        lines.append(f"### {i}. [{_SEV_LABEL.get(sev, sev.upper())}] {f.get('title', '')}")
        lines.append("")
        lines.append(f"- **Confidence:** {int(round(float(f.get('confidence', 0)) * 100))}% "
                     f"({f.get('validation_status', 'pending')})")
        if f.get("asset"):
            lines.append(f"- **Asset:** `{f.get('asset')}`")
        loc = _finding_location(f)
        if loc:
            lines.append(f"- **Where:** {loc}")
        if f.get("cwe") or f.get("owasp"):
            lines.append(f"- **Classification:** {f.get('cwe', '')} — {f.get('owasp', '')}".rstrip(" —"))
        if f.get("explanation"):
            lines.append(f"- **What it is:** {f.get('explanation')}")
        if f.get("impact"):
            lines.append(f"- **Why it matters:** {f.get('impact')}")
        if f.get("poc"):
            lines.append(f"- **Proof of concept:** {f.get('poc')}")
        proof = d.get("evidence")
        if proof:
            lines += ["", "**Evidence (from the target):**", "", "```text", str(proof)[:1600], "```"]
        if d.get("payload"):
            lines += ["", f"**Payload used:** `{d.get('payload')}`"]
        if d.get("url"):
            lines += ["", f"**Request URL:** `{d.get('url')}`"]
        if f.get("remediation"):
            lines.append("")
            lines.append(f"**How to fix:** {f.get('remediation')}")
        lines.append("")

    if report.get("metrics"):
        lines += ["## Scan Metrics", ""]
        for m in report["metrics"]:
            lines.append(f"- HTTP requests: {m.get('http_requests', '?')} · pages crawled: {m.get('pages_crawled', '?')} "
                         f"· injection points: {m.get('injection_points', '?')} · API endpoints from JS: {m.get('api_endpoints', '?')}")
            lines.append(f"- Total web scan time: {m.get('elapsed_s', '?')}s "
                         f"(crawl {m.get('crawl_s', '?')}s)")
            lp = m.get("llm_plan") or {}
            la = m.get("llm_analysis") or {}
            if lp.get("provider"):
                lines.append(f"- Planner model: {lp.get('provider')}/{lp.get('model')} "
                             f"({lp.get('latency_ms', 0):.0f} ms, {lp.get('tokens', 0)} tokens)")
            if la.get("provider"):
                lines.append(f"- Analyst model: {la.get('provider')}/{la.get('model')} "
                             f"({la.get('latency_ms', 0):.0f} ms, {la.get('tokens', 0)} tokens)")
            sw = m.get("swarm") or {}
            if sw:
                lines.append(f"- Sub-agent swarm: {sw.get('total_agents', 0)} specialist sub-agents "
                             f"({sw.get('completed', 0)} completed, {sw.get('failed', 0)} failed), "
                             f"max concurrent {sw.get('max_concurrent', 0)}, width {sw.get('width', 0)}; "
                             f"phase time {sw.get('phase_elapsed_sum_s', '?')}s vs serial sum "
                             f"{sw.get('phase_serial_sum_s', '?')}s")
                for a in (sw.get("agents") or []):
                    lines.append(f"  - `{a.get('name')}` [{a.get('status')}] {a.get('role')} — "
                                 f"{a.get('elapsed_s')}s · {a.get('findings', 0)} finding(s)")
        lines.append("")

    lines += ["## Task Timeline", ""]
    for t in report.get("tasks") or []:
        lines.append(f"- `{t.get('id')}` [{t.get('status')}] ({t.get('agent')}) {t.get('objective')}")
    lines += ["", f"Evidence records: {report.get('evidence_count', 0)}", "",
              "_Findings are backed by stored evidence. Always confirm authorization before testing._"]
    return "\n".join(lines) + "\n"


def to_html(report: dict) -> str:
    a = report.get("assessment") or {}
    rows = []
    for f in report.get("findings") or []:
        d = f.get("detail") or {}
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(f.get('title', '')))}</td>"
            f"<td>{html.escape(str(f.get('severity', '')))}</td>"
            f"<td>{html.escape(str(f.get('confidence', '')))}</td>"
            f"<td>{html.escape(str(f.get('validation_status', '')))}</td>"
            f"<td>{html.escape(str(f.get('asset', '')))}</td>"
            "</tr>"
            f"<tr><td colspan=5><b>What:</b> {html.escape(str(f.get('explanation', '')))}<br>"
            f"<b>Impact:</b> {html.escape(str(f.get('impact', '')))}<br>"
            f"<b>Fix:</b> {html.escape(str(f.get('remediation', '')))}<br>"
            f"<b>Evidence:</b><pre>{html.escape(str(d.get('evidence', ''))[:1200])}</pre></td></tr>")
    rows_html = "".join(rows) or "<tr><td colspan=5>(no findings)</td></tr>"
    steps = "".join(f"<li>{html.escape(s)}</li>" for s in (report.get("next_steps") or []))
    return ("<!doctype html><html><head><meta charset='utf-8'><title>Assessment Report</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem;vertical-align:top}"
            "pre{white-space:pre-wrap;background:#f6f8fa;padding:.5rem}</style></head><body>"
            f"<h1>Assessment {html.escape(str(a.get('id', '')))}</h1>"
            f"<p><b>Objective:</b> {html.escape(str(a.get('objective', '')))}</p>"
            f"<h2>Executive Summary</h2><p>{html.escape(str(report.get('summary', '')))}</p>"
            + (f"<ol>{steps}</ol>" if steps else "") +
            f"<h2>Findings ({len(report.get('findings') or [])})</h2>"
            f"<table><tr><th>Title</th><th>Severity</th><th>Confidence</th><th>Validation</th><th>Asset</th></tr>"
            f"{rows_html}</table>"
            f"<p>Evidence records: {report.get('evidence_count', 0)}</p></body></html>")


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)


def to_bounty(report: dict) -> str:
    """Bug-bounty submission-ready markdown (one block per finding)."""
    a = report.get("assessment", {})
    findings = report.get("findings") or []
    lines = [f"# Bug Bounty Submission Pack — Assessment {a.get('id', '')}", "",
             f"- **Engagement objective:** {a.get('objective', '')}",
             f"- **Findings:** {len(findings)}",
             "- **Scope reminder:** submit only for assets explicitly in the program's current in-scope list; "
             "re-check out-of-scope rules, test only with your own accounts/data, avoid PII, and manually reproduce "
             "each issue before submitting (avoid duplicates / low-quality automated reports).", ""]
    if not findings:
        lines.append("_No findings to submit._")
    for i, f in enumerate(findings, 1):
        d = f.get("detail") or {}
        proof = str(d.get("evidence") or "").strip()
        lines += [f"---", "", f"## Submission {i} — {f.get('title', '')}", "",
                  f"**Severity:** {str(f.get('severity', 'info')).upper()}  ",
                  f"**Affected asset:** `{f.get('asset', '')}`  ",
                  f"**Classification:** {f.get('cwe', '')} / {f.get('owasp', '')}  ",
                  f"**Validation:** {f.get('validation_status', '')} (confidence {f.get('confidence', '')})", "",
                  "### Summary", "", f.get("explanation") or f.get("title", ""), "",
                  "### Steps to Reproduce / Proof of Concept", ""]
        n = 1
        if d.get("url"):
            lines.append(f"{n}. Send the request to the affected endpoint: `{d.get('url')}`"); n += 1
        if d.get("param"):
            lines.append(f"{n}. Target parameter/field: `{d.get('param')}`"); n += 1
        if d.get("payload"):
            lines.append(f"{n}. Payload / input used:"); lines += ["", "```text", str(d.get("payload")), "```", ""]; n += 1
        if f.get("poc"):
            lines.append(f"{n}. Exploitation outline: {f.get('poc')}"); n += 1
        if proof:
            lines += [f"{n}. Observed response / evidence:", "", "```text", proof[:1600], "```", ""]
        lines += ["### Impact", "", f.get("impact") or "See finding details.", "",
                  "### Remediation", "", f.get("remediation") or "See finding details.", "",
                  "### Evidence & References", "",
                  f"- Assessment: `{a.get('id', '')}`; stored evidence record reference: `{f.get('evidence_reference', '') or 'see report'}`",
                  f"- {f.get('cwe', '')}; {f.get('owasp', '')}",
                  "- Before submitting: verify current program scope, reproduce manually, attach minimal redacted evidence, "
                  "and check for duplicates.", ""]
    return "\n".join(lines) + "\n"
