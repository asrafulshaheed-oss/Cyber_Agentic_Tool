"""Specialist agents + safe tool adapters.

Agents exchange STRUCTURED results (dicts), never free-form chat.
Every network action passes ScopeManager + PolicyEngine first.
Adapters build argv arrays from validated inputs only (no shell, no
passthrough of arbitrary flags). Tool output is treated as untrusted data.
"""
from __future__ import annotations

import re

from . import tools_registry
from .installer import plan_install
from .security import wrap_untrusted


def _validate_host_arg(host: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._\-]+", host or ""):
        raise ValueError(f"invalid host argument: {host!r}")
    return host


def build_nmap_argv(target: str, top_ports: int = 100) -> list[str]:
    _validate_host_arg(target)
    if not (1 <= int(top_ports) <= 1000):
        raise ValueError("top_ports out of range")
    return ["nmap", "-sV", "-T3", "--top-ports", str(int(top_ports)), "--max-retries", "1", target]


def build_curl_argv(url: str) -> list[str]:
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError("only http(s) URLs allowed")
    return ["curl", "-sI", "--max-time", "10", url]


def build_dig_argv(host: str) -> list[str]:
    return ["dig", "+short", _validate_host_arg(host)]


def parse_nmap_ports(stdout: str) -> list[dict]:
    """O(lines) scan for the PORT table. Returns structured observations."""
    out = []
    for line in stdout.splitlines():
        m = re.match(r"(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)", line.strip())
        if m:
            out.append({"port": int(m.group(1)), "proto": m.group(2), "state": m.group(3),
                        "service": m.group(4), "version": m.group(5).strip()})
    return out


class Context:
    """Shared services for all agents (single store, single supervisor)."""

    def __init__(self, *, settings, store, scope_manager, policy, supervisor,
                 router, research, env_info):
        self.settings = settings
        self.store = store
        self.scope_manager = scope_manager
        self.policy = policy
        self.supervisor = supervisor
        self.router = router
        self.research = research
        self.env_info = env_info
        self.manifests: dict[str, tools_registry.ToolManifest] = {}


async def agent_environment(task, ctx: Context) -> dict:
    return {"environment": ctx.env_info.to_dict()}


async def agent_tool_discovery(task, ctx: Context) -> dict:
    manifests = await tools_registry.discover(ctx.env_info)
    ctx.manifests = {m.name: m for m in manifests}
    for m in manifests:
        ctx.store.put_tool(m.to_dict())
    missing = tools_registry.missing(manifests)
    plans = [plan_install(m, ctx.env_info).to_dict() for m in missing]
    ctx.store.audit("tool_discovery", "discover",
                    f"{sum(m.installed for m in manifests)} installed, {len(missing)} missing")
    return {"installed": [m.to_dict() for m in manifests if m.installed],
            "missing": [{"name": m.name, "package": m.distro_package,
                         "capabilities": m.capabilities} for m in missing],
            "install_plans": plans}


async def agent_research(task, ctx: Context) -> dict:
    query = task.payload.get("query", task.objective)
    notes = await ctx.research.research(query)
    for n in notes:
        ctx.store.add_research(n.to_dict())
    return {"notes": [n.to_dict() for n in notes],
            "context": ctx.research.context_for_model(notes)}


async def _run_scoped(ctx: Context, task, argv: list[str], target: str, timeout: float = 90.0):
    ctx.policy.check_target(target)
    decision = ctx.policy.check_argv(argv)
    if not decision.allowed:
        raise PermissionError(f"policy denied {argv[0]}: {decision.reason}")
    ctx.store.audit(task.agent_type, "exec", " ".join(argv))
    return await ctx.supervisor.run(argv, timeout=timeout)


async def agent_recon(task, ctx: Context) -> dict:
    target = _validate_host_arg(task.payload.get("target", ""))
    aid = task.payload.get("assessment_id", "")
    findings = []
    evidence_ref = ""
    result = await _run_scoped(ctx, task, build_nmap_argv(target), target)
    body = wrap_untrusted("tool", result.stdout + result.stderr)
    if aid:
        evidence_ref = ctx.store.add_evidence(aid, "nmap", target, body)
    ports = parse_nmap_ports(result.stdout)
    for p in ports:
        if p["state"] == "open":
            findings.append({"asset": target, "title": f"Open port {p['port']}/{p['proto']} ({p['service']})",
                             "severity": "info", "confidence": 0.7,
                             "validation_status": "pending", "evidence_reference": evidence_ref,
                             "source_tool": "nmap", "detail": p})
    return {"target": target, "exit_code": result.exit_code, "open_ports": ports,
            "findings": findings, "evidence_reference": evidence_ref,
            "untrusted_output": body[:2000]}


async def agent_web(task, ctx: Context) -> dict:
    url = task.payload.get("url") or task.payload.get("target", "")
    aid = task.payload.get("assessment_id", "")
    result = await _run_scoped(ctx, task, build_curl_argv(url), url, timeout=20.0)
    headers = {}
    for line in result.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    findings = []
    missing_headers = [h for h in ("strict-transport-security", "x-content-type-options",
                                   "content-security-policy") if h not in headers and url.startswith("https")]
    evidence_ref = ""
    if aid:
        evidence_ref = ctx.store.add_evidence(aid, "curl", url, wrap_untrusted("tool", result.stdout))
    for h in missing_headers:
        findings.append({"asset": url, "title": f"Missing security header: {h}",
                         "severity": "low", "confidence": 0.6, "validation_status": "pending",
                         "evidence_reference": evidence_ref, "source_tool": "curl"})
    return {"url": url, "status_line": result.stdout.splitlines()[0] if result.stdout else "",
            "headers": headers, "findings": findings, "evidence_reference": evidence_ref}


async def agent_validation(task, ctx: Context) -> dict:
    """A finding is 'validated' only with an evidence reference + tool source."""
    findings = task.payload.get("findings", [])
    out = []
    for f in findings:
        f = dict(f)
        if f.get("evidence_reference") and f.get("source_tool"):
            f["validation_status"] = "validated"
            f["confidence"] = max(float(f.get("confidence", 0)), 0.7)
        else:
            f["validation_status"] = "potential"
            f["confidence"] = min(float(f.get("confidence", 0.4)), 0.4)
        out.append(f)
    return {"findings": out, "validated": sum(1 for f in out if f["validation_status"] == "validated")}


async def agent_reporting(task, ctx: Context) -> dict:
    from .reporting import build_report, to_markdown
    aid = task.payload.get("assessment_id", "")
    findings = ctx.store.list_findings(aid)
    evidence = ctx.store.list_evidence(aid)
    tasks = ctx.store.list_tasks(aid)
    report = build_report({"id": aid, "objective": task.payload.get("objective", ""), "status": "complete"},
                          findings, evidence, tasks)
    md = to_markdown(report)
    if aid:
        ctx.store.add_evidence(aid, "report", "markdown", md)
    return {"report_markdown": md, "findings_count": len(findings)}


HANDLERS = {
    "environment": agent_environment,
    "tool_discovery": agent_tool_discovery,
    "research": agent_research,
    "recon": agent_recon,
    "network": agent_recon,
    "web": agent_web,
    "validation": agent_validation,
    "reporting": agent_reporting,
    # installation is handled via installer plans (dry-run default), see cli/orchestrator
    "installation": agent_tool_discovery,
}
