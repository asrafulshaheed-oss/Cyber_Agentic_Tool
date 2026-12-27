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
                 router, research, env_info, traffic=None, egress=None, governor=None,
                 tool_manager=None, memory=None):
        self.settings = settings
        self.store = store
        self.scope_manager = scope_manager
        self.policy = policy
        self.supervisor = supervisor
        self.router = router
        self.research = research
        self.env_info = env_info
        self.manifests: dict[str, tools_registry.ToolManifest] = {}
        # Phase 4 services: scope-derived egress, pacing, traffic capture. Built
        # lazily here so every runtime (CLI, GUI, chat, audits) gets them.
        from .egress_guard import EgressGuard, NoiseGovernor
        from .traffic import TrafficStore
        if egress is None:
            egress = EgressGuard(
                scope_manager, store=store,
                on_denial=lambda host, port, why: store.audit(
                    "egress", "denied", f"{host}:{port or 0} {why}"[:500]))
        self.egress = egress
        if governor is None:
            rate = float(getattr(getattr(scope_manager, "scope", None),
                                 "rate_limit_per_sec", 0) or 0) or \
                float(getattr(settings, "scan_rate", 8.0) or 8.0)
            governor = NoiseGovernor(rate_per_sec=max(0.2, min(rate, 20.0)),
                                     concurrency_per_host=2, jitter_s=0.0)
        self.governor = governor
        if traffic is None:
            traffic = TrafficStore(store, settings.db_path.parent / "blobs")
        self.traffic = traffic
        self.tool_manager = tool_manager
        self.memory = memory
        self.planner = None
        self.on_event = None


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
    on_event = getattr(ctx, "on_event", None)
    if on_event:
        try:
            on_event("tool_discovery",
                     f"{sum(m.installed for m in manifests)} installed, {len(missing)} missing")
            for plan in plans:
                if plan.get("action") in ("distro-package", "portable", "manual"):
                    cmd = ""
                    if plan.get("commands"):
                        cmd = " ".join(str(x) for x in plan["commands"][0])
                    detail = f"{plan.get('tool')}: {plan.get('action')} — {cmd or plan.get('url') or plan.get('reason', '')}"
                    on_event("install_plan", detail)
        except Exception:
            pass
    result = {"installed": [m.to_dict() for m in manifests if m.installed],
              "missing": [{"name": m.name, "package": m.distro_package,
                           "capabilities": m.capabilities} for m in missing],
              "install_plans": plans}
    tm = getattr(ctx, "tool_manager", None)
    if tm is not None:
        try:
            portable = tm.search("")
            result["portable"] = portable
            result["portable_installed"] = [p for p in portable if p.get("installed_portable")]
            result["manifest_sha256"] = tm.manifest_hash()
            result["portable_installable"] = [p["name"] for p in portable if p.get("installable")]
        except Exception:
            result["portable"] = []
            result["portable_installed"] = []
            result["manifest_sha256"] = ""
            result["portable_installable"] = []
    return result


async def agent_research(task, ctx: Context) -> dict:
    query = task.payload.get("query", task.objective)
    notes = await ctx.research.research(query)
    for n in notes:
        ctx.store.add_research(n.to_dict())
    return {"notes": [n.to_dict() for n in notes],
            "context": ctx.research.context_for_model(notes)}


def _capture_evidence_for_finding(ctx: Context, aid: str, finding: dict, proof: str = "") -> str:
    """Return an evidence id backed by a captured HTTP exchange (trace + raw bytes)."""
    traffic = getattr(ctx, "traffic", None)
    if not traffic or not aid:
        return ""
    try:
        detail = finding.get("detail") or {}
        hint = str(detail.get("url") or finding.get("asset") or "")
        ex_id = traffic.best_exchange_for_finding(aid, hint, proof or "")
        if not ex_id:
            return ""
        return traffic.evidence_from_exchange(ex_id)
    except Exception:
        return ""


async def _run_scoped(ctx: Context, task, argv: list[str], target: str, timeout: float = 90.0,
                      tool_names: list[str] | None = None):
    ctx.policy.check_target(target)
    decision = ctx.policy.check_argv(argv)
    if not decision.allowed:
        raise PermissionError(f"policy denied {argv[0]}: {decision.reason}")
    ctx.store.audit(task.agent_type, "exec", " ".join(argv))
    aid = ""
    payload = getattr(task, "payload", {}) or {}
    aid = payload.get("assessment_id", "") or ""
    trace = {
        "aid": aid, "task_id": getattr(task, "task_id", "") or "",
        "worker": getattr(task, "agent_type", "worker") or "worker",
        "kind": "tool", "tool": argv[0], "target": target,
        "intent_id": payload.get("intent_id", ""),
        "parent_trace_id": payload.get("parent_trace_id", ""),
    }
    names = tool_names if tool_names is not None else ([argv[0]] if payload.get("tools") is None
                                                       else list(payload.get("tools") or []))
    return await ctx.supervisor.run(argv, timeout=timeout, network=True, trace=trace,
                                    tool_names=names)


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
    """Full evidence-backed web assessment: crawl -> passive -> LLM plan ->
    active probes -> LLM analysis. Falls back to deterministic checks offline."""
    import json

    from .security import wrap_untrusted
    from .websec_engine import WebSecEngine
    url = task.payload.get("url") or task.payload.get("target", "")
    aid = task.payload.get("assessment_id", "")
    ctx.policy.check_target(url)
    on_event = getattr(ctx, "on_event", None)
    engine = WebSecEngine(ctx, emit=(lambda ev, d: on_event(ev, f"{url}: {d}")) if on_event else None)
    engine.task_id = getattr(task, "task_id", "") or ""
    res = await engine.run(url, aid)
    scan_ev = ""
    if aid:
        scan_body = wrap_untrusted("webscan", json.dumps({
            "stats": res.get("stats", {}), "plan": res.get("plan", {}),
            "pages": res.get("pages", []), "crawl_summary": res.get("crawl_summary", ""),
        }, indent=2, default=str)[:150_000])
        scan_ev = ctx.store.add_evidence(aid, "websec-scan", res["url"], scan_body)
    findings = []
    for f in res["findings"]:
        proof = f.pop("proof", "")
        f["source_tool"] = "websec"
        if f.get("category"):
            f["detail"] = dict(f.get("detail") or {})
        ev = ""
        if aid:
            # Prefer evidence backed by the captured request/response (trace + blob).
            ev = _capture_evidence_for_finding(ctx, aid, f, proof)
            if not ev:
                ev = ctx.store.add_evidence(aid, "websec-proof", str(f.get("asset") or url)[:300],
                                            wrap_untrusted("tool", proof or f.get("title", "")))
        f["evidence_reference"] = ev or scan_ev
        if f.get("validation_status") not in ("potential", "needs-review"):
            f["validation_status"] = "validated"
        findings.append(f)
    return {"url": res["url"], "findings": findings, "statistics": res.get("stats", {}),
            "llm_summary": res.get("summary", ""), "next_steps": res.get("next_steps", []),
            "pages": res.get("pages", []), "seed_status": res.get("seed_status", 0),
            "seed_headers": res.get("seed_headers", {}), "plan": res.get("plan", {}),
            "evidence_reference": scan_ev}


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



async def _persist_engine_result(ctx, aid: str, res: dict, ref: str) -> tuple[list[dict], str]:
    """Store scan summary + per-finding proof evidence for any engine result."""
    import json

    from .security import wrap_untrusted
    scan_ev = ""
    if aid:
        scan_ev = ctx.store.add_evidence(aid, "scan-summary", ref, wrap_untrusted(
            "scan", json.dumps({"stats": res.get("stats", {}), "summary": res.get("summary", "")},
                               indent=2, default=str)[:150000]))
    findings = []
    for f in res.get("findings") or []:
        proof = f.pop("proof", "")
        f.setdefault("source_tool", "engine")
        ev = ""
        if aid:
            ev = _capture_evidence_for_finding(ctx, aid, f, proof)
            if not ev:
                ev = ctx.store.add_evidence(aid, "proof", str(f.get("asset") or ref)[:300],
                                            wrap_untrusted("tool", proof or f.get("title", "")))
        f["evidence_reference"] = ev or scan_ev
        if f.get("validation_status") not in ("potential", "needs-review"):
            f["validation_status"] = "validated"
        findings.append(f)
    return findings, scan_ev


async def agent_server(task, ctx: Context) -> dict:
    """Server/host pentest swarm: DNS, ports/services, risky services, TLS, web engine."""
    from .server_audit import ServerEngine
    target = task.payload.get("target") or task.payload.get("url") or ""
    aid = task.payload.get("assessment_id", "")
    ctx.policy.check_target(target)
    on_event = getattr(ctx, "on_event", None)
    engine = ServerEngine(ctx, emit=(lambda ev, d: on_event(ev, f"{target}: {d}")) if on_event else None)
    res = await engine.run(target, aid)
    findings, ev = await _persist_engine_result(ctx, aid, res, res.get("url", target))
    return {"url": res.get("url", target), "target": target, "findings": findings,
            "statistics": res.get("stats", {}), "llm_summary": res.get("summary", ""),
            "next_steps": res.get("next_steps", []), "evidence_reference": ev, "pages": [],
            "seed_status": res.get("seed_status", 0), "seed_headers": {}, "plan": {}}


async def agent_host(task, ctx: Context) -> dict:
    """Blue-team local Linux hardening audit."""
    from .server_audit import HostAuditEngine
    aid = task.payload.get("assessment_id", "")
    on_event = getattr(ctx, "on_event", None)
    engine = HostAuditEngine(ctx, emit=(lambda ev, d: on_event(ev, d)) if on_event else None)
    res = await engine.run(aid)
    findings, ev = await _persist_engine_result(ctx, aid, res, res.get("url", "local://host"))
    return {"url": res.get("url"), "findings": findings, "statistics": res.get("stats", {}),
            "llm_summary": res.get("summary", ""), "next_steps": res.get("next_steps", []),
            "evidence_reference": ev, "pages": [], "seed_status": 200, "seed_headers": {}, "plan": {}}


async def agent_code(task, ctx: Context) -> dict:
    """Software/source-code vulnerability audit (static)."""
    from .server_audit import CodeAuditEngine
    aid = task.payload.get("assessment_id", "")
    path = task.payload.get("path") or task.payload.get("target") or ""
    on_event = getattr(ctx, "on_event", None)
    engine = CodeAuditEngine(ctx, emit=(lambda ev, d: on_event(ev, d)) if on_event else None)
    res = await engine.run(path, aid)
    findings, ev = await _persist_engine_result(ctx, aid, res, res.get("url", "file://code"))
    return {"url": res.get("url"), "findings": findings, "statistics": res.get("stats", {}),
            "llm_summary": res.get("summary", ""), "next_steps": res.get("next_steps", []),
            "evidence_reference": ev, "pages": [], "seed_status": 200, "seed_headers": {}, "plan": {}}

HANDLERS = {
    "environment": agent_environment,
    "tool_discovery": agent_tool_discovery,
    "research": agent_research,
    "recon": agent_server,
    "network": agent_server,
    "server": agent_server,
    "web": agent_web,
    "host": agent_host,
    "code": agent_code,
    "validation": agent_validation,
    "reporting": agent_reporting,
    # installation is handled via installer plans (dry-run default), see cli/orchestrator
    "installation": agent_tool_discovery,
}
