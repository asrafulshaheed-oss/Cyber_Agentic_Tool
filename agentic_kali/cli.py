"""CLI: doctor / models / tools / scope / assess / tasks / report / research / dashboard.

Examples:
  python -m agentic_kali.cli doctor
  python -m agentic_kali.cli tools check
  python -m agentic_kali.cli assess --objective "inventory lab" --target 127.0.0.1
  agentic-kali doctor
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

from . import envdetect, tools_registry
from .agents import Context
from .cache import TTLCache
from .config import Settings
from .execution import Supervisor
from .installer import Installer, plan_install
from .langgraph_adapter import HAVE_LANGGRAPH
from .models_gateway import RouteRequest, build_router, normalize_effort
from .orchestrator import Orchestrator
from .perf import bench
from .reporting import to_bounty, to_html, to_json, to_markdown
from .research import ResearchManager, build_web_client
from .security import PolicyEngine, PrivilegeGuard, Scope, ScopeManager, scope_from_file
from .store import Store


def build_runtime(settings: Settings, scope: Scope | None = None):
    from .tool_manager import ToolManager
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    sm = ScopeManager(scope or Scope())
    policy = PolicyEngine(sm, PrivilegeGuard())
    tool_manager = ToolManager()
    sup = Supervisor(max_output_bytes=settings.max_output_bytes,
                     audit=lambda a, d: store.audit(a, a, d),
                     runs_root=settings.data_dir / "runs",
                     tools_root=tool_manager.root,
                     tool_manager=tool_manager)
    router = build_router(settings)
    try:
        router.on_usage = store.add_usage  # durable token/latency metrics for `stats`
    except Exception:
        pass
    try:
        from .model_handoff import apply_brief_to_router, load_global_brief
        _brief, _bmeta = load_global_brief(store)
        if _brief:
            apply_brief_to_router(router, _brief, _bmeta)
    except Exception:
        pass
    research = ResearchManager(build_web_client(settings), TTLCache(settings.cache_max, settings.cache_ttl),
                               max_parallel=settings.max_parallel)
    info = envdetect.detect()
    ctx = Context(settings=settings, store=store, scope_manager=sm, policy=policy,
                  supervisor=sup, router=router, research=research, env_info=info,
                  tool_manager=tool_manager)
    sup.traffic = ctx.traffic
    try:
        from .sandbox import ensure_self_test
        ctx.sandbox_status = ensure_self_test()
        if ctx.sandbox_status.get("ok") is False:
            store.audit("sandbox", "self_test_failed",
                        f"backend={ctx.sandbox_status.get('backend')} "
                        f"checks={ctx.sandbox_status.get('checks')}"[:500])
    except Exception:
        ctx.sandbox_status = {}
    try:
        from .privilege_gate import SudoSafetyGate
        from .tool_resolver import ToolResolver
        ctx.sudo_gate = SudoSafetyGate(runner=sup.sandbox)
        ctx.tool_resolver = ToolResolver(tool_manager=tool_manager, sudo_gate=ctx.sudo_gate,
                                         runner=sup.sandbox, store=store)
    except Exception:
        pass
    # Blue-team / SIEM / incident-response services (shared store + asset graph).
    try:
        from .detect.engine import DetectionEngine
        from .respond.actions import ResponseExecutor
        from .respond.incident import IncidentManager
        ctx.detection_engine = DetectionEngine(store, ctx)
        ctx.response_executor = ResponseExecutor(store, ctx)
        ctx.incident_manager = IncidentManager(store, ctx, executor=ctx.response_executor)
    except Exception:
        pass
    return ctx


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str) if not isinstance(obj, str) else obj)


async def _doctor(ctx: Context) -> dict:
    health = await ctx.router.refresh_health()
    return {
        "environment": ctx.env_info.to_dict(),
        "langgraph": "installed" if HAVE_LANGGRAPH else "not installed (core DAG scheduler active)",
        "providers": {k: {"reachable": v.reachable, "model": v.model, "latency_ms": v.latency_ms,
                          "error": v.error} for k, v in health.items()},
        "store_counts": ctx.store.counts(),
        "db": str(ctx.settings.db_path),
    }


async def _tools(ctx: Context, names=None) -> list:
    manifests = await tools_registry.discover(ctx.env_info, names or None)
    for m in manifests:
        ctx.store.put_tool(m.to_dict())
    return [m.to_dict() for m in manifests]


def cmd_doctor(args) -> int:
    ctx = build_runtime(Settings())
    _print(asyncio.run(_doctor(ctx)))
    return 0


def cmd_models(args) -> int:
    ctx = build_runtime(Settings())
    health = asyncio.run(ctx.router.refresh_health())
    _print({k: {"reachable": v.reachable, "model": v.model, "context": v.context_window,
                "vision": v.vision, "efforts": v.efforts, "latency_ms": v.latency_ms,
                "error": v.error} for k, v in health.items()})
    return 0


def cmd_tools(args) -> int:
    ctx = build_runtime(Settings())
    sub = args.tools_cmd
    if sub == "list":
        _print(asyncio.run(_tools(ctx)))
    elif sub == "check":
        data = asyncio.run(_tools(ctx))
        _print({"installed": [d["name"] for d in data if d["installed"]],
                "missing": [d["name"] for d in data if not d["installed"]]})
    elif sub == "search":
        rows = ctx.tool_manager.search(getattr(args, "query", "") or "")
        if getattr(args, "json", False):
            _print(rows)
        else:
            if not rows:
                print("No portable manifest entries matched.")
            for r in rows:
                state = ("portable" if r.get("installed_portable") else
                         "system" if r.get("installed") else
                         "installable" if r.get("installable") else "unpinned")
                print(f"{r['name']:<14} {state:<12} {(r.get('version') or '-'):<12} "
                      f"{r.get('trust_tier', ''):<10} {r.get('binary', '')}")
    elif sub == "install":
        res = ctx.tool_manager.install(
            args.name, version=getattr(args, "version", "") or None,
            approved=bool(getattr(args, "approved", False)),
            expected_sha256=getattr(args, "expected_sha256", "") or "",
            force=bool(getattr(args, "force", False)))
        _print(res)
        return 0 if res.get("status") in ("installed", "exists", "needs-approval") else 1
    elif sub == "verify":
        res = ctx.tool_manager.verify(args.name, version=getattr(args, "version", "") or None)
        _print(res)
        return 0 if res.get("ok") else 1
    elif sub == "remove":
        res = ctx.tool_manager.remove(args.name, version=getattr(args, "version", "") or None)
        _print(res)
        return 0 if res.get("status") in ("removed", "not-installed") else 1
    elif sub == "resolve":
        from .tool_resolver import ToolResolver
        from .privilege_gate import SudoSafetyGate
        sandbox = getattr(getattr(ctx, "supervisor", None), "sandbox", None)
        gate = SudoSafetyGate(runner=sandbox,
                              log=lambda ev, msg: print(f"[{ev}] {msg}", file=sys.stderr))
        resolver = ToolResolver(tool_manager=getattr(ctx, "tool_manager", None),
                                sudo_gate=gate, runner=sandbox, store=ctx.store)
        argv = [args.name, *list(getattr(args, "arg", []) or [])] if getattr(args, "arg", None) else None
        scope_check = lambda h: ctx.scope_manager.is_allowed(h)[0]  # noqa: E731
        res = asyncio.run(resolver.resolve(
            args.name, capability=getattr(args, "capability", "") or "", argv=argv,
            approved_install=bool(getattr(args, "approved_install", False)),
            approved_sudo=bool(getattr(args, "approved_sudo", False)),
            needs_root=bool(getattr(args, "needs_root", False)),
            scratch_dir=str(ctx.settings.data_dir / "runs"), scope_check=scope_check,
            timeout=float(getattr(args, "timeout", 120) or 120)))
        _print(res)
        return 0 if res.get("status") in ("resolved", "candidates") else 1
    elif sub == "package-search":
        from .tool_resolver import ToolResolver
        sandbox = getattr(getattr(ctx, "supervisor", None), "sandbox", None)
        resolver = ToolResolver(tool_manager=getattr(ctx, "tool_manager", None),
                                runner=sandbox, store=ctx.store)
        _print(asyncio.run(resolver.search_packages(args.query)))
    elif sub == "capabilities":
        from .tool_resolver import load_capability_map
        _print({"capabilities": load_capability_map()})
    elif sub == "install-plan":
        names = [args.tool] if args.tool else None
        manifests = asyncio.run(tools_registry.discover(ctx.env_info, names))
        plans = [plan_install(m, ctx.env_info).to_dict() for m in manifests]
        if args.apply:
            async def _apply():
                # Interactive runner: routed through the risk classifier + native
                # sudo TTY gate; passwords are never read/captured here.
                from .privilege_gate import SudoSafetyGate
                sandbox = getattr(getattr(ctx, "supervisor", None), "sandbox", None)
                gate = SudoSafetyGate(
                    runner=sandbox,
                    tty_check=lambda: bool(sys.stdin.isatty() and sys.stdout.isatty()),
                    log=lambda ev, msg: print(f"[{ev}] {msg}", file=sys.stderr))
                async def runner(argv, privileged=False):
                    if not privileged:
                        return 1
                    res = await gate.execute(argv, approved=bool(args.approved),
                                             timeout=300.0)
                    return 0 if res.get("status") == "ok" else 1
                inst = Installer(runner)
                return [await inst.apply(type("P", (), plan) if False else _plan_obj(p), approved=args.approved)
                        for p in plans]
            def _plan_obj(d):
                from .installer import InstallPlan
                return InstallPlan(tool=d["tool"], action=d["action"], package=d.get("package", ""),
                                   manager=d.get("manager", ""), reason=d.get("reason", ""), commands=d.get("commands", []))
            _print(asyncio.run(_apply()))
        else:
            _print(plans)
    return 0


def cmd_scope(args) -> int:
    scope = Scope(allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
                  allow_localhost=not args.no_localhost)
    _print(scope.to_dict() if args.scope_cmd == "show" or True else {})
    return 0


def _split_targets(targets: list[str], base_scope: Scope | None = None) -> Scope:
    """Build a Scope from CLI target arguments (URLs -> allowed_urls, IP/CIDR ->
    allowed_ips, hostnames -> allowed_domains). O(#targets)."""
    scope = base_scope or Scope()
    for t in targets or []:
        t = (t or "").strip()
        if not t:
            continue
        if t.startswith(("http://", "https://")):
            if t not in scope.allowed_urls:
                scope.allowed_urls.append(t)
            continue
        try:
            ipaddress.ip_network(t, strict=False)
            if t not in scope.allowed_ips:
                scope.allowed_ips.append(t)
            continue
        except ValueError:
            pass
        if t not in scope.allowed_domains:
            scope.allowed_domains.append(t)
    return scope


def _default_targets(args) -> list[str]:
    """Targets explicitly pre-authorized on the command line, usable by a generic
    prompt like 'find vulnerabilities or bugs for this website'."""
    out = [t for t in (getattr(args, "allow_target", []) or []) if t]
    for d in getattr(args, "allow_domain", []) or []:
        out.append(d if "://" in d else "http://" + d)
    for ip in getattr(args, "allow_ip", []) or []:
        out.append(ip)
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq


def _apply_effort(ctx, effort: str) -> str:
    from .llm_profiles import EFFORT_LEVELS
    e = normalize_effort(effort)
    if e in EFFORT_LEVELS:
        ctx.router.effort_override = e
        return e
    return ""


def cmd_assess(args) -> int:
    settings = Settings()
    scope = _split_targets(args.target, Scope(
        allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
        allow_localhost=not args.no_localhost))
    scope = _apply_scope_file(scope, getattr(args, "scope_file", "") or "")
    ctx = build_runtime(settings, scope)
    if getattr(args, "effort", ""):
        if not _apply_effort(ctx, args.effort):
            print("invalid --effort (use off|low|medium|high|xhigh|max)", file=sys.stderr)
            return 2
    stop_file = settings.data_dir / "STOP"
    orch = Orchestrator(ctx, max_parallel=settings.max_parallel,
                        on_event=lambda ev, d: print(f"[{ev}] {d}", flush=True))

    def _watcher():
        while not stop_file.exists():
            time.sleep(0.2)
        print("STOP file detected — emergency stop requested", flush=True)
        os._exit(130)

    if args.watch_stop:
        threading.Thread(target=_watcher, daemon=True).start()
    loop_options = {}
    if getattr(args, "max_wakeups", 0):
        loop_options["max_wakeups"] = int(args.max_wakeups)
    if getattr(args, "max_no_progress", 0):
        loop_options["max_no_progress"] = int(args.max_no_progress)
    budget_kwargs = {
        "max_turns": int(getattr(args, "max_turns", 0) or 0),
        "max_tool_calls": int(getattr(args, "max_tool_calls", 0) or 0),
        "max_tokens": int(getattr(args, "max_tokens", 0) or 0),
        "max_requests": int(getattr(args, "max_requests", 0) or 0),
        "max_wall_s": float(getattr(args, "max_wall_s", 0) or 0),
        "rate_per_sec": float(getattr(args, "rate", 0) or 0),
        "host_concurrency": int(getattr(args, "host_concurrency", 0) or 0),
    }
    result = asyncio.run(orch.run_assessment(
        args.objective, args.target, legacy=bool(getattr(args, "legacy_planner", False)),
        loop_options=loop_options, **budget_kwargs))
    print(f"assessment: {result['assessment_id']}")
    if result.get("stop_reason"):
        print(f"planner: {result['stop_reason']}")
    print(result["model_summary"])
    print(to_markdown(result["report"]))
    if args.out:
        Path(args.out).write_text(to_markdown(result["report"]))
    return 0


def cmd_tasks(args) -> int:
    ctx = build_runtime(Settings())
    _print(ctx.store.list_tasks(args.assessment) if args.assessment else ctx.store.all_tasks())
    return 0


def cmd_report(args) -> int:
    ctx = build_runtime(Settings())
    from .reporting import build_report
    aid = args.assessment
    findings = ctx.store.finding_records(aid, include_suspected=True)
    evidence = ctx.store.list_evidence(aid)
    tasks = ctx.store.list_tasks(aid)
    report = build_report({"id": aid, "objective": "(from store)", "status": "complete"},
                          findings, evidence, tasks,
                          include_suspected=bool(getattr(args, "include_suspected", False)),
                          include_all=bool(getattr(args, "all", False)))
    text = {"md": to_markdown, "json": to_json, "html": to_html, "bounty": to_bounty}[args.format](report)
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


def cmd_traces(args) -> int:
    from .security import Scope
    ctx = build_runtime(Settings(), Scope())
    aid = getattr(args, "assessment", "") or None
    if getattr(args, "query", ""):
        rows = ctx.store.search_traces(args.query, aid=aid, limit=int(args.limit))
    else:
        rows = ctx.store.list_traces(aid, limit=int(args.limit))
    kind = getattr(args, "kind", "")
    if kind:
        rows = [r for r in rows if (r.get("kind") or "") == kind]
    if getattr(args, "json", False):
        _print(rows)
        return 0
    if not rows:
        print("No traces recorded.")
        return 0
    for r in rows:
        when = time.strftime("%H:%M:%S", time.localtime(r.get("start_ts") or 0))
        print(f"{r.get('id', ''):<14} {when} {r.get('kind', ''):<8} {r.get('status', ''):<8} "
              f"{str(r.get('tool') or ''):<12} {str(r.get('target') or '')[:60]} — "
              f"{str(r.get('preview') or '').replace(chr(10), ' ')[:90]}")
    return 0


def cmd_approvals(args) -> int:
    from .security import Scope
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    sub = getattr(args, "approvals_cmd", None) or "list"
    if sub in ("approve", "deny"):
        decision = "approved" if sub == "approve" else "denied"
        try:
            rec = st.decide_approval(args.id, decision, actor="cli")
        except Exception as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        _print(rec)
        return 0
    if sub == "show":
        rec = st.get_approval(args.id)
        if not rec:
            print("Approval not found.", file=sys.stderr)
            return 1
        _print(rec)
        return 0
    rows = st.list_approvals(status=getattr(args, "status", "") or None,
                             task_id=getattr(args, "task", "") or None,
                             limit=int(getattr(args, "limit", 100)))
    if getattr(args, "json", False):
        _print(rows)
        return 0
    if not rows:
        print("No approvals recorded.")
        return 0
    for r in rows:
        print(f"{r['id']}  {r['status']:<9} task={r.get('task_id', '')} tool={r.get('tool', '')} "
              f"argv={' '.join(r.get('argv') or [])[:90]} — {(r.get('reason') or '')[:70]}")
    return 0


def cmd_evidence(args) -> int:
    from .security import Scope
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    fid = getattr(args, "finding", "") or ""
    if fid:
        rows = st.finding_evidence(fid)
    else:
        rows = st.list_evidence(args.assessment, limit=int(args.limit))
    out: dict = {"evidence": rows}
    if getattr(args, "verify", False):
        traffic = getattr(ctx, "traffic", None)
        out["verification"] = (traffic.verify_evidence(args.assessment or None)
                               if traffic is not None else {"error": "traffic store unavailable"})
        out["finding_lifecycle"] = [
            {"id": f.get("id"), "title": f.get("title"), "status": f.get("status"),
             "retest_state": f.get("retest_state")}
            for f in st.finding_records(args.assessment, include_suspected=True)
        ] if args.assessment else []
    if getattr(args, "json", False):
        _print(out)
        return 0
    if not rows:
        print("No evidence recorded.")
    for ev in rows:
        print(f"{ev.get('id', ''):<14} {(ev.get('kind') or ''):<14} trace={ev.get('trace_id') or '-':<14} "
              f"sha={str(ev.get('sha256') or '')[:12]:<12} {str(ev.get('target') or '')[:70]}")
    if "verification" in out:
        v = out["verification"]
        print(f"blob verification: checked={v.get('checked', 0)} ok={v.get('ok', 0)} "
              f"failed={v.get('failed', 0)}")
    return 0


def cmd_traffic(args) -> int:
    from .security import Scope
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    sub = getattr(args, "traffic_cmd", None) or "list"
    if sub == "show":
        ex = st.get_exchange(args.exchange_id)
        if not ex:
            print("Exchange not found.", file=sys.stderr)
            return 1
        traffic = getattr(ctx, "traffic", None)
        full = traffic.exchange_full(args.exchange_id) if (traffic is not None and getattr(args, "full", False)) else {}
        _print({"exchange": ex, **full})
        return 0
    rows = st.list_exchanges(getattr(args, "assessment", "") or None, limit=int(args.limit),
                             task_id=getattr(args, "task", "") or None)
    if getattr(args, "json", False):
        _print(rows)
        return 0
    if not rows:
        print("No HTTP exchanges captured.")
        return 0
    for ex in rows:
        print(f"{ex['id']:<15} {ex.get('method', 'GET'):<6} {ex.get('status', 0):<4} "
              f"{str(ex.get('url') or '')[:90]} trace={ex.get('trace_id') or '-'}")
    return 0


def _scope_for_assessment(aid: str):
    """Rebuild the persisted authorization scope for a saved assessment.

    Scope gate stays active: only targets recorded in the assessment's scope
    (plus any explicit CLI scope flags) are allowed in the new runtime."""
    settings = Settings()
    ctx = build_runtime(settings, Scope())
    a = ctx.store.get_assessment(aid)
    scope_dict = (a or {}).get("scope") or {}
    targets = list(scope_dict.get("targets") or [])
    base = Scope.from_dict({k: v for k, v in scope_dict.items() if k != "targets"})
    scope = _split_targets(targets, base)
    ctx.store.close()
    return settings, scope, a


def cmd_retest(args) -> int:
    from .traffic import retest_finding
    fid = args.finding
    settings = Settings()
    probe_ctx = build_runtime(settings, Scope())
    f = probe_ctx.store.get_finding(fid)
    probe_ctx.store.close()
    if not f:
        print(f"Finding not found: {fid}", file=sys.stderr)
        return 1
    aid = str(f.get("assessment_id") or "")
    _settings, scope, _a = _scope_for_assessment(aid) if aid else (settings, Scope(), None)
    ctx = build_runtime(settings, scope)
    if getattr(args, "allow_ip", None) or getattr(args, "allow_domain", None):
        for ip in args.allow_ip or []:
            if ip not in ctx.scope_manager.scope.allowed_ips:
                ctx.scope_manager.scope.allowed_ips.append(ip)
        for d in args.allow_domain or []:
            if d not in ctx.scope_manager.scope.allowed_domains:
                ctx.scope_manager.scope.allowed_domains.append(d)
    traffic = getattr(ctx, "traffic", None)
    if traffic is None:
        print("traffic store unavailable", file=sys.stderr)
        return 1
    res = asyncio.run(retest_finding(traffic, ctx, fid))
    _print({k: v for k, v in res.items() if k != "replays"})
    if getattr(args, "json", False):
        _print(res)
    return 0


def cmd_planner(args) -> int:
    from .planner_loop import AutonomousLoop, planner_task_id
    from .security import Scope
    st = build_runtime(Settings(), Scope()).store
    sub = getattr(args, "planner_cmd", None) or "status"
    if sub == "list":
        rows = st.list_assessments(int(getattr(args, "limit", 20)))
        out = []
        for r in rows:
            prow = st.get_task(planner_task_id(r["id"])) or {}
            payload = {}
            try:
                payload = json.loads(prow.get("payload_json") or "{}")
            except Exception:
                payload = {}
            out.append({"id": r["id"], "objective": r.get("objective"), "status": r.get("status"),
                        "stop_reason": payload.get("stop_reason", ""),
                        "wakeups": payload.get("wakeups", 0),
                        "no_progress": payload.get("no_progress", 0)})
        if getattr(args, "json", False):
            _print(out)
        else:
            for r in out:
                print(f"{r['id']}  {r['status']:<9} wakes={r['wakeups']:<3} "
                      f"stop={r['stop_reason'] or '-':<34} {r['objective']}")
        st.close()
        return 0
    aid = args.assessment
    prow = st.get_task(planner_task_id(aid))
    if not prow:
        print(f"No planner state for assessment {aid}", file=sys.stderr)
        st.close()
        return 1
    payload = {}
    try:
        payload = json.loads(prow.get("payload_json") or "{}")
    except Exception:
        payload = {}
    if sub == "status":
        data = {
            "assessment": st.get_assessment(aid),
            "planner_task": prow,
            "budget": st.get_budget(planner_task_id(aid)),
            "todo": st.list_todo(planner_task_id(aid)),
            "intent_counts": st.intent_counts(planner_task_id(aid)),
            "intents": st.list_intents(planner_task_id(aid), limit=200),
            "findings": st.finding_records(aid, include_suspected=True),
            "approvals": st.list_approvals(task_id=planner_task_id(aid), limit=100),
            "payload": payload,
        }
        st.close()
        if getattr(args, "json", False):
            _print(data)
            return 0
        a = data["assessment"] or {}
        print(f"assessment {aid} [{a.get('status')}] {a.get('objective', '')}")
        print(f"planner stop={payload.get('stop_reason') or '-'} wakeups={payload.get('wakeups', 0)} "
              f"no_progress={payload.get('no_progress', 0)}")
        b = data["budget"] or {}
        if b:
            print(f"budget turns={b.get('turns_used')}/{b.get('max_turns')} "
                  f"tools={b.get('tool_calls_used')}/{b.get('max_tool_calls')} "
                  f"requests={b.get('requests_used')}/{b.get('max_requests')} "
                  f"tokens={b.get('tokens_used')}/{b.get('max_tokens')}")
        print(f"intents: {data['intent_counts']}")
        for td in data["todo"]:
            print(f"  todo [{td.get('status', ''):<11}] {td.get('step_id')}")
        for f in data["findings"]:
            print(f"  finding [{f.get('status', '')}] {f.get('severity', '')} {f.get('title', '')}")
        for ap in data["approvals"]:
            if ap.get("status") == "pending":
                print(f"  approval pending {ap['id']} argv={' '.join(ap.get('argv') or [])}")
        return 0
    if sub == "resume":
        st.close()
        settings, scope, a = _scope_for_assessment(aid)
        if not a:
            print(f"Assessment not found: {aid}", file=sys.stderr)
            return 1
        ctx = build_runtime(settings, scope)
        loop = AutonomousLoop(
            ctx, max_parallel=settings.max_parallel,
            on_event=lambda ev, d: print(f"[{ev}] {d}", flush=True),
            max_wakeups=int(getattr(args, "max_wakeups", 0) or 16),
            max_no_progress=int(getattr(args, "max_no_progress", 0) or 2))
        res = asyncio.run(loop.resume(
            aid,
            max_turns=int(getattr(args, "max_turns", 0) or 0),
            max_tool_calls=int(getattr(args, "max_tool_calls", 0) or 0),
            max_tokens=int(getattr(args, "max_tokens", 0) or 0),
            max_requests=int(getattr(args, "max_requests", 0) or 0),
            max_wall_s=float(getattr(args, "max_wall_s", 0) or 0),
            rate_per_sec=float(getattr(args, "rate", 0) or 0),
            host_concurrency=int(getattr(args, "host_concurrency", 0) or 0)))
        print(f"stop_reason: {res.get('stop_reason')}")
        print(res.get("model_summary") or "")
        md = to_markdown(res["report"])
        if getattr(args, "out", ""):
            Path(args.out).write_text(md)
            print(f"wrote {args.out}")
        else:
            print(md)
        return 0
    st.close()
    return 0


def cmd_sandbox(args) -> int:
    from .sandbox import backend_report
    rep = backend_report()
    if getattr(args, "probe", False):
        from .sandbox import self_test
        ctx = build_runtime(Settings(), Scope())
        res = asyncio.run(ctx.supervisor.run(["echo", "sandbox-ok"], timeout=10.0, network=False,
                                             tool_names=[]))
        rep["probe"] = {"exit_code": res.exit_code, "backend": res.backend,
                        "stdout": (res.stdout or "").strip()[:200], "error": res.error,
                        "workspace": res.workspace, "sandbox_workspace": res.sandbox_workspace,
                        "isolation": res.isolation, "degraded": res.degraded,
                        "limits_applied": res.limits_applied}
        rep["self_test"] = asyncio.run(self_test(ctx.supervisor.sandbox, force=True))
    _print(rep)
    return 0


def cmd_proxy(args) -> int:
    from .egress_guard import EgressGuard, NoiseGovernor
    from .traffic import RecordingProxy
    ctx = build_runtime(Settings(), Scope())
    traffic = getattr(ctx, "traffic", None)
    if traffic is None:
        print("traffic store unavailable", file=sys.stderr)
        return 1
    proxy = RecordingProxy(
        traffic, EgressGuard(), NoiseGovernor(rate_per_sec=float(args.rate or 5.0)),
        assessment_id=args.assessment or "", task_id=args.task or "",
        host=args.host, port=int(args.port), source="proxy", mitm=True)

    async def _serve():
        await proxy.start()
        print(f"Recording proxy listening on {proxy.url} "
              f"(assessment={args.assessment or '-'}, https_mitm={proxy.mitm}, "
              f"ca={proxy.ca_cert_path or '-'}); Ctrl+C to stop", flush=True)
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await proxy.close()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        pass
    _print({"stats": proxy.stats, "url": proxy.url})
    return 0


def cmd_research(args) -> int:
    ctx = build_runtime(Settings())
    if args.research_cmd == "search":
        notes = asyncio.run(ctx.research.research(args.query))
        for n in notes:
            ctx.store.add_research(n.to_dict())
        _print([n.to_dict() for n in notes])
    elif args.research_cmd == "fetch":
        f = asyncio.run(ctx.research.web.webfetch(args.url))
        _print(f.to_dict())
    return 0


def cmd_dashboard(args) -> int:
    from .dashboard import create_app, serve_stdlib
    ctx = build_runtime(Settings())
    state = {"store": ctx.store, "env_info": ctx.env_info,
             "providers": {}}
    app = create_app(state)
    if app is not None:
        import uvicorn
        print(f"dashboard on http://{args.host}:{args.port} (FastAPI)")
        uvicorn.run(app, host=args.host, port=args.port)
    else:
        print(f"dashboard on http://{args.host}:{args.port} (stdlib fallback)")
        serve_stdlib(state, args.host, args.port)
    return 0


def cmd_benchmarks(args) -> int:
    from .cache import cache_key
    from .dag import Task, TaskGraph
    def make_tasks():
        g = TaskGraph()
        prev = None
        for i in range(1000):
            t = Task(objective=f"t{i}", dependencies=[prev.task_id] if prev else [])
            g.add(t); prev = t
        return g
    def check():
        cache = TTLCache(maxsize=512)
        for i in range(2000):
            cache.set(cache_key(str(i)), i); cache.get(cache_key(str(i)))
    import tempfile
    from .store import Store
    from .traffic import TrafficStore

    def _store_bench(fn, name, repeats=3):
        def run():
            with tempfile.TemporaryDirectory(prefix="ak-bench-") as td:
                fn(Path(td))
        return {name: bench(run, repeats=repeats)}

    def _graph(td):
        st = Store(td / "g.db")
        aid = st.create_assessment("bench", {"targets": ["http://127.0.0.1/"]})
        prev = ""
        for i in range(500):
            n = st.ensure_node(aid, "endpoint", f"/p{i}", target="http://127.0.0.1/")
            if prev:
                st.add_graph_edge(aid, prev, n, "next")
            prev = n
        st.close()

    def _todo(td):
        st = Store(td / "t.db")
        for i in range(500):
            st.set_todo_item("P-a", f"s{i}", "step", status="pending", order=i)
        for i in range(500):
            st.update_todo_status("P-a", f"s{i}", "done")
        st.close()

    def _trace(td):
        st = Store(td / "tr.db")
        aid = st.create_assessment("bench", {"targets": ["http://127.0.0.1/"]})
        for i in range(500):
            st.add_trace(aid, tool="nmap" if i % 2 else "curl",
                         target=f"http://127.0.0.1:{8000 + i % 5}/path{i}",
                         preview="output preview sqlmap marker" if i == 321 else f"out {i}")
        assert st.search_traces("sqlmap marker", limit=10)
        st.close()

    def _traffic(td):
        st = Store(td / "x.db")
        aid = st.create_assessment("bench", {"targets": ["http://127.0.0.1/"]})
        tr = TrafficStore(st, td / "blobs")
        for i in range(100):
            eid = tr.record(assessment_id=aid, method="GET", url=f"http://127.0.0.1/p{i}",
                            req_headers={"Cookie": "sid=secret"}, req_body="", status=200,
                            resp_headers={"Content-Type": "text/html"},
                            resp_body=f"<html>{i}</html>")
            tr.evidence_from_exchange(eid)
        st.close()

    out = {"cache_2000_ops_x5": bench(check, repeats=5),
           "dag_1000_chain": bench(make_tasks, repeats=3)}
    out.update(_store_bench(_graph, "store_graph_500_nodes_edges", 3))
    out.update(_store_bench(_todo, "store_todo_500_set_update", 3))
    out.update(_store_bench(_trace, "store_trace_500_add_fts_search", 3))
    out.update(_store_bench(_traffic, "store_traffic_100_record_evidence", 3))
    _print(out)
    return 0


def cmd_stop(args) -> int:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / "STOP").write_text("stop requested via CLI\n")
    print("emergency stop flag written; running assessments with --watch-stop will exit. "
          "Delete data/STOP to resume.")
    return 0


def _session_choice(ctx, args) -> str | None:
    """Resolve --session / -c (continue latest) into a session id."""
    sid = getattr(args, "session", "") or ""
    if not sid and getattr(args, "continue_", False):
        try:
            latest = ctx.store.latest_session()
            sid = latest["id"] if latest else ""
        except Exception:
            sid = ""
    return sid or None



def _apply_scope_file(scope: Scope, path: str) -> Scope:
    if not path:
        return scope
    sf = scope_from_file(path, allow_localhost=False)
    for attr in ("allowed_ips", "allowed_domains", "allowed_urls", "exclusions"):
        cur = getattr(scope, attr)
        for v in getattr(sf, attr):
            if v not in cur:
                cur.append(v)
    return scope


def _run_local_audit(args) -> int:
    """CLI entry for host/code audits (shared output style with assess)."""
    from . import envdetect
    from .config import Settings
    from .execution import Supervisor
    from .orchestrator import Orchestrator
    from .agents import Context
    from .cache import TTLCache
    from .research import ResearchManager, build_web_client
    from .models_gateway import build_router
    from .tool_manager import ToolManager
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    tool_manager = ToolManager()
    ctx = Context(settings=settings, store=store, scope_manager=ScopeManager(Scope()),
                  policy=PolicyEngine(ScopeManager(Scope()), PrivilegeGuard()),
                  supervisor=Supervisor(max_output_bytes=settings.max_output_bytes,
                                        audit=lambda a, d: store.audit(a, a, d),
                                        runs_root=settings.data_dir / "runs",
                                        tools_root=tool_manager.root,
                                        tool_manager=tool_manager),
                  router=build_router(settings),
                  research=ResearchManager(build_web_client(settings), TTLCache(settings.cache_max, settings.cache_ttl),
                                           max_parallel=settings.max_parallel),
                  env_info=envdetect.detect(),
                  tool_manager=tool_manager)
    ctx.supervisor.traffic = ctx.traffic
    kind = getattr(args, "audit_kind", "host")
    path = getattr(args, "path", "") or ""
    from . import agents as A
    from .server_audit import CodeAuditEngine, HostAuditEngine
    aid = store.create_assessment(f"{kind} security audit of {path or 'local host'}", {"kind": kind, "path": path})
    if kind == "code":
        engine = CodeAuditEngine(ctx, emit=lambda ev, d: print(f"[{ev}] {d}", flush=True))
        res = asyncio.run(engine.run(path, aid))
    else:
        engine = HostAuditEngine(ctx, emit=lambda ev, d: print(f"[{ev}] {d}", flush=True))
        res = asyncio.run(engine.run(aid))
    findings, _ev = asyncio.run(A._persist_engine_result(ctx, aid, res, res.get("url", kind)))
    for f in findings:
        store.add_finding(aid, f)
    store.set_assessment_status(aid, "complete")
    from .reporting import build_report
    rep = build_report({"id": aid, "objective": f"{kind} security audit", "status": "complete"},
                       store.list_findings(aid), store.list_evidence(aid), store.list_tasks(aid))
    print(f"assessment: {aid}")
    print(res.get("summary", ""))
    print(to_markdown(rep))
    if getattr(args, "out", ""):
        Path(args.out).write_text(to_markdown(rep))
    store.close()
    return 0


def cmd_audit_host(args) -> int:
    args.audit_kind = "host"
    return _run_local_audit(args)


def cmd_audit_code(args) -> int:
    args.audit_kind = "code"
    args.path = getattr(args, "path", "") or ""
    return _run_local_audit(args)


def cmd_chat(args) -> int:
    from .chat import ChatSession, _add_to_scope, run_repl
    settings = Settings()
    scope = _split_targets(args.allow_target or [], Scope(
        allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
        allow_localhost=not args.no_localhost))
    ctx = build_runtime(settings, scope)
    ctx.default_targets = _default_targets(args)
    if getattr(args, "effort", "") and not _apply_effort(ctx, args.effort):
        print("invalid --effort (use off|low|medium|high|xhigh|max)", file=sys.stderr)
        return 2
    for t in args.allow_target or []:
        _add_to_scope(ctx, t)
    sid = _session_choice(ctx, args)
    if args.once:
        session = ChatSession(ctx, session_id=sid)
        print(asyncio.run(session.handle(args.once)))
        return 0
    if sys.stdin.isatty():
        # Interactive chat now opens the ARTEX-style browser GUI (see `gui`).
        args.host = getattr(args, "host", "127.0.0.1")
        args.port = getattr(args, "port", 8787)
        args.no_open = getattr(args, "no_open", False)
        args.foreground = getattr(args, "foreground", False)
        return cmd_gui(args)
    run_repl(ctx, session_id=sid)
    return 0


def _valid_effort_arg(effort: str) -> bool:
    from .llm_profiles import EFFORT_LEVELS
    if effort and normalize_effort(effort) not in EFFORT_LEVELS:
        print("invalid --effort (use off|low|medium|high|xhigh|max)", file=sys.stderr)
        return False
    return True


def _gui_child_argv(args) -> list[str]:
    """Command for the detached background GUI process (foreground/blocking mode)."""
    root = Path(__file__).resolve().parent.parent
    entry = root / "cyber-agent.py"
    base = [sys.executable, str(entry)] if entry.is_file() else [sys.executable, "-m", "agentic_kali.cli"]
    argv = base + ["gui", "--foreground", "--no-open",
                   "--host", str(getattr(args, "host", "127.0.0.1")),
                   "--port", str(int(getattr(args, "port", 8787)))]
    for attr, flag in (("allow_target", "--allow-target"), ("allow_domain", "--allow-domain"),
                       ("allow_ip", "--allow-ip")):
        for val in getattr(args, attr, []) or []:
            argv += [flag, str(val)]
    if getattr(args, "no_localhost", False):
        argv.append("--no-localhost")
    if getattr(args, "scope_file", ""):
        argv += ["--scope-file", str(args.scope_file)]
    effort = getattr(args, "effort", "") or ""
    if effort:
        argv += ["--effort", effort]
    return argv


def _launch_gui_background(args) -> int:
    """Start the GUI server detached in the background, wait until healthy, open the
    browser and return the terminal to the user. Stop with `cyber-agent.py --stop`."""
    from .webui import get_running_gui, probe_health, read_state_file, state_file_path

    settings = Settings()
    no_open = bool(getattr(args, "no_open", False))
    existing = get_running_gui(settings)
    if existing:
        url = existing.get("url") or f"http://127.0.0.1:{existing.get('port')}/"
        print(f"Cyber Agent GUI is already running at {url} (pid {existing.get('pid')}).")
        print("Stop it with: python3 cyber-agent.py --stop")
        if not no_open:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        return 0

    # Clear a stale state file from a crashed server before starting.
    try:
        state_file_path(settings.data_dir).unlink(missing_ok=True)
    except Exception:
        pass
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    log_path = settings.data_dir / "webui.log"
    child = _gui_child_argv(args)
    root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    pp = env.get("PYTHONPATH", "")
    if root not in pp.split(os.pathsep):
        env["PYTHONPATH"] = root + (os.pathsep + pp if pp else "")
    try:
        with open(log_path, "ab") as logf:
            logf.write(f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} (pid child) ---\n".encode())
            logf.flush()
            proc = subprocess.Popen(
                child, cwd=root, env=env, stdin=subprocess.DEVNULL,
                stdout=logf, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
    except Exception as e:
        print(f"Failed to start GUI server: {e}", file=sys.stderr)
        return 1

    state = None
    url = ""
    deadline = time.time() + 20.0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        state = read_state_file(settings.data_dir)
        if state and int(state.get("pid") or 0) == proc.pid:
            url = str(state.get("url") or "")
            if url and probe_health(url, timeout=0.8):
                break
        time.sleep(0.15)
    else:
        state = None

    if not (state and url and probe_health(url, timeout=0.8)):
        tail = ""
        try:
            tail = "\n".join(log_path.read_text(errors="replace").splitlines()[-12:])
        except Exception:
            pass
        print("Failed to start the GUI server. Log tail:", file=sys.stderr)
        if tail:
            print(tail, file=sys.stderr)
        if proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
        return 1

    print("┌─────────────────────────────────────────────────────────────┐")
    print("│  Cyber Agent — ARTEX-style browser GUI (any Linux distro)   │")
    print("└─────────────────────────────────────────────────────────────┘")
    print(f"  Open:  {url}")
    print("  Stop:  python3 cyber-agent.py --stop")
    print(f"  Logs:  {log_path}")
    print("  Server is running in the background — your terminal is free for other commands.\n", flush=True)
    if not no_open:
        try:
            threading.Timer(0.2, lambda: webbrowser.open(url)).start()
        except Exception:
            pass
    return 0


def cmd_gui(args) -> int:
    """Open the ARTEX-style browser GUI. By default the server detaches into the
    background and returns the terminal (`--stop` stops it); `--foreground` blocks."""
    effort = getattr(args, "effort", "") or ""
    if not _valid_effort_arg(effort):
        return 2
    if getattr(args, "foreground", False):
        from .webui import serve_webui
        settings = Settings()
        targets = _default_targets(args) if (hasattr(args, "allow_target") or hasattr(args, "allow_domain")) else []
        serve_webui(settings=settings, host=getattr(args, "host", "127.0.0.1"),
                    port=int(getattr(args, "port", 8787)),
                    open_browser=not getattr(args, "no_open", False),
                    default_targets=targets, effort=effort,
                    scope_file=getattr(args, "scope_file", "") or "")
        return 0
    return _launch_gui_background(args)


def cmd_tui(args) -> int:
    """`tui` is kept as an alias for the browser GUI (ARTEX theme)."""
    args.host = getattr(args, "host", "127.0.0.1")
    args.port = int(getattr(args, "port", 8787))
    args.no_open = getattr(args, "no_open", False)
    args.foreground = getattr(args, "foreground", False)
    return cmd_gui(args)


def cmd_run(args) -> int:
    """One-shot non-interactive run: `agentic-kali run "find bugs in https://..."`.

    Prompt can also be piped on stdin (optionally combined with the argument).
    Progress goes to stderr; the final answer goes to stdout.
    """
    from .chat import ChatSession
    settings = Settings()
    scope = _split_targets(args.allow_target or [], Scope(
        allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
        allow_localhost=not args.no_localhost))
    scope = _apply_scope_file(scope, getattr(args, "scope_file", "") or "")
    ctx = build_runtime(settings, scope)
    ctx.default_targets = _default_targets(args)
    if getattr(args, "effort", "") and not _apply_effort(ctx, args.effort):
        print("invalid --effort (use off|low|medium|high|xhigh|max)", file=sys.stderr)
        return 2
    prompt = " ".join(args.prompt or []).strip()
    if not sys.stdin.isatty():
        try:
            piped = sys.stdin.read()
        except Exception:
            piped = ""
        if piped.strip():
            prompt = (prompt + "\n\n" + piped.strip()) if prompt else piped.strip()
    if not prompt:
        print('Usage: agentic-kali run "find vulnerabilities or bugs for https://your-site" '
              '[--allow-domain your-site]', file=sys.stderr)
        return 2

    def _events(*a):
        if not args.quiet:
            print("  · " + " ".join(str(x) for x in a), file=sys.stderr, flush=True)

    sid = _session_choice(ctx, args)
    session = ChatSession(ctx, emit=_events, session_id=sid)
    reply = asyncio.run(session.handle(prompt))
    print(reply)
    if session.session_id and not args.quiet:
        print(f"[session {session.session_id}] resume with: agentic-kali run -c \"follow-up\" "
              f"(or --session {session.session_id})", file=sys.stderr)
    if reply.startswith("Before I scan "):
        print("Hint: after confirming you are authorized, re-run with "
              "--allow-domain <host> or --allow-target <url>.", file=sys.stderr)
        return 2
    return 0


def cmd_session(args) -> int:
    from datetime import datetime
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    sub = getattr(args, "session_cmd", None) or "list"
    if sub == "list":
        rows = st.list_sessions(100)
        if getattr(args, "json", False):
            _print(rows)
        else:
            if not rows:
                print("No saved sessions yet. Start one with: agentic-kali run \"...\" or agentic-kali tui")
            for r in rows:
                when = datetime.fromtimestamp(r["updated"]).strftime("%Y-%m-%d %H:%M")
                print(f"{r['id']}  {when}  {r['messages']:>3} msg  {r['title']}")
        return 0
    if sub in ("last", "show"):
        sid = args.id if sub == "show" else ""
        if sub == "last":
            latest = st.latest_session()
            sid = latest["id"] if latest else ""
        sess = st.get_session(sid) if sid else None
        if not sess:
            print("Session not found.")
            return 1
        if getattr(args, "json", False):
            _print(sess)
        else:
            print(f"Session {sess['id']} — {sess['title']} ({len(sess['messages'])} messages)")
            for m in sess["messages"]:
                print(f"\n[{m['role']}]\n{m['content']}")
        return 0
    if sub == "rename":
        title = " ".join(args.title).strip()
        if not title:
            print("Usage: agentic-kali session rename <id> <new title>", file=sys.stderr)
            return 2
        ok = st.rename_session(args.id, title)
        print(f"Renamed {args.id} -> {title!r}" if ok else "Session not found.")
        return 0 if ok else 1
    if sub == "delete":
        ok = st.delete_session(args.id)
        print(f"Deleted {args.id}" if ok else "Session not found.")
        return 0 if ok else 1
    return 0


def cmd_stats(args) -> int:
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    data = {"store": st.counts(), "usage": st.usage_summary(),
            "sessions": len(st.list_sessions(1000)), "assessments": st.list_assessments(10),
            "last_assessment": None}
    latest = st.list_assessments(1)
    if latest:
        aid = latest[0]["id"]
        findings = st.list_findings(aid)
        tasks = st.list_tasks(aid)
        sev: dict[str, int] = {}
        for f in findings:
            sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1
        data["last_assessment"] = {
            "id": aid, "objective": latest[0].get("objective"), "status": latest[0].get("status"),
            "findings": len(findings), "severity": sev,
            "tasks": {s: sum(1 for t in tasks if t.get("status") == s)
                      for s in ("completed", "failed", "blocked", "pending", "running")},
        }
    if getattr(args, "json", False):
        _print(data)
        return 0
    print(f"Store: {data['store']}")
    print(f"Sessions: {data['sessions']}")
    usage = data["usage"]
    print(f"Model usage: {usage['total_tokens']} total tokens")
    for model, u in usage["by_model"].items():
        print(f"  {model}: {u['calls']} calls, {u['total_tokens']} tokens, "
              f"avg {u['avg_latency_ms']} ms (max {u['max_latency_ms']} ms)")
    for p in usage["by_purpose"]:
        print(f"  purpose={p['purpose'] or '-'}: {p['calls']} calls, {p['total_tokens']} tokens, "
              f"avg {p['avg_latency_ms']} ms")
    la = data["last_assessment"]
    if la:
        print(f"Last assessment: {la['id']} [{la['status']}] {la['objective']} — "
              f"{la['findings']} finding(s) {la['severity']}")
    else:
        print("No assessments recorded yet.")
    return 0


def cmd_model(args) -> int:
    from .model_registry import ModelRegistry
    from .tui import probe_servers, servers_table_data
    ctx = _registry_runtime()
    reg = ModelRegistry(ctx.settings.data_dir)
    sub = args.model_cmd
    if sub == "path":
        print(str(reg.path))
        return 0
    if sub == "list":
        health = asyncio.run(probe_servers(ctx)) if not getattr(args, "no_probe", False) else {}
        rows = servers_table_data(health) if health else [
            {"server": s.name, "status": "configured (not probed)", "model": s.model,
             "context": 0, "vision": False, "effort": "", "latency_ms": 0} for s in reg.load()]
        if getattr(args, "json", False):
            _print(rows)
        else:
            print(f"Model servers ({len(rows)} configured)")
            for i, r in enumerate(rows, 1):
                print(f"{i}. {r['server']:<14} {r['status']:<40} model={r['model']} "
                      f"ctx={r['context']} vision={r['vision']} effort={r['effort']} {r['latency_ms']}ms")
        return 0
    if sub == "add":
        return cmd_connect(argparse.Namespace(url=args.url, name=args.name or "",
                                              api_key=args.api_key or ""))
    if sub == "rm":
        removed = [s for s in reg.load()
                   if args.target in (s.name, s.base_url, s.base_url.rstrip("/"))]
        for s in removed:
            reg.remove(s.name)
        print(f"Removed {len(removed)} server(s): {', '.join(s.name for s in removed) or '-'}")
        return 0 if removed else 1
    return 0


def cmd_dirs(args) -> int:
    s = Settings()
    _print({"root": str(s.root), "data_dir": str(s.data_dir), "db": str(s.db_path),
            "compactions": str(s.data_dir / "compactions"),
            "registry": str(s.data_dir / "model_servers.json")})
    return 0


def cmd_logs(args) -> int:
    ctx = build_runtime(Settings(), Scope())
    rows = ctx.store.recent_audit(int(args.lines))
    for r in reversed(rows):
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))} "
              f"{r.get('actor','')}/{r.get('action','')} {r.get('detail','')}")
    return 0


def _registry_runtime():
    settings = Settings()
    ctx = build_runtime(settings, Scope())
    return ctx


def cmd_connect(args) -> int:
    from .model_registry import ModelRegistry, ModelServer
    from .tui import _normalize_url
    ctx = _registry_runtime()
    reg = ModelRegistry(ctx.settings.data_dir)
    url = _normalize_url(args.url)
    name = args.name or f"server-{len(reg.load())+1}"
    try:
        old_identity = ctx.router.model_identity()
    except Exception:
        old_identity = {}
    reg.add(ModelServer(name=name, base_url=url, api_key=args.api_key or ""))
    from .models_gateway import build_router
    ctx.router = build_router(ctx.settings)
    health = asyncio.run(ctx.router.refresh_health())
    c = health.get(name)
    chosen_effort = ""
    if c and c.reachable:
        from .llm_profiles import best_effort
        chosen_effort = best_effort(c.efforts) if c.efforts else ""
        if c.model or chosen_effort:
            reg.add(ModelServer(name=name, base_url=url, model=c.model or "",
                                api_key=args.api_key or "", effort=chosen_effort))
    handoff = {"applied": False}
    try:
        new_identity = ctx.router.model_identity()
        if old_identity != new_identity:
            import time as _time
            from .model_handoff import (apply_brief_to_router, build_handoff_brief,
                                        model_label, save_global_brief)
            brief = build_handoff_brief(ctx.store, from_identity=old_identity,
                                        to_identity=new_identity,
                                        reason=f"CLI connected model server {name}")
            meta = {"from": old_identity, "to": new_identity, "ts": _time.time(),
                    "reason": f"CLI connected model server {name}",
                    "from_label": model_label(old_identity), "to_label": model_label(new_identity)}
            apply_brief_to_router(ctx.router, brief, meta)
            save_global_brief(ctx.store, brief, meta)
            handoff = {"applied": True, "from_label": meta["from_label"],
                       "to_label": meta["to_label"], "brief_chars": len(brief)}
    except Exception as e:
        handoff = {"applied": False, "error": f"{type(e).__name__}: {e}"[:120]}
    _print({"server": name, "url": url, "reachable": bool(c and c.reachable),
            "model": c.model if c else "", "context": c.context_window if c else 0,
            "vision": c.vision if c else False, "efforts": c.efforts if c else [],
            "effort": chosen_effort or (c.efforts[-1] if c and c.efforts else ""),
            "latency_ms": c.latency_ms if c else 0, "error": c.error if c else "",
            "handoff": handoff})
    return 0


def cmd_servers(args) -> int:
    from .tui import probe_servers, servers_table_data
    ctx = _registry_runtime()
    health = asyncio.run(probe_servers(ctx))
    _print(servers_table_data(health))
    return 0


def cmd_skills(args) -> int:
    from .extensibility import load_skills, skill_dirs
    settings = Settings()
    rows = load_skills(settings)
    if getattr(args, "json", False):
        _print({"skills": rows, "dirs": [str(p) for p in skill_dirs(settings)]})
        return 0
    if not rows:
        print("No skills loaded. Skill directories: " + ", ".join(str(p) for p in skill_dirs(settings)))
        return 0
    for r in rows:
        flags = []
        if r.get("always"):
            flags.append("always")
        if r.get("targets"):
            flags.append("targets=" + ",".join(r["targets"]))
        if r.get("tools"):
            flags.append("tools=" + ",".join(r["tools"]))
        print(f"{r.get('name', ''):<28} {r.get('description', '')[:70]:<72} "
              f"{'; '.join(flags)}  [{r.get('source', '')}]")
    return 0


def cmd_memory(args) -> int:
    from .extensibility import compact_memory, remember
    ctx = build_runtime(Settings(), Scope())
    st = ctx.store
    sub = getattr(args, "memory_cmd", None) or "list"
    try:
        if sub == "add":
            text = (args.text or "").strip()
            if not text:
                print("error: memory text must not be empty", file=sys.stderr)
                return 1
            mid = remember(st, text, scope=getattr(args, "scope", "") or "project",
                           key=getattr(args, "key", "") or "", source="cli")
            _print({"id": mid, "scope": getattr(args, "scope", "") or "project"})
            return 0
        if sub == "compact":
            res = compact_memory(st, keep_per_scope=int(getattr(args, "keep", 200) or 200))
            _print(res)
            return 0
        if sub == "search":
            rows = st.search_memory(args.query, scope=getattr(args, "scope", "") or None,
                                    limit=int(getattr(args, "limit", 10) or 10))
        else:
            rows = st.list_memory(scope=getattr(args, "scope", "") or None,
                                  limit=int(getattr(args, "limit", 100) or 100))
        if getattr(args, "json", False):
            _print(rows)
            return 0
        if not rows:
            print("No memory notes recorded.")
            return 0
        for r in rows:
            print(f"{r.get('id', ''):<16} {str(r.get('scope', ''))[:40]:<42} "
                  f"{str(r.get('mem_key', ''))[:20]:<22} {str(r.get('content', '')).replace(chr(10), ' ')[:100]}")
        return 0
    finally:
        try:
            st.close()
        except Exception:
            pass


def cmd_mcp(args) -> int:
    from .extensibility import MCPManager
    ctx = build_runtime(Settings(), Scope())
    mgr = MCPManager(ctx=ctx)
    sub = getattr(args, "mcp_cmd", None) or "servers"
    try:
        if sub in ("servers", "list"):
            rows = mgr.servers()
            if getattr(args, "json", False):
                _print(rows)
            elif not rows:
                print("No MCP servers configured.")
            else:
                for r in rows:
                    where = r.get("url") or r.get("command") or ""
                    print(f"{r.get('name', ''):<24} {r.get('transport', ''):<8} {where}  "
                          f"{r.get('description', '')[:60]}")
            return 0
        if sub == "tools":
            res = mgr.introspect(args.server, approved=bool(getattr(args, "approved", False)),
                                 task_id=getattr(args, "task", "") or "",
                                 assessment_id=getattr(args, "assessment", "") or "")
            _print(res)
            return 0 if res.get("status") == "ok" else 1
        if sub == "call":
            try:
                payload = json.loads(getattr(args, "arguments", "") or "{}")
            except Exception as e:
                print(f"error: --arguments must be a JSON object: {e}", file=sys.stderr)
                return 1
            if not isinstance(payload, dict):
                print("error: --arguments must be a JSON object", file=sys.stderr)
                return 1
            res = mgr.call_tool(args.server, args.tool, payload,
                                approved=bool(getattr(args, "approved", False)),
                                approval_id=getattr(args, "approval_id", "") or "",
                                task_id=getattr(args, "task", "") or "",
                                assessment_id=getattr(args, "assessment", "") or "")
            _print(res)
            return 0 if res.get("status") == "ok" else 1
        return 0
    finally:
        try:
            ctx.store.close()
        except Exception:
            pass


def cmd_plugins(args) -> int:
    from .extensibility import list_plugin_specs, plugins_enabled
    settings = Settings()
    rows = list_plugin_specs()
    enabled = plugins_enabled(settings)
    if getattr(args, "json", False):
        _print({"enabled": enabled, "plugins": rows})
        return 0
    print(f"worker plugins: {'enabled' if enabled else 'disabled (set AGENTIC_KALI_ENABLE_PLUGINS=1)'}")
    if not rows:
        print("No plugin entry points installed in group agentic_kali.workers.")
        return 0
    for r in rows:
        print(f"{r.get('name', ''):<24} {r.get('value', '')}")
    return 0


def cmd_config(args) -> int:
    s = Settings()
    _print({"root": str(s.root), "db": str(s.db_path), "max_parallel": s.max_parallel,
            "tool_timeout": s.tool_timeout, "model_timeout": s.model_timeout,
            "providers_configured": [p["name"] for p in s.provider_envs()],
            "note": "secret values are never printed by this command"})
    return 0


# ===========================================================================
# Blue-team / SIEM / incident response CLI
# ===========================================================================
def _add_blue_scope_args(p) -> None:
    p.add_argument("--allow-ip", action="append", default=[])
    p.add_argument("--allow-domain", action="append", default=[])
    p.add_argument("--allow-target", action="append", default=[])
    p.add_argument("--scope-file", default="")
    p.add_argument("--no-localhost", action="store_true")


def _blue_runtime(args):
    settings = Settings()
    scope = Scope(allow_localhost=not bool(getattr(args, "no_localhost", False)))
    for ip in getattr(args, "allow_ip", []) or []:
        scope.allowed_ips.append(ip)
    for d in getattr(args, "allow_domain", []) or []:
        scope.allowed_domains.append(d)
    for t in getattr(args, "allow_target", []) or []:
        if t.startswith(("http://", "https://")):
            scope.allowed_urls.append(t)
        else:
            scope.allowed_domains.append(t)
    sf = str(getattr(args, "scope_file", "") or "")
    if sf:
        scope = scope_from_file(sf, allow_localhost=scope.allow_localhost)
    ctx = build_runtime(settings, scope)
    return ctx


def cmd_siem(args) -> int:
    from .detect.connectors import (fetch_wazuh_alerts, ingest_file, ingest_lines,
                                    ingest_traffic)
    ctx = _blue_runtime(args)
    engine = ctx.detection_engine
    st = ctx.store
    sub = getattr(args, "siem_cmd", None) or "stats"
    try:
        if sub == "ingest":
            sid = str(getattr(args, "source", "") or "")
            kind = str(getattr(args, "kind", "") or "auto")
            if getattr(args, "traffic", False):
                res = ingest_traffic(st, getattr(ctx, "traffic", None), engine=engine,
                                     limit=int(getattr(args, "limit", 500) or 500))
            elif getattr(args, "line", None):
                res = ingest_lines(st, args.line, kind=kind, source_id=sid or kind or "cli",
                                   engine=engine, host=str(getattr(args, "host", "") or ""))
            elif getattr(args, "wazuh_url", ""):
                alerts = fetch_wazuh_alerts(args.wazuh_url, str(getattr(args, "wazuh_user", "") or ""),
                                            str(getattr(args, "wazuh_password", "") or ""),
                                            limit=int(getattr(args, "limit", 100) or 100))
                res = ingest_lines(st, alerts, kind="wazuh", source_id=sid or "wazuh",
                                   engine=engine)
            elif getattr(args, "file", ""):
                res = ingest_file(st, args.file, kind=kind, source_id=sid, engine=engine,
                                  host=str(getattr(args, "host", "") or ""))
            else:
                print("provide a file, --line, --traffic or --wazuh-url", file=sys.stderr)
                return 2
            summary = {"events": res.get("events"), "in_scope": res.get("in_scope"),
                       "out_of_scope": len(res.get("out_of_scope") or []),
                       "detections": len(res.get("detections") or []),
                       "alerts": len(res.get("alerts") or []),
                       "incidents": len(res.get("incidents") or [])}
            if getattr(args, "json", False):
                _print({"summary": summary, "result": res})
            else:
                print(f"ingested {summary['events']} event(s), in-scope {summary['in_scope']}, "
                      f"out-of-scope {summary['out_of_scope']}, detections {summary['detections']}, "
                      f"alerts {summary['alerts']}, incidents {summary['incidents']}")
                for a in res.get("alerts") or []:
                    print(f"  ALERT {a.get('id')} [{a.get('severity')}] conf={a.get('confidence')} "
                          f"{a.get('mitre_technique')} {a.get('title')}")
                for o in res.get("out_of_scope") or []:
                    print(f"  OUT-OF-SCOPE {o.get('asset')}: {o.get('message')}")
            return 0
        if sub == "events":
            rows = st.list_events(asset=str(getattr(args, "asset", "") or ""),
                                  source=str(getattr(args, "source", "") or ""),
                                  category=str(getattr(args, "category", "") or ""),
                                  severity=str(getattr(args, "severity", "") or ""),
                                  technique=str(getattr(args, "technique", "") or ""),
                                  host=str(getattr(args, "host", "") or ""),
                                  user=str(getattr(args, "user", "") or ""),
                                  query=str(getattr(args, "query", "") or ""),
                                  limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for e in rows:
                    print(f"{e.get('id')} {e.get('ts'):.0f} [{e.get('severity')}] "
                          f"{e.get('category')}/{e.get('action')} asset={e.get('asset')} "
                          f"user={e.get('user')} tech={e.get('technique')} {str(e.get('message') or '')[:80]}")
            return 0
        if sub == "sources":
            rows = st.list_sources(limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for s in rows:
                    print(f"{s.get('id'):<22} {s.get('kind'):<12} events={s.get('events_count')} "
                          f"status={s.get('status')} last_seen={s.get('last_seen')}")
            return 0
        if sub == "health":
            h = engine.telemetry_health()
            if getattr(args, "json", False):
                _print(h)
            else:
                print(f"events={h['events_total']} rules={h['rules']} "
                      f"alerts={h['alerts']} incidents={h['incidents']}")
                for s in h["sources"]:
                    print(f"  source {s.get('id')} health={s.get('health')} lag={s.get('lag_s')}s "
                          f"events={s.get('events_count')} error={s.get('error') or '-'}")
            return 0
        if sub == "stats":
            data = {"events": st.event_stats(), "alerts": st.alert_counts(),
                    "incidents": st.incident_counts(), "sources": len(st.list_sources())}
            if getattr(args, "json", False):
                _print(data)
            else:
                ev = data["events"]
                print(f"events={ev['total']} severity={ev['by_severity']}")
                print(f"alerts={data['alerts']['total']} by_status={data['alerts']['by_status']}")
                print(f"incidents={data['incidents']['total']} by_status={data['incidents']['by_status']}")
                print(f"top techniques={dict(list(ev['by_technique'].items())[:10])}")
                print(f"top assets={dict(list(ev['by_asset'].items())[:10])}")
            return 0
        print("unknown siem command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_detect(args) -> int:
    from .detect.sigma import parse_sigma_yaml
    ctx = _blue_runtime(args)
    engine = ctx.detection_engine
    st = ctx.store
    sub = getattr(args, "detect_cmd", None) or "rules"
    sub2 = getattr(args, "detect_sub", None) or ""
    try:
        if sub == "rules":
            if sub2 == "list" or not sub2:
                rules = engine.list_rules()
                if getattr(args, "json", False):
                    _print(rules)
                else:
                    for r in rules:
                        print(f"{r.get('id'):<28} [{r.get('severity'):<8}] "
                              f"{str(r.get('technique') or '-'):<10} "
                              f"{'auto' if r.get('auto_generated') else 'rule':<4} "
                              f"{'on ' if r.get('enabled') else 'off'} {r.get('title')}")
                return 0
            if sub2 == "test":
                text = ""
                if getattr(args, "file", ""):
                    text = Path(args.file).read_text(errors="replace")
                elif getattr(args, "text", ""):
                    text = args.text
                if not text:
                    print("provide --file or --text", file=sys.stderr)
                    return 2
                events = []
                if getattr(args, "events_file", ""):
                    raw = Path(args.events_file).read_text(errors="replace")
                    try:
                        obj = json.loads(raw)
                        events = obj if isinstance(obj, list) else [obj]
                    except Exception:
                        from .detect.connectors import parse_record
                        for line in raw.splitlines():
                            if line.strip():
                                events.extend(parse_record(line, str(getattr(args, "kind", "auto") or "auto"),
                                                           source_id="test"))
                else:
                    events = st.list_events(limit=int(getattr(args, "limit", 100) or 100))
                res = engine.test_rule(text, events)
                _print(res)
                return 0
            if sub2 == "add":
                text = Path(args.file).read_text(errors="replace") if getattr(args, "file", "") \
                    else str(getattr(args, "text", "") or "")
                if not text:
                    print("provide --file or --text", file=sys.stderr)
                    return 2
                res = engine.add_rule(text, source="operator")
                _print(res)
                return 0
            if sub2 in ("enable", "disable"):
                ok = st.set_rule_enabled(args.rule_id, sub2 == "enable")
                engine.load_rules()
                _print({"rule_id": args.rule_id, "enabled": sub2 == "enable", "updated": ok})
                return 0 if ok else 1
        if sub == "run":
            events = [e for e in st.list_events(limit=int(getattr(args, "limit", 1000) or 1000))
                      if e.get("in_scope", 1) not in (0, False)]
            res = engine.evaluate(events)
            out = {"detections": res.get("detections"), "alerts": res.get("alerts"),
                   "incidents": res.get("incidents"), "signals": res.get("signals")}
            if getattr(args, "json", False):
                _print(out)
            else:
                print(f"evaluated {len(events)} event(s): {len(res.get('detections') or [])} detection(s), "
                      f"{len(res.get('alerts') or [])} alert(s), {len(res.get('incidents') or [])} incident(s)")
                for a in res.get("alerts") or []:
                    print(f"  ALERT {a.get('id')} [{a.get('severity')}] conf={a.get('confidence')} "
                          f"{a.get('mitre_technique')} {a.get('title')}")
            return 0
        if sub == "alerts":
            rows = st.list_alerts(status=str(getattr(args, "status", "") or ""),
                                  asset=str(getattr(args, "asset", "") or ""),
                                  limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for a in rows:
                    print(f"{a.get('id')} prio={a.get('priority')} [{a.get('severity')}] "
                          f"conf={a.get('confidence')} {a.get('status')} "
                          f"{a.get('mitre_technique')} {a.get('asset')} {a.get('title')}")
            return 0
        if sub == "coverage":
            from .respond.purple import coverage_matrix
            cov = coverage_matrix(st, engine)
            if getattr(args, "json", False):
                _print(cov)
            else:
                print(f"rules={len(engine.rules)} covered_techniques={len(cov['summary']['gaps']) and '' or ''}"
                      f"summary={cov['summary']}")
                for t in cov["techniques"]:
                    print(f"  {t['technique']:<10} rule={'yes' if t['has_rule'] else 'no ':<3} "
                          f"tests={t['tests']} detected={t['detected']} status={t['gap']}")
            return 0
        if sub == "rule-from-finding":
            f = st.get_finding(args.finding_id)
            if not f:
                print(f"finding not found: {args.finding_id}", file=sys.stderr)
                return 1
            _print(engine.rule_from_finding(f))
            return 0
        print("unknown detect command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_incident(args) -> int:
    ctx = _blue_runtime(args)
    mgr = ctx.incident_manager
    st = ctx.store
    sub = getattr(args, "incident_cmd", None) or "list"
    try:
        if sub == "list":
            rows = st.list_incidents(status=str(getattr(args, "status", "") or ""),
                                     asset=str(getattr(args, "asset", "") or ""),
                                     limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for i in rows:
                    print(f"{i.get('id')} [{i.get('status'):<15}] [{i.get('severity')}] "
                          f"conf={i.get('confidence')} {i.get('asset')} {i.get('title')}")
            return 0
        if sub == "show":
            inc = st.get_incident(args.incident_id)
            if not inc:
                print(f"incident not found: {args.incident_id}", file=sys.stderr)
                return 1
            inc["compliance"] = mgr.compliance(args.incident_id)
            if getattr(args, "json", False):
                _print(inc)
            else:
                print(f"{inc['id']} [{inc['status']}] [{inc['severity']}] {inc['title']} "
                      f"asset={inc.get('asset')} confidence={inc.get('confidence')}")
                print(f"summary: {inc.get('summary')}")
                if inc.get("root_cause"):
                    print(f"root cause: {inc.get('root_cause')}")
                print(f"evidence: {inc.get('evidence_ids')}")
                for t in inc.get("timeline") or []:
                    print(f"  TL {t.get('ts'):.0f} [{t.get('tier')}] {t.get('technique') or '-':<8} "
                          f"{t.get('action')}  reversal={t.get('reversal') or '-'}")
                for a in inc.get("response_actions") or []:
                    print(f"  ACTION {a.get('id')} {a.get('action')} target={a.get('target')} "
                          f"tier={a.get('risk_class')} outcome={a.get('outcome')} "
                          f"rollback={a.get('rollback_ref') or '-'}")
            return 0
        if sub == "board":
            _print(mgr.board())
            return 0
        if sub == "open":
            inc = mgr.open_manual(target=args.target, title=args.title, severity=args.severity,
                                  summary=args.summary or "", observed=args.summary or "")
            _print({"incident_id": inc["id"], "status": inc["status"]})
            return 0
        if sub == "triage":
            _print(mgr.triage(args.incident_id))
            return 0
        if sub == "investigate":
            _print(mgr.investigate(args.incident_id))
            return 0
        if sub == "snapshot":
            _print(mgr.snapshot(args.incident_id))
            return 0
        if sub == "contain":
            res = mgr.contain(args.incident_id, confidence=float(getattr(args, "confidence", 0.9) or 0.9))
            _print({k: v for k, v in res.items() if k != "results"})
            for r in res.get("results") or []:
                print(f"  {r.get('action')} -> {r.get('outcome')} ok={r.get('ok')} "
                      f"risk={((r.get('risk') or {}).get('level'))} "
                      f"approval={r.get('approval_id') or '-'} err={r.get('error') or '-'}")
            return 0
        if sub == "approve":
            res = mgr.approve_response(args.approval_id,
                                       decision="denied" if getattr(args, "deny", False) else "approved")
            _print({k: v for k, v in res.items() if k != "results"})
            for r in res.get("results") or []:
                print(f"  {r.get('action')} -> {r.get('outcome')} ok={r.get('ok')} err={r.get('error') or '-'}")
            return 0
        if sub == "timeline":
            rows = mgr.timeline(args.incident_id)
            if getattr(args, "json", False):
                _print(rows)
            else:
                for t in rows:
                    print(f"{t.get('ts'):.0f} [{t.get('tier')}] {t.get('technique') or '-':<8} "
                          f"{t.get('action')} reversal={t.get('reversal') or '-'}")
            return 0
        if sub == "compliance":
            _print(mgr.compliance(args.incident_id))
            return 0
        note = str(getattr(args, "note", "") or "")
        if sub == "eradicate":
            _print(mgr.eradicate(args.incident_id, note=note or "root cause eradicated"))
            return 0
        if sub == "recover":
            _print(mgr.recover(args.incident_id, note=note or "service restored and verified"))
            return 0
        if sub == "close":
            _print(mgr.close(args.incident_id, note=note or "post-incident review complete"))
            return 0
        if sub in ("false-positive", "false_positive"):
            _print(mgr.mark_false_positive(args.incident_id, note=note or "reviewed as false positive"))
            return 0
        print("unknown incident command", file=sys.stderr)
        return 2
    except (KeyError, PermissionError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    finally:
        st.close()


def cmd_respond(args) -> int:
    from .respond.risk import catalog
    ctx = _blue_runtime(args)
    ex = ctx.response_executor
    st = ctx.store
    sub = getattr(args, "respond_cmd", None) or "catalog"
    try:
        if sub == "catalog":
            _print(catalog())
            return 0
        if sub == "plan":
            alert = st.get_alert(args.alert) if getattr(args, "alert", "") else None
            inc = st.get_incident(args.incident) if getattr(args, "incident", "") else None
            if getattr(args, "alert", "") and not alert:
                print(f"alert not found: {args.alert}", file=sys.stderr)
                return 1
            if getattr(args, "incident", "") and not inc:
                print(f"incident not found: {args.incident}", file=sys.stderr)
                return 1
            plan = ex.propose_plan(alert=alert, incident=inc)
            if getattr(args, "json", False):
                _print(plan)
            else:
                for p in plan:
                    print(f"  {p['action']:<20} target={p['target']} risk={p['risk']['level']:<11} "
                          f"params={json.dumps(p['params'])[:80]} — {p['why']}")
            return 0
        if sub == "execute":
            params = {}
            if getattr(args, "params", ""):
                params = json.loads(args.params)
            res = ex.execute(args.action, incident_id=str(getattr(args, "incident", "") or ""),
                             target=args.target, params=params,
                             confidence=float(getattr(args, "confidence", 1.0) or 1.0),
                             reasoning=str(getattr(args, "reasoning", "") or ""),
                             approval_id=str(getattr(args, "approval_id", "") or ""),
                             actor="operator-cli")
            _print({k: v for k, v in res.items() if k != "action_record"})
            return 0 if res.get("ok") else 1
        if sub == "approve":
            res = ex.approve(args.approval_id, decision="denied" if getattr(args, "deny", False) else "approved")
            _print(res)
            return 0
        if sub == "rollback":
            res = ex.rollback(args.action_id)
            _print(res)
            return 0 if res.get("ok") else 1
        if sub == "actions":
            rows = st.list_response_actions(incident_id=str(getattr(args, "incident", "") or ""),
                                            outcome=str(getattr(args, "outcome", "") or ""),
                                            limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"{r.get('id')} {r.get('outcome'):<17} [{r.get('risk_class')}] "
                          f"{r.get('action')} target={r.get('target')} "
                          f"verified={r.get('verified')} rollback={r.get('rollback_ref') or '-'}")
            return 0
        if sub == "policy":
            pol = ex.policy
            if getattr(args, "set", ""):
                p = pol.set_policy(args.set, asset_class=str(getattr(args, "asset_class", "default") or "default"),
                                   confidence_threshold=getattr(args, "threshold", None),
                                   blast_radius=getattr(args, "blast_radius", None),
                                   rapid_containment=(True if getattr(args, "rapid_containment", False) else None))
                _print(p)
            else:
                _print(st.list_autonomy_policies())
            return 0
        if sub == "shadow":
            pol = ex.policy
            cls = str(getattr(args, "asset_class", "default") or "default")
            if getattr(args, "promote", False):
                ttl = float(getattr(args, "ttl", 3600) or 3600)
                if ttl <= 0 or ttl > 7 * 24 * 3600:
                    print("ttl must be within (0, 604800]", file=sys.stderr)
                    return 2
                out = pol.promote_to_live(ttl_seconds=ttl, asset_class=cls,
                                          actor="operator-cli",
                                          reason=str(getattr(args, "reason", "") or "CLI promotion"))
                _print(out)
            elif getattr(args, "enable", False):
                out = pol.enable_shadow_mode(asset_class=cls, actor="operator-cli",
                                             reason=str(getattr(args, "reason", "") or "CLI shadow re-enable"))
                _print(out)
            else:
                _print(pol.shadow_status(cls))
            return 0
        if sub == "killswitch":
            if getattr(args, "engage", False):
                _print(ex.policy.engage_kill_switch(reason="operator CLI engage"))
            elif getattr(args, "release", False):
                _print(ex.policy.release_kill_switch(reason="operator CLI release"))
            else:
                _print({"engaged": ex.policy.kill_switch_engaged()})
            return 0
        if sub == "audit":
            rows = st.list_audit_log(limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print({"chain": st.verify_audit_chain(), "entries": rows})
            else:
                print(f"audit chain: {st.verify_audit_chain()}")
                for r in rows:
                    print(f"  {r.get('ts'):.0f} {r.get('actor')} {r.get('action')} {r.get('target')} "
                          f"reason={str(r.get('reasoning') or '')[:80]}")
            return 0
        print("unknown respond command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_purple(args) -> int:
    from .respond.purple import (coverage_matrix, defense_coverage_markdown,
                                 run_red_finding_scenario, simulate_attack)
    ctx = _blue_runtime(args)
    engine = ctx.detection_engine
    st = ctx.store
    sub = getattr(args, "purple_cmd", None) or "coverage"
    try:
        if sub == "simulate":
            res = simulate_attack(st, engine, technique=args.technique, asset=args.asset)
            if getattr(args, "json", False):
                _print(res)
            else:
                print(f"{res.get('technique')} @ {res.get('asset')}: detected={res.get('detected')} "
                      f"observed={res.get('observed')} alerts={res.get('alert_ids')} "
                      f"evidence={res.get('evidence_id')}")
                if res.get("out_of_scope"):
                    print(res.get("message"))
            return 0
        if sub == "scenario":
            f = st.get_finding(args.finding_id)
            if not f:
                print(f"finding not found: {args.finding_id}", file=sys.stderr)
                return 1
            res = run_red_finding_scenario(st, engine, f, asset=str(getattr(args, "asset", "") or "") or None)
            if getattr(args, "json", False):
                _print(res)
            else:
                print(f"rule={res.get('rule_id')} detected={res.get('detected')} "
                      f"observed={res.get('observed')} alerts={res.get('alert_ids')}")
            return 0
        if sub == "coverage":
            if getattr(args, "markdown", False):
                md = defense_coverage_markdown(st, engine)
                if getattr(args, "out", ""):
                    Path(args.out).write_text(md)
                    print(f"wrote {args.out}")
                else:
                    print(md)
                return 0
            cov = coverage_matrix(st, engine)
            if getattr(args, "json", False):
                _print(cov)
            else:
                print(f"summary: {cov['summary']}")
                for t in cov["techniques"]:
                    print(f"  {t['technique']:<10} rule={'yes' if t['has_rule'] else 'no ':<3} "
                          f"tests={t['tests']} detected={t['detected']} gap={t['gap']}")
            return 0
        if sub == "write-doc":
            out = str(getattr(args, "out", "") or "docs/DEFENSE_COVERAGE.md")
            Path(out).write_text(defense_coverage_markdown(st, engine))
            print(f"wrote {out}")
            return 0
        print("unknown purple command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_patch(args) -> int:
    from .respond.remediation import (apply_to_staging, list_patch_suggestions, suggest_patch,
                                      tag_finding_cve)
    ctx = _blue_runtime(args)
    st = ctx.store
    sub = getattr(args, "patch_cmd", None) or "list"
    try:
        if sub == "suggest":
            f = st.get_finding(args.finding_id)
            if not f:
                print(f"finding not found: {args.finding_id}", file=sys.stderr)
                return 1
            res = suggest_patch(st, f, engine=ctx.detection_engine)
            if getattr(args, "json", False):
                _print(res)
            else:
                print(f"patch {res.get('patch_id')} for {res.get('finding_id')} "
                      f"({res.get('change_type')}, cve={res.get('cve') or '-'}, "
                      f"cvss={res.get('cvss', {}).get('score')})")
                print(f"root cause: {res.get('root_cause')}")
                print(res.get("diff") or "")
                print(f"auto_applied={res.get('auto_applied')} production_touched={res.get('production_touched')}")
            return 0
        if sub == "list":
            rows = list_patch_suggestions(st, limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for p in rows:
                    print(f"{p.get('patch_id')} finding={p.get('finding_id')} "
                          f"type={p.get('change_type')} cve={p.get('cve') or '-'} "
                          f"cvss={((p.get('cvss') or {}).get('score'))} {p.get('title')}")
            return 0
        if sub == "apply-staging":
            res = apply_to_staging(st, args.patch_id, staging_dir=args.staging_dir,
                                   test_cmd=args.test_cmd or None,
                                   allow_production=bool(getattr(args, "allow_production", False)))
            _print(res)
            return 0 if res.get("applied") else 1
        if sub == "tag":
            res = tag_finding_cve(st, args.finding_id, cve=str(getattr(args, "cve", "") or ""))
            _print(res)
            return 0
        print("unknown patch command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_defend(args) -> int:
    from .defender_planner import DefenderLoop
    ctx = _blue_runtime(args)
    loop = DefenderLoop(
        ctx.store, ctx, engine=ctx.detection_engine, executor=ctx.response_executor,
        manager=ctx.incident_manager,
        on_event=((lambda ev, d: print(f"[{ev}] {d}", flush=True))
                  if not (getattr(args, "quiet", False) or getattr(args, "json", False)) else None),
        max_turns=int(getattr(args, "max_turns", 8) or 8))
    try:
        res = asyncio.run(loop.run(args.objective, alert_id=str(getattr(args, "alert", "") or ""),
                                   incident_id=str(getattr(args, "incident", "") or ""),
                                   use_llm=not bool(getattr(args, "no_llm", False))))
        if getattr(args, "json", False):
            _print(res)
        else:
            print(f"status={res.get('status')} incident={res.get('incident_id') or '-'} "
                  f"ok={res.get('ok')} | {res.get('summary')}")
            if res.get("out_of_scope"):
                print(res.get("message"))
        return 0 if res.get("ok") else 1
    finally:
        ctx.store.close()


def cmd_campaign(args) -> int:
    from .unified_planner import UnifiedLoop, UnifiedPlanner
    settings = Settings()
    allow_ips = getattr(args, "allow_ip", []) or []
    allow_domains = getattr(args, "allow_domain", []) or []
    scope_file = str(getattr(args, "scope_file", "") or "")
    targets = getattr(args, "target", []) or []
    scope = Scope(allowed_ips=list(allow_ips), allowed_domains=list(allow_domains),
                  allow_localhost=not bool(getattr(args, "no_localhost", False)))
    allow_target = getattr(args, "allow_target", []) or []
    for t in allow_target:
        if t.startswith(("http://", "https://")):
            if t not in scope.allowed_urls:
                scope.allowed_urls.append(t)
        elif t not in scope.allowed_domains:
            scope.allowed_domains.append(t)
    scope = _apply_scope_file(scope, scope_file)
    # Explicit --target authorizes the target only when no narrower scope was
    # supplied; --allow-ip/--allow-domain/--allow-target/--scope-file act as
    # the confirmed scope boundary (targets outside it are refused fail-closed).
    if not (allow_ips or allow_domains or allow_target or scope_file):
        scope = _split_targets(targets, scope)
    ctx = build_runtime(settings, scope)
    st = ctx.store
    sub = getattr(args, "campaign_cmd", None) or "list"
    try:
        if sub == "list":
            rows = st.list_campaigns(limit=int(getattr(args, "limit", 50) or 50))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for c in rows:
                    print(f"{c['id']} [{c.get('status'):<10}] mode={c.get('mode'):<8} "
                          f"targets={','.join(c.get('targets') or [])[:60]} "
                          f"subplans={len((c.get('plan') or {}).get('subplans') or [])} "
                          f"{str(c.get('objective') or '')[:80]}")
            return 0
        if sub == "show":
            camp = st.get_campaign(args.campaign_id)
            if not camp:
                print(f"campaign not found: {args.campaign_id}", file=sys.stderr)
                return 1
            if getattr(args, "json", False):
                _print(camp)
            else:
                print(f"{camp['id']} status={camp.get('status')} mode={camp.get('mode')} "
                      f"targets={camp.get('targets')} objective={camp.get('objective')}")
                plan = camp.get("plan") or {}
                for sp in plan.get("subplans") or []:
                    print(f"  [{sp.get('status', 'pending'):<9}] {sp.get('domain'):<7} "
                          f"{sp.get('runner') or sp.get('planner') or '':<18} "
                          f"prio={sp.get('priority')} {str(sp.get('objective') or '')[:90]}")
                if plan.get("replan_changes"):
                    print(f"  replan changes: {len(plan['replan_changes'])}")
                res = camp.get("result") or {}
                if res.get("stop_reason"):
                    print(f"  stop_reason: {res.get('stop_reason')}")
            return 0
        planner = UnifiedPlanner.from_context(st, ctx)
        if sub == "plan":
            objective = " ".join(getattr(args, "objective", []) or [])
            if not objective:
                print("objective is required", file=sys.stderr)
                return 2
            plan = asyncio.run(planner.propose(
                objective, targets=getattr(args, "target", []) or [],
                alert_id=str(getattr(args, "alert_id", "") or ""),
                incident_id=str(getattr(args, "incident_id", "") or ""),
                asset_class=str(getattr(args, "asset_class", "default") or "default"),
                use_llm=not bool(getattr(args, "no_llm", False))))
            if getattr(args, "json", False):
                _print(plan.to_dict())
            else:
                print(f"campaign {plan.campaign_id} mode={plan.mode} source={plan.source} "
                      f"targets={','.join(plan.targets)}")
                if plan.reason and plan.source != "llm":
                    print(f"  planner: {plan.reason}")
                for sp in plan.subplans:
                    print(f"  {sp.get('domain'):<7} {sp.get('runner') or sp.get('planner'):<18} "
                          f"prio={sp.get('priority')} {str(sp.get('objective') or '')[:100]}")
            return 0
        if sub == "replan":
            camp = planner.replan(args.campaign_id)
            plan = camp.get("plan") or {}
            if getattr(args, "json", False):
                _print(plan)
            else:
                changes = plan.get("replan_changes") or []
                print(f"campaign {args.campaign_id}: {len(changes)} cumulative replan change(s)")
                for c in changes[-10:]:
                    print(f"  {c.get('action')} {c.get('domain') or ''} {c.get('reason') or ''}")
                for sp in plan.get("subplans") or []:
                    print(f"  [{sp.get('status', 'pending'):<9}] {sp.get('domain'):<7} "
                          f"{sp.get('runner') or '':<18} prio={sp.get('priority')} "
                          f"{str(sp.get('objective') or '')[:90]}")
            return 0
        if sub == "resume":
            loop = UnifiedLoop(
                ctx, planner=planner,
                on_event=(None if (getattr(args, "quiet", False) or getattr(args, "json", False))
                          else (lambda ev, d: print(f"[{ev}] {d}", flush=True))),
                max_rounds=int(getattr(args, "max_rounds", 2) or 2))
            out = asyncio.run(loop.resume(
                args.campaign_id,
                use_llm=not bool(getattr(args, "no_llm", False)),
                max_rounds=int(getattr(args, "max_rounds", 2) or 2)))
            if getattr(args, "json", False):
                _print(out)
            else:
                print(out.get("summary") or f"campaign {args.campaign_id} resumed")
            return 0 if out.get("ok") else 1
        if sub == "run":
            objective = " ".join(getattr(args, "objective", []) or [])
            if not objective:
                print("objective is required", file=sys.stderr)
                return 2
            loop = UnifiedLoop(
                ctx, planner=planner,
                on_event=(None if (getattr(args, "quiet", False) or getattr(args, "json", False))
                          else (lambda ev, d: print(f"[{ev}] {d}", flush=True))),
                max_rounds=int(getattr(args, "max_rounds", 2) or 2))
            out = asyncio.run(loop.run(
                objective, getattr(args, "target", []) or [],
                alert_id=str(getattr(args, "alert_id", "") or ""),
                incident_id=str(getattr(args, "incident_id", "") or ""),
                asset_class=str(getattr(args, "asset_class", "default") or "default"),
                max_wall_s=float(getattr(args, "max_wall_s", 0) or 0),
                max_tokens=int(getattr(args, "max_tokens", 0) or 0),
                max_turns=int(getattr(args, "max_turns", 0) or 0),
                use_llm=not bool(getattr(args, "no_llm", False)),
                max_rounds=int(getattr(args, "max_rounds", 2) or 2)))
            if getattr(args, "json", False):
                _print(out)
            else:
                print(out.get("summary") or "")
                if out.get("out_of_scope"):
                    print(out.get("message"))
            return 0 if out.get("ok") else 1
        print("unknown campaign command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_kpis(args) -> int:
    from .metrics import collect_blue_kpis
    ctx = _blue_runtime(args)
    try:
        k = collect_blue_kpis(ctx.store)
        if getattr(args, "json", False):
            _print(k)
            return 0
        print(f"alerts={k['alerts_total']} incidents={k['incidents_total']}")
        mttd = k.get("mttd") or {}
        print(f"MTTD mean={mttd.get('mean_s')}s samples={mttd.get('samples')}")
        for tier, row in (k.get("mttr_by_tier") or {}).items():
            print(f"MTTR[{tier}] mean={row.get('mean_s')}s executed={row.get('executed')} "
                  f"verified={row.get('verified')} rolled_back={row.get('rolled_back')} "
                  f"refused={row.get('refused')}")
        rt = k.get("rule_totals") or {}
        print(f"rules={rt.get('rules')} purple_tests={rt.get('purple_tests')} "
              f"purple_detected={rt.get('purple_detected')} "
              f"alert_tp={rt.get('alerts_true_positive')} alert_fp={rt.get('alerts_false_positive')}")
        fb = k.get("red_to_blue_feedback") or {}
        print(f"red->blue feedback rate={fb.get('feedback_rate')} "
              f"({fb.get('findings_with_later_alert')}/{fb.get('findings_total')} findings)")
        for rid, r in (k.get("rules") or {}).items():
            if r.get("purple_tests") or r.get("alerts"):
                print(f"  {rid:<30} purple={r.get('purple_detected')}/{r.get('purple_tests')} "
                      f"tp={r.get('true_positive')} fp={r.get('false_positive')} "
                      f"tp_rate={r.get('triage_precision')}")
        return 0
    finally:
        ctx.store.close()


def cmd_ingest(args) -> int:
    """Tailing, dead-letter and source-health operations for the ingestion pipeline."""
    from .detect import pipeline as pl
    ctx = _blue_runtime(args)
    st, engine = ctx.store, ctx.detection_engine
    sub = getattr(args, "ingest_cmd", None) or "health"
    try:
        if sub == "tail":
            res = pl.tail_file(st, args.path, kind=str(getattr(args, "kind", "auto") or "auto"),
                               source_id=str(getattr(args, "source", "") or ""),
                               engine=engine, host=str(getattr(args, "host", "") or ""),
                               max_lines=int(getattr(args, "max_lines", 0) or 0),
                               consume_partial=bool(getattr(args, "consume_partial", False)))
            if getattr(args, "json", False):
                _print({k: v for k, v in res.items() if k != "checkpoint"})
            else:
                print(f"tail {res.get('source_id')}: lines={res.get('lines')} "
                      f"events={res.get('events')} new={res.get('new_events')} "
                      f"malformed={res.get('malformed')} offset={res.get('offset')} "
                      f"rotated={res.get('rotated')} partial_bytes={res.get('partial_bytes')} "
                      f"alerts={len(res.get('alerts') or [])}")
                for dl in res.get("dead_letter_ids") or []:
                    print(f"  DEAD-LETTER {dl}")
            return 0
        if sub == "health":
            h = pl.source_health(st, stale_after=float(getattr(args, "stale_after", 300) or 300))
            if getattr(args, "json", False):
                _print(h)
            else:
                print(f"sources={h['total']} counts={h['counts']}")
                for s in h["sources"]:
                    print(f"  {s['source_id']:<24} {s['health']:<9} lag={s['lag_seconds']} "
                          f"events={s['events_count']} failures={s['consecutive_failures']}")
            return 0
        if sub == "lag":
            lag = pl.ingestion_lag(st)
            if getattr(args, "json", False):
                _print(lag)
            else:
                print(f"overall={lag['overall']['level']} lag={lag['overall']['lag_seconds']}s")
                for s in lag["sources"]:
                    print(f"  {s['source_id']:<24} {s['level']:<9} lag={s['lag_seconds']}")
            return 0
        if sub == "runs":
            rows = pl.list_ingest_runs(st, source_id=str(getattr(args, "source", "") or ""),
                                       limit=int(getattr(args, "limit", 50) or 50))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('source_id'):<20} {r.get('mode'):<7} status={r.get('status'):<8} "
                          f"lines={r.get('lines')} events={r.get('events')} new={r.get('new_events')}")
            return 0
        if sub == "checkpoints":
            if getattr(args, "delete", ""):
                print("deleted" if pl.delete_checkpoint(st, args.delete) else "not found")
                return 0
            rows = pl.list_checkpoints(st, limit=int(getattr(args, "limit", 200) or 200))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('source_id'):<20} offset={r.get('offset')} "
                          f"line_no={r.get('line_no')} path={r.get('path')}")
            return 0
        if sub == "dead-letters":
            action = str(getattr(args, "dl_action", "") or "list")
            if action == "list":
                rows = pl.list_dead_letters(st, source_id=str(getattr(args, "source", "") or ""),
                                            status=str(getattr(args, "status", "") or ""),
                                            limit=int(getattr(args, "limit", 100) or 100))
                if getattr(args, "json", False):
                    _print(rows)
                else:
                    for r in rows:
                        print(f"  {r.get('id')} {r.get('status'):<9} src={r.get('source_id')} "
                              f"err={str(r.get('error') or '')[:60]} "
                              f"preview={str(r.get('raw_preview') or '')[:60]}")
                return 0
            if action == "replay":
                res = pl.replay_dead_letter(st, args.dl_id, engine=engine)
                _print(res)
                return 0 if res.get("ok", True) else 1
            if action == "purge":
                res = pl.purge_dead_letters(
                    st, older_than_seconds=(float(args.older_than)
                                            if getattr(args, "older_than", None) else None),
                    source_id=str(getattr(args, "source", "") or ""))
                _print(res)
                return 0
            print("unknown dead-letters action", file=sys.stderr)
            return 2
        print("unknown ingest command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_export(args) -> int:
    """Export detection content as Sigma, YARA or Suricata rules."""
    from .detect.export import export_rules
    ctx = _blue_runtime(args)
    try:
        res = export_rules(ctx.store, str(getattr(args, "format", "sigma") or "sigma"),
                           out_dir=str(getattr(args, "out", "") or "") or None)
        if getattr(args, "json", False):
            _print(res)
        else:
            print(f"format={res.get('format')} rules={len(res.get('rules') or [])}")
            for w in res.get("written") or []:
                print(f"  wrote {w}")
        return 0
    finally:
        ctx.store.close()


def cmd_decoy(args) -> int:
    """Honey-file / honeytoken management (workspace-confined decoys)."""
    from . import decoys as dc
    ctx = _blue_runtime(args)
    st = ctx.store
    sub = getattr(args, "decoy_cmd", None) or "summary"
    try:
        if sub == "deploy":
            res = dc.deploy(st, n_files=int(getattr(args, "n_files", 3) or 3),
                            seed=str(getattr(args, "seed", "") or "") or None)
            _print(res)
            return 0
        if sub == "list":
            rows = dc.list_decoys(st, kind=str(getattr(args, "kind", "") or ""))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('id')} {r.get('kind')} {r.get('path')} "
                          f"touched={r.get('touched')}")
            return 0
        if sub == "check":
            res = dc.check_touches(st, engine=ctx.detection_engine)
            _print(res)
            return 0
        if sub == "remove":
            res = dc.remove_decoys(st, actor="operator-cli")
            _print(res)
            return 0
        if sub == "summary":
            res = dc.decoy_summary(st)
            _print(res)
            return 0
        print("unknown decoy command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_asset(args) -> int:
    """CMDB asset inventory: criticality, ownership, class and tags."""
    ctx = _blue_runtime(args)
    st = ctx.store
    sub = getattr(args, "asset_cmd", None) or "list"
    try:
        if sub == "set":
            tags = [t.strip() for t in str(getattr(args, "tags", "") or "").split(",")
                    if t.strip()]
            res = st.upsert_cmdb_asset(
                args.asset, name=(getattr(args, "name", None) or None),
                owner=(getattr(args, "owner", None) or None),
                owner_team=(getattr(args, "team", None) or None),
                criticality=(int(args.criticality) if getattr(args, "criticality", None) else None),
                asset_class=(getattr(args, "asset_class", None) or None),
                environment=(getattr(args, "environment", None) or None),
                tags=tags or None,
                description=(getattr(args, "description", None) or None))
            _print(res)
            return 0
        if sub == "get":
            res = st.get_cmdb_asset(args.asset)
            if not res:
                print("asset not found", file=sys.stderr)
                return 1
            _print(res)
            return 0
        if sub == "delete":
            print("deleted" if st.delete_cmdb_asset(args.asset) else "not found")
            return 0
        if sub == "summary":
            _print(st.cmdb_summary())
            return 0
        rows = st.list_cmdb_assets(
            asset_class=str(getattr(args, "asset_class", "") or ""),
            criticality=(int(args.criticality) if getattr(args, "criticality", None) else None),
            environment=str(getattr(args, "environment", "") or ""),
            limit=int(getattr(args, "limit", 200) or 200))
        if getattr(args, "json", False):
            _print(rows)
        else:
            for r in rows:
                print(f"  {r.get('asset'):<20} crit={r.get('criticality')} "
                      f"class={r.get('asset_class'):<12} owner={r.get('owner')} "
                      f"tags={','.join(r.get('tags') or [])}")
        return 0
    finally:
        st.close()


def cmd_workflow(args) -> int:
    """Scheduled blue-team workflows (detection sweeps, decoy checks, SLA escalations)."""
    from . import workflow_scheduler as wf
    ctx = _blue_runtime(args)
    st, engine = ctx.store, ctx.detection_engine
    sub = getattr(args, "workflow_cmd", None) or "list"
    try:
        if sub == "create":
            params = json.loads(getattr(args, "params", "{}") or "{}")
            res = wf.create_workflow(st, args.name, args.task,
                                     schedule_kind=str(getattr(args, "schedule_kind", "interval") or "interval"),
                                     schedule_expr=str(getattr(args, "schedule_expr", "300") or "300"),
                                     params=params, enabled=not bool(getattr(args, "disabled", False)),
                                     actor="operator-cli")
            _print(res)
            return 0
        if sub == "list":
            rows = wf.list_workflows(st, limit=int(getattr(args, "limit", 200) or 200))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('id'):<14} {r.get('name'):<24} task={r.get('task'):<16} "
                          f"enabled={r.get('enabled')} next={r.get('next_run')}")
            return 0
        if sub == "run":
            res = wf.run_workflow(st, args.workflow_id, engine=engine, actor="operator-cli")
            _print(res)
            return 0 if res.get("status") == "success" else 1
        if sub == "run-due":
            res = wf.run_due(st, engine=engine, max_workflows=int(getattr(args, "max", 50) or 50))
            _print(res)
            return 0
        if sub == "runs":
            rows = wf.workflow_runs(st, str(getattr(args, "workflow_id", "") or ""),
                                    limit=int(getattr(args, "limit", 100) or 100))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('workflow_id')} {r.get('status'):<8} "
                          f"started={r.get('started')} result={str(r.get('result') or '')[:80]}")
            return 0
        if sub in ("enable", "disable"):
            res = wf.update_workflow(st, args.workflow_id, enabled=(sub == "enable"),
                                     actor="operator-cli")
            _print(res)
            return 0
        if sub == "delete":
            print("deleted" if wf.delete_workflow(st, args.workflow_id, actor="operator-cli") else "not found")
            return 0
        if sub == "stats":
            _print(wf.workflow_stats(st))
            return 0
        print("unknown workflow command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_integration(args) -> int:
    """External system allowlist + capability authorization (default deny)."""
    from . import integration_policy as ip
    ctx = _blue_runtime(args)
    st = ctx.store
    sub = getattr(args, "integration_cmd", None) or "list"
    try:
        if sub == "register":
            caps = [c.strip() for c in str(getattr(args, "capabilities", "") or "").split(",")
                    if c.strip()]
            res = ip.register_system(
                st, args.system, kind=str(getattr(args, "kind", "generic") or "generic"),
                endpoint=str(getattr(args, "endpoint", "") or ""),
                host=str(getattr(args, "host", "") or ""), capabilities=caps,
                direction=str(getattr(args, "direction", "egress") or "egress"),
                state_changing=bool(getattr(args, "state_changing", False)),
                enabled=True, added_by="operator-cli",
                note=str(getattr(args, "note", "") or ""))
            _print(res)
            return 0
        if sub == "list":
            rows = ip.list_systems(st, limit=int(getattr(args, "limit", 200) or 200))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('system'):<20} kind={r.get('kind'):<10} "
                          f"host={r.get('host')} dir={r.get('direction')} "
                          f"enabled={r.get('enabled')} state_changing={r.get('state_changing')} "
                          f"caps={','.join(r.get('capabilities') or [])}")
            return 0
        if sub == "authorize":
            res = ip.authorize(
                st, args.system, args.capability,
                endpoint=str(getattr(args, "endpoint", "") or ""),
                host=str(getattr(args, "host", "") or ""),
                direction=str(getattr(args, "direction", "egress") or "egress"),
                state_changing=bool(getattr(args, "state_changing", False)),
                approved=bool(getattr(args, "approved", False)),
                actor="operator-cli")
            _print(res)
            return 0 if res.get("allowed") else 1
        if sub == "revoke":
            res = ip.revoke_system(st, args.system, actor="operator-cli",
                                   reason=str(getattr(args, "reason", "") or ""))
            _print(res)
            return 0
        if sub == "unregister":
            print("removed" if ip.unregister_system(st, args.system, actor="operator-cli") else "not found")
            return 0
        if sub == "drift":
            _print(ip.check_drift(st, args.system,
                                  endpoint=str(getattr(args, "endpoint", "") or ""),
                                  host=str(getattr(args, "host", "") or "")))
            return 0
        if sub == "summary":
            _print(ip.integration_summary(st))
            return 0
        print("unknown integration command", file=sys.stderr)
        return 2
    finally:
        st.close()


def cmd_intel(args) -> int:
    """Threat-intel IOC feeds: import, list, match, purge."""
    from . import threat_intel_store as tis
    ctx = _blue_runtime(args)
    st = ctx.store
    sub = getattr(args, "intel_cmd", None) or "list"
    try:
        if sub == "import":
            text = open(args.file, "r", encoding="utf-8", errors="replace").read()
            fmt = str(getattr(args, "format", "auto") or "auto").strip().lower()
            try:
                payload = json.loads(text)
            except Exception:
                # plain line-oriented blocklist (one IOC per line, '#' comments)
                payload = [ln.strip() for ln in text.splitlines()
                           if ln.strip() and not ln.lstrip().startswith("#")]
                if fmt == "auto":
                    fmt = "ioc_json"
            items, errors, used_fmt = tis.parse_feed(payload, fmt)
            source = str(getattr(args, "name", "") or os.path.basename(args.file) or "feed")
            counts = {"added": 0, "updated": 0, "unchanged": 0, "revoked": 0, "skipped": 0}
            for it in items or []:
                if not isinstance(it, dict) or not it.get("value"):
                    counts["skipped"] += 1
                    continue
                status = st.upsert_threat_indicator(
                    it["value"], it.get("kind") or "ip", source,
                    confidence=it.get("confidence", 0.5),
                    first_seen=it.get("first_seen", 0.0), last_seen=it.get("last_seen", 0.0),
                    expires_at=it.get("expires_at", 0.0), revoked=bool(it.get("revoked")),
                    tags=it.get("tags") or [], techniques=it.get("techniques") or [],
                    description=it.get("description") or "")
                counts[status] = counts.get(status, 0) + 1
            _print({"source": source, "format": used_fmt, "items": len(items or []),
                    "counts": counts, "errors": errors[:20]})
            return 0
        if sub == "list":
            rows = st.list_threat_indicators(
                active_only=bool(getattr(args, "active_only", False)),
                kind=str(getattr(args, "kind", "") or ""),
                source=str(getattr(args, "source", "") or ""),
                limit=int(getattr(args, "limit", 200) or 200))
            if getattr(args, "json", False):
                _print(rows)
            else:
                for r in rows:
                    print(f"  {r.get('value'):<44} {r.get('kind'):<8} src={r.get('source')} "
                          f"conf={r.get('confidence')} revoked={r.get('revoked')}")
            return 0
        if sub == "delete":
            n = st.delete_threat_indicator(args.value, kind=str(getattr(args, "kind", "") or ""),
                                           source=str(getattr(args, "source", "") or ""))
            print(f"deleted {n} indicator(s)")
            return 0
        if sub == "purge":
            from . import workflow_scheduler as wf
            _print(wf.task_purge_threat_intel(st, {"older_than_seconds": float(getattr(args, "older_than", 0) or 0)}))
            return 0
        print("unknown intel command", file=sys.stderr)
        return 2
    finally:
        st.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cyber-agent",
        description="Cyber Agent — autonomous multi-agent security assistant for any Linux distribution "
                    "(runs on Kali, Debian, Ubuntu, Arch, Fedora, openSUSE, Mint, …)")
    p.add_argument("--version", action="version", version="cyber-agent 0.2.0")
    p.add_argument("--stop", action="store_true",
                   help="stop the background GUI server and return to the shell")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor").set_defaults(fn=cmd_doctor)
    sub.add_parser("models").set_defaults(fn=cmd_models)
    sub.add_parser("config").set_defaults(fn=cmd_config)
    sub.add_parser("benchmarks").set_defaults(fn=cmd_benchmarks)
    sub.add_parser("stop").set_defaults(fn=cmd_stop)
    sub.add_parser("dirs", help="print config/data directories").set_defaults(fn=cmd_dirs)
    lg = sub.add_parser("logs", help="show recent audit log entries")
    lg.add_argument("--lines", type=int, default=30)
    lg.set_defaults(fn=cmd_logs)

    stt = sub.add_parser("stats", help="token usage, latency, store and assessment summary")
    stt.add_argument("--json", action="store_true")
    stt.set_defaults(fn=cmd_stats)

    se = sub.add_parser("session", aliases=["sessions"], help="list/show/rename/delete saved sessions")
    ssub = se.add_subparsers(dest="session_cmd")
    sl = ssub.add_parser("list"); sl.add_argument("--json", action="store_true"); sl.set_defaults(fn=cmd_session)
    sla = ssub.add_parser("last"); sla.add_argument("--json", action="store_true"); sla.set_defaults(fn=cmd_session)
    ssh = ssub.add_parser("show"); ssh.add_argument("id"); ssh.add_argument("--json", action="store_true"); ssh.set_defaults(fn=cmd_session)
    srn = ssub.add_parser("rename"); srn.add_argument("id"); srn.add_argument("title", nargs="+"); srn.set_defaults(fn=cmd_session)
    sdl = ssub.add_parser("delete"); sdl.add_argument("id"); sdl.set_defaults(fn=cmd_session)
    se.set_defaults(fn=cmd_session, session_cmd="list", json=False)

    tp = sub.add_parser("tools")
    tsub = tp.add_subparsers(dest="tools_cmd", required=True)
    tsub.add_parser("list").set_defaults(fn=cmd_tools)
    tsub.add_parser("check").set_defaults(fn=cmd_tools)
    ip = tsub.add_parser("install-plan")
    ip.add_argument("tool", nargs="?", default="")
    ip.add_argument("--apply", action="store_true", help="execute (requires --approved; OS prompt handles sudo)")
    ip.add_argument("--approved", action="store_true")
    ip.set_defaults(fn=cmd_tools)
    tse = tsub.add_parser("search", help="search portable manifest entries")
    tse.add_argument("query", nargs="?", default="")
    tse.add_argument("--json", action="store_true")
    tse.set_defaults(fn=cmd_tools)
    tin = tsub.add_parser("install", help="install a pinned portable tool (needs --approved)")
    tin.add_argument("name")
    tin.add_argument("--version", default="")
    tin.add_argument("--approved", action="store_true")
    tin.add_argument("--force", action="store_true")
    tin.add_argument("--expected-sha256", default="")
    tin.set_defaults(fn=cmd_tools)
    tv = tsub.add_parser("verify", help="verify an installed portable tool")
    tv.add_argument("name")
    tv.add_argument("--version", default="")
    tv.set_defaults(fn=cmd_tools)
    trm = tsub.add_parser("remove", help="remove an installed portable tool")
    trm.add_argument("name")
    trm.add_argument("--version", default="")
    trm.set_defaults(fn=cmd_tools)
    tres = tsub.add_parser("resolve", help="run the 5-rung tool-resolution ladder")
    tres.add_argument("name")
    tres.add_argument("--capability", default="")
    tres.add_argument("--arg", action="append", default=[], help="argument passed to the tool (repeatable)")
    tres.add_argument("--approved-install", action="store_true")
    tres.add_argument("--approved-sudo", action="store_true")
    tres.add_argument("--needs-root", action="store_true")
    tres.add_argument("--timeout", type=float, default=120.0)
    tres.set_defaults(fn=cmd_tools)
    tps = tsub.add_parser("package-search", help="search the local package manager (read-only)")
    tps.add_argument("query")
    tps.set_defaults(fn=cmd_tools)
    tcap = tsub.add_parser("capabilities", help="show the capability map")
    tcap.set_defaults(fn=cmd_tools)

    sp = sub.add_parser("scope")
    ssub2 = sp.add_subparsers(dest="scope_cmd", required=True)
    sh = ssub2.add_parser("show")
    sh.add_argument("--allow-ip", action="append", default=[])
    sh.add_argument("--allow-domain", action="append", default=[])
    sh.add_argument("--no-localhost", action="store_true")
    sh.set_defaults(fn=cmd_scope)

    ap = sub.add_parser("assess")
    ap.add_argument("--objective", required=True)
    ap.add_argument("--target", action="append", required=True)
    ap.add_argument("--allow-ip", action="append", default=[])
    ap.add_argument("--allow-domain", action="append", default=[])
    ap.add_argument("--no-localhost", action="store_true")
    ap.add_argument("--watch-stop", action="store_true")
    ap.add_argument("--out", default="")
    ap.add_argument("--effort", "--reasoning-effort", dest="effort", default="",
                    help="reasoning effort: off|low|medium|high|xhigh|max")
    ap.add_argument("--scope-file", default="", help="authorized engagement / bug-bounty scope JSON")
    ap.add_argument("--legacy-planner", action="store_true", help="use the previous fixed-DAG pipeline")
    ap.add_argument("--max-wakeups", type=int, default=0, help="planner wake-up budget")
    ap.add_argument("--max-no-progress", type=int, default=0, help="no-progress wake-ups before exhaustion")
    ap.add_argument("--max-turns", type=int, default=0)
    ap.add_argument("--max-tool-calls", type=int, default=0)
    ap.add_argument("--max-tokens", type=int, default=0)
    ap.add_argument("--max-requests", type=int, default=0)
    ap.add_argument("--max-wall-s", type=float, default=0.0)
    ap.add_argument("--rate", type=float, default=0.0, help="requests/sec budget")
    ap.add_argument("--host-concurrency", type=int, default=0)
    ap.set_defaults(fn=cmd_assess)

    ta = sub.add_parser("tasks")
    ta.add_argument("--assessment", default="")
    ta.set_defaults(fn=cmd_tasks)

    rp = sub.add_parser("report")
    rp.add_argument("assessment")
    rp.add_argument("--format", choices=["md", "json", "html", "bounty"], default="md")
    rp.add_argument("--out", default="")
    rp.add_argument("--include-suspected", action="store_true", help="include suspected/confirmed observations")
    rp.add_argument("--all", action="store_true", help="include every lifecycle state")
    rp.set_defaults(fn=cmd_report)

    tr = sub.add_parser("traces", help="list or search durable execution traces")
    tr.add_argument("--assessment", default="")
    tr.add_argument("--query", "-q", default="")
    tr.add_argument("--kind", default="")
    tr.add_argument("--limit", type=int, default=50)
    tr.add_argument("--json", action="store_true")
    tr.set_defaults(fn=cmd_traces)

    apr = sub.add_parser("approvals", help="list/decide human-in-the-loop tool approvals")
    asub = apr.add_subparsers(dest="approvals_cmd")
    al = asub.add_parser("list"); al.add_argument("--status", default=""); al.add_argument("--task", default="")
    al.add_argument("--limit", type=int, default=100); al.add_argument("--json", action="store_true"); al.set_defaults(fn=cmd_approvals)
    ash = asub.add_parser("show"); ash.add_argument("id"); ash.set_defaults(fn=cmd_approvals)
    aap = asub.add_parser("approve"); aap.add_argument("id"); aap.set_defaults(fn=cmd_approvals)
    adn = asub.add_parser("deny"); adn.add_argument("id"); adn.set_defaults(fn=cmd_approvals)
    apr.set_defaults(fn=cmd_approvals, approvals_cmd="list", status="", task="", limit=100, json=False)

    ev = sub.add_parser("evidence", help="list evidence for an assessment/finding and verify raw blobs")
    ev.add_argument("assessment", nargs="?", default="")
    ev.add_argument("--finding", default="")
    ev.add_argument("--limit", type=int, default=100)
    ev.add_argument("--verify", action="store_true")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(fn=cmd_evidence)

    tf = sub.add_parser("traffic", help="list/inspect captured HTTP exchanges")
    tfsub = tf.add_subparsers(dest="traffic_cmd")
    tfl = tfsub.add_parser("list", aliases=["ls"])
    tfl.add_argument("assessment", nargs="?", default=""); tfl.add_argument("--task", default="")
    tfl.add_argument("--limit", type=int, default=50); tfl.add_argument("--json", action="store_true")
    tfl.set_defaults(fn=cmd_traffic)
    tfs = tfsub.add_parser("show")
    tfs.add_argument("exchange_id"); tfs.add_argument("--full", action="store_true")
    tfs.set_defaults(fn=cmd_traffic)
    tf.set_defaults(fn=cmd_traffic, traffic_cmd="list", assessment="", task="", limit=50, json=False)

    rt = sub.add_parser("retest", help="replay a finding's bound proof and update its lifecycle")
    rt.add_argument("finding")
    rt.add_argument("--allow-ip", action="append", default=[])
    rt.add_argument("--allow-domain", action="append", default=[])
    rt.add_argument("--json", action="store_true")
    rt.set_defaults(fn=cmd_retest)

    pl = sub.add_parser("planner", help="inspect/resume the durable autonomous planner")
    plsub = pl.add_subparsers(dest="planner_cmd")
    pll = plsub.add_parser("list"); pll.add_argument("--limit", type=int, default=20); pll.add_argument("--json", action="store_true"); pll.set_defaults(fn=cmd_planner)
    pls = plsub.add_parser("status"); pls.add_argument("assessment"); pls.add_argument("--json", action="store_true"); pls.set_defaults(fn=cmd_planner)
    plr = plsub.add_parser("resume", help="resume an assessment from durable state")
    plr.add_argument("assessment")
    plr.add_argument("--out", default="")
    plr.add_argument("--max-wakeups", type=int, default=0)
    plr.add_argument("--max-no-progress", type=int, default=0)
    plr.add_argument("--max-turns", type=int, default=0)
    plr.add_argument("--max-tool-calls", type=int, default=0)
    plr.add_argument("--max-tokens", type=int, default=0)
    plr.add_argument("--max-requests", type=int, default=0)
    plr.add_argument("--max-wall-s", type=float, default=0.0)
    plr.add_argument("--rate", type=float, default=0.0)
    plr.add_argument("--host-concurrency", type=int, default=0)
    plr.set_defaults(fn=cmd_planner)
    pl.set_defaults(fn=cmd_planner, planner_cmd="list", limit=20, json=False)

    sb = sub.add_parser("sandbox", help="show detected execution sandbox backends / probe")
    sb.add_argument("--probe", action="store_true", help="run a trivial command inside the sandbox")
    sb.set_defaults(fn=cmd_sandbox)

    px = sub.add_parser("proxy", help="run the allowlist-enforcing recording HTTP proxy")
    px.add_argument("--assessment", default="")
    px.add_argument("--task", default="")
    px.add_argument("--host", default="127.0.0.1")
    px.add_argument("--port", type=int, default=8899)
    px.add_argument("--rate", type=float, default=5.0)
    px.set_defaults(fn=cmd_proxy)

    re_ = sub.add_parser("research")
    rsub = re_.add_subparsers(dest="research_cmd", required=True)
    sea = rsub.add_parser("search"); sea.add_argument("query"); sea.set_defaults(fn=cmd_research)
    fe = rsub.add_parser("fetch"); fe.add_argument("url"); fe.set_defaults(fn=cmd_research)

    ch = sub.add_parser("chat", help="talk to the agent in plain English")
    ch.add_argument("once", nargs="?", default="", help='one-shot, e.g. chat "find vulnerabilities in https://x"')
    ch.add_argument("--allow-ip", action="append", default=[])
    ch.add_argument("--allow-domain", action="append", default=[])
    ch.add_argument("--allow-target", action="append", default=[],
                    help="pre-authorize a target for this run (one-shot mode)")
    ch.add_argument("--no-localhost", action="store_true")
    ch.add_argument("--session", default="", help="resume a saved session id")
    ch.add_argument("-c", "--continue", dest="continue_", action="store_true", help="continue latest session")
    ch.add_argument("--effort", "--reasoning-effort", dest="effort", default="")
    ch.add_argument("--host", default="127.0.0.1")
    ch.add_argument("--port", type=int, default=8787)
    ch.add_argument("--no-open", action="store_true", help="do not open the browser automatically")
    ch.add_argument("--foreground", action="store_true", help="keep the GUI server in the foreground (Ctrl+C stops)")
    ch.add_argument("--scope-file", default="")
    ch.set_defaults(fn=cmd_chat)

    gu = sub.add_parser("gui", aliases=["web", "ui"], help="open the ARTEX-style browser GUI (default command)")
    gu.add_argument("--host", default="127.0.0.1")
    gu.add_argument("--port", type=int, default=8787)
    gu.add_argument("--no-open", action="store_true", help="do not open the browser automatically")
    gu.add_argument("--foreground", action="store_true",
                    help="keep the server in the foreground (Ctrl+C stops); default is background + --stop")
    gu.add_argument("--allow-ip", action="append", default=[])
    gu.add_argument("--allow-domain", action="append", default=[])
    gu.add_argument("--allow-target", action="append", default=[])
    gu.add_argument("--no-localhost", action="store_true")
    gu.add_argument("--session", default="")
    gu.add_argument("-c", "--continue", dest="continue_", action="store_true")
    gu.add_argument("--effort", "--reasoning-effort", dest="effort", default="")
    gu.add_argument("--scope-file", default="")
    gu.set_defaults(fn=cmd_gui)

    ru = sub.add_parser("run", help="one-shot non-interactive prompt (Crush `run`)")
    ru.add_argument("prompt", nargs="*", help='e.g. run "find vulnerabilities or bugs for https://site"')
    ru.add_argument("--quiet", action="store_true", help="only print the final answer")
    ru.add_argument("--verbose", action="store_true")
    ru.add_argument("--allow-ip", action="append", default=[])
    ru.add_argument("--allow-domain", action="append", default=[])
    ru.add_argument("--allow-target", action="append", default=[])
    ru.add_argument("--no-localhost", action="store_true")
    ru.add_argument("--session", default="")
    ru.add_argument("-c", "--continue", dest="continue_", action="store_true")
    ru.add_argument("--effort", "--reasoning-effort", dest="effort", default="")
    ru.add_argument("--scope-file", default="")
    ru.set_defaults(fn=cmd_run)

    tu = sub.add_parser("tui", help="alias for `gui` (opens the ARTEX-style browser GUI)")
    tu.add_argument("--allow-ip", action="append", default=[])
    tu.add_argument("--allow-domain", action="append", default=[])
    tu.add_argument("--no-localhost", action="store_true")
    tu.add_argument("--session", default="")
    tu.add_argument("-c", "--continue", dest="continue_", action="store_true")
    tu.add_argument("--effort", "--reasoning-effort", dest="effort", default="")
    tu.add_argument("--host", default="127.0.0.1")
    tu.add_argument("--port", type=int, default=8787)
    tu.add_argument("--no-open", action="store_true")
    tu.add_argument("--foreground", action="store_true")
    tu.add_argument("--scope-file", default="")
    tu.set_defaults(fn=cmd_tui)

    co = sub.add_parser("connect", help="connect an AI server (Colab tunnel/local/cloud), probe + save it")
    co.add_argument("url")
    co.add_argument("name", nargs="?", default="")
    co.add_argument("--api-key", default="")
    co.set_defaults(fn=cmd_connect)

    md = sub.add_parser("model", help="manage model servers (add/list/rm/path)")
    msub = md.add_subparsers(dest="model_cmd", required=True)
    madd = msub.add_parser("add"); madd.add_argument("url"); madd.add_argument("name", nargs="?", default="")
    madd.add_argument("--api-key", default=""); madd.set_defaults(fn=cmd_model)
    mls = msub.add_parser("list"); mls.add_argument("--json", action="store_true")
    mls.add_argument("--no-probe", action="store_true"); mls.set_defaults(fn=cmd_model)
    mrm = msub.add_parser("rm"); mrm.add_argument("target"); mrm.set_defaults(fn=cmd_model)
    msub.add_parser("path").set_defaults(fn=cmd_model)

    se2 = sub.add_parser("servers", help="probe all registered+env model servers in parallel")
    se2.set_defaults(fn=cmd_servers)

    ah = sub.add_parser("audit-host", help="local Linux blue-team hardening audit (SSH, firewall, accounts, sysctls, SUID)")
    ah.add_argument("--out", default="")
    ah.set_defaults(fn=cmd_audit_host)

    ac = sub.add_parser("audit-code", help="static source-code vulnerability audit inside the workspace")
    ac.add_argument("path", nargs="?", default="")
    ac.add_argument("--out", default="")
    ac.set_defaults(fn=cmd_audit_code)

    sk = sub.add_parser("skills", help="list markdown/JSON skills available to the planner")
    sksub = sk.add_subparsers(dest="skills_cmd", required=True)
    skl = sksub.add_parser("list")
    skl.add_argument("--json", action="store_true")
    skl.set_defaults(fn=cmd_skills)
    sk.set_defaults(fn=cmd_skills, skills_cmd="list", json=False)

    mem = sub.add_parser("memory", help="shared per-target/project memory (untrusted data)")
    msub2 = mem.add_subparsers(dest="memory_cmd", required=True)
    ml = msub2.add_parser("list"); ml.add_argument("--scope", default=""); ml.add_argument("--limit", type=int, default=100); ml.add_argument("--json", action="store_true"); ml.set_defaults(fn=cmd_memory)
    ms = msub2.add_parser("search"); ms.add_argument("query"); ms.add_argument("--scope", default=""); ms.add_argument("--limit", type=int, default=10); ms.add_argument("--json", action="store_true"); ms.set_defaults(fn=cmd_memory)
    ma = msub2.add_parser("add"); ma.add_argument("text"); ma.add_argument("--scope", default="project"); ma.add_argument("--key", default=""); ma.set_defaults(fn=cmd_memory)
    mc = msub2.add_parser("compact"); mc.add_argument("--keep", type=int, default=200); mc.set_defaults(fn=cmd_memory)
    mem.set_defaults(fn=cmd_memory, memory_cmd="list", scope="", limit=100, json=False)

    mcpp = sub.add_parser("mcp", help="inspect/call approval-gated MCP tool providers")
    mcpsub = mcpp.add_subparsers(dest="mcp_cmd", required=True)
    mcpl = mcpsub.add_parser("servers", aliases=["list"]); mcpl.add_argument("--json", action="store_true"); mcpl.set_defaults(fn=cmd_mcp)
    mcpt = mcpsub.add_parser("tools"); mcpt.add_argument("server"); mcpt.add_argument("--approved", action="store_true"); mcpt.add_argument("--task", default=""); mcpt.add_argument("--assessment", default=""); mcpt.set_defaults(fn=cmd_mcp)
    mcpc = mcpsub.add_parser("call"); mcpc.add_argument("server"); mcpc.add_argument("tool"); mcpc.add_argument("--arguments", default="{}"); mcpc.add_argument("--approved", action="store_true"); mcpc.add_argument("--approval-id", default=""); mcpc.add_argument("--task", default=""); mcpc.add_argument("--assessment", default=""); mcpc.set_defaults(fn=cmd_mcp)
    mcpp.set_defaults(fn=cmd_mcp, mcp_cmd="servers", json=False)

    plg = sub.add_parser("plugins", help="list worker plugin entry points (disabled by default)")
    plgsub = plg.add_subparsers(dest="plugins_cmd", required=True)
    plgl = plgsub.add_parser("list"); plgl.add_argument("--json", action="store_true"); plgl.set_defaults(fn=cmd_plugins)
    plg.set_defaults(fn=cmd_plugins, plugins_cmd="list", json=False)

    # ---- blue-team / SIEM / incident response CLI -----------------------
    si = sub.add_parser("siem", help="SIEM telemetry ingestion / events / health")
    sisub = si.add_subparsers(dest="siem_cmd", required=True)
    si_ing = sisub.add_parser("ingest", help="ingest a log file, inline lines, traffic capture or Wazuh API")
    si_ing.add_argument("file", nargs="?", default="")
    si_ing.add_argument("--kind", default="auto",
                        help="auto|auth|syslog|auditd|journald|osquery|suricata|zeek|cef|leef|json|wazuh|elastic|cloudtrail|traffic")
    si_ing.add_argument("--source", default=""); si_ing.add_argument("--host", default="")
    si_ing.add_argument("--line", action="append", default=[])
    si_ing.add_argument("--traffic", action="store_true")
    si_ing.add_argument("--wazuh-url", default=""); si_ing.add_argument("--wazuh-user", default="")
    si_ing.add_argument("--wazuh-password", default="")
    si_ing.add_argument("--limit", type=int, default=200); si_ing.add_argument("--json", action="store_true")
    _add_blue_scope_args(si_ing); si_ing.set_defaults(fn=cmd_siem)
    si_ev = sisub.add_parser("events", help="list/search normalized events")
    si_ev.add_argument("--asset", default=""); si_ev.add_argument("--source", default="")
    si_ev.add_argument("--category", default=""); si_ev.add_argument("--severity", default="")
    si_ev.add_argument("--technique", default=""); si_ev.add_argument("--host", default="")
    si_ev.add_argument("--user", default=""); si_ev.add_argument("--query", default="")
    si_ev.add_argument("--limit", type=int, default=100); si_ev.add_argument("--json", action="store_true")
    _add_blue_scope_args(si_ev); si_ev.set_defaults(fn=cmd_siem)
    si_src = sisub.add_parser("sources"); si_src.add_argument("--limit", type=int, default=100)
    si_src.add_argument("--json", action="store_true"); _add_blue_scope_args(si_src); si_src.set_defaults(fn=cmd_siem)
    si_h = sisub.add_parser("health"); si_h.add_argument("--json", action="store_true")
    _add_blue_scope_args(si_h); si_h.set_defaults(fn=cmd_siem)
    si_st = sisub.add_parser("stats"); si_st.add_argument("--json", action="store_true")
    _add_blue_scope_args(si_st); si_st.set_defaults(fn=cmd_siem)

    de = sub.add_parser("detect", help="Sigma detection rules, alerts, coverage")
    desub = de.add_subparsers(dest="detect_cmd", required=True)
    de_rules = desub.add_parser("rules")
    de_rsub = de_rules.add_subparsers(dest="detect_sub", required=True)
    drl = de_rsub.add_parser("list"); drl.add_argument("--json", action="store_true")
    _add_blue_scope_args(drl); drl.set_defaults(fn=cmd_detect)
    drt = de_rsub.add_parser("test"); drt.add_argument("--file", default=""); drt.add_argument("--text", default="")
    drt.add_argument("--events-file", default=""); drt.add_argument("--kind", default="auto")
    drt.add_argument("--limit", type=int, default=100); drt.add_argument("--json", action="store_true")
    _add_blue_scope_args(drt); drt.set_defaults(fn=cmd_detect)
    dra = de_rsub.add_parser("add"); dra.add_argument("--file", default=""); dra.add_argument("--text", default="")
    _add_blue_scope_args(dra); dra.set_defaults(fn=cmd_detect)
    dre = de_rsub.add_parser("enable"); dre.add_argument("rule_id"); _add_blue_scope_args(dre); dre.set_defaults(fn=cmd_detect)
    drd = de_rsub.add_parser("disable"); drd.add_argument("rule_id"); _add_blue_scope_args(drd); drd.set_defaults(fn=cmd_detect)
    der = desub.add_parser("run"); der.add_argument("--limit", type=int, default=1000)
    der.add_argument("--json", action="store_true"); _add_blue_scope_args(der); der.set_defaults(fn=cmd_detect)
    dea = desub.add_parser("alerts"); dea.add_argument("--status", default=""); dea.add_argument("--asset", default="")
    dea.add_argument("--limit", type=int, default=100); dea.add_argument("--json", action="store_true")
    _add_blue_scope_args(dea); dea.set_defaults(fn=cmd_detect)
    dec = desub.add_parser("coverage"); dec.add_argument("--json", action="store_true")
    _add_blue_scope_args(dec); dec.set_defaults(fn=cmd_detect)
    def_ = desub.add_parser("rule-from-finding"); def_.add_argument("finding_id")
    _add_blue_scope_args(def_); def_.set_defaults(fn=cmd_detect)

    inc = sub.add_parser("incident", help="incident lifecycle, blue agents, timeline, compliance")
    incsub = inc.add_subparsers(dest="incident_cmd", required=True)
    inl = incsub.add_parser("list"); inl.add_argument("--status", default=""); inl.add_argument("--asset", default="")
    inl.add_argument("--limit", type=int, default=100); inl.add_argument("--json", action="store_true")
    _add_blue_scope_args(inl); inl.set_defaults(fn=cmd_incident)
    ins = incsub.add_parser("show"); ins.add_argument("incident_id"); ins.add_argument("--json", action="store_true")
    _add_blue_scope_args(ins); ins.set_defaults(fn=cmd_incident)
    inb = incsub.add_parser("board"); _add_blue_scope_args(inb); inb.set_defaults(fn=cmd_incident)
    ino = incsub.add_parser("open"); ino.add_argument("--target", required=True); ino.add_argument("--title", default="Manual incident")
    ino.add_argument("--severity", default="medium"); ino.add_argument("--summary", default="")
    _add_blue_scope_args(ino); ino.set_defaults(fn=cmd_incident)
    for name in ("triage", "investigate", "snapshot"):
        p_ = incsub.add_parser(name); p_.add_argument("incident_id"); p_.add_argument("--json", action="store_true")
        _add_blue_scope_args(p_); p_.set_defaults(fn=cmd_incident)
    inc_c = incsub.add_parser("contain"); inc_c.add_argument("incident_id")
    inc_c.add_argument("--confidence", type=float, default=0.9); _add_blue_scope_args(inc_c); inc_c.set_defaults(fn=cmd_incident)
    inc_a = incsub.add_parser("approve"); inc_a.add_argument("approval_id"); inc_a.add_argument("--deny", action="store_true")
    _add_blue_scope_args(inc_a); inc_a.set_defaults(fn=cmd_incident)
    inc_t = incsub.add_parser("timeline"); inc_t.add_argument("incident_id"); inc_t.add_argument("--json", action="store_true")
    _add_blue_scope_args(inc_t); inc_t.set_defaults(fn=cmd_incident)
    inc_comp = incsub.add_parser("compliance"); inc_comp.add_argument("incident_id")
    _add_blue_scope_args(inc_comp); inc_comp.set_defaults(fn=cmd_incident)
    for name in ("eradicate", "recover", "close", "false-positive"):
        p_ = incsub.add_parser(name); p_.add_argument("incident_id"); p_.add_argument("--note", default="")
        _add_blue_scope_args(p_); p_.set_defaults(fn=cmd_incident)

    resp = sub.add_parser("respond", help="governed response actions, approvals, rollback, policy, kill switch")
    respsub = resp.add_subparsers(dest="respond_cmd", required=True)
    rc = respsub.add_parser("catalog"); _add_blue_scope_args(rc); rc.set_defaults(fn=cmd_respond)
    rp = respsub.add_parser("plan"); rp.add_argument("--alert", default=""); rp.add_argument("--incident", default="")
    rp.add_argument("--json", action="store_true"); _add_blue_scope_args(rp); rp.set_defaults(fn=cmd_respond)
    rex = respsub.add_parser("execute"); rex.add_argument("action"); rex.add_argument("--target", required=True)
    rex.add_argument("--incident", default=""); rex.add_argument("--params", default="{}")
    rex.add_argument("--confidence", type=float, default=1.0); rex.add_argument("--reasoning", default="")
    rex.add_argument("--approval-id", default=""); rex.add_argument("--json", action="store_true")
    _add_blue_scope_args(rex); rex.set_defaults(fn=cmd_respond)
    rap = respsub.add_parser("approve"); rap.add_argument("approval_id"); rap.add_argument("--deny", action="store_true")
    _add_blue_scope_args(rap); rap.set_defaults(fn=cmd_respond)
    rrb = respsub.add_parser("rollback"); rrb.add_argument("action_id")
    _add_blue_scope_args(rrb); rrb.set_defaults(fn=cmd_respond)
    rac = respsub.add_parser("actions"); rac.add_argument("--incident", default=""); rac.add_argument("--outcome", default="")
    rac.add_argument("--limit", type=int, default=100); rac.add_argument("--json", action="store_true")
    _add_blue_scope_args(rac); rac.set_defaults(fn=cmd_respond)
    rpol = respsub.add_parser("policy"); rpol.add_argument("--set", default="")
    rpol.add_argument("--asset-class", default="default"); rpol.add_argument("--threshold", type=float, default=None)
    rpol.add_argument("--blast-radius", type=int, default=None); rpol.add_argument("--rapid-containment", action="store_true")
    _add_blue_scope_args(rpol); rpol.set_defaults(fn=cmd_respond)
    rsh = respsub.add_parser("shadow", help="shadow-mode status / time-boxed live promotion")
    rsh.add_argument("--promote", action="store_true"); rsh.add_argument("--enable", action="store_true")
    rsh.add_argument("--ttl", type=float, default=3600); rsh.add_argument("--reason", default="")
    rsh.add_argument("--asset-class", default="default"); rsh.add_argument("--json", action="store_true")
    _add_blue_scope_args(rsh); rsh.set_defaults(fn=cmd_respond)
    rks = respsub.add_parser("killswitch"); rks.add_argument("--engage", action="store_true")
    rks.add_argument("--release", action="store_true"); _add_blue_scope_args(rks); rks.set_defaults(fn=cmd_respond)
    rau = respsub.add_parser("audit"); rau.add_argument("--limit", type=int, default=100)
    rau.add_argument("--json", action="store_true"); _add_blue_scope_args(rau); rau.set_defaults(fn=cmd_respond)

    ing = sub.add_parser("ingest", help="tailing, ingestion health, dead letters, checkpoints")
    ingsub = ing.add_subparsers(dest="ingest_cmd", required=True)
    ig_t = ingsub.add_parser("tail"); ig_t.add_argument("path"); ig_t.add_argument("--kind", default="auto")
    ig_t.add_argument("--source", default=""); ig_t.add_argument("--host", default="")
    ig_t.add_argument("--max-lines", type=int, default=0); ig_t.add_argument("--consume-partial", action="store_true")
    ig_t.add_argument("--json", action="store_true"); _add_blue_scope_args(ig_t); ig_t.set_defaults(fn=cmd_ingest)
    ig_h = ingsub.add_parser("health"); ig_h.add_argument("--stale-after", type=float, default=300.0)
    ig_h.add_argument("--json", action="store_true"); _add_blue_scope_args(ig_h); ig_h.set_defaults(fn=cmd_ingest)
    ig_l = ingsub.add_parser("lag"); ig_l.add_argument("--json", action="store_true")
    _add_blue_scope_args(ig_l); ig_l.set_defaults(fn=cmd_ingest)
    ig_r = ingsub.add_parser("runs"); ig_r.add_argument("--source", default="")
    ig_r.add_argument("--limit", type=int, default=50); ig_r.add_argument("--json", action="store_true")
    _add_blue_scope_args(ig_r); ig_r.set_defaults(fn=cmd_ingest)
    ig_c = ingsub.add_parser("checkpoints"); ig_c.add_argument("--limit", type=int, default=200)
    ig_c.add_argument("--delete", default=""); ig_c.add_argument("--json", action="store_true")
    _add_blue_scope_args(ig_c); ig_c.set_defaults(fn=cmd_ingest)
    ig_d = ingsub.add_parser("dead-letters"); ig_d.add_argument("dl_action", nargs="?", default="list",
                                                                choices=["list", "replay", "purge"])
    ig_d.add_argument("dl_id", nargs="?", default=""); ig_d.add_argument("--source", default="")
    ig_d.add_argument("--status", default=""); ig_d.add_argument("--older-than", type=float, default=None)
    ig_d.add_argument("--limit", type=int, default=100); ig_d.add_argument("--json", action="store_true")
    _add_blue_scope_args(ig_d); ig_d.set_defaults(fn=cmd_ingest)

    exp = sub.add_parser("export", help="export detection content as Sigma / YARA / Suricata")
    expsub = exp.add_subparsers(dest="export_cmd", required=True)
    ex_r = expsub.add_parser("rules"); ex_r.add_argument("--format", default="sigma",
                                                          choices=["sigma", "yara", "suricata"])
    ex_r.add_argument("--out", default=""); ex_r.add_argument("--json", action="store_true")
    _add_blue_scope_args(ex_r); ex_r.set_defaults(fn=cmd_export)

    dc_ = sub.add_parser("decoy", help="honey-file / honeytoken deployment and touch detection")
    dcsub = dc_.add_subparsers(dest="decoy_cmd", required=True)
    dcd = dcsub.add_parser("deploy"); dcd.add_argument("--n-files", type=int, default=3)
    dcd.add_argument("--seed", default=""); _add_blue_scope_args(dcd); dcd.set_defaults(fn=cmd_decoy)
    dcl = dcsub.add_parser("list"); dcl.add_argument("--kind", default="")
    dcl.add_argument("--json", action="store_true"); _add_blue_scope_args(dcl); dcl.set_defaults(fn=cmd_decoy)
    dcc = dcsub.add_parser("check"); _add_blue_scope_args(dcc); dcc.set_defaults(fn=cmd_decoy)
    dcr = dcsub.add_parser("remove"); _add_blue_scope_args(dcr); dcr.set_defaults(fn=cmd_decoy)
    dcs = dcsub.add_parser("summary"); _add_blue_scope_args(dcs); dcs.set_defaults(fn=cmd_decoy)

    ast = sub.add_parser("asset", help="CMDB asset inventory: criticality, ownership, class, tags")
    astsub = ast.add_subparsers(dest="asset_cmd", required=True)
    a_set = astsub.add_parser("set"); a_set.add_argument("asset")
    a_set.add_argument("--name", default=""); a_set.add_argument("--owner", default="")
    a_set.add_argument("--team", default=""); a_set.add_argument("--criticality", type=int, default=None)
    a_set.add_argument("--asset-class", default=""); a_set.add_argument("--environment", default="")
    a_set.add_argument("--tags", default=""); a_set.add_argument("--description", default="")
    _add_blue_scope_args(a_set); a_set.set_defaults(fn=cmd_asset)
    a_get = astsub.add_parser("get"); a_get.add_argument("asset"); _add_blue_scope_args(a_get); a_get.set_defaults(fn=cmd_asset)
    a_del = astsub.add_parser("delete"); a_del.add_argument("asset"); _add_blue_scope_args(a_del); a_del.set_defaults(fn=cmd_asset)
    a_ls = astsub.add_parser("list"); a_ls.add_argument("--asset-class", default="")
    a_ls.add_argument("--criticality", type=int, default=None); a_ls.add_argument("--environment", default="")
    a_ls.add_argument("--limit", type=int, default=200); a_ls.add_argument("--json", action="store_true")
    _add_blue_scope_args(a_ls); a_ls.set_defaults(fn=cmd_asset)
    a_s = astsub.add_parser("summary"); _add_blue_scope_args(a_s); a_s.set_defaults(fn=cmd_asset)

    wf_ = sub.add_parser("workflow", help="scheduled blue-team workflows (sweeps, decoys, SLA, purge)")
    wfsub = wf_.add_subparsers(dest="workflow_cmd", required=True)
    w_c = wfsub.add_parser("create"); w_c.add_argument("name"); w_c.add_argument("--task", required=True)
    w_c.add_argument("--schedule-kind", default="interval"); w_c.add_argument("--schedule-expr", default="300")
    w_c.add_argument("--params", default="{}"); w_c.add_argument("--disabled", action="store_true")
    _add_blue_scope_args(w_c); w_c.set_defaults(fn=cmd_workflow)
    w_l = wfsub.add_parser("list"); w_l.add_argument("--limit", type=int, default=200)
    w_l.add_argument("--json", action="store_true"); _add_blue_scope_args(w_l); w_l.set_defaults(fn=cmd_workflow)
    w_r = wfsub.add_parser("run"); w_r.add_argument("workflow_id"); _add_blue_scope_args(w_r); w_r.set_defaults(fn=cmd_workflow)
    w_rd = wfsub.add_parser("run-due"); w_rd.add_argument("--max", type=int, default=50)
    _add_blue_scope_args(w_rd); w_rd.set_defaults(fn=cmd_workflow)
    w_runs = wfsub.add_parser("runs"); w_runs.add_argument("workflow_id", nargs="?", default="")
    w_runs.add_argument("--limit", type=int, default=100); w_runs.add_argument("--json", action="store_true")
    _add_blue_scope_args(w_runs); w_runs.set_defaults(fn=cmd_workflow)
    for _n in ("enable", "disable", "delete"):
        w_e = wfsub.add_parser(_n); w_e.add_argument("workflow_id"); _add_blue_scope_args(w_e); w_e.set_defaults(fn=cmd_workflow)
    w_s = wfsub.add_parser("stats"); _add_blue_scope_args(w_s); w_s.set_defaults(fn=cmd_workflow)

    intg = sub.add_parser("integration", help="external system allowlist + capability authorization")
    intsub = intg.add_subparsers(dest="integration_cmd", required=True)
    i_reg = intsub.add_parser("register"); i_reg.add_argument("system")
    i_reg.add_argument("--kind", default="generic"); i_reg.add_argument("--endpoint", default="")
    i_reg.add_argument("--host", default=""); i_reg.add_argument("--capabilities", default="")
    i_reg.add_argument("--direction", default="egress"); i_reg.add_argument("--state-changing", action="store_true")
    i_reg.add_argument("--note", default=""); _add_blue_scope_args(i_reg); i_reg.set_defaults(fn=cmd_integration)
    i_ls = intsub.add_parser("list"); i_ls.add_argument("--limit", type=int, default=200)
    i_ls.add_argument("--json", action="store_true"); _add_blue_scope_args(i_ls); i_ls.set_defaults(fn=cmd_integration)
    i_au = intsub.add_parser("authorize"); i_au.add_argument("system"); i_au.add_argument("capability")
    i_au.add_argument("--endpoint", default=""); i_au.add_argument("--host", default="")
    i_au.add_argument("--direction", default="egress"); i_au.add_argument("--state-changing", action="store_true")
    i_au.add_argument("--approved", action="store_true"); i_au.add_argument("--json", action="store_true")
    _add_blue_scope_args(i_au); i_au.set_defaults(fn=cmd_integration)
    i_rv = intsub.add_parser("revoke"); i_rv.add_argument("system"); i_rv.add_argument("--reason", default="")
    _add_blue_scope_args(i_rv); i_rv.set_defaults(fn=cmd_integration)
    i_un = intsub.add_parser("unregister"); i_un.add_argument("system"); _add_blue_scope_args(i_un); i_un.set_defaults(fn=cmd_integration)
    i_dr = intsub.add_parser("drift"); i_dr.add_argument("system"); i_dr.add_argument("--endpoint", default="")
    i_dr.add_argument("--host", default=""); _add_blue_scope_args(i_dr); i_dr.set_defaults(fn=cmd_integration)
    i_sm = intsub.add_parser("summary"); _add_blue_scope_args(i_sm); i_sm.set_defaults(fn=cmd_integration)

    itl = sub.add_parser("intel", help="threat-intel IOC feeds: import, list, delete, purge")
    itlsub = itl.add_subparsers(dest="intel_cmd", required=True)
    i_imp = itlsub.add_parser("import"); i_imp.add_argument("file"); i_imp.add_argument("--format", default="auto")
    i_imp.add_argument("--name", default=""); _add_blue_scope_args(i_imp); i_imp.set_defaults(fn=cmd_intel)
    i_lst = itlsub.add_parser("list"); i_lst.add_argument("--kind", default=""); i_lst.add_argument("--source", default="")
    i_lst.add_argument("--active-only", action="store_true"); i_lst.add_argument("--limit", type=int, default=200)
    i_lst.add_argument("--json", action="store_true"); _add_blue_scope_args(i_lst); i_lst.set_defaults(fn=cmd_intel)
    i_del = itlsub.add_parser("delete"); i_del.add_argument("value"); i_del.add_argument("--kind", default="")
    i_del.add_argument("--source", default=""); _add_blue_scope_args(i_del); i_del.set_defaults(fn=cmd_intel)
    i_pg = itlsub.add_parser("purge"); i_pg.add_argument("--older-than", type=float, default=0)
    _add_blue_scope_args(i_pg); i_pg.set_defaults(fn=cmd_intel)

    pur = sub.add_parser("purple", help="purple-team simulation, red-finding scenario, MITRE coverage")
    pursub = pur.add_subparsers(dest="purple_cmd", required=True)
    pus = pursub.add_parser("simulate"); pus.add_argument("technique"); pus.add_argument("--asset", required=True)
    pus.add_argument("--json", action="store_true"); _add_blue_scope_args(pus); pus.set_defaults(fn=cmd_purple)
    pusc = pursub.add_parser("scenario"); pusc.add_argument("finding_id"); pusc.add_argument("--asset", default="")
    pusc.add_argument("--json", action="store_true"); _add_blue_scope_args(pusc); pusc.set_defaults(fn=cmd_purple)
    puc = pursub.add_parser("coverage"); puc.add_argument("--markdown", action="store_true")
    puc.add_argument("--out", default=""); puc.add_argument("--json", action="store_true")
    _add_blue_scope_args(puc); puc.set_defaults(fn=cmd_purple)
    puw = pursub.add_parser("write-doc"); puw.add_argument("--out", default="docs/DEFENSE_COVERAGE.md")
    _add_blue_scope_args(puw); puw.set_defaults(fn=cmd_purple)

    pat = sub.add_parser("patch", help="remediation / patch suggestions (never auto-applied)")
    patsub = pat.add_subparsers(dest="patch_cmd", required=True)
    pas = patsub.add_parser("suggest"); pas.add_argument("finding_id"); pas.add_argument("--json", action="store_true")
    _add_blue_scope_args(pas); pas.set_defaults(fn=cmd_patch)
    pal = patsub.add_parser("list"); pal.add_argument("--limit", type=int, default=100); pal.add_argument("--json", action="store_true")
    _add_blue_scope_args(pal); pal.set_defaults(fn=cmd_patch)
    paa = patsub.add_parser("apply-staging"); paa.add_argument("patch_id"); paa.add_argument("--staging-dir", required=True)
    paa.add_argument("--test-cmd", nargs=argparse.REMAINDER, default=[]); paa.add_argument("--allow-production", action="store_true")
    _add_blue_scope_args(paa); paa.set_defaults(fn=cmd_patch)
    patg = patsub.add_parser("tag"); patg.add_argument("finding_id"); patg.add_argument("--cve", default="")
    _add_blue_scope_args(patg); patg.set_defaults(fn=cmd_patch)

    dfn = sub.add_parser("defend", help="run the defensive planner loop (triage/investigate/respond)")
    dfn.add_argument("objective", nargs="?", default="triage this alert")
    dfn.add_argument("--alert", default=""); dfn.add_argument("--incident", default="")
    dfn.add_argument("--max-turns", type=int, default=8); dfn.add_argument("--no-llm", action="store_true")
    dfn.add_argument("--quiet", action="store_true"); dfn.add_argument("--json", action="store_true")
    _add_blue_scope_args(dfn); dfn.set_defaults(fn=cmd_defend)

    cpg = sub.add_parser("campaign", help="unified Red+Blue+Purple campaign planner/executor")
    cpgsub = cpg.add_subparsers(dest="campaign_cmd", required=True)
    cpl = cpgsub.add_parser("list", help="list durable campaigns")
    cpl.add_argument("--limit", type=int, default=50); cpl.add_argument("--json", action="store_true")
    cpl.set_defaults(fn=cmd_campaign)
    cpsh = cpgsub.add_parser("show", help="show a campaign plan/status")
    cpsh.add_argument("campaign_id"); cpsh.add_argument("--json", action="store_true")
    cpsh.set_defaults(fn=cmd_campaign)
    cpp = cpgsub.add_parser("plan", help="classify + decompose an objective into sub-plans")
    cpp.add_argument("objective", nargs="+"); cpp.add_argument("--target", action="append", default=[])
    cpp.add_argument("--alert-id", default=""); cpp.add_argument("--incident-id", default="")
    cpp.add_argument("--asset-class", default="default"); cpp.add_argument("--no-llm", action="store_true")
    cpp.add_argument("--json", action="store_true"); _add_blue_scope_args(cpp); cpp.set_defaults(fn=cmd_campaign)
    cpr = cpgsub.add_parser("run", help="run a unified campaign (red+blue siblings, closed-loop replan)")
    cpr.add_argument("objective", nargs="+"); cpr.add_argument("--target", action="append", default=[])
    cpr.add_argument("--alert-id", default=""); cpr.add_argument("--incident-id", default="")
    cpr.add_argument("--asset-class", default="default"); cpr.add_argument("--max-wall-s", type=float, default=0.0)
    cpr.add_argument("--max-tokens", type=int, default=0); cpr.add_argument("--max-turns", type=int, default=0)
    cpr.add_argument("--max-rounds", type=int, default=2); cpr.add_argument("--no-llm", action="store_true")
    cpr.add_argument("--quiet", action="store_true"); cpr.add_argument("--json", action="store_true")
    _add_blue_scope_args(cpr); cpr.set_defaults(fn=cmd_campaign)
    cprp = cpgsub.add_parser("replan", help="re-read the shared graph and update a campaign plan")
    cprp.add_argument("campaign_id"); cprp.add_argument("--json", action="store_true")
    _add_blue_scope_args(cprp); cprp.set_defaults(fn=cmd_campaign)
    cprs = cpgsub.add_parser("resume", help="resume a crashed/paused campaign from durable state")
    cprs.add_argument("campaign_id"); cprs.add_argument("--max-rounds", type=int, default=2)
    cprs.add_argument("--no-llm", action="store_true"); cprs.add_argument("--quiet", action="store_true")
    cprs.add_argument("--json", action="store_true")
    _add_blue_scope_args(cprs); cprs.set_defaults(fn=cmd_campaign)

    kpi = sub.add_parser("kpis", help="blue-team + purple KPIs (MTTD, MTTR/tier, rule TP/FP, red->blue)")
    kpi.add_argument("--json", action="store_true"); _add_blue_scope_args(kpi); kpi.set_defaults(fn=cmd_kpis)

    db = sub.add_parser("dashboard")
    db.add_argument("--host", default="127.0.0.1"); db.add_argument("--port", type=int, default=8765)
    db.set_defaults(fn=cmd_dashboard)
    return p


def main(argv=None) -> int:
    if argv is None:
        argv = list(sys.argv[1:])
    if argv and argv[0] == "--stop":
        from .webui import stop_webui
        res = stop_webui(Settings())
        print(res.get("message") or "")
        if res.get("stopped"):
            print("GUI server stopped. Start it again with: python3 cyber-agent.py")
        return 0
    if not argv:
        argv = ["gui"]  # default: ARTEX-style browser GUI, just talk
    args = build_parser().parse_args(argv)
    if getattr(args, "stop", False):
        from .webui import stop_webui
        res = stop_webui(Settings())
        print(res.get("message") or "")
        if res.get("stopped"):
            print("GUI server stopped. Start it again with: python3 cyber-agent.py")
        return 0
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
