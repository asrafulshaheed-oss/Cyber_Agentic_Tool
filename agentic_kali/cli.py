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
import json
import os
import sys
import threading
import time
from pathlib import Path

from . import envdetect, tools_registry
from .agents import Context
from .cache import TTLCache
from .config import Settings
from .execution import Supervisor
from .installer import Installer, plan_install
from .langgraph_adapter import HAVE_LANGGRAPH
from .models_gateway import RouteRequest, build_router
from .orchestrator import Orchestrator
from .perf import bench
from .reporting import to_html, to_json, to_markdown
from .research import ResearchManager, build_web_client
from .security import PolicyEngine, PrivilegeGuard, Scope, ScopeManager
from .store import Store


def build_runtime(settings: Settings, scope: Scope | None = None):
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    sm = ScopeManager(scope or Scope())
    policy = PolicyEngine(sm, PrivilegeGuard())
    sup = Supervisor(max_output_bytes=settings.max_output_bytes,
                     audit=lambda a, d: store.audit(a, a, d))
    router = build_router(settings)
    research = ResearchManager(build_web_client(settings), TTLCache(settings.cache_max, settings.cache_ttl),
                               max_parallel=settings.max_parallel)
    info = envdetect.detect()
    ctx = Context(settings=settings, store=store, scope_manager=sm, policy=policy,
                  supervisor=sup, router=router, research=research, env_info=info)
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
    if args.tools_cmd == "list":
        _print(asyncio.run(_tools(ctx)))
    elif args.tools_cmd == "check":
        data = asyncio.run(_tools(ctx))
        _print({"installed": [d["name"] for d in data if d["installed"]],
                "missing": [d["name"] for d in data if not d["installed"]]})
    elif args.tools_cmd == "install-plan":
        names = [args.tool] if args.tool else None
        manifests = awaitable = asyncio.run(tools_registry.discover(ctx.env_info, names))
        plans = [plan_install(m, ctx.env_info).to_dict() for m in manifests]
        if args.apply:
            async def _apply():
                # Interactive runner: inherits tty -> OS password prompt; never read here.
                async def runner(argv, privileged=False):
                    if privileged and sys.stdin.isatty():
                        proc = await asyncio.create_subprocess_exec(*argv)
                        return await proc.wait()
                    return 1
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


def cmd_assess(args) -> int:
    settings = Settings()
    scope = Scope(allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
                  allowed_urls=[t for t in args.target if t.startswith("http")],
                  allow_localhost=not args.no_localhost)
    ctx = build_runtime(settings, scope)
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
    result = asyncio.run(orch.run_assessment(args.objective, args.target))
    print(f"assessment: {result['assessment_id']}")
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
    findings = ctx.store.list_findings(aid)
    evidence = ctx.store.list_evidence(aid)
    tasks = ctx.store.list_tasks(aid)
    report = build_report({"id": aid, "objective": "(from store)", "status": "complete"},
                          findings, evidence, tasks)
    text = {"md": to_markdown, "json": to_json, "html": to_html}[args.format](report)
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {args.out}")
    else:
        print(text)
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
    _print({"cache_2000_ops_x5": bench(check, repeats=5),
            "dag_1000_chain": bench(make_tasks, repeats=3)})
    return 0


def cmd_stop(args) -> int:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / "STOP").write_text("stop requested via CLI\n")
    print("emergency stop flag written; running assessments with --watch-stop will exit. "
          "Delete data/STOP to resume.")
    return 0


def cmd_chat(args) -> int:
    from .chat import ChatSession, run_repl
    settings = Settings()
    scope = Scope(allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
                  allow_localhost=not args.no_localhost)
    ctx = build_runtime(settings, scope)
    from .chat import _add_to_scope
    for t in args.allow_target or []:
        _add_to_scope(ctx, t)
    if args.once:
        session = ChatSession(ctx)
        print(asyncio.run(session.handle(args.once)))
        return 0
    if sys.stdin.isatty():
        from .tui import run_tui
        run_tui(ctx)
    else:
        run_repl(ctx)
    return 0


def cmd_tui(args) -> int:
    from .tui import run_tui
    settings = Settings()
    scope = Scope(allowed_ips=args.allow_ip or [], allowed_domains=args.allow_domain or [],
                  allow_localhost=not args.no_localhost)
    ctx = build_runtime(settings, scope)
    run_tui(ctx)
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
    reg.add(ModelServer(name=name, base_url=url, api_key=args.api_key or ""))
    from .models_gateway import build_router
    ctx.router = build_router(ctx.settings)
    health = asyncio.run(ctx.router.refresh_health())
    c = health.get(name)
    if c and c.reachable and c.model:
        reg.add(ModelServer(name=name, base_url=url, model=c.model, api_key=args.api_key or ""))
    _print({"server": name, "url": url, "reachable": bool(c and c.reachable),
            "model": c.model if c else "", "context": c.context_window if c else 0,
            "vision": c.vision if c else False, "efforts": c.efforts if c else [],
            "latency_ms": c.latency_ms if c else 0, "error": c.error if c else ""})
    return 0


def cmd_servers(args) -> int:
    from .tui import probe_servers, servers_table_data
    ctx = _registry_runtime()
    health = asyncio.run(probe_servers(ctx))
    _print(servers_table_data(health))
    return 0


def cmd_config(args) -> int:
    s = Settings()
    _print({"root": str(s.root), "db": str(s.db_path), "max_parallel": s.max_parallel,
            "tool_timeout": s.tool_timeout, "model_timeout": s.model_timeout,
            "providers_configured": [p["name"] for p in s.provider_envs()],
            "note": "secret values are never printed by this command"})
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentic-kali", description="Agentic Tool for Kali")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor").set_defaults(fn=cmd_doctor)
    sub.add_parser("models").set_defaults(fn=cmd_models)
    sub.add_parser("config").set_defaults(fn=cmd_config)
    sub.add_parser("benchmarks").set_defaults(fn=cmd_benchmarks)
    sub.add_parser("stop").set_defaults(fn=cmd_stop)

    tp = sub.add_parser("tools")
    tsub = tp.add_subparsers(dest="tools_cmd", required=True)
    tsub.add_parser("list").set_defaults(fn=cmd_tools)
    tsub.add_parser("check").set_defaults(fn=cmd_tools)
    ip = tsub.add_parser("install-plan")
    ip.add_argument("tool", nargs="?", default="")
    ip.add_argument("--apply", action="store_true", help="execute (requires --approved; OS prompt handles sudo)")
    ip.add_argument("--approved", action="store_true")
    ip.set_defaults(fn=cmd_tools)

    sp = sub.add_parser("scope")
    ssub = sp.add_subparsers(dest="scope_cmd", required=True)
    sh = ssub.add_parser("show")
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
    ap.set_defaults(fn=cmd_assess)

    ta = sub.add_parser("tasks")
    ta.add_argument("--assessment", default="")
    ta.set_defaults(fn=cmd_tasks)

    rp = sub.add_parser("report")
    rp.add_argument("assessment")
    rp.add_argument("--format", choices=["md", "json", "html"], default="md")
    rp.add_argument("--out", default="")
    rp.set_defaults(fn=cmd_report)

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
    ch.set_defaults(fn=cmd_chat)

    tu = sub.add_parser("tui", help="Crush/OpenCode-style chat TUI (connect any AI server, then just talk)")
    tu.add_argument("--allow-ip", action="append", default=[])
    tu.add_argument("--allow-domain", action="append", default=[])
    tu.add_argument("--no-localhost", action="store_true")
    tu.set_defaults(fn=cmd_tui)

    co = sub.add_parser("connect", help="connect an AI server (Colab tunnel/local/cloud), probe + save it")
    co.add_argument("url")
    co.add_argument("name", nargs="?", default="")
    co.add_argument("--api-key", default="")
    co.set_defaults(fn=cmd_connect)

    se = sub.add_parser("servers", help="probe all registered+env model servers in parallel")
    se.set_defaults(fn=cmd_servers)

    db = sub.add_parser("dashboard")
    db.add_argument("--host", default="127.0.0.1"); db.add_argument("--port", type=int, default=8765)
    db.set_defaults(fn=cmd_dashboard)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
