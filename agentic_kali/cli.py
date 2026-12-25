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
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    sm = ScopeManager(scope or Scope())
    policy = PolicyEngine(sm, PrivilegeGuard())
    sup = Supervisor(max_output_bytes=settings.max_output_bytes,
                     audit=lambda a, d: store.audit(a, a, d))
    router = build_router(settings)
    try:
        router.on_usage = store.add_usage  # durable token/latency metrics for `stats`
    except Exception:
        pass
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
    e = normalize_effort(effort)
    if e in ("off", "low", "medium", "high", "xhigh"):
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
    text = {"md": to_markdown, "json": to_json, "html": to_html, "bounty": to_bounty}[args.format](report)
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
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.db_path)
    ctx = Context(settings=settings, store=store, scope_manager=ScopeManager(Scope()),
                  policy=PolicyEngine(ScopeManager(Scope()), PrivilegeGuard()),
                  supervisor=Supervisor(max_output_bytes=settings.max_output_bytes,
                                        audit=lambda a, d: store.audit(a, a, d)),
                  router=build_router(settings),
                  research=ResearchManager(build_web_client(settings), TTLCache(settings.cache_max, settings.cache_ttl),
                                           max_parallel=settings.max_parallel),
                  env_info=envdetect.detect())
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
    if effort and normalize_effort(effort) not in ("off", "low", "medium", "high", "xhigh"):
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
    ap.set_defaults(fn=cmd_assess)

    ta = sub.add_parser("tasks")
    ta.add_argument("--assessment", default="")
    ta.set_defaults(fn=cmd_tasks)

    rp = sub.add_parser("report")
    rp.add_argument("assessment")
    rp.add_argument("--format", choices=["md", "json", "html", "bounty"], default="md")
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
