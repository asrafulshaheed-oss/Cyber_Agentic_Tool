"""Terminal chat UI (Rich) — Crush/OpenCode-style experience, native Kali execution.

Layout: header (distro · active servers · scope · native/no-Docker),
then a conversation with live swarm progress, streaming model replies,
and slash commands:
  /connect <url> [name] [--api-key K]   add ANY AI server (Colab tunnel,
                                        Ollama, LM Studio, llama.cpp, cloud)
  /servers                              probe all servers in parallel, show
                                        model/context/vision/effort/latency
  /models <name>                        pin preferred server (failover still applies)
  /scope · /tools · /report · /new · /help · /exit
Plain text goes to the agent: scan requests run the swarm natively on the
host (no Docker), everything else streams from the connected model.
Falls back to the plain REPL when stdout is not a TTY or rich is missing.
"""
from __future__ import annotations

import asyncio
import shlex
import sys
import time

from .chat import ChatSession, extract_targets, looks_like_scan
from .model_registry import ModelRegistry, ModelServer
from .models_gateway import RouteRequest

SYSTEM_PROMPT = (
    "You are Agentic Kali, an autonomous cybersecurity agent running natively on this Kali Linux host "
    "(no Docker). You can discover and run registered tools (nmap, curl, dig, nuclei, ...) only within "
    "the authorized assessment scope, research documentation online, validate findings against evidence, "
    "and report. If the user names a target to assess, the system runs the agent swarm for them. "
    "Be concise. Never invent findings without evidence."
)

TUI_HELP = """/connect <url> [name] [--api-key K]  connect any AI server (Colab tunnel / Ollama / LM Studio / cloud)
/servers                               probe all servers (parallel) — model, context, vision, effort, latency
/models <name>                         pin preferred server     /disconnect <name>
/scope · /tools · /report · /new · /help · /exit
Just talk: "hey find bugs and vulnerabilities in https://your-lab-site" """


def parse_slash(line: str) -> tuple[str, list[str], dict] | None:
    if not line.startswith("/"):
        return None
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    cmd, args, opts = parts[0].lower(), [], {}
    i = 1
    while i < len(parts):
        if parts[i] == "--api-key" and i + 1 < len(parts):
            opts["api_key"] = parts[i + 1]; i += 2
        elif parts[i].startswith("--api-key="):
            opts["api_key"] = parts[i].split("=", 1)[1]; i += 1
        else:
            args.append(parts[i]); i += 1
    return cmd, args, opts


def _normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if url and "://" not in url:
        url = "http://" + url
    if url.endswith("/v1/chat/completions"):
        url = url[: -len("/chat/completions")]
    if url and not url.endswith("/v1"):
        url = url + "/v1"
    return url


async def probe_servers(ctx) -> dict:
    return await ctx.router.refresh_health()


def servers_table_data(health: dict) -> list[dict]:
    rows = []
    for name, c in health.items():
        rows.append({"server": name, "model": c.model or "-", "context": c.context_window or "-",
                     "vision": "yes" if c.vision else "-",
                     "effort": ",".join(c.efforts) or "-",
                     "latency_ms": round(c.latency_ms, 1) if c.reachable else "-",
                     "status": "● reachable" if c.reachable else f"○ down ({c.error[:60]})"})
    return rows


class TUI:
    def __init__(self, ctx):
        self.ctx = ctx
        self.session = ChatSession(ctx, emit=self._swarm_line)
        self.registry = ModelRegistry(ctx.settings.data_dir)
        try:
            from rich.console import Console
            self.console = Console()
            self.rich = True
        except Exception:
            self.console = None
            self.rich = False

    # -- rendering -------------------------------------------------------
    def _swarm_line(self, msg: str) -> None:
        if self.rich:
            self.console.print(f"[dim cyan]  · {msg}[/dim cyan]")
        else:
            print(f"  · {msg}")

    def _say(self, who: str, text: str, style: str = "") -> None:
        if self.rich:
            self.console.print(f"[bold]{who}[/bold] {text}" if not style else f"[bold {style}]{who}[/bold] {text}")
        else:
            print(f"{who} {text}")

    def header(self, health: dict | None = None) -> None:
        env = self.ctx.env_info
        reachable = [n for n, c in (health or {}).items() if c.reachable]
        scope = self.ctx.scope_manager.scope
        n_scope = len(scope.allowed_ips) + len(scope.allowed_domains) + len(scope.allowed_urls)
        lines = [
            f"Agentic Tool for Kali — {env.distro_name} ({env.arch}) · native execution, no Docker",
            f"Servers reachable: {', '.join(reachable) or 'none (mock will answer offline)'}"
            + (f"   · pinned: {self.ctx.router.preferred}" if getattr(self.ctx.router, "preferred", "") else ""),
            f"Scope targets: {n_scope} + localhost={scope.allow_localhost}   ·   /help for commands",
        ]
        if self.rich:
            from rich.panel import Panel
            self.console.print(Panel("\n".join(lines), title="🐉 agentic-kali", border_style="cyan"))
        else:
            print("\n".join(lines))

    def show_servers(self, health: dict) -> None:
        rows = servers_table_data(health)
        if self.rich:
            from rich.table import Table
            t = Table(title="Model servers (probed in parallel)", show_lines=False)
            for col in ("server", "model", "context", "vision", "effort", "latency_ms", "status"):
                t.add_column(col)
            for r in rows:
                t.add_row(str(r["server"]), str(r["model"]), str(r["context"]), str(r["vision"]),
                          str(r["effort"]), str(r["latency_ms"]), str(r["status"]))
            self.console.print(t)
        else:
            for r in rows:
                print(r)

    # -- slash commands ----------------------------------------------------
    async def cmd_connect(self, args: list[str], opts: dict) -> str:
        if not args:
            return "Usage: /connect <url> [name] [--api-key K]   e.g. /connect https://x.trycloudflare.com colab"
        url = _normalize_url(args[0])
        name = args[1] if len(args) > 1 else f"server-{len(self.registry.load())+1}"
        srv = ModelServer(name=name, base_url=url, api_key=opts.get("api_key", ""))
        self.registry.add(srv)
        # rebuild router with the new server and probe it (Crush-style auto-detect)
        from .models_gateway import build_router
        self.ctx.router = build_router(self.ctx.settings)
        self.session.ctx = self.ctx
        health = await self.ctx.router.refresh_health()
        c = health.get(name)
        if c and c.reachable:
            if c.model:
                srv.model = c.model
                self.registry.add(srv)
            return (f"Connected {name} → {url}\nmodel={c.model or '(server did not name one)'} "
                    f"context={c.context_window} vision={'yes' if c.vision else 'no'} "
                    f"effort={','.join(c.efforts) or '-'} latency={c.latency_ms}ms")
        return (f"Saved {name} → {url}, but probe failed: {(c.error if c else 'no result')[:200]}\n"
                f"(Colab tunnels expire when the runtime stops — paste the fresh URL and /connect again.)")

    async def cmd_slash(self, line: str) -> str | None:
        parsed = parse_slash(line)
        if not parsed:
            return None
        cmd, args, opts = parsed
        if cmd == "/help":
            return TUI_HELP
        if cmd == "/connect":
            return await self.cmd_connect(args, opts)
        if cmd == "/disconnect":
            if args:
                self.registry.remove(args[0])
                from .models_gateway import build_router
                self.ctx.router = build_router(self.ctx.settings)
                return f"Removed {args[0]}"
            return "Usage: /disconnect <name>"
        if cmd == "/servers":
            health = await probe_servers(self.ctx)
            self.show_servers(health)
            return f"{sum(c.reachable for c in health.values())}/{len(health)} reachable"
        if cmd == "/models":
            names = [p.name for p in self.ctx.router.providers]
            if args and args[0] in names:
                self.ctx.router.preferred = args[0]
                return f"Pinned preferred server: {args[0]} (failover to healthy servers still applies)"
            if args:
                return f"Unknown server '{args[0]}'. Known: {', '.join(names)}"
            self.ctx.router.preferred = ""
            return f"Servers: {', '.join(names)}. Pin one with /models <name>."
        if cmd == "/new":
            self.session = ChatSession(self.ctx, emit=self._swarm_line)
            return "New conversation."
        return await self.session.handle(line)  # /scope /tools /report etc.

    # -- conversation --------------------------------------------------------
    async def turn(self, text: str) -> None:
        t0 = time.monotonic()
        # slash commands first
        if text.startswith("/"):
            out = await self.cmd_slash(text)
            if out:
                self._say("agent>", out)
            return
        # agent-work turns (scan/report/tools/pending-confirmation) via ChatSession
        targets = extract_targets(text)
        low = text.lower()
        agent_turn = (bool(self.session.pending_targets and low.startswith(("yes", "confirm")))
                      or (looks_like_scan(text) and targets)
                      or any(w in low for w in ("what did you find", "show report", "which tools", "missing tool"))
                      or low == "/report")
        if agent_turn:
            reply = await self.session.handle(text)
            self._say("agent>", reply, "green")
            return
        # general chat: stream from connected model (Crush/OpenCode-style)
        self.session.history.append({"role": "user", "content": text})
        messages = [{"role": "system", "content": SYSTEM_PROMPT}] + self.session.history[-10:]
        if self.rich:
            self.console.print("[bold]agent>[/bold] ", end="")
        else:
            print("agent> ", end="", flush=True)
        chunks = []
        try:
            async for chunk in self.ctx.router.chat_stream(messages):
                if "MOCK_OK" in chunk:
                    continue
                chunks.append(chunk)
                if self.rich:
                    self.console.print(chunk, end="", highlight=False)
                else:
                    print(chunk, end="", flush=True)
        except Exception:
            pass
        text_out = "".join(chunks).strip()
        if self.rich:
            self.console.print()
        if not text_out:
            reply = ("Connected model gave no reply (mock/offline mode). "
                     "Tell me a target to assess, or /connect a real AI server — e.g. "
                     "'hey find bugs and vulnerabilities in 127.0.0.1'.")
            self._say("", reply)
            self.session.history.append({"role": "assistant", "content": reply})
            return
        self.session.history.append({"role": "assistant", "content": text_out})
        if self.rich:
            self.console.print(f"[dim]  [{time.monotonic()-t0:.1f}s][/dim]")

    async def run_async(self) -> None:
        health = await probe_servers(self.ctx)
        self.header(health)
        self.show_servers(health)
        self._say("agent>", "Tell me what to assess — e.g. 'hey find bugs and vulnerabilities in 127.0.0.1' "
                            "— or /connect your Colab/local/cloud AI server. /help lists commands.")
        while True:
            try:
                line = input("\nyou> ").strip()
            except (EOFError, KeyboardInterrupt):
                self._say("", "bye."); return
            if not line:
                continue
            if line.lower() in ("/exit", "exit", "quit"):
                self._say("", "bye."); return
            await self.turn(line)


def run_tui(ctx) -> None:
    if not sys.stdin.isatty():
        from .chat import run_repl
        run_repl(ctx); return
    asyncio.run(TUI(ctx).run_async())
