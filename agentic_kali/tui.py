"""Chat TUI matching OpenCode V2's layout/behavior (independent implementation).

Captured reference layout (OpenCode 2.6.7 home + session screens):
- Home: blank screen, centered 3-row block-letter logo, centered input box
  (thick left border ┃, placeholder line, in-box status line
  "Build auto · <model> <provider> · <effort>", bottom ╹▀▀▀ border),
  centered hint line "<cwd>:<branch>  shift+tab agents  ctrl+p commands",
  version at bottom-right.
- Session: header line (title left, "+" right), user messages as ┃-bordered
  blocks, assistant text indented with a dim meta line
  "<Agent> · <model> · <secs> · <tok/s>", tool calls as "● ..." with
  "⎿ ..." result sub-lines, full-width input box at the bottom, footer with
  cwd:branch left and usage + "ctrl+p commands" right.
Keybinds (OpenCode defaults): ctrl+p palette · shift+tab cycle agent
(Build/Plan) · ctrl+t or ctrl+shift+up/down cycle effort tier ·
F2 cycle server · ctrl+l clear · esc interrupt · pageup/down scroll ·
ctrl+c clear/exit · ctrl+d exit · <leader>=ctrl+x then m=models a=agents
s=servers(status) n=new q=quit b=sidebar toggle.
Search: websearch (all OpenCode providers via WebSearchService), webfetch
(markdown/text/html), grep/glob/read codebase tools — see search_tools.py.
Execution is native on the host (no Docker). This module shares only the
public concepts; it is an independent implementation.
"""
from __future__ import annotations


def _save_preferred(data_dir, name: str) -> None:
    """Persist the pinned preferred provider so it survives restarts."""
    try:
        from .model_registry import save_preferred_model
        save_preferred_model(data_dir, name)
    except Exception:
        pass

import asyncio
import os
import re
import shlex
import subprocess
import sys
import time

from .chat import ChatSession, extract_targets, looks_like_scan
from .llm_profiles import cycle_effort, ordered_efforts
from .model_registry import ModelRegistry, ModelServer
from .models_gateway import RouteRequest, normalize_effort
from .search_tools import (WorkspaceError, edit_file, glob_search, grep_search, read_file,
                           write_file)

VERSION = "0.1.0"

SYSTEM_PROMPT = (
    "You are Agentic Kali, an autonomous cybersecurity agent running natively on this Kali Linux host "
    "(no Docker). You can discover and run registered tools (nmap, curl, dig, nuclei, ...) only within "
    "the authorized assessment scope, search the web (websearch), fetch pages (webfetch), grep/glob/read "
    "the workspace, validate findings against evidence, and report. If the user names a target to assess, "
    "the system runs the agent swarm for them. Be concise. Never invent findings without evidence."
)

TUI_HELP = """Commands (ctrl+p opens the palette):
  /connect <url> [name] [--api-key K]   connect any AI server (Colab tunnel/Ollama/LM Studio/cloud)
  /servers                              probe all model servers in parallel
  /models [name]                        list + pin preferred server (failover still applies)
  /effort [off|low|medium|high|xhigh|max]  reasoning effort (default: max the model provides; ctrl+t / ctrl+shift+up/down cycles)
  /websearch <query> · /webfetch <url> [markdown|text|html]
  /grep <pattern> [path] · /glob <pattern> · /read <path> · /write <path> <text> · /edit <path> <old> => <new>
  /bash <command>  (or !command; requires permission auto/full; root/destructive commands blocked)
  /sessions · /session · /compact · /todo <text> · /todos · /stats
  /scope · /tools · /report · /new · /permission <ask|auto|full> · /help · /exit
Just talk: "hey find bugs and vulnerabilities in https://your-lab-site" """

COMMANDS = [
    ("/connect", "Connect an AI server (Colab/local/cloud)"),
    ("/servers", "Probe all model servers"),
    ("/models", "List / pin model server"),
    ("/effort", "Set reasoning effort (off/low/medium/high/xhigh/max)"),
    ("/disconnect", "Remove a saved server"),
    ("/websearch", "Search the web"),
    ("/webfetch", "Fetch a URL as markdown/text/html"),
    ("/grep", "Search workspace contents"),
    ("/glob", "Find workspace files by pattern"),
    ("/read", "Read a workspace file"),
    ("/write", "Create/overwrite a workspace file"),
    ("/edit", "Exact-text edit in a workspace file"),
    ("/bash", "Run a shell command in the workspace (permission-gated)"),
    ("/searchproviders", "Websearch providers + status"),
    ("/searchprovider", "Select websearch provider"),
    ("/tools", "Installed/missing security tools"),
    ("/scope", "Show authorized scope"),
    ("/report", "Last assessment report"),
    ("/sessions", "List saved sessions"),
    ("/session", "Show current session"),
    ("/compact", "Compact the conversation into a summary"),
    ("/todo", "Add/toggle/clear session to-dos"),
    ("/todos", "Show session to-dos"),
    ("/stats", "Token usage, latency and store stats"),
    ("/new", "New session"),
    ("/permission", "Ask/auto/full permission mode"),
    ("/help", "Show help"),
    ("/exit", "Exit"),
]

# 3-row block font (same style as OpenCode's home logo), 4 columns per glyph.
_BLOCK = {
    "a": ["▄▀▀█", "█▄▄█", "█  █"], "g": ["▄▀▀█", "█ ▀█", "▀▄▄█"],
    "e": ["█▀▀▀", "█▀▀ ", "▀▀▀▀"], "n": ["█▄ █", "█ ▀█", "█ █ "],
    "t": ["▀█▀ ", " █  ", " █  "], "i": [" ▄  ", " █  ", " █  "],
    "c": ["▄▀▀ ", "█   ", "▀▄▄ "], "-": ["    ", "▀▀▀▀", "    "],
    "k": ["█ █ ", "█▀  ", "█ ▀ "], "l": ["█   ", "█   ", "▀▀▀▀"],
    "o": ["▄▀▀▄", "█  █", "▀▀▀▀"], "p": ["█▀▀█", "█▀▀█", "█   "],
    "d": ["█▀▄ ", "█ █ ", "▀▀▀▀"], "u": ["█  █", "█  █", "▀▀▀▀"],
    "r": ["█▀▀█", "█▀  ", "█  █"], " ": ["  ", "  ", "  "],
}


def logo_lines(text: str = "agentic-kali") -> list[str]:
    rows = ["", "", ""]
    for ch in text.lower():
        glyph = _BLOCK.get(ch, _BLOCK[" "])
        for i in range(3):
            rows[i] += glyph[i] + " "
    return [r.rstrip() for r in rows]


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
    from .llm_profiles import normalize_base_url
    url = url.strip().rstrip("/")
    if url and "://" not in url:
        url = "http://" + url
    return normalize_base_url("openai", url) if url else ""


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


def cwd_label(cwd: str | None = None) -> str:
    cwd = cwd or os.getcwd()
    home = os.path.expanduser("~")
    label = "~" + cwd[len(home):] if cwd.startswith(home) else cwd
    try:
        branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd,
                                capture_output=True, text=True, timeout=3).stdout.strip()
    except Exception:
        branch = ""
    return f"{label}:{branch}" if branch else label


def input_box_lines(width: int, text: str, status: str, placeholder: str) -> list[str]:
    inner = max(1, width - 1)
    shown = text if text else placeholder
    return ["┃", f"┃  {shown[:inner-3]}", "┃", f"┃  {status[:inner-3]}",
            "╹" + "▀" * max(0, inner)]


class TUI:
    """Headless state + turn logic (testable), rendered by prompt_toolkit app."""

    def __init__(self, ctx, session_id: str | None = None):
        self.ctx = ctx
        self.messages: list[str] = []          # session display lines
        self.session = ChatSession(ctx, emit=self._swarm_line, session_id=session_id)
        self.registry = ModelRegistry(ctx.settings.data_dir)
        self.agent = "Build"                   # Build | Plan  (shift+tab / <leader>a)
        self.permission = self.session.permission  # ask | auto | full
        self.effort = getattr(ctx.router, "effort_override", "")  # variant from server caps
        self.todos: list[dict] = []
        self.scroll = 0                        # lines scrolled up from tail
        self.sidebar = False
        self.palette_items: list[tuple[str, str, str]] | None = None
        self.palette_selected = 0
        self._palette_kind = "commands"
        self.title = "Agentic Kali session"
        self._busy = False
        self._in_app = False
        self._spinner = 0
        if session_id:
            self._restore_session(session_id)

    def _restore_session(self, sid: str) -> None:
        """Show a resumed session's transcript and title (no printing)."""
        try:
            sess = self.ctx.store.get_session(sid)
        except Exception:
            sess = None
        if not sess:
            return
        self.title = sess.get("title") or self.title
        for m in sess.get("messages", [])[-30:]:
            role, content = m.get("role"), (m.get("content") or "").strip()
            if not content:
                continue
            if role == "user":
                self.messages.append("┃")
                for ln in content.splitlines():
                    self.messages.append(f"┃  {ln}")
                self.messages += ["┃", ""]
            else:
                for ln in content.splitlines():
                    self.messages.append(f"   {ln}")
                self.messages.append("")
        try:
            todos = self.ctx.store.get_session_meta(sid, "todos", [])
            self.todos = todos if isinstance(todos, list) else []
        except Exception:
            self.todos = []
        if self.messages:
            self.messages.append("   (resumed session — conversation history restored)")
            self.messages.append("")

    # -- display helpers ---------------------------------------------------
    def _append(self, *lines: str) -> None:
        for ln in lines:
            self.messages.append(ln)
            if not self._in_app:
                print(ln)

    def _swarm_line(self, msg: str) -> None:
        # ChatSession/orchestrator events -> OpenCode-style tool lines
        msg = msg.strip()
        if msg.startswith("·"):
            msg = msg[1:].strip()
        if msg.startswith("Scanning"):
            self._append(f"   {msg}")
            return
        if msg.startswith("task_started"):
            tid = msg.split()[-1]
            self._append(f"● {self._task_label(tid)}")
        elif msg.startswith("task_completed"):
            self._append("⎿ done")
        elif msg.startswith("task_"):
            self._append(f"● {msg}")
        else:
            self._append(f"● {msg}")

    def _task_label(self, tid: str) -> str:
        try:
            for t in self.ctx.store.all_tasks(200):
                if t.get("id") == tid:
                    return f"{t.get('agent_type')} · {(t.get('objective') or tid)[:60]}"
        except Exception:
            pass
        return f"agent {tid[:8]}…"

    def _user_block(self, text: str) -> None:
        self._append("┃")
        for ln in text.splitlines() or [""]:
            self._append(f"┃  {ln}")
        self._append("┃", "")

    def _agent_block(self, text: str, meta: str = "") -> None:
        for ln in (text or "").splitlines():
            self._append(f"   {ln}")
        if meta:
            self._append(f"   {meta}")
        self._append("")

    def model_label(self) -> str:
        health = getattr(self.ctx.router, "_health", {}) or {}
        pref = getattr(self.ctx.router, "preferred", "")
        for name in ([pref] if pref else []) + [p.name for p in self.ctx.router.providers]:
            c = health.get(name)
            if c and c.reachable and c.model:
                return c.model
        return "mock-1.7b"

    def provider_label(self) -> str:
        pref = getattr(self.ctx.router, "preferred", "")
        if pref:
            return pref
        for p in self.ctx.router.providers:
            c = (getattr(self.ctx.router, "_health", {}) or {}).get(p.name)
            if c and c.reachable:
                return p.name
        return "mock"

    def effective_effort(self) -> str:
        """Effort actually used: explicit override > picked > strongest model tier."""
        override = getattr(self.ctx.router, "effort_override", "") or ""
        if override:
            return override
        if self.effort:
            return self.effort
        resolver = getattr(self.ctx.router, "best_available_effort", None)
        if callable(resolver):
            try:
                best = resolver() or ""
            except Exception:
                best = ""
            if best:
                return best
        return "auto"

    def box_status(self) -> str:
        spin = " ⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[self._spinner % 10] if self._busy else ""
        effort = self.effective_effort()
        return f"{self.agent} {self.permission} · {self.model_label()} {self.provider_label()} · {effort}{spin}"

    def efforts(self) -> list[str]:
        health = getattr(self.ctx.router, "_health", {}) or {}
        for name in ([self.provider_label()] + [p.name for p in self.ctx.router.providers]):
            c = health.get(name)
            if c and c.efforts:
                return ordered_efforts(c.efforts)
        return ordered_efforts([])

    def _cycle_effort(self, step: int = 1) -> str:
        """Cycle reasoning effort for the main agent and every sub-agent at once."""
        opts = self.efforts()
        cur = getattr(self.ctx.router, "effort_override", "") or self.effective_effort()
        if cur not in opts:
            cur = opts[-1] if step < 0 else opts[0]
        nxt = cycle_effort(cur, opts, step=step)
        self.ctx.router.effort_override = nxt
        try:
            self.session.ctx.router.effort_override = nxt
        except Exception:
            pass
        self.effort = nxt
        return nxt

    # -- slash commands ------------------------------------------------------
    async def cmd_connect(self, args: list[str], opts: dict) -> str:
        if not args:
            return "Usage: /connect <url> [name] [--api-key K]"
        url = _normalize_url(args[0])
        name = args[1] if len(args) > 1 else f"server-{len(self.registry.load())+1}"
        srv = ModelServer(name=name, base_url=url, api_key=opts.get("api_key", ""))
        self.registry.add(srv)
        from .models_gateway import build_router
        try:
            old_identity = self.ctx.router.model_identity()
        except Exception:
            old_identity = {}
        old_effort = getattr(self.ctx.router, "effort_override", "")
        self.ctx.router = build_router(self.ctx.settings)
        self.ctx.router.effort_override = old_effort
        self.ctx.router.preferred = name
        _save_preferred(self.ctx.settings.data_dir, name)
        try:
            self.ctx.router.on_usage = self.ctx.store.add_usage
        except Exception:
            pass
        self.session.ctx = self.ctx
        health = await self.ctx.router.refresh_health()
        c = health.get(name)
        if c and c.reachable:
            from .llm_profiles import best_effort
            best = best_effort(c.efforts) if c.efforts else ""
            if c.model or best:
                srv.model = c.model or srv.model
                srv.effort = best
                self.registry.add(srv)
            h = self.session.apply_model_handoff(old_identity, reason=f"connected model server {name}")
            note = (f"\ncontext compacted for the new model ({h.get('messages_before', 0)} -> "
                    f"{h.get('messages_after', 0)} messages)" if h.get("applied") else "")
            return (f"Connected {name} → {url}\nmodel={c.model or '-'} context={c.context_window} "
                    f"vision={'yes' if c.vision else 'no'} effort={','.join(c.efforts) or '-'} "
                    f"default_effort={best or 'provider default'} latency={c.latency_ms}ms" + note)
        self.session.apply_model_handoff(old_identity, reason=f"connected model server {name}")
        return (f"Saved {name} → {url}, probe failed: {(c.error if c else 'no result')[:200]}\n"
                f"(Colab tunnels expire when the runtime stops — paste the fresh URL and /connect again.)")

    async def _web(self, kind: str, rest: str) -> str:
        web = self.ctx.research.web
        if kind == "websearch":
            if not rest:
                return "Usage: /websearch <query>"
            self._append(f"● websearch {rest!r}")
            results = await web.websearch(rest, max_results=8)
            pid = getattr(web, "last_provider", "") or getattr(getattr(web, "service", None), "selection", "") or "provider"
            self._append(f"⎿ {len(results)} result(s) · via {pid}")
            return "\n".join(f"   {r.title}\n     {r.url}" + (f"\n     {r.snippet[:160]}" if r.snippet else "")
                             for r in results) or "   (no results)"
        if kind == "webfetch":
            parts = rest.split()
            if not parts:
                return "Usage: /webfetch <url> [markdown|text|html]"
            fmt = parts[1] if len(parts) > 1 else "markdown"
            self._append(f"● webfetch {parts[0]} ({fmt})")
            f = await web.webfetch(parts[0], format=fmt)  # type: ignore[call-arg]
            self._append(f"⎿ HTTP {f.status} · {len(f.text)} chars")
            return f.text[:4000]
        return ""

    async def _code_tool(self, kind: str, rest: str) -> str:
        root = self.ctx.settings.root
        try:
            if kind == "write":
                parts = rest.split(None, 1)
                if len(parts) < 2:
                    return "Usage: /write <path> <text...>"
                self._append(f"● write {parts[0]}")
                res = await asyncio.to_thread(write_file, root, parts[0], parts[1])
                self._append(f"⎿ wrote {res['bytes']} bytes")
                return f"   wrote {res['path']} ({res['bytes']} bytes)"
            if kind == "edit":
                parts = rest.split(None, 1)
                if len(parts) < 2 or " => " not in parts[1]:
                    return "Usage: /edit <path> <old text> => <new text>"
                path = parts[0]
                old, new = parts[1].split(" => ", 1)
                self._append(f"● edit {path}")
                res = await asyncio.to_thread(edit_file, root, path, old, new)
                self._append(f"⎿ {res['replacements']} replacement(s)")
                return f"   edited {res['path']} ({res['replacements']} replacement(s))"
            if kind == "grep":
                parts = rest.split(None, 1)
                if not parts:
                    return "Usage: /grep <pattern> [path]"
                self._append(f"● grep {parts[0]!r}")
                hits = await asyncio.to_thread(
                    grep_search, root, parts[0],
                    path=(parts[1] if len(parts) > 1 else ""))
                self._append(f"⎿ {len(hits)} match(es)")
                return "\n".join(f"   {h['path']}:{h['line']}: {h['preview']}" for h in hits) or "   (no matches)"
            if kind == "glob":
                if not rest:
                    return "Usage: /glob <pattern>"
                self._append(f"● glob {rest}")
                files = await asyncio.to_thread(glob_search, root, rest)
                self._append(f"⎿ {len(files)} file(s)")
                return "\n".join(f"   {f}" for f in files) or "   (none)"
            if kind == "read":
                if not rest:
                    return "Usage: /read <path>"
                self._append(f"● read {rest.split()[0]}")
                doc = await asyncio.to_thread(read_file, root, rest.split()[0])
                if doc["type"] == "directory":
                    return "\n".join(f"   {e}" for e in doc["entries"])
                return "\n".join(f"{l['line']:>5}  {l['text']}" for l in doc["lines"][:120])
        except (WorkspaceError, FileNotFoundError, ValueError, re.error) as e:
            self._append("⎿ error")
            return f"   {e}"
        return ""

    async def _shell(self, command: str) -> str:
        """Permission-gated shell tool: runs `bash -lc` inside the workspace with
        scrubbed env, timeout, bounded output and audit record. Root escalation
        and destructive system commands are refused deterministically."""
        command = (command or "").strip()
        if not command:
            return "Usage: /bash <command>   (or start a message with !)"
        if self.permission == "ask":
            return ("Permission mode is 'ask': switch to auto/full first with "
                    "/permission auto to run shell commands.")
        if re.search(r"(?i)(^|[;&|(]\s*)(sudo|su|doas|pkexec|runuser)\b", command) or re.search(
                r"(?i)(rm\s+-[a-z]*r[a-z]*f?\s+/(\s|$)|mkfs(\.|\s|$)|dd\s+if=|shutdown|reboot|halt|poweroff)", command):
            return ("Refused: root escalation / destructive system commands are blocked by the "
                    "privilege guard (even in full mode).")
        self._append(f"● bash {command[:120]}")
        sbx = getattr(getattr(self.ctx, "supervisor", None), "sandbox", None)
        if sbx is None:
            return "Sandbox unavailable: execution refused."
        try:
            res = await sbx.run_shell(
                command, timeout=float(getattr(self.ctx.settings, "tool_timeout", 120)),
                cwd_label="tui-shell")
        except Exception as e:
            return f"Shell error: {e}"
        if res.timed_out:
            self._append("⎿ timeout")
            return "Command timed out."
        if res.backend == "failed":
            return f"Shell error: {res.error}"
        code = res.exit_code
        total = res.stdout_bytes + res.stderr_bytes
        text = ((res.stdout or "") + (res.stderr or ""))[:50000]
        self._append(f"⎿ exit {code} · {total} bytes")
        try:
            self.ctx.store.audit("tui", "bash", f"[{res.backend}] {command[:490]}"[:500])
        except Exception:
            pass
        return text[-6000:].rstrip() or f"(no output, exit {code})"

    async def cmd_slash(self, line: str) -> str | None:
        parsed = parse_slash(line)
        if not parsed:
            return None
        cmd, args, opts = parsed
        rest = line[len(cmd):].strip()
        if cmd == "/help":
            return TUI_HELP
        if cmd == "/bash":
            return await self._shell(rest)
        if cmd == "/connect":
            return await self.cmd_connect(args, opts)
        if cmd == "/disconnect":
            if args:
                try:
                    old_identity = self.ctx.router.model_identity()
                except Exception:
                    old_identity = {}
                self.registry.remove(args[0])
                from .models_gateway import build_router
                old_effort = getattr(self.ctx.router, "effort_override", "")
                self.ctx.router = build_router(self.ctx.settings)
                self.ctx.router.effort_override = old_effort
                try:
                    self.ctx.router.on_usage = self.ctx.store.add_usage
                except Exception:
                    pass
                self.session.apply_model_handoff(old_identity, reason=f"model server removed: {args[0]}")
                return f"Removed {args[0]}"
            return "Usage: /disconnect <name>"
        if cmd == "/servers":
            health = await probe_servers(self.ctx)
            lines = []
            for r in servers_table_data(health):
                lines.append(f"{r['server']:<14} {r['status']:<38} model={r['model']} "
                             f"ctx={r['context']} vision={r['vision']} effort={r['effort']} {r['latency_ms']}ms")
            return "\n".join(lines)
        if cmd == "/models":
            names = [p.name for p in self.ctx.router.providers]
            if args and args[0] in names:
                try:
                    old_identity = self.ctx.router.model_identity()
                except Exception:
                    old_identity = {}
                self.ctx.router.preferred = args[0]
                _save_preferred(self.ctx.settings.data_dir, args[0])
                h = self.session.apply_model_handoff(old_identity, reason=f"preferred model pinned to {args[0]}")
                note = (f" — context compacted for the new model ({h.get('messages_before', 0)} -> "
                        f"{h.get('messages_after', 0)} messages)" if h.get("applied") else "")
                return f"Pinned preferred server: {args[0]} (failover still applies){note}"
            if args:
                return f"Unknown server '{args[0]}'. Known: {', '.join(names)}"
            try:
                old_identity = self.ctx.router.model_identity()
            except Exception:
                old_identity = {}
            self.ctx.router.preferred = ""
            _save_preferred(self.ctx.settings.data_dir, "")
            self.session.apply_model_handoff(old_identity, reason="preferred model cleared")
            return f"Servers: {', '.join(names)}. Pin one with /models <name>."
        if cmd == "/websearch":
            return await self._web("websearch", rest)
        if cmd == "/webfetch":
            return await self._web("webfetch", rest)
        if cmd in ("/grep", "/glob", "/read", "/write", "/edit"):
            return await self._code_tool(cmd[1:], rest)
        if cmd == "/effort":
            from .llm_profiles import EFFORT_LEVELS
            if not args:
                cur = getattr(self.ctx.router, "effort_override", "") or "auto (per-model max)"
                return (f"Reasoning effort: {cur}\nAccepted: {', '.join(EFFORT_LEVELS)}\n"
                        f"Usage: /effort <off|low|medium|high|xhigh|max>  "
                        f"(ctrl+t or ctrl+shift+up/down cycles)")
            e = normalize_effort(args[0])
            if e not in EFFORT_LEVELS:
                return "Usage: /effort <off|low|medium|high|xhigh|max>"
            self.ctx.router.effort_override = e
            try:
                self.session.ctx.router.effort_override = e
            except Exception:
                pass
            self.effort = e
            return f"Reasoning effort set to {e} (applies to chat, planner and all sub-agents)"
        if cmd == "/compact":
            return await self.session.compact(force=True)
        if cmd == "/sessions":
            rows = self.ctx.store.list_sessions(20)
            if not rows:
                return "No saved sessions yet."
            return "\n".join(f"{r['id']}  {r['messages']:>3} msg  {r['title']}" for r in rows)
        if cmd == "/session":
            return (f"Session: {self.session.session_id or '(saved after first message)'}\n"
                    f"Messages: {len(self.session.history)} · Permission: {self.permission} · "
                    f"Effort: {self.effective_effort()}\n"
                    f"Last assessment: {self.session.last_assessment_id or '(none)'}")
        if cmd in ("/todo", "/todos"):
            if not args:
                if not self.todos:
                    return "No to-dos. Add one with: /todo <text>"
                return "\n".join(f"{i + 1}. [{'x' if t.get('done') else ' '}] {t.get('text','')}"
                                 for i, t in enumerate(self.todos)) + \
                       "\nUsage: /todo <text> · /todo done <n> · /todo undo <n> · /todo clear"
            sub = args[0].lower()
            if sub == "clear":
                self.todos = []
                self._save_todos()
                return "To-dos cleared."
            if sub in ("done", "undo", "undone") and len(args) > 1:
                try:
                    idx = int(args[1]) - 1
                    self.todos[idx]["done"] = sub == "done"
                    self._save_todos()
                    return f"To-do {idx + 1}: [{'x' if self.todos[idx]['done'] else ' '}] {self.todos[idx]['text']}"
                except Exception:
                    return "Usage: /todo done <number>"
            text = rest.strip()
            self.todos.append({"text": text[:300], "done": False})
            self._save_todos()
            return f"To-do {len(self.todos)} added: {text[:300]}"
        if cmd == "/stats":
            st = self.ctx.store
            lines = [f"store: {st.counts()}"]
            try:
                u = st.usage_summary()
                lines.append(f"persisted model usage: {u['total_tokens']} tokens")
                for model, row in u["by_model"].items():
                    lines.append(f"  {model}: {row['calls']} calls, {row['total_tokens']} tok, "
                                 f"avg {row['avg_latency_ms']} ms (max {row['max_latency_ms']} ms)")
            except Exception:
                pass
            for name, mm in (getattr(self.ctx.router, "metrics", {}) or {}).items():
                lines.append(f"  this run {name}: calls={mm['calls']} failures={mm['failures']} "
                             f"tokens={mm['total_tokens']}")
            if self.session.last_assessment_id:
                lines.append(f"last assessment: {self.session.last_assessment_id}")
            return "\n".join(lines)
        if cmd == "/searchproviders":
            web = self.ctx.research.web
            svc = getattr(web, "service", None)
            if svc is None:  # mock/offline client: still show the provider registry
                from .research import WebSearchService
                svc = WebSearchService(data_dir=self.ctx.settings.data_dir)
            cur = svc.selection or "random (auto)"
            rows = [f"selection: {cur}"]
            for s in svc.status():
                rows.append(f"  {s['id']:<12} {'● connected' if s['connected'] else '○ not connected'}"
                            f"  env={s['env']}" + (f"  cooldown {s['cooldown_s']}s" if s["cooldown_s"] else ""))
            return "\n".join(rows)
        if cmd == "/searchprovider":
            web = self.ctx.research.web
            svc = getattr(web, "service", None)
            if svc is None:
                from .research import WebSearchService
                svc = WebSearchService(data_dir=self.ctx.settings.data_dir)
            if not args:
                return "Usage: /searchprovider <exa|firecrawl|parallel|tavily|tinyfish|perplexity|claude-agent|duckduckgo|random|false>"
            svc.set_selection(args[0])
            # cached entries were selection-scoped; clear to avoid stale provider results
            try:
                self.ctx.research.cache.clear()
            except Exception:
                pass
            return f"websearch provider selection: {args[0]}"
        if cmd == "/permission":
            if args and args[0] in ("ask", "auto", "full"):
                self.permission = args[0]
                self.session.permission = args[0]
                self.session._persist_meta()
                return f"Permission mode: {self.permission} (root-capable actions always ask; scope confirmation always required)"
            return f"Permission mode: {self.permission}. Usage: /permission <ask|auto|full>"
        if cmd == "/new":
            self.messages = []
            self.session = ChatSession(self.ctx, emit=self._swarm_line)
            self.session.permission = self.permission
            self.todos = []
            self.title = "Agentic Kali session"
            return "New session."
        return await self.session.handle(line)  # /scope /tools /report ...

    # -- conversational turn ---------------------------------------------------
    async def _search_trigger(self, text: str) -> bool:
        low = text.lower()
        m = re.match(r"(?:search|websearch)(?: the)?(?: web| online| internet)? for (.+)$", low)
        if m:
            self._append(f"● websearch {m.group(1)!r}")
            out = await self._web("websearch", m.group(1))
            self._agent_block(out, self._meta())
            return True
        m = re.match(r"grep(?: for)?\s+(.+)$", low)
        if m:
            self._append(f"● grep {m.group(1).strip()!r}")
            hits = await asyncio.to_thread(grep_search, self.ctx.settings.root, m.group(1).strip())
            self._append(f"⎿ {len(hits)} match(es)")
            self._agent_block("\n".join(f"{h['path']}:{h['line']}: {h['preview']}" for h in hits) or "(no matches)", self._meta())
            return True
        m = re.match(r"(?:find files?|glob)(?: matching| named)?\s+(.+)$", low)
        if m:
            self._append(f"● glob {m.group(1).strip()}")
            files = await asyncio.to_thread(glob_search, self.ctx.settings.root, m.group(1).strip())
            self._append(f"⎿ {len(files)} file(s)")
            self._agent_block("\n".join(files) or "(none)", self._meta())
            return True
        m = re.match(r"fetch\s+(\S+)$", low)
        if m:
            self._append(f"● webfetch {m.group(1)}")
            f = await self.ctx.research.web.webfetch(m.group(1))  # type: ignore[arg-type]
            self._append(f"⎿ HTTP {f.status} · {len(f.text)} chars")
            self._agent_block(f.text[:3000], self._meta())
            return True
        return False

    def _meta(self, secs: float = 0.0) -> str:
        return f"{self.agent} · {self.model_label()}" + (f" · {secs:.1f}s" if secs else "")

    def _save_todos(self) -> None:
        try:
            if not self.session.session_id:
                self.session._ensure_session("Session to-dos")
            if self.session.session_id:
                self.ctx.store.set_session_meta(self.session.session_id, "todos", self.todos)
        except Exception:
            pass

    def _sync_title(self) -> None:
        """After the first message creates a session, mirror its stored title."""
        try:
            if self.session.session_id and self.title == "Agentic Kali session":
                sess = self.ctx.store.get_session(self.session.session_id)
                if sess and sess.get("title"):
                    self.title = sess["title"]
        except Exception:
            pass

    async def turn(self, text: str) -> None:
        text = (text or "").strip()
        if not text:
            return
        if text.startswith("!"):
            text = "/bash " + text[1:].strip()
        t0 = time.monotonic()
        self._busy = True
        try:
            if text.startswith("/"):
                out = await self.cmd_slash(text)
                if out:
                    self._append(out if out.startswith("●") else out)
                return
            self._user_block(text)
            self.session.history.append({"role": "user", "content": text})
            low = text.lower()
            targets = extract_targets(text)

            if await self._search_trigger(text):
                return

            agent_turn = (bool(self.session.pending_targets and low.startswith(("yes", "confirm")))
                          or (looks_like_scan(text) and targets)
                          or any(w in low for w in ("what did you find", "show report", "which tools", "missing tool"))
                          or low == "/report")
            if self.agent == "Plan" and looks_like_scan(text) and targets:
                self._append("● research (plan mode: no active scanning)")
                notes = await self.ctx.research.research(text)
                for n in notes:
                    self.ctx.store.add_research(n.to_dict())
                body = (f"Plan for {', '.join(targets)} (nothing active was run):\n"
                        + "\n".join(f"{i+1}. {n.title} — {n.url}" for i, n in enumerate(notes[:5]))
                        + "\nSwitch to Build (shift+tab) and confirm scope to execute.")
                self._agent_block(body, self._meta(time.monotonic() - t0))
                self.session.history.append({"role": "assistant", "content": body})
                return
            if agent_turn:
                # ChatSession.handle also appends history; pop our manual user entry to avoid dupes
                self.session.history.pop()
                reply = await self.session.handle(text)
                self._sync_title()
                self._agent_block(reply, self._meta(time.monotonic() - t0))
                return
            # general chat: auto-compact at 85% context, then stream using the
            # full history the model's context window can hold.
            if self.session.should_compact(extra_text=SYSTEM_PROMPT):
                await self.session.compact(force=False)
            messages = self.session.build_context_messages(SYSTEM_PROMPT)
            chunks: list[str] = []
            live_idx = len(self.messages)
            self._append("   ")
            stream_err = ""
            try:
                async for chunk in self.ctx.router.chat_stream(messages):
                    if "MOCK_OK" in chunk:
                        continue
                    chunks.append(chunk)
                    self.messages[live_idx] = "   " + "".join(chunks).replace("\n", "\n   ")
                    if not self._in_app:
                        sys.stdout.write(chunk); sys.stdout.flush()
            except Exception as e:
                stream_err = f"{type(e).__name__}: {str(e)[:200]}"
            out = "".join(chunks).strip()
            if not out:
                out = (f"Model stream failed: {stream_err}" if stream_err else
                       "Connected model gave no reply (mock/offline mode). Tell me a target to assess, "
                       "or /connect a real AI server.")
                self.messages[live_idx] = "   " + out
            elif stream_err:
                out += f"\n\n[stream interrupted: {stream_err}]"
                self.messages[live_idx] = "   " + out.replace("\n", "\n   ")
            self._agent_block("", self._meta(time.monotonic() - t0))
            self.session.history.append({"role": "assistant", "content": out})
            # persist both turns of this general chat message
            try:
                self.session._ensure_session(text)
                if self.session.session_id:
                    self.ctx.store.add_message(self.session.session_id, "user", text)
                    self.ctx.store.add_message(self.session.session_id, "assistant", out)
            except Exception:
                pass
            self._sync_title()
        finally:
            self._busy = False

    # -- prompt_toolkit app -----------------------------------------------------
    def _palette_matches(self, query: str):
        q = (query or "").lstrip("/").lower()
        items = [(c, d, c) for c, d in COMMANDS if q in c.lower() or q in d.lower()]
        return items or [(c, d, c) for c, d in COMMANDS]

    def _open_palette(self, kind: str = "commands") -> None:
        self._palette_kind = kind
        if kind == "models":
            health = getattr(self.ctx.router, "_health", {}) or {}
            items = []
            for p in self.ctx.router.providers:
                c = health.get(p.name)
                mark = "✓ " if getattr(self.ctx.router, "preferred", "") == p.name else "  "
                desc = f"{c.model} · {c.context_window} ctx · {c.latency_ms}ms" if c and c.reachable else "unavailable"
                items.append((f"{mark}{p.name}", desc, f"/models {p.name}"))
            self.palette_items = items
        elif kind == "agents":
            self.palette_items = [("Build", "Full agentic swarm (active assessments)", "agent:Build"),
                                  ("Plan", "Research + plan only, no active scanning", "agent:Plan")]
        else:
            self.palette_items = [(c, d, c) for c, d in COMMANDS]
        self.palette_selected = 0

    async def run_async(self) -> None:
        from prompt_toolkit.application import Application
        from prompt_toolkit.buffer import Buffer
        from prompt_toolkit.history import FileHistory
        from prompt_toolkit.key_binding import KeyBindings as KeyBinding
        from prompt_toolkit.layout import (HSplit, Layout, VSplit, Window,
                                           FloatContainer, Float)
        from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
        from prompt_toolkit.layout.dimension import Dimension
        from prompt_toolkit.layout.margins import PromptMargin
        from prompt_toolkit.styles import Style

        history_file = self.ctx.settings.data_dir / "tui_history"
        self.ctx.settings.data_dir.mkdir(parents=True, exist_ok=True)
        buf = Buffer(history=FileHistory(str(history_file)), multiline=False)
        state = {"leader": False, "task": None}
        app_ref: dict = {}

        health = await probe_servers(self.ctx)

        def size():
            try:
                s = app_ref["app"].output.get_size()
                return s.columns, s.lines
            except Exception:
                return 120, 38

        def home_lines():
            # Logo only — the real editable input box is rendered below in the
            # layout (centered on home), so there is exactly one box.
            cols, rows = size()
            lines = [""] * max(0, rows // 2 - 9)
            for ln in logo_lines():
                lines.append(" " * max(0, (cols - len(ln)) // 2) + ln)
            lines.append("")
            return lines

        def session_lines():
            cols, _rows = size()
            header = self.title[: cols - 4]
            lines = [f"  {header}" + " " * max(0, cols - len(header) - 4) + "+"]
            if self.sidebar:
                lines += [f"  {ln}" for ln in self._sidebar_text().splitlines()] + [""]
            msgs = self.messages
            view_h = max(5, size()[1] - 9)
            if self.scroll <= 0:
                body = msgs[-view_h:]
            else:
                end = max(0, len(msgs) - self.scroll)
                body = msgs[max(0, end - view_h):end]
            return lines + body

        def footer_line():
            cols, _ = size()
            left = cwd_label()
            usage = (f"{sum(self.ctx.router.usage.values())} tok · " if self.ctx.router.usage else "") + "ctrl+p commands"
            gap = max(1, cols - len(left) - len(usage) - 2)
            return f"  {left}" + " " * gap + usage

        def input_rows(home: bool = False):
            # OpenCode input box: blank ┃ row, editable row, in-box status row, ╹▀▀ bottom.
            buf_window = Window(BufferControl(buf), height=1, wrap_lines=True,
                                width=Dimension(max=72) if home else None,
                                left_margins=[PromptMargin(get_prompt=lambda: [("", "┃  ")])])
            buf_row = FloatContainer(buf_window, floats=[
                Float(Window(FormattedTextControl(
                    lambda: "" if (buf.text or self.messages) else
                    '┃  Ask anything… "Find bugs and vulnerabilities in my lab site"'),
                    height=1, wrap_lines=True),
                    top=0, left=0, height=1, transparent=True, allow_cover_cursor=True)])
            return HSplit([
                Window(FormattedTextControl("┃"), height=1),
                buf_row,
                Window(FormattedTextControl(lambda: "┃  " + self.box_status()), height=1),
                Window(FormattedTextControl(lambda: "╹" + "▀" * max(0, (
                    min(72, max(24, size()[0] - 8)) if not self.messages else size()[0]) - 1)), height=1),
            ])

        def palette_control():
            if self._palette_kind == "commands":
                items = self._palette_matches(buf.text)
            else:
                items = self.palette_items or []
            out = []
            for i, (label, desc, _v) in enumerate(items[:12]):
                style = "reverse" if i == self.palette_selected else ""
                out.append((style, f" {label:<22} {desc}"))
                out.append(("", "\n"))
            return out[:-1] if out else [("", "")]

        from prompt_toolkit.layout.containers import ConditionalContainer
        from prompt_toolkit.filters import Condition

        is_home = Condition(lambda: not self.messages)

        def footer_text():
            if not self.messages:
                cols, _ = size()
                hint = f"{cwd_label()}  shift+tab agents  ctrl+p commands"
                return " " * max(0, (cols - len(hint)) // 2) + hint
            return footer_line()

        def palette_window():
            return VSplit([
                Window(width=Dimension(weight=1)),
                Window(FormattedTextControl(palette_control),
                       width=Dimension(max=64), wrap_lines=True),
                Window(width=Dimension(weight=1))])

        def home_container():
            # Capture layout: spacer, logo, centered box, hints, spacer (group centered).
            return HSplit([
                Window(height=Dimension(weight=1)),
                Window(FormattedTextControl(lambda: "\n".join(
                    " " * max(0, (size()[0] - len(ln)) // 2) + ln for ln in logo_lines())),
                    height=4, wrap_lines=True),
                VSplit([Window(width=Dimension(weight=1)), input_rows(home=True),
                        Window(width=Dimension(weight=1))]),
                Window(FormattedTextControl(footer_text), height=1),
                Window(height=Dimension(weight=1)),
            ])

        base = FloatContainer(HSplit([
            ConditionalContainer(home_container(), is_home),
            ConditionalContainer(Window(FormattedTextControl(
                lambda: "\n".join(session_lines())), wrap_lines=True),
                Condition(lambda: bool(self.messages))),
            # session: full-width box at the bottom
            ConditionalContainer(input_rows(), Condition(lambda: bool(self.messages))),
            ConditionalContainer(Window(FormattedTextControl(footer_line), height=1),
                                 Condition(lambda: bool(self.messages))),
            ConditionalContainer(Window(FormattedTextControl(
                lambda: " " * max(0, size()[0] - len(VERSION)) + VERSION), height=1), is_home),
        ]), floats=[
            Float(content=ConditionalContainer(palette_window(),
                                               Condition(lambda: self.palette_items is not None)),
                  top=6, left=0, right=0, height=14),
        ])
        layout = Layout(base)

        async def submit(text: str) -> None:
            self._in_app = True
            try:
                await self.turn(text)
            finally:
                self._in_app = False

        kb = KeyBinding()

        def invalidate():
            a = app_ref.get("app")
            if a:
                a.invalidate()

        @kb.add("c-p")
        def _(event):
            if self.palette_items is None:
                self._open_palette("commands")
            else:
                self.palette_items = None
            invalidate()

        @kb.add("s-tab")  # shift+tab: cycle agent (OpenCode agent.cycle)
        def _(event):
            self.agent = "Plan" if self.agent == "Build" else "Build"
            invalidate()

        def cycle_effort_key(step: int):
            def _handler(event):
                nxt = self._cycle_effort(step)
                self._append(f"● effort → {nxt} (main + all sub-agents)")
                invalidate()
            return _handler

        @kb.add("c-t")
        def _(event):
            cycle_effort_key(1)(event)

        # Ctrl+Shift+Up/Down: cycle effort for main agent + every sub-agent.
        kb.add("c-s-up")(cycle_effort_key(1))
        kb.add("c-s-down")(cycle_effort_key(-1))
        kb.add("c-s-right")(cycle_effort_key(1))
        kb.add("c-s-left")(cycle_effort_key(-1))

        @kb.add("f2")
        def _(event):
            names = [p.name for p in self.ctx.router.providers]
            cur = getattr(self.ctx.router, "preferred", "")
            nxt = names[(names.index(cur) + 1) % len(names)] if cur in names and names else (names[0] if names else "")
            try:
                old_identity = self.ctx.router.model_identity()
            except Exception:
                old_identity = {}
            self.ctx.router.preferred = nxt
            _save_preferred(self.ctx.settings.data_dir, nxt)
            h = self.session.apply_model_handoff(old_identity, reason=f"preferred model pinned to {nxt}")
            if h.get("applied"):
                self._append(f"● model → {nxt} · context compacted for the new model")
            invalidate()

        @kb.add("c-l")
        def _(event):
            self.messages = []
            self.scroll = 0
            invalidate()

        @kb.add("c-c")
        def _(event):
            if buf.text:
                buf.reset()
            elif state["task"] and not state["task"].done():
                state["task"].cancel()
            else:
                event.app.exit()

        @kb.add("c-d")
        def _(event):
            if not buf.text:
                event.app.exit()

        @kb.add("escape")
        def _(event):
            if self.palette_items is not None:
                self.palette_items = None
            elif state["task"] and not state["task"].done():
                state["task"].cancel()
                self._append("⎿ interrupted")
            invalidate()

        @kb.add("pageup")
        def _(event):
            self.scroll += 10; invalidate()

        @kb.add("pagedown")
        def _(event):
            self.scroll = max(0, self.scroll - 10); invalidate()

        @kb.add("c-x")
        def _(event):
            state["leader"] = True

        @kb.add("up")
        def _(event):
            if self.palette_items is not None:
                self.palette_selected = max(0, self.palette_selected - 1); invalidate()
            else:
                buf.history_backward()

        @kb.add("down")
        def _(event):
            if self.palette_items is not None and self.palette_items:
                self.palette_selected = min(len(self.palette_items) - 1, self.palette_selected + 1); invalidate()
            else:
                buf.history_forward()

        def leader_key(ch: str):
            def handler(event):
                if not state["leader"]:
                    event.current_buffer.insert_text(ch)  # normal typing passes through
                    return
                state["leader"] = False
                if ch == "m":
                    self._open_palette("models")
                elif ch == "a":
                    self._open_palette("agents")
                elif ch == "s":
                    self._open_palette("models")
                elif ch == "n":
                    self.messages = []
                elif ch == "b":
                    self.sidebar = not self.sidebar
                elif ch == "q":
                    event.app.exit()
                invalidate()
            return handler

        for ch in "masnbq":
            kb.add(ch)(leader_key(ch))

        @kb.add("enter")
        def _(event):
            text = buf.text.strip()
            if self.palette_items is not None:
                items = self._palette_matches(text) if self._palette_kind == "commands" else (self.palette_items or [])
                if items and 0 <= self.palette_selected < len(items):
                    value = items[self.palette_selected][2]
                    self.palette_items = None
                    buf.reset()
                    if value.startswith("agent:"):
                        self.agent = value.split(":", 1)[1]
                        invalidate(); return
                    text = value
                else:
                    self.palette_items = None; invalidate(); return
            if not text:
                return
            buf.reset()
            state["task"] = asyncio.ensure_future(self._submit_and_invalidate(text, invalidate))

        app = Application(layout=layout, key_bindings=kb,
                          style=Style.from_dict({"": "bg:#101010 fg:#e6e6e6"}),
                          full_screen=True, mouse_support=True)
        app_ref["app"] = app
        self._in_app = True
        try:
            await app.run_async()
        finally:
            self._in_app = False

    def _sidebar_text(self) -> str:
        lines = ["Servers", ""]
        health = getattr(self.ctx.router, "_health", {}) or {}
        for p in self.ctx.router.providers:
            c = health.get(p.name)
            lines.append(f"{'●' if c and c.reachable else '○'} {p.name}")
        lines += ["", f"Scope: {self.ctx.scope_manager.scope.to_dict()}", "",
                  f"Permission: {self.permission}", f"Effort: {self.effort or 'auto'}"]
        if self.session.last_assessment_id:
            lines += ["", f"Assessment: {self.session.last_assessment_id}"]
        return "\n".join(lines)

    async def _submit_and_invalidate(self, text: str, invalidate) -> None:
        async def ticker():
            while True:
                self._spinner += 1
                invalidate()
                await asyncio.sleep(0.15)
        tick = asyncio.ensure_future(ticker())
        try:
            await self.turn(text)
        except asyncio.CancelledError:
            self._append("⎿ interrupted")
        finally:
            tick.cancel()
            invalidate()


def items_are_commands(tui: "TUI") -> bool:
    items = tui.palette_items or []
    return bool(items) and items[0][2].startswith("/")


def run_tui(ctx, session_id: str | None = None) -> None:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        from .chat import run_repl
        run_repl(ctx, session_id=session_id); return
    try:
        import prompt_toolkit  # noqa: F401
        asyncio.run(TUI(ctx, session_id=session_id).run_async())
    except Exception as e:
        print(f"(TUI unavailable: {e}; falling back to chat REPL — try: python3 main.py tui in a real terminal)")
        from .chat import run_repl
        run_repl(ctx, session_id=session_id)
