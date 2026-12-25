"""Conversational chat front-end over the agent swarm.

Talk normally: "hey find bugs and vulnerabilities in https://example.lab"
The chat layer (1) extracts targets from free text, (2) enforces scope —
it NEVER scans an unauthorized target, it asks for explicit confirmation
first and only then adds it to this session's scope, (3) runs the existing
Orchestrator, (4) answers follow-ups from the evidence store.

Intent parsing is deterministic-first (regex/heuristic) so it works with
the offline mock provider and small local models; when a real provider is
configured its reply is used for phrasing/summary, never for permission.
"""
from __future__ import annotations

import ipaddress
import re
import time

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|local|lab|test|dev|info|co|in|app|site|online)\b", re.I)
_SCAN_WORDS = ("find", "bug", "vulnerab", "scan", "check", "test", "audit", "pentest",
               "penetration", "secur", "weakness", "exploit", "investigat", "assess")
_REPORT_WORDS = ("report", "finding", "result", "what did you find", "summary", "show me")


def extract_targets(text: str) -> list[str]:
    """URLs first (they contain hosts), then bare IPs/CIDRs, then hostnames. O(len)."""
    out: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        out.append(m.group(0).rstrip(".,)"))
    masked = _URL_RE.sub(" ", text or "")
    for m in _IP_RE.finditer(masked):
        tok = m.group(0)
        try:
            ipaddress.ip_network(tok, strict=False)
            out.append(tok)
        except ValueError:
            continue
    for m in _HOST_RE.finditer(masked):
        out.append(m.group(0))
    # dedup preserving order
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq


def looks_like_scan(text: str) -> bool:
    low = (text or "").lower()
    return any(w in low for w in _SCAN_WORDS)


def _classify(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_network(target, strict=False)
        return "ip"
    except ValueError:
        return "domain"


def _add_to_scope(ctx, target: str) -> None:
    """Mutates the live Scope object shared by ScopeManager+PolicyEngine."""
    scope = ctx.scope_manager.scope
    kind = _classify(target)
    if kind == "ip" and target not in scope.allowed_ips:
        scope.allowed_ips.append(target)
    elif kind == "domain" and target not in scope.allowed_domains:
        scope.allowed_domains.append(target)
    elif kind == "url" and target not in scope.allowed_urls:
        scope.allowed_urls.append(target)


HELP = """I can assess authorized targets. Just talk normally, e.g.:
  hey find bugs and vulnerabilities in https://your-lab-site
  scan 127.0.0.1
  what did you find? / show report / which tools are missing?
Commands: /help  /scope  /tools  /report  /exit
Safety: I only scan targets in scope. If a target is new I'll ask you to
confirm you are authorized for it before doing anything active."""


class ChatSession:
    def __init__(self, ctx, orchestrator_factory=None, emit=print):
        self.ctx = ctx
        self.emit = emit
        self._factory = orchestrator_factory
        self.history: list[dict] = []
        self.pending_targets: list[str] = []
        self.last_assessment_id: str = ""
        self.last_objective: str = ""

    # -- helpers ---------------------------------------------------------
    def _orchestrator(self):
        if self._factory:
            return self._factory()
        from .orchestrator import Orchestrator
        return Orchestrator(self.ctx, max_parallel=self.ctx.settings.max_parallel,
                            on_event=lambda ev, d: self.emit(f"  · {ev} {d}".rstrip()))

    def _report_summary(self) -> str:
        if not self.last_assessment_id:
            return "No assessment yet in this chat. Tell me a target like: find vulnerabilities in 127.0.0.1"
        findings = self.ctx.store.list_findings(self.last_assessment_id)
        tasks = self.ctx.store.list_tasks(self.last_assessment_id)
        done = sum(1 for t in tasks if t.get("status") == "completed")
        if not findings:
            return (f"Assessment {self.last_assessment_id}: {done}/{len(tasks)} agent tasks completed, "
                    f"no findings recorded. Type /report for the full report.")
        lines = [f"Assessment {self.last_assessment_id} — {len(findings)} finding(s):"]
        for f in findings:
            lines.append(f"- [{f.get('severity','info')}] {f.get('title','')} "
                         f"(confidence {f.get('confidence','')}, {f.get('validation_status','')})")
        lines.append("Type /report for the full evidence-backed report.")
        return "\n".join(lines)

    async def _run_scan(self, objective: str, targets: list[str]) -> str:
        self.emit(f"Scanning {', '.join(targets)} within authorized scope…")
        result = await self._orchestrator().run_assessment(objective or "find vulnerabilities", targets)
        self.last_assessment_id = result["assessment_id"]
        self.last_objective = objective
        self.pending_targets = []
        head = (f"Done. Assessment {self.last_assessment_id} finished "
                f"({len(result['tasks'])} agent tasks).\n")
        return head + self._report_summary()

    # -- main entry --------------------------------------------------------
    async def handle(self, user_text: str) -> str:
        text = (user_text or "").strip()
        self.history.append({"role": "user", "content": text})
        reply = await self._handle(text)
        self.history.append({"role": "assistant", "content": reply})
        return reply

    async def _handle(self, text: str) -> str:
        low = text.lower()
        if not text:
            return "I'm here — give me a target to assess, or type /help."
        if low in ("/help", "help") or low.startswith("/help"):
            return HELP
        if low == "/exit" or low == "exit" or low == "quit":
            return "BYE"
        if low == "/scope":
            return f"Current session scope: {self.ctx.scope_manager.scope.to_dict()}"
        if low == "/tools" or ("which tools" in low) or ("missing tool" in low):
            from . import tools_registry
            manifests = await tools_registry.discover(self.ctx.env_info)
            have = [m.name for m in manifests if m.installed]
            miss = [m.distro_package for m in manifests if not m.installed]
            return f"Installed ({len(have)}): {', '.join(have)}\nMissing ({len(miss)}): {', '.join(miss) or 'none'}"
        if low == "/report" or (any(w in low for w in _REPORT_WORDS) and not extract_targets(text)):
            return self._report_summary()

        # pending confirmation from a previous turn?
        if self.pending_targets and (low.startswith("yes") or low.startswith("confirm") or low.startswith("authorized")):
            targets, self.pending_targets = list(self.pending_targets), []
            for t in targets:
                _add_to_scope(self.ctx, t)
            self.ctx.store.audit("chat", "scope_confirmed", ", ".join(targets))
            return await self._run_scan(text, targets)

        targets = extract_targets(text)
        if looks_like_scan(text) and targets:
            unauthorized = [t for t in targets if not self.ctx.scope_manager.is_allowed(t)[0]]
            if unauthorized:
                self.pending_targets = unauthorized
                return (f"Before I scan {', '.join(unauthorized)}: this target is not yet in the "
                        f"authorized scope for this chat.\n"
                        f"Confirm you own it or have explicit authorization to test it, by replying: "
                        f"yes scan {unauthorized[0]}\n"
                        f"Nothing active has been run against it.")
            return await self._run_scan(text, targets)
        if looks_like_scan(text) and not targets:
            return ("I'd be happy to — which target? Give me a URL, hostname, or IP, "
                    "e.g. 'find vulnerabilities in https://your-lab-site' "
                    "(only targets you're authorized to test).")

        # general conversation: model if available, else a helpful deterministic reply
        try:
            r = await self.ctx.router.chat(
                self.history[-8:], )
            if r.text and "MOCK_OK" not in r.text:
                return r.text.strip()[:2000]
        except Exception:
            pass
        return ("Got it. I can run authorized security assessments for you — "
                "just name a target, e.g. 'hey, find bugs and vulnerabilities in https://your-lab-site'. "
                "Type /help for examples.")


def run_repl(ctx, emit=print) -> None:
    """Blocking interactive loop. Ctrl-D / /exit quits."""
    import asyncio as _a
    session = ChatSession(ctx, emit=emit)
    emit("Agentic Kali chat — talk normally. Examples:")
    emit("  hey find bugs and vulnerabilities in 127.0.0.1")
    emit("  /help · /scope · /tools · /report · /exit")
    while True:
        try:
            line = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            emit("\nbye."); return
        if line.lower() in ("/exit", "exit", "quit"):
            emit("bye."); return
        t0 = time.monotonic()
        reply = _a.run(session.handle(line))
        emit(f"agent> {reply}  [{time.monotonic()-t0:.1f}s]")
