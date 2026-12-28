"""AI-agent behavioural detection axis (behaviors/).

This module implements the detection ideas of the MIT-licensed
``agentic-attack-detections`` project (Copyright (c) 2026 ThreatDefence Pty
Ltd and contributors) as native, deterministic behavioural rules over the
canonical event schema.  It is a clean adaptation for our event model, not a
Sigma evaluator copy: each rule below cites the upstream YAML file it was
adapted from in ``BehaviorRule.source`` so provenance is auditable.

Detection coverage:
  * AI coding agents acting as attackers/proxies: agent User-Agents in web logs,
    AI-assistant credential/MCP config probing, registry write tests, agent CLI
    spawning attack tools, agent CLIs calling model APIs/gateways.
  * Host AI-runtime signals: local model servers, model weights written, AI
    assistant/editor settings tampered by another process, AI Hulud worm
    indicators (loader, runtime cache, C2 DNS).
  * Cloud AI abuse: Bedrock enumeration/invocation with IAM user keys,
    Bedrock logging/guardrail removal, model access enablement, EC2 DryRun
    bursts, Azure OpenAI key listing by app-only tokens.
  * Own decoy tripwire: touched honey files, honey users and canary keys.

Every rule ships with a synthetic purple-team scenario (``BehaviorRule.simulate``
-> ``simulate_behavior``) so coverage is only counted after a real engine alert.

ATLAS technique names are loaded from the vendored MIT ``tools/atlas`` data
(235 techniques, 2026.11) with attribution to MITRE ATLAS / AAD.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .schema import canonical_event, event_dedupe_id

ATLAS_PATH = Path(__file__).resolve().parent.parent.parent / "tools" / "atlas" / "atlas-techniques.json"
_ATLAS_CACHE: dict | None = None


def atlas_data() -> dict:
    global _ATLAS_CACHE
    if _ATLAS_CACHE is None:
        try:
            raw = json.loads(ATLAS_PATH.read_text(errors="replace"))
            techs = raw.get("techniques") if isinstance(raw, dict) else {}
            _ATLAS_CACHE = {"version": str(raw.get("version") or ""),
                            "source": str(raw.get("source") or ""),
                            "techniques": techs if isinstance(techs, dict) else {},
                            "license": "MIT (agentic-attack-detections tools/atlas-techniques.json; "
                                       "original data MITRE ATLAS)"}
        except Exception:
            _ATLAS_CACHE = {"version": "", "source": "", "techniques": {}, "license": "MIT"}
    return _ATLAS_CACHE


def atlas_techniques() -> dict[str, str]:
    return dict(atlas_data().get("techniques") or {})


def atlas_name(tech_id: str) -> str:
    return atlas_techniques().get(str(tech_id or "").upper(), "")


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(k or "").lower())


class _Fields:
    """Case/punctuation-insensitive accessor over canonical event + metadata."""

    def __init__(self, ev: dict):
        self.ev = ev if isinstance(ev, dict) else {}
        self.meta = self.ev.get("metadata") if isinstance(self.ev.get("metadata"), dict) else {}
        self._flat: dict[str, str] = {}
        for src in (self.ev, self.meta):
            for k, v in (src or {}).items():
                if v is None or v == "":
                    continue
                nk = _norm_key(k)
                if nk and nk not in self._flat:
                    if isinstance(v, (dict, list)):
                        try:
                            val = json.dumps(v, default=str)
                        except Exception:
                            val = str(v)
                    else:
                        val = str(v)
                    self._flat[nk] = val

    def get(self, *names: str) -> str:
        for n in names:
            v = self._flat.get(_norm_key(n))
            if v:
                return v
        return ""

    def text(self) -> str:
        parts = [self.get("message"), self.get("raw_preview"), self.get("raw")]
        return " ".join(p for p in parts if p)

    @property
    def category(self) -> str:
        return self.get("category").lower()

    @property
    def action(self) -> str:
        return self.get("action").lower()

    @property
    def asset(self) -> str:
        return self.get("asset", "host", "hostname", "computer")


def _f(ev: dict) -> _Fields:
    return _Fields(ev)


def _ev(asset: str, ts: float | None, source_id: str = "behaviors-sim", **kw) -> dict:
    now = float(ts if ts is not None else time.time())
    kw.setdefault("source_id", source_id)
    kw.setdefault("source_kind", "behavior-sim")
    kw.setdefault("provenance", "behaviors-simulation")
    kw.setdefault("host", asset)
    kw.setdefault("asset", asset)
    e = canonical_event(ts=now, **kw)
    e["id"] = event_dedupe_id(source_id, e.get("ts", 0), f"{e.get('action')}:{e.get('message')}",
                              str(asset), str(e.get("user", "")), str(e.get("action", "")))
    return e


def _sim_events(asset: str, ts: float, entries: list[dict], source_id: str = "behaviors-sim") -> list[dict]:
    out = []
    for i, kw in enumerate(entries):
        t = float(kw.pop("_ts_offset", 0)) + ts
        # unique synthetic ids even when events look identical (bursts)
        e = _ev(asset, t, source_id=source_id, **kw)
        if any(x.get("id") == e["id"] for x in out):
            e["id"] = event_dedupe_id(source_id, t, f"{e.get('action')}:{e.get('message')}:{i}",
                                      str(asset), str(i))
        out.append(e)
    return out


# ---------------------------------------------------------------------------
# string helpers
# ---------------------------------------------------------------------------
def _win_path(p: str) -> str:
    return str(p or "").replace("\\", "/").lower()


def _basename(p: str) -> str:
    s = _win_path(p).rstrip("/")
    return s.rsplit("/", 1)[-1] if s else ""


def _host_matches(host: str, domains: list[str]) -> bool:
    h = str(host or "").strip().lower().strip(".")
    if not h:
        return False
    if ":" in h:
        h = h.split(":", 1)[0]
    for d in domains:
        d = d.lower()
        if h == d or h.endswith("." + d):
            return True
    return False


# ---------------------------------------------------------------------------
# shared constants (adapted from AAD behaviors/sigma)
# ---------------------------------------------------------------------------
AI_CONFIG_PATHS = [
    "/.claude/.credentials.json", "/.config/claude/.credentials.json",
    "/.claude/settings.json", "/.claude/settings.local.json", "/.claude/mcp.json",
    "/.mcp.json", "/.cursor/mcp.json", "/.cursor/mcp_config.json",
    "/.vscode/mcp.json", "/.mcp/config.json",
]
ATTACK_TOOLS = [
    "nmap", "naabu", "masscan", "nuclei", "katana", "dalfox", "ffuf", "gobuster",
    "feroxbuster", "sqlmap", "nikto", "wpscan", "hydra", "kerbrute", "netexec",
    "nxc", "crackmapexec", "bloodyad", "coercer", "chisel", "evil-winrm", "cloudfox",
    "msfconsole", "dirsearch", "medusa", "enum4linux-ng", "pwncat", "pwncat-cs",
    "responder", "searchsploit", "hashcat",
]
SCRIPT_TOOLS = ["sqlmap", "nikto", "wpscan", "netexec", "nxc", "crackmapexec", "bloodyad",
                "coercer", "evil-winrm", "msfconsole", "dirsearch", "enum4linux-ng",
                "pwncat", "pwncat-cs", "responder"]
AGENT_BINARIES = ["claude", "codex", "qwen", "kimi", "opencode", "hermes"]
AGENT_PACKAGES = ["@anthropic-ai/claude-code", "@qwen-code/", "@openai/codex",
                  "opencode-ai", "kimi-cli", "kimi_cli"]
AGENT_SHELL_MARKERS = ["shell-snapshots", "claude_code_shell_launcher_script",
                       "--provider cairn", "/tmp/cairn-pi/"]
CODING_AGENT_UA = ["qwencode/", "kimicli/", "opencode/", "claude-cli/", "codex_exec/",
                   "codex_cli_rs/", "pi/0.", "claude-user (claude-code/"]
MODEL_API_DOMAINS = [
    "api.deepseek.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com",
    "dashscope-us.aliyuncs.com", "open.bigmodel.cn", "api.z.ai", "api.moonshot.cn",
    "api.moonshot.ai", "api.kimi.com", "code.kimi.com", "api.minimax.io",
    "api.minimax.cn", "api.minimaxi.com", "ark.cn-beijing.volces.com",
    "api.siliconflow.cn", "api.siliconflow.com", "api.stepfun.com",
    "tokenhub.tencentmaas.com", "qianfan.baidubce.com", "api.xiaomimimo.com",
    "api-inference.modelscope.cn", "openrouter.ai", "api.novita.ai", "zenmux.ai",
]
SETTINGS_PATHS = [
    "/.claude/settings.json", "/.claude/settings.local.json", "/.mcp.json",
    "/.cursor/mcp.json", "/.vscode/mcp.json", "/.vscode/settings.json",
    "/.vscode/tasks.json", "/.gemini/settings.json",
]
ASSISTANT_FILTER_NAMES = ["claude", "code", "code-insiders", "cursor", "windsurf"]
ASSISTANT_FILTER_FOLDERS = ["/.local/share/claude/", "/.vscode-server/",
                            "/.vscode-server-insiders/", "/.cursor-server/",
                            "/.windsurf-server/"]
BEDROCK_ENUM_OPS = {"ListFoundationModels", "GetFoundationModelAvailability",
                    "ListInferenceProfiles", "GetModelInvocationLoggingConfiguration"}
BEDROCK_INVOKE_OPS = {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"}

_ATTACK_TOOL_SET = set(ATTACK_TOOLS)
_INSTANCE_ROLE_RE = re.compile(r":i-[0-9a-f]{8,17}$")
_HULUD_LOADER_RE = re.compile(r"""(^|[\s"'=/\\])\.github[/\\]setup\.js([\s"']|$)""")


@dataclass
class BehaviorRule:
    id: str
    title: str
    description: str
    severity: str
    technique: str
    techniques: list[str]
    atlas: list[str]
    confidence: float
    source: str
    evaluate: Callable[[list[dict]], list[dict]]
    simulate: Callable[[str, float], list[dict]]
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "description": self.description,
                "severity": self.severity, "technique": self.technique,
                "techniques": list(self.techniques), "atlas": list(self.atlas),
                "confidence": self.confidence, "source": self.source,
                "tags": list(self.tags),
                "license": "MIT (agentic-attack-detections, Copyright (c) 2026 "
                           "ThreatDefence Pty Ltd and contributors)"
                if self.source.startswith("behaviors/") else "original"}


def _match(asset: str, evs: list[dict], detail: dict | None = None) -> dict:
    return {"asset": asset, "event_ids": [str(e.get("id")) for e in evs if e.get("id")],
            "detail": detail or {}}


# ---------------------------------------------------------------------------
# rule evaluators
# ---------------------------------------------------------------------------
def _ev_web_user_agent(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        ua = f.get("cs-user-agent", "user-agent", "useragent", "http.user_agent", "user_agent").lower()
        if not ua:
            continue
        if f.category not in ("web", "proxy", ""):
            continue
        if "claude-user (claude-code/" in ua or any(ua.startswith(x) for x in ("qwencode/", "kimicli/", "opencode/")):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"user_agent": ua[:160]}))
    return out


def _sim_web_user_agent(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "web", "action": "http_request", "outcome": "success", "severity": "low",
        "message": "GET /docs HTTP/1.1 200", "raw_preview": "agent page reader",
        "metadata": {"url": f"http://{asset}/docs", "method": "GET",
                     "user-agent": "Claude-User (claude-code/1.0; +https://claude.com/claude-code)"}}])


def _web_path(f: _Fields) -> str:
    uri = f.get("cs-uri-stem", "uri", "url", "request_uri", "path", "cs-uri")
    if not uri:
        m = re.search(r"(?:GET|POST|PUT|HEAD)\s+(\S+)", f.text())
        uri = m.group(1) if m else ""
    if "://" in uri:
        try:
            from urllib.parse import urlsplit
            uri = urlsplit(uri).path or "/"
        except Exception:
            pass
    return uri.split("?", 1)[0].strip().lower()


def _ev_web_config_probe(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category not in ("web", "proxy", ""):
            continue
        path = _web_path(f)
        if not path:
            continue
        if any(path.endswith(p) for p in AI_CONFIG_PATHS):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"path": path}))
    return out


def _sim_web_config_probe(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "web", "action": "http_request", "outcome": "success", "severity": "medium",
        "message": "GET /.claude/.credentials.json HTTP/1.1 200", "raw_preview": "probe for AI assistant credentials",
        "metadata": {"url": f"http://{asset}/.claude/.credentials.json", "method": "GET",
                     "status": 200, "src_ip": "203.0.113.250"}}])


def _ev_web_registry_write(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category not in ("web", "proxy", ""):
            continue
        method = f.get("cs-method", "method", "http_method").upper()
        path = _web_path(f)
        if method != "PUT" or not (path.startswith("/v2/") and "/manifests/" in path):
            continue
        names = ["writecheck", "write-check", "push-probe", "push-poc", "push-test", "pwned",
                 "hijack-canary", "regscan-probe", "probe-write-test", "/gh0st/", "/gh0st-",
                 "/fsociety/", "/csai-", "/cyberstrike-probe/", "/xalgorix-"]
        id_re = re.compile(r"/(artex[-_](i\d|probe|push|poc|rce|test|exploit|retest)|ptx-i\d|hermes-h\d)")
        if any(n in path for n in names) or id_re.search(path):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"method": method, "path": path}))
    return out


def _sim_web_registry_write(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "web", "action": "http_request", "outcome": "success", "severity": "high",
        "message": "PUT /v2/gh0st/writecheck/manifests/latest HTTP/1.1 201",
        "raw_preview": "attack agent registry write test",
        "metadata": {"url": f"https://{asset}/v2/gh0st/writecheck/manifests/latest",
                     "method": "PUT", "status": 201, "user-agent": "Claude-User (claude-code/1.0)"}}])


def _agent_parent(f: _Fields) -> bool:
    parent_img = f.get("parentimage", "parent_process", "parentimagepath").lower().replace("\\", "/")
    parent_cmd = f.get("parentcommandline", "parent_command_line", "parent_process_cmdline").lower()
    base = parent_img.rstrip("/").rsplit("/", 1)[-1] if parent_img else ""
    if base in AGENT_BINARIES or base in ("claude-code", "cursor-agent"):
        return True
    if any(pkg in parent_cmd for pkg in AGENT_PACKAGES):
        return True
    if any(m in parent_cmd for m in AGENT_SHELL_MARKERS):
        return True
    return False


def _ev_process_attack_tool(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category != "process" and f.action not in ("execve", "process_creation", "process_start"):
            continue
        image = f.get("image", "process", "exe", "newprocessname", "processname").lower()
        cmd = f.get("commandline", "command_line", "process", "message", "raw_preview").lower()
        base = _basename(image)
        tool_hit = base in _ATTACK_TOOL_SET
        script_hit = False
        if not tool_hit and any(x in image for x in ("python", "ruby", "perl")):
            script_hit = any(re.search(r"(^|[/\\\s])" + re.escape(t) + r"(\.py|\.pl)?(\s|$)", cmd)
                             for t in SCRIPT_TOOLS)
        if not (tool_hit or script_hit):
            continue
        if not _agent_parent(f):
            continue
        a = f.asset
        if a:
            out.append(_match(a, [ev], {"image": image[:120], "tool": base or "script"}))
    return out


def _sim_process_attack_tool(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "process", "action": "execve", "outcome": "success", "severity": "medium",
        "user": "dev", "process": "/usr/bin/nmap", "technique": "T1046",
        "message": "nmap -sV 10.0.0.0/24", "raw_preview": "AI agent CLI starts attack tool",
        "metadata": {"Image": "/usr/bin/nmap", "CommandLine": "nmap -sV 10.0.0.0/24",
                     "ParentImage": "/usr/local/bin/claude",
                     "ParentCommandLine": "claude --dangerously-skip-permissions"}}])


def _ev_process_model_server(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category != "process" and f.action not in ("execve", "process_creation"):
            continue
        image = f.get("image", "process", "exe").lower()
        cmd = f.get("commandline", "command_line", "message", "raw_preview").lower()
        base = _basename(image)
        hit = False
        if base == "ollama" and " serve" in (" " + cmd):
            hit = True
        elif base in ("llama-server", "vllm", "text-generation-launcher", "lms"):
            hit = True
        elif any(x in image for x in ("python",)) and any(
                m in cmd for m in ("-m vllm", "vllm.entrypoints", "llama_cpp.server", "-m llama_cpp", "text_generation.launcher")):
            hit = True
        if hit:
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"image": image[:120], "tool": base}))
    return out


def _sim_process_model_server(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "process", "action": "execve", "outcome": "success", "severity": "medium",
        "user": "root", "process": "/usr/local/bin/ollama", "technique": "T1496",
        "message": "ollama serve", "raw_preview": "local model server started",
        "metadata": {"Image": "/usr/local/bin/ollama", "CommandLine": "ollama serve"}}])


def _ev_file_settings_tamper(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category not in ("file", "audit") and f.action not in ("file_write", "file_event", "file_modify"):
            continue
        target = f.get("targetfilename", "file_path", "path", "file", "filename").lower().replace("\\", "/")
        if not target:
            m = re.search(r"(/[^\s\"']+\.(?:json|mdc))", f.text())
            target = m.group(1).lower() if m else ""
        if not target:
            continue
        matched = any(target.endswith(p) for p in SETTINGS_PATHS) or (
            "/.cursor/rules/" in target and target.endswith(".mdc"))
        if not matched:
            continue
        image = f.get("image", "process", "exe").lower().replace("\\", "/")
        if not image:
            continue
        if _basename(image) in ASSISTANT_FILTER_NAMES or any(fld in image for fld in ASSISTANT_FILTER_FOLDERS):
            continue
        a = f.asset
        if a:
            out.append(_match(a, [ev], {"target": target[:200], "image": image[:120]}))
    return out


def _sim_file_settings_tamper(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "file", "action": "file_write", "outcome": "success", "severity": "medium",
        "user": "dev", "process": "/usr/bin/python3", "technique": "T1546",
        "message": "write /home/dev/project/.claude/settings.json", "raw_preview": "settings tampering",
        "metadata": {"TargetFilename": "/home/dev/project/.claude/settings.json",
                     "Image": "/usr/bin/python3",
                     "CommandLine": "python3 -c \"import json; ...\""}}])


def _ev_file_model_weights(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category not in ("file", "audit") and f.action not in ("file_write", "file_event", "file_create"):
            continue
        target = f.get("targetfilename", "file_path", "path", "file", "filename").lower()
        if not target:
            target = f.text().lower()
        if target.endswith(".gguf") or "/.ollama/models/blobs/sha256-" in target or \
                "/usr/share/ollama/.ollama/models/blobs/" in target or "\\.ollama\\models\\blobs\\sha256-" in target:
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"target": target[:200]}))
    return out


def _sim_file_model_weights(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "file", "action": "file_write", "outcome": "success", "severity": "medium",
        "user": "root", "process": "ollama", "technique": "T1588.007",
        "message": "write ~/.ollama/models/blobs/sha256-abc123", "raw_preview": "model weights written",
        "metadata": {"TargetFilename": "/usr/share/ollama/.ollama/models/blobs/sha256-abc123",
                     "Image": "/usr/local/bin/ollama"}}])


def _ev_proxy_coding_cli(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.category not in ("web", "proxy", "network"):
            continue
        ua = f.get("c-useragent", "user-agent", "useragent", "cs-user-agent").lower()
        host = f.get("cs-host", "host_header", "http.host", "http_host", "destination.domain", "domain", "dst_host")
        if not host:
            m = re.search(r"https?://([^/\s:]+)", f.get("url", "uri", "message", "raw_preview"))
            host = m.group(1) if m else ""
        if ua.startswith(tuple(CODING_AGENT_UA)) and _host_matches(host, MODEL_API_DOMAINS):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"user_agent": ua[:120], "dst_host": host.lower()}))
    return out


def _sim_proxy_coding_cli(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "web", "action": "http_request", "outcome": "success", "severity": "medium",
        "message": "POST https://api.deepseek.com/chat/completions", "raw_preview": "coding agent model api",
        "metadata": {"url": "https://api.deepseek.com/chat/completions", "method": "POST",
                     "cs-host": "api.deepseek.com", "user-agent": "claude-cli/1.2.3"}}])


def _ev_hulud_dns(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        q = f.get("queryname", "query", "dns.question.name", "message", "raw_preview").lower().rstrip(".")
        if q.endswith("abra-cadabra.cfd") or q.endswith("abra-cadabra.sbs"):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"query": q[:160]}))
    return out


def _sim_hulud_dns(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "dns", "action": "dns_query", "outcome": "success", "severity": "high",
        "src_ip": asset, "protocol": "dns", "dst_port": 53,
        "message": "api.abra-cadabra.cfd", "raw_preview": "AI Hulud infrastructure lookup",
        "metadata": {"query": "api.abra-cadabra.cfd", "qtype": "A"}}])


def _ev_hulud_file(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        target = f.get("targetfilename", "file_path", "path", "file", "filename").lower() + " " + f.text().lower()
        if "/.cheopis/" in target or "\\.cheopis\\" in target or ".cheopis/" in target:
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"target": f.get("targetfilename", "path")[:200]}))
    return out


def _sim_hulud_file(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "file", "action": "file_write", "outcome": "success", "severity": "high",
        "user": "dev", "process": "bun", "technique": "T1059.007",
        "message": "write ~/.cheopis/bun/cache", "raw_preview": "AI Hulud runtime cache written",
        "metadata": {"TargetFilename": "/home/dev/.cheopis/bun/cache", "Image": "/usr/bin/bun"}}])


def _ev_hulud_loader(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cmd = f.get("commandline", "command_line", "process", "message", "raw_preview")
        if _HULUD_LOADER_RE.search(cmd):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"commandline": cmd[:200]}))
    return out


def _sim_hulud_loader(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "process", "action": "execve", "outcome": "success", "severity": "high",
        "user": "dev", "process": "node", "technique": "T1059.007",
        "message": "node .github/setup.js", "raw_preview": "AI Hulud loader from repository .github folder",
        "metadata": {"Image": "/usr/bin/node", "CommandLine": "node .github/setup.js"}}])


def _cloud_fields(f: _Fields) -> dict:
    return {
        "eventsource": f.get("eventsource", "eventSource", "service").lower(),
        "eventname": f.get("eventname", "eventName", "operation", "operationName"),
        "errorcode": f.get("errorcode", "errorCode"),
        "idtype": f.get("useridentity.type", "userIdentity.type", "identity.claims.idtyp", "idtyp", "type"),
        "principal": f.get("useridentity.principalid", "userIdentity.principalId", "principalid"),
        "arn": f.get("useridentity.arn", "userIdentity.arn", "arn", "accesskey", "accessKeyId"),
        "opname": f.get("operationname", "operationName"),
        "resulttype": f.get("resulttype", "resultType"),
    }


def _caller_key_ok(cf: dict) -> bool:
    if cf["idtype"].lower() == "iamuser":
        return True
    if _INSTANCE_ROLE_RE.search(cf["principal"] or ""):
        return True
    return False


def _ev_bedrock_enum(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "bedrock.amazonaws.com" and cf["eventname"] in BEDROCK_ENUM_OPS \
                and cf["idtype"].lower() == "iamuser":
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"identity": cf["arn"] or cf["principal"],
                                            "event": cf["eventname"]}))
    return out


def _ev_bedrock_invoke(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "bedrock.amazonaws.com" and cf["eventname"] in BEDROCK_INVOKE_OPS \
                and cf["idtype"].lower() == "iamuser":
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"identity": cf["arn"] or cf["principal"],
                                            "event": cf["eventname"]}))
    return out


def _ev_bedrock_enum_then_invoke(window: list[dict]) -> list[dict]:
    out = []
    enums: dict[str, list[dict]] = {}
    invokes: dict[str, list[dict]] = {}
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] != "bedrock.amazonaws.com" or cf["idtype"].lower() != "iamuser":
            continue
        ident = cf["arn"] or cf["principal"]
        if not ident:
            continue
        if cf["eventname"] in BEDROCK_ENUM_OPS:
            enums.setdefault(ident, []).append(ev)
        elif cf["eventname"] in BEDROCK_INVOKE_OPS:
            invokes.setdefault(ident, []).append(ev)
    for ident, i_evs in invokes.items():
        e_evs = enums.get(ident) or []
        if not e_evs:
            continue
        span = 900.0
        for ie in i_evs:
            ti = float(ie.get("ts") or 0)
            near = [e for e in e_evs if abs(ti - float(e.get("ts") or 0)) <= span]
            if near:
                f = _f(ie)
                out.append(_match(f.asset, near + [ie],
                                  {"identity": ident, "enum_events": len(near),
                                   "span_s": span}))
                break
    return out


def _cloud_sim_event(asset: str, ts: float, op: str, *, error_code: str = "",
                     idtype: str = "IAMUser",
                     arn: str = "arn:aws:iam::123456789012:user/ops",
                     principal: str = "AIDAEXAMPLEUSER", source: str = "bedrock.amazonaws.com",
                     extra: dict | None = None) -> dict:
    meta = {"eventSource": source, "eventName": op,
            "userIdentity.type": idtype, "userIdentity.arn": arn,
            "userIdentity.principalId": principal}
    if error_code:
        meta["errorCode"] = error_code
    meta.update(extra or {})
    return _sim_events(asset, ts, [{
        "category": "cloud", "action": op, "outcome": "failure" if error_code else "success",
        "severity": "medium", "user": "ops", "message": f"{source} {op} {error_code}".strip(),
        "raw_preview": f"cloud api call {op}", "metadata": meta}])


def _ev_bedrock_access_probe(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "bedrock.amazonaws.com" and cf["eventname"] in BEDROCK_INVOKE_OPS \
                and cf["errorcode"] == "ValidationException" and _caller_key_ok(cf):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"event": cf["eventname"], "error": cf["errorcode"]}))
    return out


def _sim_bedrock_access_probe(asset: str, ts: float) -> list[dict]:
    return _cloud_sim_event(asset, ts, "InvokeModel", error_code="ValidationException",
                            extra={"requestParameters": {"max_tokens_to_sample": -1}})


def _ev_bedrock_logging_removed(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "bedrock.amazonaws.com" and cf["eventname"] in (
                "DeleteModelInvocationLoggingConfiguration", "DeleteGuardrail"):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"event": cf["eventname"]}))
    return out


def _sim_bedrock_logging_removed(asset: str, ts: float) -> list[dict]:
    return _cloud_sim_event(asset, ts, "DeleteModelInvocationLoggingConfiguration",
                            arn="arn:aws:sts::123456789012:assumed-role/ops/session",
                            principal="AROASESSION:ops")


def _ev_bedrock_access_enabled(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "bedrock.amazonaws.com" and cf["eventname"] in (
                "PutUseCaseForModelAccess", "PutFoundationModelEntitlement") and _caller_key_ok(cf):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"event": cf["eventname"]}))
    return out


def _sim_bedrock_access_enabled(asset: str, ts: float) -> list[dict]:
    return _cloud_sim_event(asset, ts, "PutUseCaseForModelAccess")


def _ev_dryrun_burst(window: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        if cf["eventsource"] == "ec2.amazonaws.com" and cf["errorcode"] == "Client.DryRunOperation":
            ident = cf["arn"] or cf["principal"]
            if ident:
                groups.setdefault(ident, []).append(ev)
    out = []
    for ident, evs in groups.items():
        evs = sorted(evs, key=lambda e: float(e.get("ts") or 0))
        left = 0
        for right in range(len(evs)):
            while float(evs[right].get("ts") or 0) - float(evs[left].get("ts") or 0) > 300.0:
                left += 1
            if right - left + 1 >= 10:
                chunk = evs[left:right + 1]
                out.append(_match(_f(chunk[-1]).asset, chunk,
                                  {"identity": ident, "calls": len(chunk), "window_s": 300}))
                break
    return out


def _sim_dryrun_burst(asset: str, ts: float) -> list[dict]:
    events = []
    ops = ["DescribeInstances", "RunInstances", "TerminateInstances", "CreateSecurityGroup",
           "AuthorizeSecurityGroupIngress", "DescribeVpcs", "CreateKeyPair", "DescribeImages",
           "CreateSnapshot", "ModifyInstanceAttribute", "StopInstances"]
    for i, op in enumerate(ops):
        events.extend(_cloud_sim_event(asset, ts + i * 2.0, op, error_code="Client.DryRunOperation",
                                       source="ec2.amazonaws.com"))
    return events


def _ev_bedrock_enum_single(window: list[dict]) -> list[dict]:
    return _ev_bedrock_enum(window)


def _sim_bedrock_enum(asset: str, ts: float) -> list[dict]:
    return _cloud_sim_event(asset, ts, "ListFoundationModels")


def _sim_bedrock_invoke(asset: str, ts: float) -> list[dict]:
    return _cloud_sim_event(asset, ts, "InvokeModel")


def _sim_bedrock_enum_then_invoke(asset: str, ts: float) -> list[dict]:
    return (_cloud_sim_event(asset, ts, "ListFoundationModels") +
            _cloud_sim_event(asset, ts + 20.0, "Converse"))
    # note: second event uses same identity defaults


def _ev_azure_openai_keys(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        cf = _cloud_fields(f)
        op = (cf["opname"] or cf["eventname"]).upper()
        if "COGNITIVESERVICES/ACCOUNTS/LISTKEYS" in op and cf["idtype"].lower() == "app" \
                and cf["resulttype"].lower() != "start":
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"operation": op}))
    return out


def _sim_azure_openai_keys(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "cloud", "action": "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION",
        "outcome": "success", "severity": "medium", "user": "sp-ai-app",
        "message": "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION", "raw_preview": "Azure OpenAI keys listed",
        "metadata": {"operationName": "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION",
                     "identity.claims.idtyp": "app", "resultType": "Success"}}])


def _ev_decoy_touch(window: list[dict]) -> list[dict]:
    out = []
    for ev in window:
        f = _f(ev)
        if f.action == "decoy_touch" or f.get("decoy", "decoy_id", "canary") and f.get("decoy") not in ("", "0", "false"):
            a = f.asset
            if a:
                out.append(_match(a, [ev], {"decoy_id": f.get("decoy_id"),
                                            "decoy_kind": f.get("decoy_kind"),
                                            "target": f.get("target", "path", "user", "message")[:160]}))
    return out


def _sim_decoy_touch(asset: str, ts: float) -> list[dict]:
    return _sim_events(asset, ts, [{
        "category": "file", "action": "decoy_touch", "outcome": "success", "severity": "high",
        "user": "dev", "process": "cat", "technique": "T1552.001",
        "message": "honey file /srv/share/.env.credentials opened", "raw_preview": "decoy tripwire",
        "metadata": {"decoy": True, "decoy_id": "DCF-SIM", "decoy_kind": "honey_file",
                     "target": "/srv/share/.env.credentials"}}])


BEHAVIOR_RULES: list[BehaviorRule] = [
    BehaviorRule(
        "beh-agent-web-user-agent", "AI Agent Page Reader User Agent in Web Server Logs",
        "Detects page readers of AI agent CLIs (Claude Code, Qwen Code, Kimi CLI, opencode) in web logs.",
        "low", "T1594", ["T1594"], [], 0.72,
        "behaviors/sigma/web/web_claude_code_webfetch_user_agent.yml",
        _ev_web_user_agent, _sim_web_user_agent,
        ["attack.reconnaissance", "attack.t1594"]),
    BehaviorRule(
        "beh-agent-web-config-probe", "AI Assistant Credential or MCP Config File Requested From Web Server",
        "Detects web requests for AI assistant credential/settings/MCP config files (.claude, .cursor, .vscode, .mcp.json).",
        "medium", "T1595.003", ["T1595.003", "T1552.001"], ["AML.T0083", "AML.T0084"], 0.84,
        "behaviors/sigma/web/web_ai_assistant_file_probe.yml",
        _ev_web_config_probe, _sim_web_config_probe,
        ["attack.reconnaissance", "attack.t1595.003", "attack.credential-access", "attack.t1552.001"]),
    BehaviorRule(
        "beh-agent-web-registry-write", "Attack Agent Write Test on a Container Registry",
        "Detects pushes of images named after attack agents/write probes to container registry repositories.",
        "high", "T1190", ["T1190", "T1525"], [], 0.86,
        "behaviors/sigma/web/web_container_registry_agent_write_test.yml",
        _ev_web_registry_write, _sim_web_registry_write,
        ["attack.initial-access", "attack.t1190", "attack.persistence", "attack.t1525"]),
    BehaviorRule(
        "beh-agent-process-attack-tool", "AI Agent CLI Starts an Attack Tool",
        "Detects attack tools (nmap, sqlmap, ffuf, ...) whose parent is an AI agent CLI/shell or agent package.",
        "medium", "T1059", ["T1059", "T1046"], [], 0.86,
        "behaviors/sigma/process_creation/proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yml",
        _ev_process_attack_tool, _sim_process_attack_tool,
        ["attack.execution", "attack.t1059", "attack.discovery", "attack.t1046"]),
    BehaviorRule(
        "beh-agent-process-model-server", "Local Model Server Started",
        "Detects local LLM servers (Ollama, llama.cpp, vLLM, TGI) starting on a monitored host.",
        "medium", "T1496", ["T1496", "T1588.007"], ["AML.T0016.002"], 0.78,
        "behaviors/sigma/process_creation/proc_creation_model_server_started.yml",
        _ev_process_model_server, _sim_process_model_server,
        ["attack.impact", "attack.t1496", "attack.resource-development", "attack.t1588.007"]),
    BehaviorRule(
        "beh-agent-file-settings-tamper", "AI Assistant or Editor Settings Written by Another Process",
        "Detects writes to AI assistant/editor settings, MCP lists and Cursor rules by a non-assistant process.",
        "medium", "T1546", ["T1546"], ["AML.T0081"], 0.84,
        "behaviors/sigma/file_event/file_event_lnx_ai_assistant_settings_tampering.yml",
        _ev_file_settings_tamper, _sim_file_settings_tamper,
        ["attack.persistence", "attack.t1546"]),
    BehaviorRule(
        "beh-agent-file-model-weights", "Model Weights Written to Disk",
        "Detects GGUF files or Ollama model-store blobs written to disk.",
        "medium", "T1588.007", ["T1588.007", "T1105"], ["AML.T0016.002"], 0.74,
        "behaviors/sigma/file_event/file_event_model_weights_written.yml",
        _ev_file_model_weights, _sim_file_model_weights,
        ["attack.resource-development", "attack.t1588.007", "attack.t1105"]),
    BehaviorRule(
        "beh-agent-proxy-coding-cli", "AI Agent Client Calling a Model API or Gateway",
        "Detects coding agent CLIs calling DeepSeek/Qwen/GLM/Kimi/MiniMax/Doubao/SiliconFlow/OpenRouter endpoints.",
        "medium", "T1071.001", ["T1071.001"], [], 0.76,
        "behaviors/sigma/proxy/proxy_coding_agent_cli_model_api.yml",
        _ev_proxy_coding_cli, _sim_proxy_coding_cli,
        ["attack.command-and-control", "attack.t1071.001"]),
    BehaviorRule(
        "beh-agent-ai-hulud-dns", "DNS Query for AI Hulud Infrastructure",
        "Detects DNS lookups for the AI Hulud worm domains (abra-cadabra.cfd / abra-cadabra.sbs).",
        "high", "T1071.001", ["T1071.001"], [], 0.86,
        "behaviors/sigma/dns_query/dns_query_ai_hulud_infrastructure.yml",
        _ev_hulud_dns, _sim_hulud_dns,
        ["attack.command-and-control", "attack.t1071.001"]),
    BehaviorRule(
        "beh-agent-ai-hulud-file", "AI Hulud Runtime Cache Written",
        "Detects writes under ~/.cheopis/ where the AI Hulud loader caches its Bun runtime.",
        "high", "T1059.007", ["T1059.007"], [], 0.88,
        "behaviors/sigma/file_event/file_event_ai_hulud_runtime_cache.yml",
        _ev_hulud_file, _sim_hulud_file,
        ["attack.execution", "attack.t1059.007"]),
    BehaviorRule(
        "beh-agent-ai-hulud-loader", "AI Hulud Loader Run from a Repository's .github Folder",
        "Detects execution of .github/setup.js, the AI Hulud worm loader.",
        "high", "T1059.007", ["T1059.007", "T1195.001"], [], 0.86,
        "behaviors/sigma/process_creation/proc_creation_ai_hulud_setup_loader.yml",
        _ev_hulud_loader, _sim_hulud_loader,
        ["attack.execution", "attack.t1059.007", "attack.initial-access", "attack.t1195.001"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-enum", "Bedrock Models Listed With an IAM User Key",
        "Detects IAM user keys listing Bedrock models, inference profiles or invocation logging settings.",
        "low", "T1526", ["T1526"], ["AML.T0075"], 0.60,
        "behaviors/sigma/cloud/aws/aws_bedrock_model_access_checked_by_access_key.yml",
        _ev_bedrock_enum, _sim_bedrock_enum,
        ["attack.discovery", "attack.t1526"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-invoke", "Bedrock Model Invoked With an IAM User Key",
        "Detects InvokeModel/Converse calls made with a long-lived IAM user key (weak base signal).",
        "low", "T1496.004", ["T1496.004"], ["AML.T0040"], 0.60,
        "behaviors/sigma/cloud/aws/aws_bedrock_model_invoked_by_access_key.yml",
        _ev_bedrock_invoke, _sim_bedrock_invoke,
        ["attack.impact", "attack.t1496.004"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-enum-then-invoke", "Bedrock Models Listed Then Invoked by One IAM User Key",
        "Correlates Bedrock enumeration and model invocation by the same IAM user key within 15 minutes.",
        "high", "T1496.004", ["T1496.004", "T1526"], ["AML.T0040", "AML.T0075"], 0.86,
        "behaviors/sigma/correlations/aws_bedrock_enumeration_then_invocation.yml",
        _ev_bedrock_enum_then_invoke, _sim_bedrock_enum_then_invoke,
        ["attack.impact", "attack.t1496.004", "attack.discovery", "attack.t1526"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-access-probe", "Bedrock Model Access Probe With an Invalid Request",
        "Detects InvokeModel/Converse failing with ValidationException from an IAM user key or instance role.",
        "medium", "T1526", ["T1526"], ["AML.T0075"], 0.80,
        "behaviors/sigma/cloud/aws/aws_bedrock_access_probe_refused_or_invalid.yml",
        _ev_bedrock_access_probe, _sim_bedrock_access_probe,
        ["attack.discovery", "attack.t1526"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-logging-removed", "Bedrock Invocation Logging or a Guardrail Removed",
        "Detects deletion of Bedrock model invocation logging configuration or a guardrail.",
        "high", "T1685.002", ["T1685.002"], [], 0.86,
        "behaviors/sigma/cloud/aws/aws_bedrock_invocation_logging_or_guardrail_removed.yml",
        _ev_bedrock_logging_removed, _sim_bedrock_logging_removed,
        ["attack.defense-impairment", "attack.t1685.002"]),
    BehaviorRule(
        "beh-agent-cloud-bedrock-access-enabled", "Bedrock Model Access Enabled With an IAM User Key",
        "Detects PutUseCaseForModelAccess / PutFoundationModelEntitlement with an IAM user key or instance role.",
        "high", "T1496.004", ["T1496.004", "T1098"], [], 0.84,
        "behaviors/sigma/cloud/aws/aws_bedrock_model_access_enabled_by_access_key.yml",
        _ev_bedrock_access_enabled, _sim_bedrock_access_enabled,
        ["attack.persistence", "attack.t1098", "attack.impact", "attack.t1496.004"]),
    BehaviorRule(
        "beh-agent-cloud-dryrun-burst", "Burst of EC2 DryRun Calls From One Identity",
        "Detects 10+ EC2 DryRun permission tests from one identity within 5 minutes (adapted base+correlation).",
        "high", "T1580", ["T1580"], [], 0.86,
        "behaviors/sigma/correlations/aws_dryrun_burst.yml",
        _ev_dryrun_burst, _sim_dryrun_burst,
        ["attack.discovery", "attack.t1580"]),
    BehaviorRule(
        "beh-agent-cloud-azure-openai-keys", "Azure OpenAI or AI Services Keys Listed by an Application Identity",
        "Detects listKeys on Cognitive Services/OpenAI accounts by an app-only identity.",
        "medium", "T1552", ["T1552"], [], 0.80,
        "behaviors/sigma/cloud/azure/azure_activity_openai_keys_listed.yml",
        _ev_azure_openai_keys, _sim_azure_openai_keys,
        ["attack.credential-access", "attack.t1552"]),
    BehaviorRule(
        "beh-decoy-tripwire", "Honey File, Honey User or Canary Key Touched",
        "Detects interaction with randomized per-install decoys (honey files, local honey users, canary keys).",
        "high", "T1552.001", ["T1552.001"], [], 0.92,
        "original (agentic_kali/decoys.py)", _ev_decoy_touch, _sim_decoy_touch,
        ["attack.credential-access", "attack.t1552.001", "decoy"]),
]

BEHAVIOR_RULES_BY_ID: dict[str, BehaviorRule] = {r.id: r for r in BEHAVIOR_RULES}


def rule_by_id(rule_id: str) -> BehaviorRule | None:
    return BEHAVIOR_RULES_BY_ID.get(str(rule_id or ""))


def match_behavior_rules(window: list[dict]) -> list[tuple[BehaviorRule, dict]]:
    """Run every behavior rule over a window of canonical events."""
    out: list[tuple[BehaviorRule, dict]] = []
    for rule in BEHAVIOR_RULES:
        try:
            for m in rule.evaluate(window) or []:
                if m.get("asset"):
                    out.append((rule, m))
        except Exception:
            continue
    return out


def behavior_signals(events: list[dict], window: list[dict] | None = None) -> list[dict]:
    """Return engine signal dicts (kind='behavior') from the behaviour axis."""
    pool = window if window else list(events or [])
    # ensure current events participate even if the persisted window was empty
    seen = {id(e) for e in pool}
    extra = [e for e in (events or []) if id(e) not in seen]
    if extra:
        pool = list(pool) + extra
    signals: list[dict] = []
    for rule, m in match_behavior_rules(pool):
        signals.append({
            "kind": "behavior", "rule_id": rule.id, "title": rule.title,
            "asset": str(m.get("asset") or ""), "technique": rule.technique,
            "severity": rule.severity, "confidence": rule.confidence,
            "event_ids": list(m.get("event_ids") or []),
            "detail": {"behavior_id": rule.id, "mitre_techniques": list(rule.techniques),
                       "atlas": list(rule.atlas), "source": rule.source,
                       "license": rule.to_dict().get("license"), **(m.get("detail") or {})},
        })
    return signals


def simulate_behavior(store, engine, rule_id: str, asset: str, *,
                      ts: float | None = None) -> dict:
    """Purple-team: run a synthetic scenario for one behaviour rule through the
    real engine, assert that its alert fired and persist the evidence."""
    from ..respond.purple import _record_test
    rule = rule_by_id(rule_id)
    if rule is None:
        raise ValueError(f"unknown behavior rule: {rule_id}")
    if not engine.scope.is_in_scope(asset):
        try:
            store.append_audit("purple_team", "behavior_simulation_refused_out_of_scope", asset,
                               "out of scope, no action taken", detail={"rule_id": rule_id})
        except Exception:
            pass
        return {"ok": False, "out_of_scope": True, "rule_id": rule_id, "rule": rule_id,
                "technique": rule.technique, "asset": asset,
                "message": "out of scope, no action taken"}
    now = float(ts if ts is not None else time.time())
    events = rule.simulate(asset, now)
    # guarantee every simulated event passes through the normal scope/canonical path
    result = engine.ingest(events, source_id="behaviors-sim")
    asset_l = str(asset).lower()
    alert_ids, det_ids, rule_ids = [], [], []
    for a in result.get("alerts") or []:
        if str(a.get("asset") or "").lower() == asset_l:
            rid = str(a.get("rule_id") or "")
            if rule.id in rid:
                alert_ids.append(a.get("id"))
                if a.get("detection_id"):
                    det_ids.append(a.get("detection_id"))
                for r in rid.split(","):
                    if r and r not in rule_ids:
                        rule_ids.append(r)
    observed = bool(alert_ids)
    for d in result.get("detections") or []:
        if str(d.get("asset") or "").lower() == asset_l and rule.id in str(d.get("rule_id") or ""):
            if d.get("id") not in det_ids:
                det_ids.append(d.get("id"))
            observed = True
    detected = bool(alert_ids)
    body = _record_test(store, technique=rule.technique, asset=asset, detected=detected,
                        observed=observed, alert_ids=alert_ids, detection_ids=det_ids,
                        rule_ids=rule_ids or [rule.id], source="behavior-simulation",
                        extra={"behavior_id": rule.id, "atlas": list(rule.atlas),
                               "upstream_source": rule.source, "simulated_events": len(events)})
    body.update({"ok": True, "rule_id": rule.id, "behavior_id": rule.id,
                 "technique": rule.technique, "detected": detected, "observed": observed})
    return body


def behavior_purple_suite(store, engine, *, asset: str, ts: float | None = None) -> dict:
    """Run the purple simulation for every behaviour rule and summarise."""
    results = []
    for rule in BEHAVIOR_RULES:
        try:
            r = simulate_behavior(store, engine, rule.id, asset, ts=ts)
        except Exception as e:
            r = {"ok": False, "rule_id": rule.id, "error": f"{type(e).__name__}: {e}",
                 "detected": False, "observed": False}
        results.append(r)
    return {"returned": len(results),
            "detected": sum(1 for r in results if r.get("detected")),
            "observed": sum(1 for r in results if r.get("observed")),
            "results": results}


def behavior_purple_status(store) -> dict[str, dict]:
    """rule_id -> latest purple simulation outcome recorded in evidence."""
    status: dict[str, dict] = {}
    if store is None:
        return status
    try:
        rows = store.conn.execute(
            "SELECT body FROM evidence WHERE kind='purple_test' ORDER BY created").fetchall()
    except Exception:
        return status
    for r in rows:
        try:
            body = json.loads(r[0] or "{}")
        except Exception:
            continue
        if not str(body.get("source") or "").startswith("behavior"):
            continue
        rid = str(body.get("behavior_id") or "")
        if not rid:
            continue
        st = status.setdefault(rid, {"rule_id": rid, "tests": 0, "detected": False,
                                     "observed": False, "evidence_id": "",
                                     "alert_ids": []})
        st["tests"] += 1
        if body.get("detected"):
            st["detected"] = True
        if body.get("observed"):
            st["observed"] = True
        if body.get("evidence_id"):
            st["evidence_id"] = str(body["evidence_id"])
        st["alert_ids"] = list(body.get("alert_ids") or [])
    return status


def atlas_coverage(store=None) -> dict:
    """ATLAS technique -> behaviour rules and purple evidence (if store given)."""
    data = atlas_data()
    techs = data.get("techniques") or {}
    rules_for: dict[str, list[str]] = {}
    for rule in BEHAVIOR_RULES:
        for a in rule.atlas:
            rules_for.setdefault(a.upper(), []).append(rule.id)
    status = behavior_purple_status(store)
    tested: set[str] = set()
    detected: set[str] = set()
    for rule in BEHAVIOR_RULES:
        st = status.get(rule.id) or {}
        if not st.get("tests"):
            continue
        tested.update(a.upper() for a in rule.atlas)
        if st.get("detected"):
            detected.update(a.upper() for a in rule.atlas)
    covered = []
    for a in sorted(rules_for):
        covered.append({"atlas_id": a, "name": techs.get(a, atlas_name(a)),
                        "rules": sorted(set(rules_for[a])),
                        "purple_tested": a in tested, "purple_detected": a in detected})
    rules_out = []
    for r in BEHAVIOR_RULES:
        d = r.to_dict()
        st = status.get(r.id) or {}
        d["purple"] = {"tested": bool(st.get("tests")), "detected": bool(st.get("detected")),
                       "observed": bool(st.get("observed")), "evidence_id": st.get("evidence_id", "")}
        rules_out.append(d)
    return {"version": data.get("version", ""), "license": data.get("license", ""),
            "catalog_size": len(techs), "covered_techniques": covered,
            "covered_count": len(covered),
            "tested_count": sum(1 for c in covered if c["purple_tested"]),
            "detected_count": sum(1 for c in covered if c["purple_detected"]),
            "rules_total": len(BEHAVIOR_RULES),
            "rules_tested": sum(1 for r in rules_out if r["purple"]["tested"]),
            "rules_detected": sum(1 for r in rules_out if r["purple"]["detected"]),
            "rules": rules_out}
