"""Detection-rule export pipeline: Sigma, YARA and Suricata.

Compiles the platform's own detection content (starter + operator + imported
Sigma corpus rules + native AI-agent behaviour rules) into portable formats so
the same detection intent can be shipped to other SIEM/EDR/NSM stacks:

* Sigma  - canonical YAML; stored rules are re-emitted with provenance headers
           and re-validated by our own Sigma parser.  Native behaviour rules
           are emitted as catalogue Sigma metadata rules (logsource
           ``product: cyber_agentic_tool`` / ``service: behavior_engine``) so
           downstream pipelines see the ATT&CK/ATLAS taxonomy without
           pretending a byte-content engine implements them.
* YARA   - literal/regex strings extracted from Sigma selections (and bespoke
           indicator hints for behaviour rules) wrapped in a valid YARA rule.
* Suricata - one rule per literal indicator for network-facing rules
           (web/proxy/dns/network), with stable sid derived from rule id.

Everything is deterministic, stdlib-only, and sanitises every embed to avoid
rule-format injection (quotes, newlines, semicolons).
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .sigma import SigmaRule
from .behaviors import BEHAVIOR_RULES, BehaviorRule

# Behaviour rules with concrete content indicators that translate to YARA /
# Suricata strings.  Keyed by rule id; tuples are (literal, buffer).
_BEHAVIOR_INDICATORS: dict[str, list[tuple[str, str]]] = {
    "beh-agent-web-user-agent": [
        ("Claude-User (claude-code/", "http.user_agent"),
        ("QwenCode/", "http.user_agent"), ("KimiCLI/", "http.user_agent"),
        ("opencode/", "http.user_agent")],
    "beh-agent-web-config-probe": [(p, "http.uri") for p in (
        "/.claude/.credentials.json", "/.config/claude/.credentials.json",
        "/.claude/settings.json", "/.claude/settings.local.json", "/.claude/mcp.json",
        "/.mcp.json", "/.cursor/mcp.json", "/.cursor/mcp_config.json",
        "/.vscode/mcp.json", "/.mcp/config.json")],
    "beh-agent-web-registry-write": [(p, "http.uri") for p in (
        "/writecheck", "/write-check", "/push-probe", "/push-poc", "/push-test", "/pwned",
        "/hijack-canary", "/regscan-probe", "/probe-write-test", "/gh0st/", "/fsociety/",
        "/csai-", "/cyberstrike-probe", "/xalgorix-")],
    "beh-agent-process-attack-tool": [(t, "") for t in (
        "/nmap", "/naabu", "/masscan", "/nuclei", "/katana", "/dalfox", "/ffuf", "/gobuster",
        "/feroxbuster", "/sqlmap", "/nikto", "/wpscan", "/hydra", "/netexec", "/nxc",
        "/crackmapexec", "/chisel", "/evil-winrm", "/cloudfox", "/msfconsole", "/dirsearch",
        "/medusa", "/enum4linux-ng", "/pwncat", "/responder", "/searchsploit")],
    "beh-agent-process-model-server": [(t, "") for t in (
        "/ollama", "/llama-server", "/llama.cpp", "llama_cpp.server", "/vllm",
        "vllm.entrypoints", "/text-generation-launcher")],
    "beh-agent-file-settings-tamper": [(t, "file") for t in (
        "/.claude/settings.json", "/.claude/settings.local.json", "/.mcp.json",
        "/.cursor/mcp.json", "/.vscode/mcp.json", "/.vscode/settings.json",
        "/.vscode/tasks.json", "/.gemini/settings.json", "/.cursor/rules/")],
    "beh-agent-file-model-weights": [(t, "file") for t in (
        ".gguf", "/.ollama/models/blobs/sha256-", "/usr/share/ollama/.ollama/models/blobs/")],
    "beh-agent-proxy-coding-cli": [(t, "http.user_agent") for t in (
        "QwenCode/", "KimiCLI/", "opencode/", "claude-cli/", "codex_exec/",
        "codex_cli_rs/", "pi/0.")] + [(d, "http.host") for d in (
        "api.deepseek.com", "dashscope.aliyuncs.com", "open.bigmodel.cn", "api.z.ai",
        "api.moonshot.cn", "api.moonshot.ai", "api.kimi.com", "api.minimax.io",
        "ark.cn-beijing.volces.com", "api.siliconflow.cn", "api.siliconflow.com",
        "api.stepfun.com", "tokenhub.tencentmaas.com", "qianfan.baidubce.com",
        "api.xiaomimimo.com", "api-inference.modelscope.cn", "openrouter.ai",
        "api.novita.ai", "zenmux.ai")],
    "beh-agent-ai-hulud-dns": [("abra-cadabra.cfd", "dns.query"), ("abra-cadabra.sbs", "dns.query")],
    "beh-agent-ai-hulud-file": [("/.cheopis/", "file"), ("\\.cheopis\\", "file")],
    "beh-agent-ai-hulud-loader": [(".github/setup.js", "")],
    "beh-agent-cloud-bedrock-logging-removed": [(t, "") for t in (
        "DeleteModelInvocationLoggingConfiguration", "DeleteGuardrail")],
    "beh-agent-cloud-bedrock-access-enabled": [(t, "") for t in (
        "PutUseCaseForModelAccess", "PutFoundationModelEntitlement")],
}

_SIGMA_NET_CATEGORIES = {"web", "proxy", "webserver", "http", "dns", "dns_query",
                         "network", "network_connection", "firewall"}
_YARA_STOP = {"", "*", "1", "0", "all", "any", "selection", "filter"}


def _safe_ident(text: str, prefix: str = "R") -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", str(text or ""))
    if not s or not (s[0].isalpha() or s[0] == "_"):
        s = prefix + "_" + s
    return s[:64]


def _yara_escape(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def _suricata_escape(s: str) -> str:
    return (str(s).replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", " ").replace("\r", " ").replace(";", "\\;"))


def _sid(rule_id: str, index: int) -> int:
    h = int(hashlib.sha1(f"{rule_id}:{index}".encode()).hexdigest()[:8], 16)
    return 1_000_000 + (h % 8_000_000)


# ---------------------------------------------------------------------------
# collecting rules
# ---------------------------------------------------------------------------
def _walk_values(obj, field: str = "", out: list | None = None) -> list[tuple[str, str, bool]]:
    """Extract (field, value, is_regex) string indicators from a detection block."""
    out = out if out is not None else []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k)
            if isinstance(v, (dict, list)):
                _walk_values(v, key, out)
            else:
                mods = [m.strip().lower() for m in key.split("|")[1:]]
                base = key.split("|", 1)[0]
                is_re = "re" in mods
                out.append((base, str(v), is_re))
    elif isinstance(obj, list):
        if all(isinstance(x, str) for x in obj):
            mods = [m.strip().lower() for m in field.split("|")[1:]]
            base = field.split("|", 1)[0]
            for x in obj:
                out.append((base, str(x), "re" in mods))
        else:
            for x in obj:
                _walk_values(x, field, out)
    elif isinstance(obj, str):
        out.append((field.split("|", 1)[0], obj, False))
    return out


def _sigma_indicator_pairs(rule: SigmaRule) -> list[tuple[str, str]]:
    pairs = []
    for field, val, is_re in _walk_values(rule.detection or {}):
        if is_re:
            continue
        v = str(val or "").strip()
        if not v or v.lower() in _YARA_STOP or len(v) < 3:
            continue
        if field.lower() in ("condition", "timeframe"):
            continue
        pairs.append((field, v))
    # de-duplicate preserving order
    seen, out = set(), []
    for p in pairs:
        if p[1] not in seen:
            seen.add(p[1])
            out.append(p)
    return out[:24]


def _stored_rules(store) -> list[dict]:
    rows = []
    try:
        for row in store.list_rules(limit=5000):
            rows.append(row)
    except Exception:
        rows = []
    return rows


def _parse_rule_row(row: dict) -> SigmaRule | None:
    try:
        r = SigmaRule.from_yaml(str(row.get("rule_text") or ""), source=str(row.get("source") or "local"))
        r.id = str(row.get("id") or r.id)
        return r
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Sigma export
# ---------------------------------------------------------------------------
def _sigma_for_behavior(rule: BehaviorRule) -> str:
    tags = list(rule.tags or [])
    tags += [f"atlas.{a.lower()}" for a in rule.atlas if f"atlas.{a.lower()}" not in tags]
    for t in rule.techniques:
        tg = f"attack.{t.lower()}"
        if tg not in tags:
            tags.append(tg)
    tags.append("cyber.behavior")
    tag_lines = "\n".join(f"    - {t}" for t in tags)
    desc = " ".join(str(rule.description or "").split())
    return (
        f"# Native behaviour rule exported from Cyber_Agentic_Tool (adapted from MIT "
        f"agentic-attack-detections: {rule.source})\n"
        f"title: {rule.title}\n"
        f"id: {rule.id}\n"
        f"status: experimental\n"
        f"description: {desc}\n"
        f"author: Cyber_Agentic_Tool (adapted: ThreatDefence agentic-attack-detections, MIT)\n"
        f"level: {rule.severity}\n"
        f"tags:\n{tag_lines}\n"
        f"logsource:\n"
        f"  product: cyber_agentic_tool\n"
        f"  service: behavior_engine\n"
        f"detection:\n"
        f"  selection:\n"
        f"    behavior_rule_id: {rule.id}\n"
        f"  condition: selection\n"
        f"falsepositives:\n"
        f"  - See docs/AAD_ADAPTATIONS.md for tuning notes\n"
    )


def export_sigma(store, *, include_behavior: bool = True, sources: list[str] | None = None,
                 enabled_only: bool = False) -> dict:
    """Export stored Sigma rules + native behaviour rules as Sigma YAML."""
    out = []
    invalid = 0
    for row in _stored_rules(store):
        src = str(row.get("source") or "local")
        if sources and src not in sources:
            continue
        if enabled_only and not row.get("enabled"):
            continue
        text = str(row.get("rule_text") or "").strip()
        if not text:
            continue
        try:
            SigmaRule.from_yaml(text)
        except Exception:
            invalid += 1
            continue
        rid = str(row.get("id") or "")
        header = (f"# exported by Cyber_Agentic_Tool; id={rid}; source={src}; "
                  f"technique={row.get('mitre_technique') or ''}\n")
        out.append({"id": rid, "title": str(row.get("title") or ""),
                    "source": src, "filename": f"{_safe_ident(rid, 'sigma')}.yml",
                    "text": header + text + ("" if text.endswith("\n") else "\n")})
    if include_behavior:
        for rule in BEHAVIOR_RULES:
            if sources and "behaviors" not in sources and "behavior" not in sources:
                continue
            txt = _sigma_for_behavior(rule)
            try:
                SigmaRule.from_yaml(txt)  # self-validate
                out.append({"id": rule.id, "title": rule.title, "source": "behaviors",
                            "filename": f"{_safe_ident(rule.id, 'beh')}.yml", "text": txt})
            except Exception:
                invalid += 1
    return {"format": "sigma", "count": len(out), "invalid_stored": invalid,
            "rules": out, "validation": {"valid": len(out), "errors": invalid}}


# ---------------------------------------------------------------------------
# YARA export
# ---------------------------------------------------------------------------
def _yara_rule(rule_id: str, title: str, technique: str, severity: str, source: str,
               indicators: list[str], *, tags: list[str] | None = None,
               condition: str = "any of them") -> str | None:
    lits = []
    seen = set()
    for val in indicators:
        v = str(val or "").replace("\r", " ").replace("\n", " ")
        if len(v) < 3 or v.lower() in _YARA_STOP or v in seen:
            continue
        # skip pure regex syntax strings (not portable literal content)
        if any(ch in v for ch in ("(?", "[", "]", "{", "}", "^", "$")):
            continue
        seen.add(v)
        lits.append(v[:160])
        if len(lits) >= 24:
            break
    if not lits:
        return None
    ident = _safe_ident(rule_id, "rule")
    yara_tags = " ".join(_safe_ident(t, "t") for t in (tags or [technique or "technique"]))
    lines = [f"rule {ident} : {yara_tags} {{", "  meta:",
             f'    title = "{_yara_escape(title)}"',
             f'    rule_id = "{_yara_escape(rule_id)}"',
             f'    technique = "{_yara_escape(technique)}"',
             f'    severity = "{_yara_escape(severity)}"',
             f'    source = "{_yara_escape(source)}"',
             f'    author = "Cyber_Agentic_Tool"',
             "  strings:"]
    for i, lit in enumerate(lits):
        lines.append(f'    $s{i} = "{_yara_escape(lit)}" nocase')
    lines += [f"  condition:", f"    {condition}", "}", ""]
    return "\n".join(lines)


def export_yara(store, *, include_behavior: bool = True, sources: list[str] | None = None) -> dict:
    out, skipped = [], 0
    for row in _stored_rules(store):
        src = str(row.get("source") or "local")
        if sources and src not in sources:
            continue
        rule = _parse_rule_row(row)
        if rule is None:
            skipped += 1
            continue
        inds = [v for _, v in _sigma_indicator_pairs(rule)]
        tags = [re.sub(r"^attack\.", "attack_", t) for t in rule.tags if t.startswith(("attack.", "atlas."))]
        txt = _yara_rule(rule.id, rule.title, rule.technique, rule.severity, src, inds,
                         tags=tags or ["attack_unknown"])
        if not txt:
            skipped += 1
            continue
        out.append({"id": rule.id, "title": rule.title, "source": src,
                    "filename": f"{_safe_ident(rule.id, 'yara')}.yar", "text": txt,
                    "strings": len(inds)})
    if include_behavior:
        for rule in BEHAVIOR_RULES:
            if sources and "behaviors" not in sources and "behavior" not in sources:
                continue
            inds = [lit for lit, _buf in _BEHAVIOR_INDICATORS.get(rule.id, [])]
            tags = [re.sub(r"^attack\.", "attack_", t) for t in rule.tags if t.startswith(("attack.", "atlas."))]
            txt = _yara_rule(rule.id, rule.title, rule.technique, rule.severity,
                             f"behaviors:{rule.source}", inds, tags=tags or ["atlas_unknown"])
            if not txt:
                skipped += 1
                continue
            out.append({"id": rule.id, "title": rule.title, "source": "behaviors",
                        "filename": f"{_safe_ident(rule.id, 'yara')}.yar", "text": txt,
                        "strings": len(inds)})
    return {"format": "yara", "count": len(out), "skipped": skipped, "rules": out,
            "validation": {"rules": len(out), "rules_with_strings": len(out)}}


# ---------------------------------------------------------------------------
# Suricata export
# ---------------------------------------------------------------------------
def _suricata_rule(rule_id: str, title: str, technique: str, severity: str, source: str,
                   indicator: str, buf: str, index: int) -> str:
    proto = "dns" if buf.startswith("dns.") else "http"
    if proto == "dns":
        head = "alert dns any any -> any any"
        opts = f'content:"{_suricata_escape(indicator)}"; nocase; dns.query;'
    else:
        head = "alert http any any -> any any"
        if buf == "http.uri":
            # all query-matching URI indicators target the path
            opts = f'flow:established,to_server; content:"{_suricata_escape(indicator)}"; http.uri; nocase;'
        elif buf == "http.user_agent":
            opts = f'flow:established,to_server; content:"{_suricata_escape(indicator)}"; http.user_agent; nocase;'
        elif buf == "http.host":
            opts = f'flow:established,to_server; content:"{_suricata_escape(indicator)}"; http.host; nocase;'
        else:
            opts = f'flow:established,to_server; content:"{_suricata_escape(indicator)}"; nocase;'
    sev = {"critical": "1", "high": "2", "medium": "3", "low": "4"}.get(severity, "4")
    meta = (f"cyber_rule_id {_safe_ident(rule_id, 'r')}, mitre {_safe_ident(technique, 't')}, "
            f"severity {sev}, source {_safe_ident(source, 'src')}")
    msg = _suricata_escape(f"[Cyber] {title}"[:200])
    return (f"{head} (msg:\"{msg}\"; {opts} classtype:trojan-activity; "
            f"sid:{_sid(rule_id, index)}; rev:1; metadata:{meta};)")


def _suricata_buffer(field: str) -> str:
    f = str(field or "").lower()
    if f.startswith(("http.", "dns.")):
        return f
    if f in ("cs-user-agent", "c-useragent", "user-agent", "useragent", "http.user_agent"):
        return "http.user_agent"
    if f in ("cs-uri-stem", "uri", "url", "c-uri", "cs-uri", "request_uri"):
        return "http.uri"
    if f in ("cs-host", "host", "cs-host", "http.host"):
        return "http.host"
    if f in ("query", "queryname", "dns.query", "dns_query"):
        return "dns.query"
    return "http.any"


def _suricata_literal_ok(v: str) -> bool:
    v = str(v or "")
    if len(v) < 3 or len(v) > 200:
        return False
    low = v.lower()
    if low in _YARA_STOP:
        return False
    if any(ch in v for ch in ("\n", "\r", "\x00")):
        return False
    return True


def export_suricata(store, *, include_behavior: bool = True, sources: list[str] | None = None) -> dict:
    lines, entries, skipped = [], [], 0
    seen_sid: set[int] = set()

    def _add(rule_id, title, technique, severity, source, indicators):
        nonlocal skipped
        emitted = 0
        for idx, (ind, field) in enumerate(indicators):
            if not _suricata_literal_ok(ind):
                continue
            buf = _suricata_buffer(field)
            text = _suricata_rule(rule_id, title, technique, severity, source, ind, buf, idx)
            sid = int(re.search(r"sid:(\d+);", text).group(1))
            if sid in seen_sid:
                continue
            seen_sid.add(sid)
            lines.append(text)
            emitted += 1
        if emitted == 0:
            skipped += 1
        return emitted

    for row in _stored_rules(store):
        src = str(row.get("source") or "local")
        if sources and src not in sources:
            continue
        rule = _parse_rule_row(row)
        if rule is None:
            skipped += 1
            continue
        cat = str((rule.logsource or {}).get("category") or "").lower()
        prod = str((rule.logsource or {}).get("product") or "").lower()
        if cat not in _SIGMA_NET_CATEGORIES and not (prod == "cyber_agentic_tool"):
            skipped += 1
            continue
        inds = []
        for field, val in _sigma_indicator_pairs(rule):
            inds.append((val, _suricata_buffer(field)))
        n = _add(rule.id, rule.title, rule.technique, rule.severity, src, inds)
        if n:
            entries.append({"id": rule.id, "title": rule.title, "source": src, "count": n})
    if include_behavior:
        for rule in BEHAVIOR_RULES:
            if sources and "behaviors" not in sources and "behavior" not in sources:
                continue
            inds = [(lit, buf) for lit, buf in _BEHAVIOR_INDICATORS.get(rule.id, [])
                    if buf.startswith(("http.", "dns."))]
            if not inds:
                skipped += 1
                continue
            n = _add(rule.id, rule.title, rule.technique, rule.severity,
                     f"behaviors:{rule.source}", inds)
            if n:
                entries.append({"id": rule.id, "title": rule.title, "source": "behaviors",
                                "count": n})
    return {"format": "suricata", "count": len(lines), "rules": lines,
            "entries": entries, "skipped": skipped,
            "validation": {"rules": len(lines), "distinct_sids": len(seen_sid),
                           "format_ok": all(x.startswith(("alert http", "alert dns")) and
                                            x.endswith(")") and "sid:" in x for x in lines)}}


# ---------------------------------------------------------------------------
# unified export + write
# ---------------------------------------------------------------------------
def export_rules(store, fmt: str = "sigma", *, out_dir: str | Path | None = None,
                 include_behavior: bool = True, sources: list[str] | None = None) -> dict:
    fmt = (fmt or "sigma").strip().lower()
    if fmt == "sigma":
        res = export_sigma(store, include_behavior=include_behavior, sources=sources)
        ext = ".yml"
    elif fmt == "yara":
        res = export_yara(store, include_behavior=include_behavior, sources=sources)
        ext = ".yar"
    elif fmt == "suricata":
        res = export_suricata(store, include_behavior=include_behavior, sources=sources)
        ext = ".rules"
    else:
        raise ValueError(f"unsupported export format: {fmt} (expected sigma|yara|suricata)")
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        if fmt == "suricata":
            combined = out / "cyber_rules.rules"
            combined.write_text("\n".join(res["rules"]) + ("\n" if res["rules"] else ""))
            res["written"] = [str(combined)]
        else:
            written = []
            for item in res["rules"]:
                p = out / item["filename"]
                p.write_text(item["text"])
                written.append(str(p))
            if fmt == "sigma":
                import json as _json
                manifest = out / "manifest.json"
                manifest.write_text(_json.dumps(
                    [{"id": r["id"], "filename": r["filename"], "source": r["source"]}
                     for r in res["rules"]], indent=2))
                written.append(str(manifest))
            else:
                combined = out / "all_yara_rules.yar"
                combined.write_text("\n".join(i["text"] for i in res["rules"]))
                written.append(str(combined))
            res["written"] = written
    return res
