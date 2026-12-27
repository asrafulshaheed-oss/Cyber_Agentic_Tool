"""Sigma-style YAML detection rules: stdlib parser + evaluator.

Supports the Sigma subset used by the starter pack and typical simple rules:

* metadata: title, id, status, description, author, level, tags, logsource
* ``detection``: named selections (field maps, lists of maps, keyword lists),
  ``timeframe`` and ``condition`` (and/or/not, parentheses, ``1 of selection*``,
  ``all of them``) plus optional ``| count(selection) by field >= N``
  aggregation for correlation rules.
* field modifiers: contains, startswith, endswith, re, exists, gt/gte/lt/lte,
  cidr, base64, all, nocase, windash.

Rules are plain data: no code execution, no eval().
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field

from .mitre import map_rule_to_attack, normalize_technique, primary_technique

_LOGSRC_CATEGORY = {
    "authentication": "authentication", "auth": "authentication",
    "process_creation": "process", "process": "process", "process_event": "process",
    "network_connection": "network", "network": "network", "firewall": "network",
    "dns": "dns", "dns_query": "dns",
    "webserver": "web", "web": "web", "proxy": "web", "http": "web",
    "file_event": "file", "file": "file", "file_change": "file",
    "ids": "ids_alert", "alert": "ids_alert", "suricata": "ids_alert",
    "auditd": "audit", "linux": "audit", "cloud": "cloud", "cloudtrail": "cloud",
    "syslog": "syslog",
}

_FIELD_ALIASES = {
    "eventid": ("EventID", "metadata.EventID", "metadata.event_id"),
    "commandline": ("process", "metadata.CommandLine", "metadata.command_line", "message"),
    "image": ("process", "metadata.Image"),
    "processname": ("process", "metadata.ProcessName"),
    "targetusername": ("user", "metadata.TargetUserName"),
    "username": ("user", "metadata.UserName"),
    "user": ("user", "user_name"),
    "ipaddress": ("src_ip", "metadata.IpAddress"),
    "sourceip": ("src_ip", "metadata.SourceIp"),
    "src_ip": ("src_ip",),
    "destinationip": ("dst_ip", "metadata.DestinationIp"),
    "dst_ip": ("dst_ip",),
    "destinationport": ("dst_port", "metadata.DestinationPort"),
    "dst_port": ("dst_port",),
    "queryname": ("metadata.query", "metadata.QueryName", "message"),
    "query": ("metadata.query", "message"),
    "url": ("metadata.url", "metadata.Url", "asset"),
    "c-uri": ("metadata.url", "metadata.uri", "asset"),
    "uri": ("metadata.url", "metadata.uri", "asset"),
    "cs-method": ("metadata.method", "action"),
    "action": ("action",),
    "outcome": ("outcome",),
    "category": ("category",),
    "host": ("host", "asset"),
    "hostname": ("host", "asset"),
    "process": ("process",),
    "message": ("message", "raw_preview"),
    "raw": ("raw_preview", "message"),
}


# ---------------------------------------------------------------------------
# minimal YAML subset parser
# ---------------------------------------------------------------------------
def _strip_comment(line: str) -> str:
    out, quote = [], ""
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _scalar(raw: str):
    s = raw.strip()
    if s == "":
        return None
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1].replace('\\"', '"').replace("\\'", "'")
    low = s.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_scalar(x) for x in _split_inline(inner)]
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except Exception:
            return s
    if re.fullmatch(r"-?\d+\.\d+", s):
        try:
            return float(s)
        except Exception:
            return s
    return s


def _split_inline(s: str) -> list[str]:
    parts, buf, quote = [], [], ""
    for ch in s:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _split_key(line: str) -> tuple[str, str] | None:
    """Split ``key: value`` on the first colon outside quotes."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
        elif ch == ":" and (i + 1 == len(line) or line[i + 1] in (" ", "\t")):
            return line[:i].strip(), line[i + 1:].strip()
    return None


def parse_sigma_yaml(text: str) -> dict:
    """Parse the Sigma YAML subset into nested dicts/lists."""
    raw_lines = []
    for ln in (text or "").splitlines():
        if not ln.strip():
            continue
        cleaned = _strip_comment(ln)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.strip()))
    if not raw_lines:
        return {}

    def parse_block(i: int, indent: int):
        if i >= len(raw_lines):
            return {}, i
        if raw_lines[i][1].startswith("- "):
            return parse_list(i, indent)
        return parse_dict(i, indent)

    def parse_list(i: int, indent: int):
        items = []
        while i < len(raw_lines):
            ind, content = raw_lines[i]
            if ind < indent or not content.startswith("-"):
                break
            if ind > indent:
                # continuation handled by previous item; skip defensively
                i += 1
                continue
            rest = content[1:].strip()
            if rest == "":
                i += 1
                if i < len(raw_lines) and raw_lines[i][0] > indent:
                    val, i = parse_block(i, raw_lines[i][0])
                    items.append(val)
                else:
                    items.append(None)
                continue
            kv = _split_key(rest)
            if kv:
                # list item is a mapping: first key on the "- " line, rest indented
                d = {}
                k, v = kv
                if v == "":
                    i += 1
                    if i < len(raw_lines) and raw_lines[i][0] > indent:
                        d[k], i = parse_block(i, raw_lines[i][0])
                    else:
                        d[k] = None
                else:
                    d[k] = _scalar(v)
                    i += 1
                if i < len(raw_lines) and raw_lines[i][0] > indent:
                    more, i = parse_dict(i, raw_lines[i][0])
                    d.update(more)
                items.append(d)
            else:
                items.append(_scalar(rest))
                i += 1
        return items, i

    def parse_dict(i: int, indent: int):
        d = {}
        while i < len(raw_lines):
            ind, content = raw_lines[i]
            if ind < indent:
                break
            if ind > indent:
                i += 1
                continue
            if content.startswith("- "):
                break
            kv = _split_key(content)
            if not kv:
                i += 1
                continue
            k, v = kv
            if v == "":
                i += 1
                if i < len(raw_lines) and raw_lines[i][0] > indent:
                    val, i = parse_block(i, raw_lines[i][0])
                    d[k] = val
                else:
                    d[k] = {}
            elif v in ("|", ">", "|-", ">-"):
                # block scalar: consume more-indented lines
                i += 1
                buf = []
                while i < len(raw_lines) and raw_lines[i][0] > indent:
                    buf.append(raw_lines[i][1])
                    i += 1
                d[k] = ("\n" if v.startswith("|") else " ").join(buf)
            else:
                d[k] = _scalar(v)
                i += 1
        return d, i

    parsed, _ = parse_block(0, raw_lines[0][0])
    return parsed if isinstance(parsed, dict) else {}


# ---------------------------------------------------------------------------
# field matching
# ---------------------------------------------------------------------------
def _get_path(obj, path: str):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


_MISSING = object()


def field_value(event: dict, field_name: str, _depth: int = 0):
    name = (field_name or "").strip()
    low = name.lower()
    # direct keys (exact + lowercase normalized)
    for key in (name, low):
        if key in event and event[key] not in (None, ""):
            return event[key]
    meta = event.get("metadata") or {}
    if isinstance(meta, dict):
        for key in (name, low):
            if key in meta and meta[key] not in (None, ""):
                return meta[key]
        for mk, mv in meta.items():
            if str(mk).lower() == low and mv not in (None, ""):
                return mv
    norm = event.get("normalized")
    if _depth < 3 and isinstance(norm, dict) and norm and norm is not event:
        val = field_value(norm, name, _depth + 1)
        if val is not _MISSING:
            return val
    for alias in _FIELD_ALIASES.get(low, ()):
        if "." in alias:
            val = _get_path(event, alias)
            if val is not _MISSING and val not in (None, ""):
                return val
        elif alias in event and event[alias] not in (None, ""):
            return event[alias]
    if low in ("message", "raw"):
        return event.get("message") or event.get("raw_preview") or ""
    return _MISSING


def _as_list(v) -> list:
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v]


def _to_num(v):
    try:
        return float(v)
    except Exception:
        return None


def _match_scalar(actual, expected, mods: list[str]) -> bool:
    if "exists" in mods:
        exists = actual is not _MISSING and actual not in (None, "")
        return bool(expected) == bool(exists)
    if actual is _MISSING or actual is None:
        return expected in (None, "", "*")
    if expected is None or expected == "":
        return actual is None or str(actual) == ""
    if "cidr" in mods:
        try:
            ip = ipaddress.ip_address(str(actual))
            return ip in ipaddress.ip_network(str(expected), strict=False)
        except Exception:
            return False
    if any(m in mods for m in ("gt", "gte", "lt", "lte")):
        a, e = _to_num(actual), _to_num(expected)
        if a is None or e is None:
            return False
        if "gt" in mods:
            return a > e
        if "gte" in mods:
            return a >= e
        if "lt" in mods:
            return a < e
        return a <= e
    a_s, e_s = str(actual), str(expected)
    a_l, e_l = a_s.lower(), e_s.lower()
    if "re" in mods:
        pat = e_s
        flags = 0
        if len(pat) > 2 and pat.startswith("/") and pat.rfind("/") > 0:
            body, tail = pat[1:pat.rfind("/")], pat[pat.rfind("/") + 1:]
            pat = body
            if "i" in tail:
                flags |= re.I
        try:
            return re.search(pat, a_s, flags) is not None
        except re.error:
            return False
    if "base64" in mods or "base64offset" in mods:
        import base64
        try:
            enc = base64.b64encode(e_s.encode()).decode().rstrip("=")
            return enc.lower() in a_l
        except Exception:
            return False
    if "windash" in mods:
        variants = {e_l}
        for dash in ("-", "/", "–", "—"):
            variants.add(e_l.replace("-", dash))
        a_norm = a_l
        if "contains" in mods:
            return any(v in a_norm for v in variants)
        return a_norm in variants
    if "contains" in mods:
        return e_l in a_l
    if "startswith" in mods:
        return a_l.startswith(e_l)
    if "endswith" in mods:
        return a_l.endswith(e_l)
    return a_l == e_l


def _match_field(event: dict, spec: str, expected) -> bool:
    parts = spec.split("|")
    fname = parts[0].strip()
    mods = [p.strip().lower() for p in parts[1:] if p.strip()]
    actual = field_value(event, fname)
    values = _as_list(expected)
    if "all" in mods:
        return all(_match_scalar(actual, v, mods) for v in values)
    # A list of values is OR by default (Sigma semantics).
    return any(_match_scalar(actual, v, mods) for v in values)


def _match_selection(event: dict, sel) -> bool:
    if isinstance(sel, dict):
        if not sel:
            return False
        return all(_match_field(event, str(k), v) for k, v in sel.items())
    if isinstance(sel, list):
        if not sel:
            return False
        # list of maps => OR; list of scalars => keyword search (OR)
        if all(isinstance(x, dict) for x in sel):
            return any(_match_selection(event, x) for x in sel)
        hay = " ".join(str(event.get(k) or "") for k in ("message", "raw_preview", "process", "action"))
        low = hay.lower()
        return any(str(v).lower() in low for v in sel if v is not None)
    if isinstance(sel, str):
        low = " ".join(str(event.get(k) or "") for k in ("message", "raw_preview", "process")).lower()
        return sel.lower() in low
    return False


# ---------------------------------------------------------------------------
# condition parser
# ---------------------------------------------------------------------------
_AGG_RE = re.compile(
    r"^(?P<expr>.*?)\|\s*(?P<func>count|sum|min|max|avg)\(\s*(?P<src>[\w*]+)?\s*\)"
    r"(?:\s+by\s+(?P<by>[\w.]+))?\s*(?P<op>>=|<=|==|!=|>|<)\s*(?P<val>\d+(?:\.\d+)?)\s*$", re.I)


def _expand_of(expr: str, names: list[str]) -> str:
    def repl(m):
        quant, pat = m.group(1), m.group(2)
        if pat == "them":
            matched = list(names)
        elif "*" in pat:
            pre = pat.split("*", 1)[0]
            matched = [n for n in names if n.startswith(pre)]
        else:
            matched = [n for n in names if n == pat]
        if not matched:
            return "false"
        if quant == "all":
            return "(" + " and ".join(matched) + ")"
        return "(" + " or ".join(matched) + ")"
    return re.sub(r"\b(1|all)\s+of\s+(them|[A-Za-z_][\w*]*)", repl, expr, flags=re.I)


_TOK_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][\w.*-]*", re.I)


class _CondParser:
    def __init__(self, tokens: list[str], matched: dict[str, bool]):
        self.toks = tokens
        self.i = 0
        self.matched = matched

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self):
        t = self.peek()
        self.i += 1
        return t

    def parse(self) -> bool:
        return self._or()

    def _or(self) -> bool:
        v = self._and()
        while (self.peek() or "").lower() == "or":
            self.take()
            r = self._and()
            v = v or r
        return v

    def _and(self) -> bool:
        v = self._not()
        while (self.peek() or "").lower() == "and":
            self.take()
            r = self._not()
            v = v and r
        return v

    def _not(self) -> bool:
        if (self.peek() or "").lower() == "not":
            self.take()
            return not self._not()
        return self._primary()

    def _primary(self) -> bool:
        t = self.take()
        if t is None:
            return False
        if t == "(":
            v = self._or()
            if self.peek() == ")":
                self.take()
            return v
        if t.lower() in ("true", "false"):
            return t.lower() == "true"
        return bool(self.matched.get(t, False))


def eval_condition(expr: str, matched: dict[str, bool]) -> bool:
    expr = _expand_of(expr or "", list(matched.keys()))
    tokens = _TOK_RE.findall(expr)
    if not tokens:
        return False
    return _CondParser(tokens, matched).parse()


# ---------------------------------------------------------------------------
# SigmaRule
# ---------------------------------------------------------------------------
@dataclass
class SigmaRule:
    id: str
    title: str
    description: str = ""
    severity: str = "medium"
    tags: list[str] = field(default_factory=list)
    logsource: dict = field(default_factory=dict)
    detection: dict = field(default_factory=dict)
    condition: str = ""
    timeframe: int = 0
    aggregation: dict | None = None
    mitre_techniques: list[str] = field(default_factory=list)
    rule_text: str = ""
    enabled: bool = True
    source: str = "local"
    auto_generated: bool = False

    @classmethod
    def from_dict(cls, d: dict, *, rule_text: str = "", source: str = "local",
                  auto_generated: bool = False) -> "SigmaRule":
        det = d.get("detection") or {}
        cond = str(det.get("condition") or "").strip()
        timeframe = int(det.get("timeframe") or d.get("timeframe") or 0)
        agg = None
        m = _AGG_RE.match(cond)
        if m:
            agg = {"func": m.group("func").lower(), "source": m.group("src") or "",
                   "by": m.group("by") or "", "op": m.group("op"),
                   "value": float(m.group("val"))}
            cond = m.group("expr").strip()
        tags = [str(t) for t in (d.get("tags") or [])]
        techs = map_rule_to_attack(tags=tags, title=str(d.get("title") or ""),
                                   rule_id=str(d.get("id") or ""),
                                   description=str(d.get("description") or ""))
        rid = str(d.get("id") or "")
        if not rid:
            import hashlib
            rid = "sigma-" + hashlib.sha1((str(d.get("title") or "") + rule_text).encode()).hexdigest()[:10]
        level = str(d.get("level") or d.get("severity") or "medium").lower()
        if level not in ("info", "low", "medium", "high", "critical"):
            level = "medium"
        return cls(
            id=rid, title=str(d.get("title") or rid),
            description=str(d.get("description") or ""), severity=level,
            tags=tags, logsource=dict(d.get("logsource") or {}),
            detection={k: v for k, v in det.items()
                       if k not in ("condition", "timeframe")},
            condition=cond, timeframe=timeframe, aggregation=agg,
            mitre_techniques=techs, rule_text=rule_text, enabled=bool(d.get("enabled", True)),
            source=source, auto_generated=auto_generated)

    @classmethod
    def from_yaml(cls, text: str, *, source: str = "local", auto_generated: bool = False) -> "SigmaRule":
        return cls.from_dict(parse_sigma_yaml(text), rule_text=text, source=source,
                             auto_generated=auto_generated)

    @property
    def technique(self) -> str:
        return primary_technique(self.mitre_techniques)

    def logsource_matches(self, event: dict) -> bool:
        cat = str((self.logsource or {}).get("category") or "").strip().lower()
        if not cat:
            return True
        want = _LOGSRC_CATEGORY.get(cat)
        if not want:
            return True
        return str(event.get("category") or "").lower() == want

    def selections_matched(self, event: dict) -> dict[str, bool]:
        return {name: _match_selection(event, sel)
                for name, sel in (self.detection or {}).items()}

    def evaluate(self, event: dict) -> bool:
        if not self.enabled or not self.logsource_matches(event):
            return False
        matched = self.selections_matched(event)
        if not matched:
            return False
        if not self.condition:
            return any(matched.values())
        return eval_condition(self.condition, matched)

    def aggregate(self, events: list[dict]) -> list[dict]:
        """Evaluate an aggregation/correlation rule over a window of events.

        Returns one group dict per key that crosses the threshold, with the
        matching event ids. For non-aggregated rules returns [].
        """
        agg = self.aggregation
        if not agg:
            return []
        matched = [ev for ev in events if self.evaluate(ev)]
        if not matched:
            return []
        by = agg.get("by") or ""
        groups: dict[str, list[dict]] = {}
        for ev in matched:
            key = str(field_value(ev, by)) if by else "_all"
            if key == str(_MISSING):
                key = ""
            groups.setdefault(key, []).append(ev)
        out = []
        for key, evs in groups.items():
            vals = []
            for ev in evs:
                v = _to_num(field_value(ev, agg.get("source") or "ts"))
                vals.append(v if v is not None else 1.0)
            func = agg.get("func") or "count"
            if func == "count":
                value = float(len(evs))
            elif func == "sum":
                value = float(sum(vals))
            elif func == "avg":
                value = float(sum(vals) / len(vals)) if vals else 0.0
            elif func == "min":
                value = float(min(vals)) if vals else 0.0
            elif func == "max":
                value = float(max(vals)) if vals else 0.0
            else:
                value = float(len(evs))
            if _op_compare(value, agg.get("op") or ">=", float(agg.get("value") or 0)):
                out.append({"group": key, "by": by, "value": value,
                            "event_ids": [str(e.get("id") or "") for e in evs],
                            "events": evs})
        return out


def _op_compare(a: float, op: str, b: float) -> bool:
    return {" >= ": a >= b, ">=": a >= b, "<=": a <= b, "==": a == b, "!=": a != b,
            ">": a > b, "<": a < b}.get(op, a >= b)


def rule_to_dict(rule: SigmaRule) -> dict:
    return {"id": rule.id, "title": rule.title, "description": rule.description,
            "severity": rule.severity, "mitre_technique": rule.technique,
            "mitre_techniques": list(rule.mitre_techniques), "tags": list(rule.tags),
            "condition": rule.condition, "timeframe": rule.timeframe,
            "aggregation": rule.aggregation, "enabled": rule.enabled,
            "source": rule.source, "auto_generated": rule.auto_generated,
            "rule_text": rule.rule_text}
