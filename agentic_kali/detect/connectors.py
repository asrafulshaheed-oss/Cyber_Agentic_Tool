"""Pluggable telemetry connectors -> canonical security events.

Supported sources (all normalized to ``detect.schema.canonical_event``):

Host:    Linux auth.log / secure, syslog, auditd, journald JSON, osquery JSON,
         file tail (any of the above); Windows Security/System events (JSON or
         WEF XML), Sysmon, PowerShell operational logs, Windows Defender.
Network: Suricata EVE JSON, Zeek TSV logs (conn/dns/http/ssl/files/notice/ssh),
         Cyber's own traffic capture exchanges.
SIEM:    Wazuh alerts (JSON / REST read-only), Elastic ECS JSON, CEF, LEEF,
         generic JSON webhook payloads, Splunk HEC wrappers, Microsoft Sentinel
         (Log Analytics) rows.
Identity/Cloud: AWS CloudTrail, Microsoft Entra ID sign-in + directory audit,
         Microsoft 365 Unified Audit Log, Azure Activity Log, GCP Cloud Audit
         Logs, Microsoft Defender XDR.
Container: Docker / container runtime events, Kubernetes audit logs.

Extended source parsers live in ``connectors_ext.py`` and are dispatched from
``parse_record`` (both explicit ``kind=`` and auto-detection).

Each parser is a pure function: raw record -> event dict (or None). Ingestion
(``ingest_lines`` / ``ingest_file`` / ``ingest_traffic``) persists events and,
when a ``DetectionEngine`` is supplied, runs detection/correlation/alerts.
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
import urllib.request

from .schema import (canonical_event, event_dedupe_id, extract_ip, normalize_severity,
                     parse_timestamp, redact_preview)
from .mitre import map_rule_to_attack, normalize_technique

_SYSLOG_RE = re.compile(
    r"^(?:<(\d+)>)?([A-Z][a-z]{2}\s+\d+\s+\d{1,2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(\S+)\s+([\w./\-]+)(?:\[(\d+)\])?:\s*(.*)$")

_SSH_FAIL_RE = re.compile(
    r"(?:Failed password|Failed publickey|Failed keyboard-interactive)\s+for\s+"
    r"(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
_SSH_INVALID_RE = re.compile(r"Invalid user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?")
_SSH_OK_RE = re.compile(
    r"(?:Accepted password|Accepted publickey|Accepted keyboard-interactive/pam)\s+for\s+"
    r"(\S+)\s+from\s+(\S+)\s+port\s+(\d+)")
_PAM_FAIL_RE = re.compile(
    r"pam_unix\([^)]*\): authentication failure;.*?rhost=(\S*).*?user=(\S+)")
_SUDO_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=(.*?)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)")
_SUDO_SESSION_RE = re.compile(
    r"sudo:\s+pam_unix\(sudo:session\):\s+session (opened|closed) for user (\S+)(?: by (\S+?)(?:\(uid=\d+\))?)?")
_SU_RE = re.compile(r"su(?:\[\d+\])?:\s+\(to\s+(\S+)\)\s+(\S+)\s+on\s+(\S+)")
_USERADD_RE = re.compile(r"useradd(?:\[\d+\])?:\s+new user:\s+name=([^,]+)")
_CRON_RE = re.compile(r"CRON(?:\[\d+\])?:\s+\(([^)]+)\)\s+CMD\s+\((.*)\)")
_SYSTEMD_RE = re.compile(r"systemd(?:\[\d+\])?:\s+(Started|Stopped|Reloaded)\s+(.*)")

_KV_RE = re.compile(r'(\w+)=("([^"]*)"|\'([^\']*)\'|(\S+))')

_CMD_TECH = [
    (re.compile(r"/etc/shadow|/etc/gshadow|/etc/passwd"), "T1003"),
    (re.compile(r"/dev/tcp/|bash\s+-i|nc\s+.*-e|ncat\s+.*-e|socat\s+.*exec"), "T1059.004"),
    (re.compile(r"\b(curl|wget)\b"), "T1105"),
    (re.compile(r"\b(nmap|masscan|zmap)\b"), "T1046"),
    (re.compile(r"\b(useradd|adduser|usermod|passwd)\b"), "T1136"),
    (re.compile(r"\b(base64|xxd)\b.*\||\|.*\b(base64|xxd)\b"), "T1027"),
    (re.compile(r"\b(nc|ncat|socat|python[23]?\s+-c|perl\s+-e)\b"), "T1059"),
    (re.compile(r"\b(chmod|chown|setfacl)\b"), "T1222"),
    (re.compile(r"\b(journalctl.*--vacuum|truncate|rm\s+.*\.log|shred)\b"), "T1070"),
    (re.compile(r"\bsystemctl\b|\bcrontab\b"), "T1543"),
    (re.compile(r"\b(cat|less|head|tail|strings|grep)\b.*(/etc/shadow|/etc/passwd|\.ssh/|id_rsa)"), "T1552"),
    (re.compile(r"\b(ps|top|netstat|ss|whoami|id|uname|hostname)\b"), "T1082"),
]


def _cmd_technique(cmd: str) -> str:
    for rx, tech in _CMD_TECH:
        if rx.search(cmd or ""):
            return tech
    return "T1059"


def _base(source_id: str, source_kind: str, **kw) -> dict:
    kw.setdefault("source_id", source_id)
    kw.setdefault("source_kind", source_kind)
    kw.setdefault("provenance", source_kind or "log")
    kw.setdefault("confidence", 0.6)
    return canonical_event(**kw)


# ---------------------------------------------------------------------------
# host telemetry
# ---------------------------------------------------------------------------
def parse_auth_line(line: str, *, host: str = "", ts=None, source_id: str = "auth",
                    raw_ref: str = "") -> dict | None:
    """Parse Linux auth.log / secure lines (sshd, sudo, su, useradd, cron, systemd)."""
    text = (line or "").strip()
    if not text:
        return None
    base_ts = parse_timestamp(ts) if ts is not None else parse_timestamp(None)
    host = host or ""
    # If a full syslog line was passed, split it first.
    m = _SYSLOG_RE.match(text)
    if m:
        base_ts = parse_timestamp(m.group(2), default=base_ts)
        host = host or m.group(3)
        ident = m.group(4)
        body = m.group(6)
        text = f"{ident}: {body}"

    m = _SSH_FAIL_RE.search(text)
    if m:
        user, ip, port = m.group(1), extract_ip(m.group(2)), m.group(3)
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host or ip,
                     category="authentication", action="ssh_failed", outcome="failure",
                     severity="medium", user=user, src_ip=ip, src_port=port, dst_port=22,
                     protocol="ssh", technique="T1110", confidence=0.6,
                     raw_ref=raw_ref, raw_preview=redact_preview(line),
                     metadata={"service": "sshd", "raw_line": text[:1000]})
    m = _SSH_OK_RE.search(text)
    if m:
        user, ip, port = m.group(1), extract_ip(m.group(2)), m.group(3)
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host or ip,
                     category="authentication", action="ssh_accepted", outcome="success",
                     severity="medium", user=user, src_ip=ip, src_port=port, dst_port=22,
                     protocol="ssh", technique="T1078", confidence=0.6,
                     raw_ref=raw_ref, raw_preview=redact_preview(line),
                     metadata={"service": "sshd", "raw_line": text[:1000]})
    m = _SSH_INVALID_RE.search(text)
    if m:
        user, ip = m.group(1), extract_ip(m.group(2))
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host or ip,
                     category="authentication", action="ssh_invalid_user", outcome="failure",
                     severity="medium", user=user, src_ip=ip, dst_port=22, protocol="ssh",
                     technique="T1110", confidence=0.5, raw_ref=raw_ref,
                     raw_preview=redact_preview(line), metadata={"service": "sshd"})
    m = _PAM_FAIL_RE.search(text)
    if m:
        ip, user = extract_ip(m.group(1)), m.group(2)
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host or ip,
                     category="authentication", action="pam_auth_failure", outcome="failure",
                     severity="medium", user=user, src_ip=ip, technique="T1110",
                     confidence=0.55, raw_ref=raw_ref, raw_preview=redact_preview(line))
    m = _SUDO_RE.search(text)
    if m:
        actor, _tty, pwd, target_user, command = m.groups()
        tech = "T1548"
        if re.search(r"/etc/shadow|/etc/passwd|id_rsa|\.ssh/", command):
            tech = "T1003"
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="sudo", outcome="success",
                     severity="medium", user=actor, process="sudo", technique=tech,
                     confidence=0.65, raw_ref=raw_ref, raw_preview=redact_preview(line),
                     message=command, metadata={"target_user": target_user, "command": command,
                                                "cwd": pwd, "service": "sudo"})
    m = _SUDO_SESSION_RE.search(text)
    if m:
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="sudo_session", outcome="success",
                     severity="low", user=m.group(3) or m.group(2), process="sudo",
                     technique="T1548", confidence=0.4, raw_ref=raw_ref,
                     raw_preview=redact_preview(line))
    m = _SU_RE.search(text)
    if m:
        target_user, actor, _tty = m.groups()
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="su", outcome="success",
                     severity="medium", user=actor, process="su", technique="T1548",
                     confidence=0.6, raw_ref=raw_ref, raw_preview=redact_preview(line),
                     metadata={"target_user": target_user})
    m = _USERADD_RE.search(text)
    if m:
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="user_created", outcome="success",
                     severity="high", user=m.group(1), process="useradd", technique="T1136",
                     confidence=0.75, raw_ref=raw_ref, raw_preview=redact_preview(line))
    m = _CRON_RE.search(text)
    if m:
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="process", action="cron", outcome="success", severity="low",
                     user=m.group(1), process="cron", technique="T1053.003",
                     confidence=0.5, raw_ref=raw_ref, raw_preview=redact_preview(line),
                     message=m.group(2), metadata={"command": m.group(2)})
    m = _SYSTEMD_RE.search(text)
    if m:
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="process", action="service_" + m.group(1).lower(),
                     outcome="success", severity="low", process="systemd",
                     technique="T1543", confidence=0.45, raw_ref=raw_ref,
                     raw_preview=redact_preview(line), metadata={"unit": m.group(2)})
    if "authentication failure" in text.lower():
        user_m = re.search(r"\buser=(\S+)", text)
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="auth_failure", outcome="failure",
                     severity="medium", user=user_m.group(1) if user_m else "",
                     technique="T1110", confidence=0.5, raw_ref=raw_ref,
                     raw_preview=redact_preview(line))
    if "session opened for user" in text or "new session" in text:
        return _base(source_id, "auth", ts=base_ts, host=host, asset=host,
                     category="authentication", action="session_opened", outcome="success",
                     severity="info", technique="T1078", confidence=0.35,
                     raw_ref=raw_ref, raw_preview=redact_preview(line))
    return None


def parse_syslog_line(line: str, *, host: str = "", source_id: str = "syslog",
                      raw_ref: str = "") -> dict | None:
    text = (line or "").strip()
    if not text:
        return None
    auth = parse_auth_line(text, host=host, source_id=source_id, raw_ref=raw_ref)
    if auth:
        return auth
    m = _SYSLOG_RE.match(text)
    if m:
        pri, ts_s, h, ident, _pid, body = m.groups()
        sev = "info"
        if pri is not None:
            try:
                p = int(pri) % 8
                sev = {0: "critical", 1: "critical", 2: "critical", 3: "high",
                       4: "medium", 5: "medium", 6: "info", 7: "info"}[p]
            except Exception:
                sev = "info"
        low = body.lower()
        tech = ""
        action = "syslog"
        if any(k in low for k in ("error", "fail", "denied", "refused")):
            sev = "medium" if sev in ("info", "low") else sev
        if "segfault" in low:
            sev, action = "high", "segfault"
        return _base(source_id, "syslog", ts=parse_timestamp(ts_s), host=host or h,
                     asset=host or h, category="syslog", action=action, severity=sev,
                     process=ident or "", technique=tech, confidence=0.4,
                     raw_ref=raw_ref, raw_preview=redact_preview(line),
                     message=body, metadata={"ident": ident or "", "priority": pri})
    return _base(source_id, "syslog", host=host, asset=host or extract_ip(text),
                 category="syslog", action="syslog", severity="info", confidence=0.3,
                 raw_ref=raw_ref, raw_preview=redact_preview(line), message=text)


def _audit_kv(text: str) -> dict:
    out = {}
    for m in _KV_RE.finditer(text or ""):
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else (
            m.group(4) if m.group(4) is not None else m.group(5))
        out[key] = val
    return out


def parse_auditd_line(line: str, *, source_id: str = "auditd", raw_ref: str = "") -> dict | None:
    text = (line or "").strip()
    if not text:
        return None
    kv = _audit_kv(text)
    typ = kv.get("type", "")
    if not typ:
        return None
    ts_m = re.search(r"audit\((\d+(?:\.\d+)?):(\d+)\)", text)
    ts = float(ts_m.group(1)) if ts_m else parse_timestamp(None)
    host = kv.get("node") or kv.get("hostname") or ""
    base = dict(source_id=source_id, source_kind="auditd", ts=ts, host=host, asset=host,
                raw_ref=raw_ref, raw_preview=redact_preview(line), provenance="auditd")
    if typ == "EXECVE":
        argc = int(kv.get("argc") or 0)
        args = [kv.get(f"a{i}", "") for i in range(argc)] if argc else []
        if not args:
            args = [v for k, v in kv.items() if re.fullmatch(r"a\d+", k)]
        cmd = " ".join(a for a in args if a)
        exe = args[0] if args else ""
        return _base(category="process", action="execve", outcome="success",
                     severity="medium", process=exe, user=kv.get("auid") or kv.get("uid") or "",
                     technique=_cmd_technique(cmd), confidence=0.65, message=cmd,
                     metadata={"argv": args, "command": cmd, "audit_type": typ}, **base)
    if typ == "SYSCALL":
        exe = kv.get("exe", "")
        comm = kv.get("comm", "") or os.path.basename(exe)
        syscall = kv.get("syscall", "")
        cmd = f"{exe} {comm}".strip()
        tech = _cmd_technique(cmd)
        if kv.get("key"):
            tech = tech or "T1059"
        return _base(category="process", action="syscall", outcome="success",
                     severity="medium", process=comm or exe, user=kv.get("auid") or kv.get("uid") or "",
                     technique=tech, confidence=0.55,
                     message=f"syscall={syscall} exe={exe} key={kv.get('key', '')}".strip(),
                     metadata={"audit_type": typ, "syscall": syscall, "exe": exe,
                               "key": kv.get("key", ""), "command": cmd}, **base)
    if typ in ("USER_AUTH", "USER_LOGIN", "USER_CMD", "LOGIN"):
        action = "user_cmd" if typ == "USER_CMD" else "user_auth"
        cmd = kv.get("cmd", "") or ""
        res = kv.get("res", "success")
        outcome = "failure" if res == "failed" else "success"
        tech = _cmd_technique(cmd) if cmd else "T1078"
        return _base(category="authentication", action=action, outcome=outcome,
                     severity="medium", user=kv.get("acct") or kv.get("auid") or "",
                     process=kv.get("exe", "") or "audit", src_ip=extract_ip(kv.get("addr", "")),
                     technique=tech, confidence=0.55, message=cmd or text,
                     metadata={"audit_type": typ, "command": cmd, "res": res}, **base)
    if typ in ("CONFIG_CHANGE", "SERVICE_START", "SERVICE_STOP"):
        return _base(category="audit", action=typ.lower(), outcome="success",
                     severity="medium", technique="T1562" if typ == "CONFIG_CHANGE" else "T1543",
                     confidence=0.5, message=text[:500], metadata={"audit_type": typ}, **base)
    if typ in ("PATH", "ANOM_ABEND", "ANOM_PROMISCUOUS"):
        return _base(category="audit", action=typ.lower(), outcome="success",
                     severity="low", technique="", confidence=0.35,
                     message=text[:500], metadata={"audit_type": typ}, **base)
    return None


def parse_journald_json(obj: dict, *, source_id: str = "journald", raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    raw_ts = obj.get("__REALTIME_TIMESTAMP") or obj.get("_SOURCE_REALTIME_TIMESTAMP")
    ts = float(raw_ts) / 1_000_000.0 if raw_ts and str(raw_ts).isdigit() else parse_timestamp(
        obj.get("timestamp") or obj.get("ts"))
    host = str(obj.get("_HOSTNAME") or obj.get("hostname") or "")
    msg = str(obj.get("MESSAGE") or obj.get("message") or "")
    ident = str(obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or obj.get("unit") or "")
    prio = obj.get("PRIORITY")
    sev = {0: "critical", 1: "critical", 2: "critical", 3: "high", 4: "medium",
           5: "medium", 6: "info", 7: "info"}.get(int(prio) if str(prio).isdigit() else 6, "info")
    line = f"{ident}: {msg}" if ident and ":" not in msg.split(" ")[0] else msg
    auth = parse_auth_line(line, host=host, ts=ts, source_id=source_id, raw_ref=raw_ref)
    if auth:
        auth["source_kind"] = "journald"
        return auth
    return _base(source_id, "journald", ts=ts, host=host, asset=host,
                 category="syslog", action="journal", severity=sev,
                 process=ident, user=str(obj.get("_UID") or ""), confidence=0.4,
                 raw_ref=raw_ref, raw_preview=redact_preview(msg or json.dumps(obj)),
                 message=msg, metadata={"unit": str(obj.get("_SYSTEMD_UNIT") or ""),
                                        "ident": ident, "pid": obj.get("_PID")})


def parse_osquery_json(obj: dict, *, source_id: str = "osquery", raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    name = str(obj.get("name") or obj.get("action") or "").lower()
    cols = obj.get("columns") or obj.get("columns_data") or {}
    if not isinstance(cols, dict):
        cols = {}
    host = str(obj.get("hostIdentifier") or obj.get("host") or cols.get("hostname") or "")
    ts = parse_timestamp(obj.get("unixTime") or obj.get("calendarTime") or obj.get("timestamp"))
    action = str(obj.get("action") or "")
    low = name.lower()
    if "process" in low:
        cmd = cols.get("cmdline") or cols.get("path") or ""
        return _base(source_id, "osquery", ts=ts, host=host, asset=host,
                     category="process", action="process_event", outcome="success",
                     severity="medium", process=str(cols.get("path") or cmd),
                     process_hash=str(cols.get("sha256") or cols.get("md5") or ""),
                     user=str(cols.get("username") or cols.get("uid") or ""),
                     technique=_cmd_technique(str(cmd)), confidence=0.6,
                     raw_ref=raw_ref, raw_preview=redact_preview(json.dumps(obj)[:1500]),
                     message=str(cmd), metadata=dict(cols, osquery_name=name, action=action))
    if "socket" in low or "network" in low:
        remote = str(cols.get("remote_address") or cols.get("remote_host") or "")
        return _base(source_id, "osquery", ts=ts, host=host, asset=host,
                     category="network", action="network_event", outcome="success",
                     severity="low", process=str(cols.get("path") or ""),
                     user=str(cols.get("uid") or ""), dst_ip=extract_ip(remote),
                     dst_port=cols.get("remote_port") or cols.get("port") or 0,
                     src_ip=str(cols.get("local_address") or ""),
                     technique="T1071", confidence=0.45,
                     raw_ref=raw_ref, raw_preview=redact_preview(json.dumps(obj)[:1500]),
                     metadata=dict(cols, osquery_name=name))
    if "file" in low:
        return _base(source_id, "osquery", ts=ts, host=host, asset=host,
                     category="file", action="file_event", outcome="success",
                     severity="low", process=str(cols.get("path") or ""),
                     technique="T1070" if "log" in str(cols.get("path") or "") else "",
                     confidence=0.45, raw_ref=raw_ref,
                     raw_preview=redact_preview(json.dumps(obj)[:1500]),
                     metadata=dict(cols, osquery_name=name, action=action))
    if "logged_in" in low or "login" in low:
        return _base(source_id, "osquery", ts=ts, host=host, asset=host,
                     category="authentication", action="login", outcome="success",
                     severity="low", user=str(cols.get("user") or cols.get("username") or ""),
                     src_ip=extract_ip(str(cols.get("host") or "")), technique="T1078",
                     confidence=0.5, raw_ref=raw_ref,
                     raw_preview=redact_preview(json.dumps(obj)[:1500]),
                     metadata=dict(cols, osquery_name=name))
    return _base(source_id, "osquery", ts=ts, host=host, asset=host, category="audit",
                 action="osquery", severity="info", confidence=0.35, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj)[:1500]),
                 metadata=dict(cols, osquery_name=name))


# ---------------------------------------------------------------------------
# network telemetry
# ---------------------------------------------------------------------------
def parse_suricata_eve(obj: dict, *, source_id: str = "suricata", raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    etype = str(obj.get("event_type") or "alert").lower()
    ts = parse_timestamp(obj.get("timestamp") or obj.get("flow", {}).get("start"))
    host = str(obj.get("host") or obj.get("in_iface") or "")
    src_ip = str(obj.get("src_ip") or "")
    dst_ip = str(obj.get("dest_ip") or obj.get("dst_ip") or "")
    src_port = obj.get("src_port") or 0
    dst_port = obj.get("dest_port") or obj.get("dst_port") or 0
    proto = str(obj.get("proto") or "")
    asset = host or dst_ip or src_ip
    base = dict(source_id=source_id, source_kind="suricata", ts=ts, host=host, asset=asset,
                src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                protocol=proto, raw_ref=raw_ref,
                raw_preview=redact_preview(json.dumps(obj)[:1800]), provenance="suricata")
    if etype == "alert":
        alert = obj.get("alert") or {}
        sig = str(alert.get("signature") or alert.get("signature_id") or "IDS alert")
        cat = str(alert.get("category") or "")
        sev_num = int(alert.get("severity") or 3)
        sev = {1: "high", 2: "medium", 3: "low"}.get(sev_num, "low")
        if "exploit" in sig.lower() or "privilege" in cat.lower():
            sev = "high" if sev != "high" else sev
        tech = ""
        md = alert.get("metadata") or []
        for item in md:
            m = re.search(r"attack\.(t\d{4}(?:\.\d{3})?)", str(item), re.I)
            if m:
                tech = normalize_technique(m.group(1))
                break
        if not tech:
            mapped = map_rule_to_attack(title=sig, description=cat)
            tech = mapped[0] if mapped else "T1190"
        return _base(category="ids_alert", action="alert", outcome="detected",
                     severity=sev, technique=tech, confidence=0.75,
                     message=sig, metadata={"signature": sig, "signature_id": alert.get("signature_id"),
                                            "category": cat, "severity_num": sev_num}, **base)
    if etype == "dns":
        dns = obj.get("dns") or {}
        return _base(category="dns", action="dns_query", outcome="success", severity="info",
                     technique="T1071.004", confidence=0.4,
                     message=str(dns.get("rrname") or ""),
                     metadata={"query": dns.get("rrname", ""), "qtype": dns.get("type", ""),
                               "answers": dns.get("answers", [])}, **base)
    if etype == "http":
        http = obj.get("http") or {}
        url = f"{http.get('hostname', '')}{http.get('url', '')}"
        return _base(category="web", action="http", outcome="success", severity="info",
                     technique="T1071.001", confidence=0.4, message=url,
                     metadata={"url": url, "method": http.get("http_method", ""),
                               "status": http.get("status", 0),
                               "user_agent": http.get("http_user_agent", "")}, **base)
    if etype in ("flow", "netflow"):
        flow = obj.get("flow") or {}
        return _base(category="network", action="connection", outcome="success",
                     severity="info", technique="", confidence=0.35,
                     message=f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}",
                     metadata={"bytes_toserver": flow.get("bytes_toserver", 0),
                               "bytes_toclient": flow.get("bytes_toclient", 0),
                               "pkts_toserver": flow.get("pkts_toserver", 0),
                               "pkts_toclient": flow.get("pkts_toclient", 0),
                               "state": flow.get("state", "")}, **base)
    if etype == "tls":
        tls = obj.get("tls") or {}
        return _base(category="network", action="tls", outcome="success", severity="info",
                     technique="T1071.001", confidence=0.35,
                     message=str(tls.get("sni") or ""),
                     metadata={"sni": tls.get("sni", ""), "ja3": tls.get("ja3", {}),
                               "version": tls.get("version", "")}, **base)
    if etype == "fileinfo":
        fi = obj.get("fileinfo") or {}
        return _base(category="file", action="file_transfer", outcome="success",
                     severity="low", technique="T1105", confidence=0.4,
                     message=str(fi.get("filename") or ""),
                     metadata={"filename": fi.get("filename", ""), "sha256": fi.get("sha256", ""),
                               "size": fi.get("size", 0)}, **base)
    if etype == "ssh":
        ssh = obj.get("ssh") or {}
        ok = str(ssh.get("auth_success") or ssh.get("client_software") or "").lower() in ("yes", "true", "1")
        return _base(category="authentication", action="ssh", outcome="success" if ok else "failure",
                     severity="medium", user=str(ssh.get("username") or ""),
                     technique="T1078" if ok else "T1110", confidence=0.55,
                     metadata=dict(ssh), **base)
    return _base(category="network", action=etype, severity="info", confidence=0.3,
                 message=etype, **base)


_ZEEK_LOGTYPE = {
    "conn": ("network", "connection", "", 0.35),
    "dns": ("dns", "dns_query", "T1071.004", 0.4),
    "http": ("web", "http", "T1071.001", 0.4),
    "ssl": ("network", "tls", "T1071.001", 0.35),
    "files": ("file", "file_transfer", "T1105", 0.4),
    "notice": ("ids_alert", "notice", "T1190", 0.7),
    "ssh": ("authentication", "ssh", "T1078", 0.55),
    "weird": ("network", "weird", "", 0.5),
    "intel": ("ids_alert", "intel", "T1071", 0.8),
    "smtp": ("network", "smtp", "", 0.35),
    "smb_files": ("file", "smb_file", "T1021", 0.5),
    "smb_mapping": ("network", "smb_mapping", "T1021", 0.45),
    "kerberos": ("authentication", "kerberos", "T1550", 0.45),
}


def parse_zeek_log(text: str, log_type: str = "", *, source_id: str = "", raw_ref: str = "") -> list[dict]:
    """Parse a Zeek TSV log (``#fields`` header + tab-separated rows)."""
    lines = (text or "").splitlines()
    fields: list[str] = []
    ltype = (log_type or "").lower().replace(".log", "")
    if not ltype and source_id and str(source_id).lower().startswith("zeek-"):
        ltype = str(source_id).lower().split("zeek-", 1)[1].replace(".log", "")
    events: list[dict] = []
    sid = source_id or (f"zeek-{ltype}" if ltype else "zeek")
    for line in lines:
        if not line:
            continue
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#"):
            m = re.search(r"#path\s+(\S+)", line)
            if m and not ltype:
                ltype = m.group(1).lower()
                sid = source_id or f"zeek-{ltype}"
            continue
        if not fields:
            continue
        if not ltype:
            # Infer the Zeek log type from the header fields.
            fset = set(fields)
            if "query" in fset:
                ltype = "dns"
            elif "method" in fset and "uri" in fset:
                ltype = "http"
            elif "auth_success" in fset and "username" in fset:
                ltype = "ssh"
            elif "note" in fset and "msg" in fset:
                ltype = "notice"
            elif "server_name" in fset:
                ltype = "ssl"
            elif "filename" in fset or "mime_type" in fset:
                ltype = "files"
            elif "id.orig_h" in fset:
                ltype = "conn"
            sid = source_id or f"zeek-{ltype}"
        vals = line.split("\t")
        row = {fields[i]: (vals[i] if i < len(vals) else "") for i in range(len(fields))}
        row = {k: ("" if v == "-" else v) for k, v in row.items()}
        cat, action, tech, conf = _ZEEK_LOGTYPE.get(ltype, ("network", ltype or "zeek", "", 0.3))
        host = row.get("host") or ""
        src_ip = row.get("id.orig_h") or row.get("src") or ""
        dst_ip = row.get("id.resp_h") or row.get("dst") or ""
        src_port = row.get("id.orig_p") or row.get("sport") or 0
        dst_port = row.get("id.resp_p") or row.get("dport") or 0
        user = row.get("user") or row.get("username") or ""
        sev = "info"
        msg = ""
        md = dict(row)
        if ltype == "dns":
            msg = str(row.get("query") or "")
            md["query"] = row.get("query", "")
            md["qtype"] = row.get("qtype_name", "")
            md["answers"] = row.get("answers", "")
        elif ltype == "http":
            msg = f"{row.get('method', '')} {row.get('host', '')}{row.get('uri', '')}"
            md["url"] = f"{row.get('host', '')}{row.get('uri', '')}"
            md["method"] = row.get("method", "")
            md["status"] = row.get("status_code", "")
        elif ltype == "ssl":
            msg = str(row.get("server_name") or "")
            md["sni"] = row.get("server_name", "")
            md["ja3"] = row.get("ja3", "")
        elif ltype == "notice":
            msg = f"{row.get('note', '')}: {row.get('msg', '')}"
            sev = "high" if "scan" in msg.lower() or "attack" in msg.lower() else "medium"
            md["note"] = row.get("note", "")
            md["notice_msg"] = row.get("msg", "")
            mapped = map_rule_to_attack(title=msg)
            if mapped:
                tech = mapped[0]
        elif ltype == "ssh":
            ok = str(row.get("auth_success") or "").lower() in ("t", "true", "1", "yes")
            sev = "medium"
            tech = "T1078" if ok else "T1110"
            action = "ssh_accepted" if ok else "ssh_failed"
            md["outcome"] = "success" if ok else "failure"
            md["auth_success"] = ok
        elif ltype == "conn":
            msg = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"
        elif ltype == "files":
            msg = str(row.get("filename") or row.get("mime_type") or "")
        ev = _base(source_id=sid, source_kind="zeek", ts=parse_timestamp(row.get("ts")),
                   host=host, asset=host or src_ip or dst_ip, category=cat, action=action,
                   outcome=md.get("outcome", "success"), severity=sev, user=user,
                   process=row.get("process", ""), src_ip=src_ip, dst_ip=dst_ip,
                   src_port=src_port, dst_port=dst_port, protocol=row.get("proto", ""),
                   technique=tech, confidence=conf, raw_ref=raw_ref,
                   raw_preview=redact_preview(line[:1800]), message=msg,
                   metadata=dict(md, zeek_log=ltype))
        events.append(ev)
    return events


# ---------------------------------------------------------------------------
# SIEM / generic formats
# ---------------------------------------------------------------------------
def parse_cef_line(line: str, *, source_id: str = "cef", raw_ref: str = "") -> dict | None:
    text = (line or "").strip()
    if "CEF:" not in text:
        return None
    try:
        body = text[text.index("CEF:"):]
        parts = body.split("|", 7)
        if len(parts) < 8:
            return None
        _hdr, vendor, product, _ver, sig_id, name, sev_s, ext = parts
        sev = normalize_severity(int(float(sev_s))) if re.fullmatch(r"\d+(?:\.\d+)?", sev_s or "") else \
            normalize_severity(sev_s)
        if re.fullmatch(r"\d+(?:\.\d+)?", sev_s or ""):
            n = float(sev_s)
            sev = "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"
        ext = ext.replace("\\=", "\x00").replace("\\|", "\x01")
        kv = {}
        for m in re.finditer(r"(\w+)=([^\s]+(?:\s(?!\w+=)[^\s]+)*)", ext):
            kv[m.group(1)] = m.group(2).replace("\x00", "=").replace("\x01", "|")
        ts = parse_timestamp(kv.get("rt") or kv.get("start") or None)
        src_ip = extract_ip(kv.get("src") or "")
        dst_ip = extract_ip(kv.get("dst") or "")
        tech = map_rule_to_attack(title=f"{name} {sig_id}", description=kv.get("msg", ""))
        return _base(source_id, "cef", ts=ts, host=kv.get("shost") or kv.get("dhost") or "",
                     asset=kv.get("shost") or kv.get("dhost") or dst_ip or src_ip,
                     category="ids_alert" if "alert" in (name or "").lower() or "threat" in (product or "").lower()
                     else "generic",
                     action=str(sig_id or "cef"), outcome="detected", severity=sev,
                     user=kv.get("suser") or kv.get("duser") or "",
                     src_ip=src_ip, dst_ip=dst_ip, src_port=kv.get("spt") or 0,
                     dst_port=kv.get("dpt") or 0, protocol=kv.get("proto") or "",
                     technique=tech[0] if tech else "", confidence=0.65,
                     raw_ref=raw_ref, raw_preview=redact_preview(line),
                     message=f"{name}: {kv.get('msg', '')}".strip(),
                     metadata={"vendor": vendor, "product": product, "signature_id": sig_id,
                               "name": name, **kv})
    except Exception:
        return None


def parse_leef_line(line: str, *, source_id: str = "leef", raw_ref: str = "") -> dict | None:
    text = (line or "").strip()
    if "LEEF:" not in text:
        return None
    try:
        body = text[text.index("LEEF:"):]
        parts = body.split("|")
        if len(parts) < 6:
            return None
        ver = parts[0].split(":", 1)[1]
        vendor, product, _pver, event_id = parts[1], parts[2], parts[3], parts[4]
        delim = "\t"
        rest = "|".join(parts[6:]) if len(parts) > 6 else ""
        if ver.startswith("2") and len(parts) >= 6:
            delim = parts[5] or "\t"
            rest = "|".join(parts[6:]) if len(parts) > 6 else ""
        else:
            rest = "|".join(parts[5:])
        kv = {}
        for pair in rest.split(delim):
            if "=" in pair:
                k, v = pair.split("=", 1)
                kv[k.strip()] = v.strip()
        ts = parse_timestamp(kv.get("devTime") or kv.get("devTimeFormat") or None)
        src_ip = extract_ip(kv.get("src") or "")
        dst_ip = extract_ip(kv.get("dst") or "")
        tech = map_rule_to_attack(title=f"{event_id} {kv.get('msg', '')}",
                                  description=kv.get("cat", ""))
        sev = normalize_severity(kv.get("sev") or "medium")
        return _base(source_id, "leef", ts=ts, host=kv.get("devHost") or kv.get("hostname") or "",
                     asset=kv.get("devHost") or kv.get("hostname") or dst_ip or src_ip,
                     category="generic", action=str(event_id or "leef"), outcome="detected",
                     severity=sev, user=kv.get("usrName") or kv.get("suser") or "",
                     src_ip=src_ip, dst_ip=dst_ip, src_port=kv.get("srcPort") or 0,
                     dst_port=kv.get("dstPort") or 0, technique=tech[0] if tech else "",
                     confidence=0.6, raw_ref=raw_ref, raw_preview=redact_preview(line),
                     message=kv.get("msg", ""),
                     metadata={"vendor": vendor, "product": product, **kv})
    except Exception:
        return None


def parse_generic_json(obj: dict, *, source_id: str = "json", source_kind: str = "json",
                       raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    # Wazuh alert shape
    if isinstance(obj.get("rule"), dict) and ("agent" in obj or "full_log" in obj or "data" in obj):
        return parse_wazuh_alert(obj, source_id=source_id, raw_ref=raw_ref)
    # Elastic ECS shape
    if "@timestamp" in obj and (isinstance(obj.get("event"), dict) or isinstance(obj.get("host"), dict)):
        return parse_elastic_ecs(obj, source_id=source_id, raw_ref=raw_ref)
    # AWS CloudTrail record
    if "eventSource" in obj and "eventName" in obj:
        return parse_cloudtrail_record(obj, source_id=source_id, raw_ref=raw_ref)

    def pick(*keys):
        for k in keys:
            if k in obj and obj[k] not in (None, ""):
                return obj[k]
        return ""

    sev_raw = pick("severity", "level", "sev", "priority")
    host = str(pick("host", "hostname", "host_name", "device", "computer"))
    src_ip = extract_ip(str(pick("src_ip", "source_ip", "src", "source", "client_ip", "remote_addr")))
    dst_ip = extract_ip(str(pick("dst_ip", "destination_ip", "dst", "destination")))
    user = str(pick("user", "username", "user_name", "actor", "account"))
    msg = str(pick("message", "msg", "description", "summary", "event"))
    action = str(pick("action", "event_type", "event", "type"))
    tech = normalize_technique(str(pick("technique", "mitre_technique", "attack", "mitre")))
    if not tech:
        mapped = map_rule_to_attack(title=f"{action} {msg}")
        tech = mapped[0] if mapped else ""
    category = str(pick("category", "event_category") or "").strip().lower() or None
    if category not in ("authentication", "process", "network", "dns", "web", "file",
                        "ids_alert", "syslog", "audit", "cloud", "identity", "malware", "generic"):
        category = None
    return _base(source_id, source_kind, ts=parse_timestamp(pick("timestamp", "@timestamp", "time", "ts")),
                 host=host, asset=str(pick("asset") or host or dst_ip or src_ip),
                 category=category or "generic", action=action.lower(), outcome=str(pick("outcome") or ""),
                 severity=normalize_severity(sev_raw), user=user,
                 process=str(pick("process", "process_name", "image", "comm")),
                 process_hash=str(pick("process_hash", "sha256", "hash")),
                 src_ip=src_ip, dst_ip=dst_ip, src_port=pick("src_port", "source_port") or 0,
                 dst_port=pick("dst_port", "destination_port") or 0,
                 protocol=str(pick("protocol", "proto")), technique=tech, confidence=0.5,
                 raw_ref=raw_ref, raw_preview=redact_preview(json.dumps(obj)[:1800]),
                 message=msg, metadata={"raw_keys": list(obj.keys())[:40]})


def parse_wazuh_alert(obj: dict, *, source_id: str = "wazuh", raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    rule = obj.get("rule") or {}
    agent = obj.get("agent") or {}
    data = obj.get("data") or {}
    lvl = int(rule.get("level") or 0)
    sev = "critical" if lvl >= 12 else "high" if lvl >= 10 else "medium" if lvl >= 7 \
        else "low" if lvl >= 4 else "info"
    groups = " ".join(str(g) for g in (rule.get("groups") or []))
    desc = str(rule.get("description") or "")
    mitre = rule.get("mitre") or {}
    tech = ""
    for tid in (mitre.get("id") or []):
        t = normalize_technique(str(tid))
        if t:
            tech = t
            break
    if not tech:
        mapped = map_rule_to_attack(title=f"{desc} {groups}")
        tech = mapped[0] if mapped else ""
    low = f"{desc} {groups}".lower()
    category = "authentication" if any(k in low for k in ("sshd", "authentication", "sudo", "login",
                                                           "pam")) else \
        "ids_alert" if any(k in low for k in ("ids", "suricata", "attack", "exploit")) else \
        "file" if "syscheck" in low or "file" in low else "generic"
    src_ip = extract_ip(str(data.get("srcip") or data.get("src_ip") or ""))
    host = str(agent.get("name") or agent.get("id") or "")
    return _base(source_id, "wazuh", ts=parse_timestamp(obj.get("timestamp")),
                 host=host, asset=str(data.get("dstid") or host or src_ip),
                 category=category, action=f"wazuh-{rule.get('id', '')}", outcome="detected",
                 severity=sev, user=str(data.get("dstuser") or data.get("srcuser") or ""),
                 src_ip=src_ip, dst_ip=extract_ip(str(data.get("dstip") or agent.get("ip") or "")),
                 dst_port=data.get("dstport") or 0, protocol=str(data.get("proto") or ""),
                 technique=tech, confidence=0.7, raw_ref=raw_ref,
                 raw_preview=redact_preview(str(obj.get("full_log") or json.dumps(obj))[:1800]),
                 message=desc, metadata={"rule_id": rule.get("id"), "level": lvl,
                                         "groups": rule.get("groups") or [], "mitre": mitre,
                                         "agent": agent, "data": data})


def parse_elastic_ecs(obj: dict, *, source_id: str = "elastic", raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    ev = obj.get("event") or {}
    host_d = obj.get("host") or {}
    user_d = obj.get("user") or {}
    src_d = obj.get("source") or {}
    dst_d = obj.get("destination") or {}
    proc_d = obj.get("process") or {}
    threat = obj.get("threat") or {}
    tech_d = threat.get("technique") or {}
    tid = tech_d.get("id") if isinstance(tech_d, dict) else ""
    if isinstance(tid, list):
        tid = tid[0] if tid else ""
    tech = normalize_technique(str(tid or ""))
    cats = ev.get("category") or []
    if isinstance(cats, str):
        cats = [cats]
    cat = str(cats[0]).lower() if cats else ""
    if cat not in ("authentication", "process", "network", "dns", "web", "file", "ids_alert",
                   "syslog", "audit", "cloud", "identity", "malware", "generic"):
        cat = "generic"
    if not tech:
        mapped = map_rule_to_attack(title=f"{ev.get('action', '')} {obj.get('message', '')}")
        tech = mapped[0] if mapped else ""
    host = str(host_d.get("name") or "")
    sev = ev.get("severity")
    if sev is None:
        sev = obj.get("severity") or (obj.get("rule") or {}).get("severity") or "medium"
    return _base(source_id, "elastic", ts=parse_timestamp(obj.get("@timestamp")),
                 host=host, asset=host or str(dst_d.get("ip") or src_d.get("ip") or ""),
                 category=cat, action=str(ev.get("action") or ev.get("kind") or "elastic").lower(),
                 outcome=str(ev.get("outcome") or ""), severity=normalize_severity(sev),
                 user=str(user_d.get("name") or ""), process=str(proc_d.get("name") or ""),
                 process_hash=str(proc_d.get("hash", {}).get("sha256") if isinstance(proc_d.get("hash"), dict) else ""),
                 src_ip=extract_ip(str(src_d.get("ip") or "")), dst_ip=extract_ip(str(dst_d.get("ip") or "")),
                 src_port=src_d.get("port") or 0, dst_port=dst_d.get("port") or 0,
                 protocol=str((obj.get("network") or {}).get("transport") or ""),
                 technique=tech, confidence=0.65, raw_ref=raw_ref,
                 raw_preview=redact_preview(str(obj.get("message") or json.dumps(obj))[:1800]),
                 message=str(obj.get("message") or ""),
                 metadata={"ecs": True, "rule_name": (obj.get("rule") or {}).get("name", ""),
                           "url": (obj.get("url") or {}).get("full", "")})


_CLOUDTRAIL_TECH = {
    "ConsoleLogin": "T1078.004", "CreateAccessKey": "T1098", "CreateUser": "T1136",
    "AttachUserPolicy": "T1098", "AttachRolePolicy": "T1098", "PutUserPolicy": "T1098",
    "StopLogging": "T1562", "DeleteTrail": "T1562", "UpdateTrail": "T1562",
    "GetSecretValue": "T1552", "DeleteUser": "T1098", "CreateRole": "T1136",
    "AssumeRole": "T1550", "GetCallerIdentity": "T1082", "ListUsers": "T1087",
    "DescribeInstances": "T1082", "PutBucketAcl": "T1098", "CreateBucket": "T1530",
}


def parse_cloudtrail_record(rec: dict, *, source_id: str = "cloudtrail", raw_ref: str = "") -> dict | None:
    if not isinstance(rec, dict):
        return None
    name = str(rec.get("eventName") or "")
    src = str(rec.get("eventSource") or "")
    ident = rec.get("userIdentity") or {}
    user = str(ident.get("userName") or ident.get("arn") or ident.get("type") or "")
    ip = extract_ip(str(rec.get("sourceIPAddress") or ""))
    err = rec.get("errorMessage") or ""
    outcome = "failure" if err else "success"
    sev = "high" if name in ("StopLogging", "DeleteTrail", "CreateAccessKey", "AttachUserPolicy",
                             "AttachRolePolicy", "CreateUser", "PutUserPolicy") else "medium"
    if name == "ConsoleLogin" and outcome == "failure":
        sev = "medium"
    tech = _CLOUDTRAIL_TECH.get(name, "T1078.004" if name == "ConsoleLogin" else "")
    host = str(rec.get("recipientAccountId") or "")
    return _base(source_id, "cloudtrail", ts=parse_timestamp(rec.get("eventTime")),
                 host=host, asset=host or ip, category="cloud",
                 action=name.lower(), outcome=outcome, severity=sev, user=user, src_ip=ip,
                 technique=tech, confidence=0.6, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(rec)[:1800]),
                 message=f"{name} on {src}: {err or 'ok'}",
                 metadata={"event_source": src, "region": rec.get("awsRegion", ""),
                           "event_id": rec.get("eventID", ""),
                           "user_agent": rec.get("userAgent", ""),
                           "error": err})


def parse_traffic_exchange(exchange: dict, resp_body: str = "", *, source_id: str = "traffic") -> dict | None:
    """Normalize a captured HTTP exchange from Cyber's traffic store."""
    if not isinstance(exchange, dict):
        return None
    url = str(exchange.get("url") or "")
    method = str(exchange.get("method") or "GET")
    status = int(exchange.get("status") or 0)
    host = str(exchange.get("host") or "")
    low = f"{url} {resp_body[:2000]}".lower()
    tech = ""
    sev = "info"
    action = "http_request"
    conf = 0.4
    if any(k in low for k in ("union select", "' or '1'='1", "sql syntax", "sqlstate")):
        tech, sev, action, conf = "T1190", "high", "sqli_attempt", 0.75
    elif any(k in low for k in ("<script>", "javascript:", "onerror=")):
        tech, sev, action, conf = "T1190", "medium", "xss_attempt", 0.65
    elif "../" in low or "..%2f" in low:
        tech, sev, action, conf = "T1190", "medium", "traversal_attempt", 0.65
    elif any(k in low for k in ("/etc/passwd", "/etc/shadow")):
        tech, sev, action, conf = "T1003", "high", "credential_access", 0.7
    return _base(source_id, "traffic", ts=parse_timestamp(exchange.get("created")),
                 host=host, asset=host, category="web", action=action,
                 outcome="success" if status and status < 500 else "failure",
                 severity=sev, src_ip=extract_ip(str(exchange.get("src_ip") or "")),
                 dst_ip=extract_ip(host), dst_port=0, protocol="http", technique=tech,
                 confidence=conf, raw_ref=str(exchange.get("id") or ""),
                 raw_preview=redact_preview(f"{method} {url} -> {status}"[:1800]),
                 message=f"{method} {url} -> {status}",
                 metadata={"url": url, "method": method, "status": status,
                           "exchange_id": exchange.get("id", ""),
                           "trace_id": exchange.get("trace_id", ""),
                           "resp_preview": resp_body[:500]})


# ---------------------------------------------------------------------------
# dispatch + ingestion
# ---------------------------------------------------------------------------
def parse_record(record, kind: str = "auto", *, source_id: str = "", host: str = "",
                 raw_ref: str = "") -> list[dict]:
    """Normalize one raw record (line, dict or JSON string) for a source kind."""
    from .connectors_ext import EXT_KIND_ALIASES, parse_ext_auto, parse_ext_record
    k = (kind or "auto").strip().lower()
    if isinstance(record, str):
        s = record.strip()
        if not s:
            return []
        if s.startswith("<") and "<Event" in s and (
                k in ("auto", "windows", "wef", "windows-event-forwarding") or
                k in EXT_KIND_ALIASES):
            out = parse_ext_record(s, "windows", source_id=source_id or "windows-security",
                                   host=host, raw_ref=raw_ref)
            if out:
                return out
        if k in ("json", "generic_json", "webhook", "wazuh", "elastic", "ecs", "cloudtrail",
                 "auto") or k in EXT_KIND_ALIASES:
            try:
                obj = json.loads(s)
            except Exception:
                obj = None
            if obj is not None:
                if isinstance(obj, dict) and k == "auto":
                    out = parse_ext_auto(obj, source_id=source_id, raw_ref=raw_ref)
                    if out:
                        return out
                    return parse_record(obj, "json", source_id=source_id, host=host,
                                        raw_ref=raw_ref)
                if k in EXT_KIND_ALIASES and isinstance(obj, dict):
                    out = parse_ext_record(obj, k, source_id=source_id, host=host,
                                           raw_ref=raw_ref)
                    return out or []
                return parse_record(obj, k if k != "auto" else "json", source_id=source_id,
                                    host=host, raw_ref=raw_ref)
        if k in EXT_KIND_ALIASES:
            out = parse_ext_record(s, k, source_id=source_id, host=host, raw_ref=raw_ref)
            return out or []
        if k in ("auth", "auth.log", "secure", "sshd"):
            ev = parse_auth_line(s, host=host, source_id=source_id or "auth", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "syslog":
            ev = parse_syslog_line(s, host=host, source_id=source_id or "syslog", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "auditd":
            ev = parse_auditd_line(s, source_id=source_id or "auditd", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "cef":
            ev = parse_cef_line(s, source_id=source_id or "cef", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "leef":
            ev = parse_leef_line(s, source_id=source_id or "leef", raw_ref=raw_ref)
            return [ev] if ev else []
        if k in ("zeek", "zeek-log"):
            return parse_zeek_log(s, "", source_id=source_id, raw_ref=raw_ref)
        if k == "auto":
            ev = parse_auth_line(s, host=host, source_id=source_id or "auth", raw_ref=raw_ref)
            if ev:
                return [ev]
            # only structurally valid syslog lines are accepted in auto mode;
            # unstructured garbage is left unparsed so the pipeline dead-letters it
            if _SYSLOG_RE.match(s):
                ev = parse_syslog_line(s, host=host, source_id=source_id or "syslog",
                                       raw_ref=raw_ref)
                return [ev] if ev else []
            return []
        ev = parse_syslog_line(s, host=host, source_id=source_id or k, raw_ref=raw_ref)
        return [ev] if ev else []
    if isinstance(record, dict):
        if k == "auto":
            out = parse_ext_auto(record, source_id=source_id, raw_ref=raw_ref)
            if out:
                return out
        canon = EXT_KIND_ALIASES.get(k)
        if canon:
            out = parse_ext_record(record, k, source_id=source_id, host=host, raw_ref=raw_ref)
            return out or []
        if k == "journald":
            ev = parse_journald_json(record, source_id=source_id or "journald", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "osquery":
            ev = parse_osquery_json(record, source_id=source_id or "osquery", raw_ref=raw_ref)
            return [ev] if ev else []
        if k in ("suricata", "eve", "suricata-eve"):
            ev = parse_suricata_eve(record, source_id=source_id or "suricata", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "wazuh":
            ev = parse_wazuh_alert(record, source_id=source_id or "wazuh", raw_ref=raw_ref)
            return [ev] if ev else []
        if k in ("elastic", "ecs"):
            ev = parse_elastic_ecs(record, source_id=source_id or "elastic", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "cloudtrail":
            ev = parse_cloudtrail_record(record, source_id=source_id or "cloudtrail", raw_ref=raw_ref)
            return [ev] if ev else []
        if k == "traffic":
            ev = parse_traffic_exchange(record, source_id=source_id or "traffic")
            return [ev] if ev else []
        ev = parse_generic_json(record, source_id=source_id or "json", source_kind=k,
                                raw_ref=raw_ref)
        return [ev] if ev else []
    return []


def _ingest_events(store, events: list[dict], engine=None, *, source_id: str = "") -> dict:
    if engine is not None:
        return engine.ingest(events, source_id=source_id)
    # Store-only path (still deterministic dedupe ids + source bookkeeping).
    out = []
    for ev in events:
        if not ev.get("id"):
            ev["id"] = event_dedupe_id(ev.get("source_id", ""), ev.get("ts", 0),
                                       ev.get("raw_preview", ""), ev.get("host", ""),
                                       ev.get("user", ""), ev.get("action", ""))
        out.append(ev)
    ids = store.add_events(out)
    sid = source_id or (out[0].get("source_id", "") if out else "")
    if sid:
        if not store.get_source(sid):
            store.upsert_source(sid, out[0].get("source_kind", "file") if out else "file", sid)
        store.touch_source(sid, added=len(ids))
    return {"events": len(ids), "event_ids": ids, "detections": [], "alerts": [], "out_of_scope": []}


def ingest_lines(store, lines, *, kind: str = "auto", source_id: str = "", engine=None,
                 host: str = "", raw_ref: str = "") -> dict:
    """Normalize raw log lines / JSON records, persist and run detection."""
    events: list[dict] = []
    sid = source_id or (kind or "auto")
    for idx, line in enumerate(lines or []):
        ref = f"{raw_ref}:{idx}" if raw_ref else ""
        for ev in parse_record(line, kind, source_id=sid, host=host, raw_ref=ref):
            if not ev.get("id"):
                ev["id"] = event_dedupe_id(sid, ev.get("ts", 0), ev.get("raw_preview", ""),
                                           ev.get("host", ""), ev.get("user", ""), ev.get("action", ""))
            events.append(ev)
    return _ingest_events(store, events, engine, source_id=sid)


def ingest_file(store, path, *, kind: str = "auto", source_id: str = "", engine=None,
                host: str = "", max_bytes: int = 20_000_000) -> dict:
    """Ingest a local log file (regular file only; bounded read)."""
    p = os.path.realpath(str(path))
    if not os.path.isfile(p):
        raise FileNotFoundError(f"telemetry file not found: {path}")
    if os.path.getsize(p) > max_bytes:
        raise ValueError(f"telemetry file too large (>{max_bytes} bytes): {path}")
    with open(p, "r", errors="replace") as f:
        lines = f.read().splitlines()
    sid = source_id or os.path.basename(p)
    if kind == "auto":
        base = os.path.basename(p).lower()
        if "auth" in base or "secure" in base:
            kind = "auth"
        elif "audit" in base:
            kind = "auditd"
        elif base.endswith((".json", ".jsonl", ".ndjson")):
            kind = "auto"
        elif "zeek" in base or base.endswith(".log"):
            kind = "syslog"
        else:
            kind = "syslog"
    res = ingest_lines(store, lines, kind=kind, source_id=sid, engine=engine,
                       host=host, raw_ref=os.path.basename(p))
    if not store.get_source(sid):
        store.upsert_source(sid, kind, sid, config={"path": p})
    store.touch_source(sid, added=int(res.get("events") or 0))
    return res


def ingest_traffic(store, traffic_store, *, engine=None, assessment_id: str = "",
                   limit: int = 500) -> dict:
    """Normalize captured HTTP exchanges into security events."""
    exchanges = store.list_exchanges(assessment_id, limit=limit) if assessment_id else \
        store.list_exchanges(None, limit=limit)
    events = []
    for ex in exchanges:
        body = ""
        try:
            if traffic_store is not None:
                full = traffic_store.exchange_full(ex["id"])
                body = (full.get("resp_body") or "")[:2000]
        except Exception:
            pass
        for ev in parse_record(ex, "traffic", source_id="traffic"):
            if body and "resp_preview" in (ev.get("metadata") or {}):
                ev["metadata"]["resp_preview"] = body[:500]
            ev["assessment_id"] = ex.get("assessment_id", "")
            if not ev.get("id"):
                ev["id"] = event_dedupe_id("traffic", ev.get("ts", 0), ex.get("id", ""))
            events.append(ev)
    return _ingest_events(store, events, engine, source_id="traffic")


def fetch_wazuh_alerts(base_url: str, username: str = "", password: str = "",
                       *, limit: int = 100, verify_tls: bool = True, timeout: float = 10.0) -> list[dict]:
    """Read-only pull from a Wazuh REST API (GET /alerts). TLS verification is
    never disabled; credentials are only sent as HTTP Basic auth over HTTPS."""
    base = (base_url or "").rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("Wazuh connector requires an https:// base URL")
    url = f"{base}/alerts?limit={int(limit)}"
    req = urllib.request.Request(url, method="GET")
    if username:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    req.add_header("Accept", "application/json")
    import ssl
    ctx = ssl.create_default_context()
    if not verify_tls:
        raise ValueError("refusing to disable TLS verification for Wazuh connector")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310
        data = json.loads(r.read().decode("utf-8", errors="replace") or "{}")
    items = data.get("data", {}).get("affected_items") if isinstance(data.get("data"), dict) else data
    return [a for a in (items or []) if isinstance(a, dict)]
