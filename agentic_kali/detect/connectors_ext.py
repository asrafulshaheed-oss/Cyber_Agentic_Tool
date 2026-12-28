"""Extended telemetry connectors -> canonical security events.

Part of the pluggable connector layer (see ``connectors.py``).  Every parser
is a pure function: raw record (dict / XML string / JSON string) -> event or
``None``.  Supported extended sources:

Windows:   Windows Security Events (JSON or XML / WEF), Sysmon, PowerShell
           operational logs, Windows Defender, Microsoft Defender XDR.
Identity:  Microsoft Entra ID sign-in logs and directory audit events.
Cloud:     Microsoft 365 Unified Audit Log, Azure Activity Log, GCP Cloud
           Audit Logs (also AWS CloudTrail in ``connectors.py``).
Container: Docker / container runtime events, Kubernetes audit logs.
Platforms: Splunk HEC / search export wrappers, Microsoft Sentinel
           (Log Analytics) rows.

All field names follow the documented vendor export schemas and are reduced
to the canonical OCSF-style event in ``detect.schema``.  Unknown shapes return
``None`` so the caller can fall back to the generic JSON parser.
"""
from __future__ import annotations

import base64
import json
import os
import re
import xml.etree.ElementTree as ET

from .schema import (canonical_event, extract_ip, normalize_severity,
                     parse_timestamp, redact_preview)


def _base(source_id: str, source_kind: str, **kw) -> dict:
    kw.setdefault("source_id", source_id)
    kw.setdefault("source_kind", source_kind)
    kw.setdefault("provenance", source_kind or "log")
    kw.setdefault("confidence", 0.6)
    return canonical_event(**kw)


def _snake(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(s or "").lower()).strip("_")


def _dig(obj, path: str, default=""):
    cur = obj
    for p in str(path).split("."):
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return default if cur in (None, "") else cur


def _as_int(v, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default


def _basename(path: str) -> str:
    return os.path.basename(str(path or "").replace("\\", "/"))


def _truncate(value, limit: int = 600) -> str:
    s = value if isinstance(value, str) else json.dumps(value, default=str)
    return s[:limit]


def _ip(value: str) -> str:
    s = str(value or "").strip()
    if not s or s in ("-", "::1", "127.0.0.1", "0.0.0.0"):
        return ""
    return extract_ip(s)


# ===========================================================================
# Windows: Security events, Sysmon (WEF XML is converted to a dict first)
# ===========================================================================
_WIN_SECURITY_EVENTS = {
    104: ("log_cleared", "audit", "high", "T1070.001", "success"),
    1102: ("audit_log_cleared", "audit", "high", "T1070.001", "success"),
    4624: ("logon_success", "authentication", "low", "T1078", "success"),
    4625: ("logon_failure", "authentication", "medium", "T1110", "failure"),
    4634: ("logoff", "authentication", "info", "", "success"),
    4647: ("logoff", "authentication", "info", "", "success"),
    4648: ("explicit_credentials_logon", "authentication", "medium", "T1078", "success"),
    4672: ("special_privileges_assigned", "authentication", "medium", "T1548", "success"),
    4688: ("process_creation", "process", "low", "", "success"),
    4689: ("process_termination", "process", "info", "", "success"),
    4697: ("service_installed", "process", "high", "T1543.003", "success"),
    4698: ("scheduled_task_created", "process", "high", "T1053.005", "success"),
    4699: ("scheduled_task_deleted", "process", "medium", "T1053.005", "success"),
    4700: ("scheduled_task_enabled", "process", "medium", "T1053.005", "success"),
    4701: ("scheduled_task_disabled", "process", "medium", "T1053.005", "success"),
    4702: ("scheduled_task_updated", "process", "medium", "T1053.005", "success"),
    4719: ("audit_policy_changed", "audit", "high", "T1562.002", "success"),
    4720: ("user_created", "identity", "high", "T1136.001", "success"),
    4722: ("user_enabled", "identity", "medium", "T1098", "success"),
    4723: ("password_change", "identity", "medium", "T1098", "success"),
    4724: ("password_reset", "identity", "high", "T1098", "success"),
    4725: ("user_disabled", "identity", "medium", "", "success"),
    4726: ("user_deleted", "identity", "medium", "T1531", "success"),
    4728: ("group_member_added", "identity", "medium", "T1098", "success"),
    4732: ("group_member_added", "identity", "medium", "T1098", "success"),
    4738: ("user_account_changed", "identity", "medium", "T1098", "success"),
    4740: ("account_locked_out", "authentication", "medium", "T1110", "failure"),
    4756: ("group_member_added", "identity", "medium", "T1098", "success"),
    4767: ("account_unlocked", "identity", "low", "", "success"),
    4768: ("kerberos_tgt_requested", "authentication", "low", "T1558", "success"),
    4769: ("kerberos_service_ticket_requested", "authentication", "low", "T1558.001", "success"),
    4771: ("kerberos_preauth_failed", "authentication", "medium", "T1110", "failure"),
    4776: ("ntlm_validation", "authentication", "low", "T1110", "success"),
    4946: ("firewall_rule_changed", "audit", "medium", "T1562.004", "success"),
    4947: ("firewall_rule_changed", "audit", "medium", "T1562.004", "success"),
    4948: ("firewall_rule_changed", "audit", "medium", "T1562.004", "success"),
    4950: ("firewall_setting_changed", "audit", "medium", "T1562.004", "success"),
    5140: ("network_share_accessed", "network", "medium", "T1021.002", "success"),
    5145: ("network_share_accessed", "network", "low", "T1021.002", "success"),
    7045: ("service_installed", "process", "high", "T1543.003", "success"),
}

_SYSMON_EVENTS = {
    1: "process_creation", 2: "file_creation_time_changed", 3: "network_connection",
    4: "sysmon_state_changed", 5: "process_terminated", 6: "driver_loaded",
    7: "image_loaded", 8: "remote_thread_created", 9: "raw_access_read",
    10: "process_accessed", 11: "file_created", 12: "registry_object_create",
    13: "registry_value_set", 14: "registry_object_rename", 15: "file_stream_created",
    16: "sysmon_config_changed", 17: "pipe_created", 18: "pipe_connected",
    19: "wmi_event_filter", 20: "wmi_event_consumer", 21: "wmi_event_consumer",
    22: "dns_query", 23: "file_delete", 24: "clipboard_change", 25: "process_tampering",
    26: "file_delete_detected", 255: "sysmon_error",
}

_HIGH_RISK_WIN_TECH = {"T1003", "T1003.001", "T1059.004", "T1136", "T1136.001",
                       "T1105", "T1027", "T1543", "T1543.003", "T1070", "T1070.001"}


def _win_context(obj: dict) -> dict:
    """Extract common Windows event fields from Winlogbeat ECS or flat JSON."""
    win = obj.get("winlog") if isinstance(obj.get("winlog"), dict) else {}
    evd = win.get("event_data") if isinstance(win.get("event_data"), dict) else {}
    if not evd and isinstance(obj.get("EventData"), dict):
        evd = obj["EventData"]
    evctx = obj.get("event") if isinstance(obj.get("event"), dict) else {}
    host_d = obj.get("host") if isinstance(obj.get("host"), dict) else {}
    user_d = win.get("user") if isinstance(win.get("user"), dict) else {}

    def get(*names):
        for n in names:
            if n in evd and evd[n] not in (None, ""):
                return evd[n]
            if n in win and win[n] not in (None, ""):
                return win[n]
            if n in evctx and evctx[n] not in (None, ""):
                return evctx[n]
            if n in obj and obj[n] not in (None, ""):
                return obj[n]
        return ""

    eid = _as_int(get("event_id", "EventID", "EventCode", "code"))
    host = str(get("computer_name", "Computer", "host_name") or host_d.get("name") or "")
    channel = str(get("channel", "Channel") or "")
    ts = get("@timestamp", "TimeCreated", "TimeGenerated", "time", "timestamp", "ts")
    provider = str(get("provider_name", "Provider_Name", "ProviderName", "Provider") or "")
    user = str(get("TargetUserName", "SubjectUserName", "User", "user_name") or
               user_d.get("name") or obj.get("user") or "")
    return {"eid": eid, "host": host, "channel": channel, "ts": ts,
            "provider": provider, "user": user, "evd": evd, "win": win,
            "obj": obj, "get": get}


def _hash_from_field(value) -> str:
    s = str(value or "")
    m = re.search(r"SHA256=([0-9A-Fa-f]{64})", s)
    if m:
        return m.group(1).lower()
    m = re.search(r"\b([0-9A-Fa-f]{64})\b", s)
    return m.group(1).lower() if m else ""


def parse_windows_event(obj: dict, *, source_id: str = "windows-security",
                        raw_ref: str = "") -> dict | None:
    """Parse Windows Security/System event JSON (flat or Winlogbeat ECS)."""
    if not isinstance(obj, dict):
        return None
    ctx = _win_context(obj)
    eid, get = ctx["eid"], ctx["get"]
    action, category, sev, tech, outcome = _WIN_SECURITY_EVENTS.get(
        eid, (f"windows_event_{eid}", "generic", "info", "", "success"))
    target_user = str(get("TargetUserName", "UserName") or "")
    subject_user = str(get("SubjectUserName", "SubjectUserName") or "")
    user = target_user or subject_user or ctx["user"]
    ip = _ip(str(get("IpAddress", "ClientAddress", "SourceIp", "WorkstationIP") or ""))
    logon_type = str(get("LogonType", "LogonTypeName") or "")
    proc = str(get("NewProcessName", "ProcessName", "ImagePath", "Image") or "")
    cmd = str(get("CommandLine", "ProcessCommandLine") or "")
    parent = str(get("ParentProcessName", "ParentImage") or "")
    target_server = str(get("TargetServerName", "WorkstationName", "TargetUserName") or "")
    if eid == 4688 and cmd:
        from .connectors import _cmd_technique
        tech = _cmd_technique(cmd)
        sev = "medium" if tech in _HIGH_RISK_WIN_TECH else "low"
        proc = proc or _basename(cmd.split()[0]) if cmd.strip() else proc
    if eid == 4624:
        if user.endswith("$") or user.upper() in ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE",
                                                   "ANONYMOUS LOGON"):
            sev = "info"
        else:
            sev = "low"
    if eid in (4728, 4732, 4756):
        group = str(get("TargetUserName", "GroupName") or "")
        member = str(get("MemberName", "MemberSid") or "")
        if any(g in group.lower() for g in ("admin", "domain admins", "enterprise admins")):
            sev, tech = "high", "T1098"
        target_server = member or group
    if eid in (1102, 104):
        user = subject_user or ctx["user"]
    metadata = {
        "windows_event_id": eid, "channel": ctx["channel"], "provider": ctx["provider"],
        "logon_type": logon_type, "target_user": target_user, "subject_user": subject_user,
        "command_line": cmd[:1000], "parent_process": parent,
        "process": proc, "ip_address": str(get("IpAddress") or ""),
        "workstation": str(get("WorkstationName") or ""),
        "share_name": str(get("ShareName") or ""), "relative_target": str(get("RelativeTargetName") or ""),
        "service_name": str(get("ServiceName") or get("param1") or ""),
        "group_name": str(get("TargetUserName") or "") if eid in (4728, 4732, 4756) else "",
        "member_name": str(get("MemberName") or ""),
        "status": str(get("Status", "SubStatus") or ""),
        "logon_process": str(get("LogonProcessName") or ""),
    }
    message = (f"Windows {ctx['channel'] or 'event'} {eid} {action}: {user or 'unknown'}"
               f"{' from ' + ip if ip else ''}{' on ' + target_server if target_server and target_server != user else ''}")
    return _base(source_id, "windows-security", ts=parse_timestamp(ctx["ts"]),
                 host=ctx["host"], asset=ctx["host"] or ip, category=category,
                 action=action, outcome=outcome, severity=sev, user=user,
                 process=_basename(proc) or proc, src_ip=ip,
                 dst_ip=_ip(str(get("TargetServerName") or "")),
                 technique=tech, confidence=0.65, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=message, metadata=metadata)


def parse_sysmon_event(obj: dict, *, source_id: str = "sysmon",
                       raw_ref: str = "") -> dict | None:
    """Parse a Sysmon event (Winlogbeat ECS or flat EventData JSON)."""
    if not isinstance(obj, dict):
        return None
    ctx = _win_context(obj)
    eid, get = ctx["eid"], ctx["get"]
    action = _SYSMON_EVENTS.get(eid, f"sysmon_event_{eid}")
    host = ctx["host"]
    user = str(get("User", "TargetUserName") or ctx["user"] or "")
    image = str(get("Image", "SourceImage") or "")
    proc = _basename(image)
    ts = parse_timestamp(ctx["ts"])
    common = dict(ts=ts, host=host, asset=host, user=user,
                  raw_ref=raw_ref,
                  raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                  metadata={"windows_event_id": eid, "channel": ctx["channel"] or "Sysmon",
                            "sysmon_event": action})
    meta = common["metadata"]
    if eid == 1:
        cmd = str(get("CommandLine") or "")
        tech = ""
        if cmd:
            from .connectors import _cmd_technique
            tech = _cmd_technique(cmd)
        sev = "medium" if tech in _HIGH_RISK_WIN_TECH else "low"
        meta.update({"image": image, "command_line": cmd[:1000],
                     "parent_image": str(get("ParentImage") or ""),
                     "parent_command_line": str(get("ParentCommandLine") or "")[:500],
                     "process_guid": str(get("ProcessGuid") or ""),
                     "process_id": str(get("ProcessId") or ""),
                     "current_directory": str(get("CurrentDirectory") or ""),
                     "integrity_level": str(get("IntegrityLevel") or ""),
                     "original_file_name": str(get("OriginalFileName") or "")})
        return _base(source_id, "sysmon", category="process", action=action,
                     outcome="success", severity=sev, process=proc,
                     process_hash=_hash_from_field(get("Hashes")), technique=tech,
                     confidence=0.65, message=f"Sysmon process creation: {image} :: {cmd[:300]}",
                     **common)
    if eid == 2:
        meta.update({"target_filename": str(get("TargetFilename") or ""), "image": image})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity="low",
                     process=proc, technique="T1070.006", confidence=0.6,
                     message=f"Sysmon file creation time changed: {get('TargetFilename')}", **common)
    if eid == 3:
        dst_ip = _ip(str(get("DestinationIp") or ""))
        meta.update({"image": image, "protocol": str(get("Protocol") or ""),
                     "source_ip": str(get("SourceIp") or ""),
                     "destination_hostname": str(get("DestinationHostname") or ""),
                     "initiated": str(get("Initiated") or "")})
        return _base(source_id, "sysmon", category="network", action=action, outcome="success", severity="low",
                     process=proc, src_ip=_ip(str(get("SourceIp") or "")), dst_ip=dst_ip,
                     src_port=_as_int(get("SourcePort")), dst_port=_as_int(get("DestinationPort")),
                     protocol=str(get("Protocol") or "").lower(), technique="T1071",
                     confidence=0.55,
                     message=f"Sysmon network connection: {image} -> {dst_ip}:{get('DestinationPort')}",
                     **common)
    if eid == 4:
        meta.update({"state": str(get("State") or ""), "version": str(get("Version") or "")})
        return _base(source_id, "sysmon", category="audit", action=action, outcome="success", severity="info",
                     confidence=0.5, message=f"Sysmon service state: {get('State')}", **common)
    if eid == 5:
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="info",
                     process=proc, confidence=0.5, message=f"Sysmon process terminated: {image}",
                     **common)
    if eid == 6:
        meta.update({"image_loaded": str(get("ImageLoaded") or ""),
                     "signed": str(get("Signed") or ""), "signature": str(get("Signature") or ""),
                     "hashes": str(get("Hashes") or "")})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="medium",
                     process=_basename(get("ImageLoaded")), process_hash=_hash_from_field(get("Hashes")),
                     confidence=0.6, message=f"Sysmon driver loaded: {get('ImageLoaded')}", **common)
    if eid == 7:
        meta.update({"image_loaded": str(get("ImageLoaded") or ""),
                     "signed": str(get("Signed") or ""), "signature": str(get("Signature") or "")})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="low",
                     process=proc, process_hash=_hash_from_field(get("Hashes")), confidence=0.5,
                     message=f"Sysmon image loaded: {get('ImageLoaded')} by {image}", **common)
    if eid == 8:
        meta.update({"source_image": image, "target_image": str(get("TargetImage") or ""),
                     "start_address": str(get("StartAddress") or ""),
                     "start_module": str(get("StartModule") or ""),
                     "start_function": str(get("StartFunction") or "")})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="high",
                     process=proc, technique="T1055.003", confidence=0.75,
                     message=f"Sysmon remote thread: {image} -> {get('TargetImage')}", **common)
    if eid == 9:
        meta.update({"device": str(get("Device") or "")})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity="medium",
                     process=proc, technique="T1006", confidence=0.65,
                     message=f"Sysmon raw volume access: {image} on {get('Device')}", **common)
    if eid == 10:
        target_image = str(get("TargetImage") or "")
        is_lsass = "lsass" in target_image.lower()
        meta.update({"source_image": image, "target_image": target_image,
                     "granted_access": str(get("GrantedAccess") or ""),
                     "call_trace": str(get("CallTrace") or "")[:500]})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success",
                     severity="high" if is_lsass else "medium", process=proc,
                     technique="T1003.001" if is_lsass else "T1055",
                     confidence=0.8 if is_lsass else 0.6,
                     message=f"Sysmon process access: {image} -> {target_image} "
                             f"({get('GrantedAccess')})", **common)
    if eid == 11:
        meta.update({"target_filename": str(get("TargetFilename") or ""), "image": image,
                     "creation_utc_time": str(get("CreationUtcTime") or "")})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity="low",
                     process=proc, confidence=0.55,
                     message=f"Sysmon file created: {get('TargetFilename')} by {image}", **common)
    if eid in (12, 13, 14):
        target_object = str(get("TargetObject") or "")
        run_key = bool(re.search(r"\\(Run|RunOnce|Services|Winlogon)\\", target_object, re.I))
        tech = "T1547.001" if run_key else "T1112"
        sev = "medium" if run_key else "low"
        meta.update({"event_type": str(get("EventType") or ""),
                     "target_object": target_object, "details": str(get("Details") or "")[:600],
                     "image": image, "new_name": str(get("NewName") or "")})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity=sev,
                     process=proc, technique=tech, confidence=0.6,
                     message=f"Sysmon registry {action}: {target_object} ({get('Details')})"[:500],
                     **common)
    if eid == 15:
        meta.update({"target_filename": str(get("TargetFilename") or ""),
                     "image": image, "hash": str(get("Hash") or "")})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity="medium",
                     process=proc, process_hash=_hash_from_field(get("Hash")),
                     technique="T1564.004", confidence=0.65,
                     message=f"Sysmon file stream created: {get('TargetFilename')}", **common)
    if eid in (17, 18):
        meta.update({"pipe_name": str(get("PipeName") or ""), "image": image})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="medium",
                     process=proc, confidence=0.55,
                     message=f"Sysmon named pipe {action}: {get('PipeName')} ({image})", **common)
    if eid == 22:
        meta.update({"query_name": str(get("QueryName") or ""), "image": image,
                     "query_results": _truncate(get("QueryResults"), 500),
                     "query_status": str(get("QueryStatus") or "")})
        return _base(source_id, "sysmon", category="dns", action=action, outcome="success", severity="low",
                     process=proc, technique="T1071.004", confidence=0.55,
                     message=f"Sysmon DNS query: {image} -> {get('QueryName')}", **common)
    if eid in (23, 26):
        meta.update({"target_filename": str(get("TargetFilename") or ""), "image": image,
                     "archived": str(get("Archived") or "")})
        return _base(source_id, "sysmon", category="file", action=action, outcome="success", severity="medium",
                     process=proc, technique="T1070.004", confidence=0.6,
                     message=f"Sysmon file deleted: {get('TargetFilename')} ({image})", **common)
    if eid == 25:
        meta.update({"image": image, "type": str(get("Type") or "")})
        return _base(source_id, "sysmon", category="process", action=action, outcome="success", severity="high",
                     process=proc, technique="T1055", confidence=0.75,
                     message=f"Sysmon process tampering detected: {image}", **common)
    meta.update({"image": image})
    return _base(source_id, "sysmon", category="generic", action=action, outcome="success", severity="info",
                 process=proc, confidence=0.45, message=f"Sysmon event {eid}: {action}", **common)


def _win_fields_xml(xml_text: str) -> dict | None:
    """Convert a Windows Event Log XML document to the flat JSON shape."""
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return None

    def strip_ns(tag: str) -> str:
        return tag.split("}", 1)[1] if "}" in tag else tag

    out: dict = {}
    data: dict = {}
    for el in root.iter():
        tag = strip_ns(el.tag)
        if tag == "EventID" and el.text:
            out["EventID"] = el.text.strip()
        elif tag == "Computer" and el.text:
            out["Computer"] = el.text.strip()
        elif tag == "Channel" and el.text:
            out["Channel"] = el.text.strip()
        elif tag == "TimeCreated":
            st = el.attrib.get("SystemTime") or ""
            if st:
                out["TimeCreated"] = st
        elif tag == "Provider":
            name = el.attrib.get("Name") or ""
            if name:
                out["Provider"] = name
        elif tag == "Data":
            name = el.attrib.get("Name") or ""
            if name:
                data[name] = el.text or ""
            elif el.text and el.text.strip():
                data[f"Data{len(data)}"] = el.text.strip()
        elif tag == "Execution" and el.attrib.get("ProcessID"):
            out["ExecutionProcessID"] = el.attrib.get("ProcessID")
    if not out.get("EventID"):
        return None
    out["EventData"] = data
    return out


# ===========================================================================
# PowerShell operational logs
# ===========================================================================
_PS_DEFENSE_RE = re.compile(
    r"(set-mppreference|add-mppreference|disableantispyware|disableantivirus|"
    r"disablebehaviormonitoring|disableioavprotection|disableblockatfirstsight|"
    r"amsiutils|amsiinitfailed|amsicontext|set-executionpolicy\s+(unrestricted|bypass)|"
    r"-executionpolicy\s+(bypass|unrestricted))", re.I)
_PS_ENCODED_RE = re.compile(
    r"(-enc\b|-encodedcommand|frombase64string|\[convert\]::frombase64)", re.I)
_PS_DOWNLOAD_RE = re.compile(
    r"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|"
    r"start-bitstransfer|net\.webclient|bitsadmin|certutil\s+.*-urlcache)", re.I)
_PS_IEX_RE = re.compile(r"(\biex\b|invoke-expression)", re.I)
_PS_CRED_RE = re.compile(
    r"(mimikatz|sekurlsa|lsass|invoke-mimikatz|get-credential|vaultcmd|cmdkey)", re.I)
_PS_LATERAL_RE = re.compile(
    r"(invoke-command|enter-pssession|new-pssession|winrs\b)", re.I)
_PS_PERSIST_RE = re.compile(
    r"(register-scheduledtask|schtasks(\.exe)?\s+.*/?create|new-service|"
    r"sc(\.exe)?\s+create|currentversion\\run)", re.I)
_PS_REVERSE_RE = re.compile(
    r"(new-object\s+(system\.)?net\.sockets\.tcpclient|tcpclient|/dev/tcp|bash\s+-i|"
    r"nc\s+.*-e)", re.I)


def _powershell_eval(script: str) -> tuple[str, str, list[str]]:
    """Return (severity, primary technique, tags) for a PowerShell script."""
    tags: list[str] = []
    if _PS_DEFENSE_RE.search(script):
        tags.append("defense_evasion")
    if _PS_CRED_RE.search(script):
        tags.append("credential_access")
    if _PS_DOWNLOAD_RE.search(script):
        tags.append("download")
    if _PS_REVERSE_RE.search(script):
        tags.append("reverse_shell")
    if _PS_LATERAL_RE.search(script):
        tags.append("lateral_movement")
    if _PS_PERSIST_RE.search(script):
        tags.append("persistence")
    if _PS_ENCODED_RE.search(script):
        tags.append("encoded")
    if _PS_IEX_RE.search(script):
        tags.append("invoke_expression")
    if "defense_evasion" in tags:
        return "high", "T1562.001", tags
    if "credential_access" in tags:
        return "high", "T1003.001", tags
    if "reverse_shell" in tags:
        return "high", "T1059.001", tags
    if "download" in tags:
        return "high", "T1105", tags
    if "lateral_movement" in tags:
        return "medium", "T1021.006", tags
    if "persistence" in tags:
        return "high", "T1053.005", tags
    if "encoded" in tags or "invoke_expression" in tags:
        return "high", "T1059.001", tags
    return "medium", "T1059.001", tags


def parse_powershell_event(obj: dict, *, source_id: str = "powershell",
                           raw_ref: str = "") -> dict | None:
    """Parse PowerShell Operational log events (400/403/4103/4104/...)."""
    if not isinstance(obj, dict):
        return None
    ctx = _win_context(obj)
    eid, get = ctx["eid"], ctx["get"]
    ts = parse_timestamp(ctx["ts"])
    user = str(get("UserId", "User", "user_id", "AccountName") or ctx["user"] or "")
    host = ctx["host"]
    base_meta = {"windows_event_id": eid, "channel": ctx["channel"] or "PowerShell",
                 "provider": ctx["provider"], "user_id": user}
    if eid == 4104:
        script = str(get("ScriptBlockText", "ScriptBlock", "Payload") or "")
        sev, tech, tags = _powershell_eval(script)
        path = str(get("Path", "ScriptBlockPath") or "")
        base_meta.update({
            "script_block_id": str(get("ScriptBlockId") or ""),
            "script_block_path": path,
            "message_number": str(get("MessageNumber") or ""),
            "message_total": str(get("MessageTotal") or ""),
            "script_length": len(script),
            "script_excerpt": script[:800],
            "tags": tags,
        })
        return _base(source_id, "powershell", ts=ts, host=host, asset=host,
                     category="process", action="script_block", outcome="success",
                     severity=sev, user=user, process="powershell.exe", technique=tech,
                     confidence=0.75 if sev == "high" else 0.6, raw_ref=raw_ref,
                     raw_preview=redact_preview(script[:1800] or json.dumps(obj, default=str)[:1800]),
                     message=f"PowerShell script block ({len(script)} chars, tags={','.join(tags) or 'none'}): "
                             f"{script[:300]}",
                     metadata=base_meta)
    if eid == 4103:
        payload = str(get("Payload") or "")
        base_meta.update({"payload": payload[:800], "context_info": str(get("ContextInfo") or "")[:400],
                          "command": str(get("CommandName") or get("Command") or "")[:200]})
        return _base(source_id, "powershell", ts=ts, host=host, asset=host,
                     category="process", action="module_log", outcome="success", severity="low",
                     user=user, process="powershell.exe", technique="T1059.001", confidence=0.55,
                     raw_ref=raw_ref,
                     raw_preview=redact_preview(payload[:1800] or json.dumps(obj, default=str)[:1800]),
                     message=f"PowerShell module log: {payload[:300]}", metadata=base_meta)
    if eid in (400, 403, 600):
        action = "engine_start" if eid == 400 else "engine_stop" if eid == 403 else "provider_start"
        return _base(source_id, "powershell", ts=ts, host=host, asset=host,
                     category="process", action=action, outcome="success", severity="info",
                     user=user, process="powershell.exe", technique="T1059.001", confidence=0.45,
                     raw_ref=raw_ref,
                     raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                     message=f"PowerShell engine event {eid}", metadata=base_meta)
    base_meta.update({"detail": str(get("Message", "detail") or "")[:500]})
    return _base(source_id, "powershell", ts=ts, host=host, asset=host,
                 category="process", action=f"powershell_event_{eid}", outcome="success",
                 severity="low", user=user, process="powershell.exe", technique="T1059.001",
                 confidence=0.5, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=f"PowerShell event {eid}", metadata=base_meta)


# ===========================================================================
# Windows Defender + Microsoft Defender XDR
# ===========================================================================
_DEFENDER_EVENTS = {
    1006: ("defender_malware_detected", "malware", "high", "T1204.002"),
    1007: ("defender_malware_action", "malware", "medium", "T1204.002"),
    1015: ("defender_behavior_detected", "malware", "high", "T1204.002"),
    1116: ("defender_malware_detected", "malware", "high", "T1204.002"),
    1117: ("defender_malware_action", "malware", "medium", "T1204.002"),
    1118: ("defender_malware_detected", "malware", "high", "T1204.002"),
    1119: ("defender_malware_action", "malware", "medium", "T1204.002"),
    5001: ("defender_config_changed", "audit", "medium", "T1562.001"),
    5007: ("defender_config_changed", "audit", "medium", "T1562.001"),
    5010: ("defender_config_changed", "audit", "medium", "T1562.001"),
    5012: ("defender_config_changed", "audit", "medium", "T1562.001"),
}


def _defender_threat_tech(threat: str, path: str, process: str) -> str:
    blob = f"{threat} {path} {process}".lower()
    if any(k in blob for k in ("mimikatz", "lsass", "credential")):
        return "T1003"
    if "powershell" in blob or blob.strip().endswith(".ps1"):
        return "T1059.001"
    if "ransom" in blob:
        return "T1486"
    if any(k in blob for k in (".vbs", "wscript", "cscript", ".js")):
        return "T1059.005"
    return "T1204.002"


def _looks_defender_xdr(obj: dict) -> bool:
    if "ActionType" in obj and any(k in obj for k in ("DeviceName", "DeviceId",
                                                      "InitiatorProcessCommandLine")):
        return True
    if isinstance(obj.get("entities"), list) and any(
            k in obj for k in ("incidentId", "title", "alertWebUrl", "detectionSource")):
        return True
    if "title" in obj and "severity" in obj and any(
            k in obj for k in ("incidentId", "alertWebUrl", "determination", "classification")):
        return True
    return False


def _xdr_alert_technique(category: str, title: str) -> str:
    blob = f"{category} {title}".lower()
    if "credential" in blob or "lsass" in blob or "mimikatz" in blob:
        return "T1003"
    if "ransom" in blob:
        return "T1486"
    if "lateral" in blob:
        return "T1021"
    if "exfil" in blob:
        return "T1041"
    if "command and control" in blob or "command-and-control" in blob or "c2" in blob:
        return "T1071"
    if "phish" in blob or "email" in blob or "initial access" in blob:
        return "T1566"
    if "persistence" in blob:
        return "T1543"
    if "privilege" in blob:
        return "T1068"
    if "defense evasion" in blob or "evasion" in blob:
        return "T1562"
    if "discovery" in blob:
        return "T1087"
    if "execution" in blob:
        return "T1059"
    if "collection" in blob:
        return "T1005"
    if "impact" in blob:
        return "T1485"
    return "T1204.002" if title else ""


def _parse_defender_xdr(obj: dict, *, source_id: str, raw_ref: str = "") -> dict | None:
    if "ActionType" in obj and not ("title" in obj and "entities" in obj):
        at = str(obj.get("ActionType") or "")
        atl = at.lower()
        host = str(obj.get("DeviceName") or obj.get("DeviceId") or "")
        user = str(obj.get("AccountName") or obj.get("InitiatorAccountName") or
                   obj.get("AccountUpn") or obj.get("InitiatorAccountUpn") or "")
        fname = str(obj.get("FileName") or "")
        folder = str(obj.get("FolderPath") or "")
        cmdline = str(obj.get("ProcessCommandLine") or obj.get("InitiatorProcessCommandLine") or "")
        remote_ip = extract_ip(str(obj.get("RemoteIP") or ""))
        if "dns" in atl:
            category = "dns"
        elif any(k in atl for k in ("network", "connection", "url", "remote")):
            category = "network"
        elif any(k in atl for k in ("logon", "signin", "authentication", "token")):
            category = "authentication"
        elif any(k in atl for k in ("account", "user", "group", "role")):
            category = "identity"
        elif any(k in atl for k in ("registry",)):
            category = "file"
        elif any(k in atl for k in ("file",)):
            category = "file"
        elif any(k in atl for k in ("process", "powershell", "thread", "image", "inject",
                                    "openprocess", "command")):
            category = "process"
        elif any(k in atl for k in ("antivirus", "malware", "asr", "smartscreen", "ransom",
                                    "block", "alert")):
            category = "malware"
        else:
            category = "generic"
        if "lsass" in atl or "credential" in atl:
            tech, sev = "T1003.001", "high"
        elif "antivirus" in atl or "malware" in atl or "ransom" in atl:
            tech, sev = "T1204.002", "high"
        elif "powershell" in atl:
            tech, sev = "T1059.001", "medium"
        elif "dns" in atl:
            tech, sev = "T1071.004", "low"
        elif "remoteurl" in atl or "network" in atl or "connection" in atl:
            tech, sev = "T1071", "low"
        elif "logon" in atl:
            tech, sev = "T1078", "medium"
        elif "accountadded" in atl or "group" in atl and "add" in atl:
            tech, sev = "T1098", "medium"
        elif "thread" in atl or "inject" in atl or "openprocess" in atl:
            tech, sev = "T1055", "high"
        elif "process" in atl or "command" in atl:
            tech, sev = "T1059", "medium"
        elif "asr" in atl or "smartscreen" in atl or "block" in atl:
            tech, sev = "T1562.001", "medium"
        else:
            tech, sev = "", "low"
        action = "defender_" + (_snake(at) or "event")
        meta = {"xdr_table": str(obj.get("Type") or obj.get("type") or ""),
                "action_type": at, "device": host, "file_name": fname,
                "folder_path": folder, "process_command_line": cmdline[:800],
                "remote_ip": remote_ip, "remote_port": _as_int(obj.get("RemotePort")),
                "local_ip": str(obj.get("LocalIP") or ""),
                "sha256": str(obj.get("SHA256") or obj.get("InitiatorFileSha256") or ""),
                "report_id": str(obj.get("ReportId") or obj.get("ReportId") or ""),
                "additional_fields": _truncate(obj.get("AdditionalFields"), 400)}
        proc = _basename(fname) or _basename(cmdline.strip().split()[0]) if cmdline.strip() else _basename(fname)
        return _base(source_id, "defender-xdr",
                     ts=parse_timestamp(obj.get("Timestamp") or obj.get("TimeGenerated") or
                                        obj.get("@timestamp")),
                     host=host, asset=host or remote_ip or user, category=category,
                     action=action, outcome="detected", severity=sev, user=user,
                     process=proc, process_hash=str(obj.get("SHA256") or ""),
                     src_ip=extract_ip(str(obj.get("LocalIP") or "")), dst_ip=remote_ip,
                     dst_port=_as_int(obj.get("RemotePort")), technique=tech,
                     confidence=0.75, raw_ref=raw_ref,
                     raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                     message=f"Defender XDR {at}: {host} {fname} {cmdline[:200]}".strip(),
                     metadata=meta)
    # Alert / incident entity shape.
    title = str(obj.get("title") or obj.get("Title") or "")
    cat = str(obj.get("category") or obj.get("Category") or "")
    raw_sev = str(obj.get("severity") or obj.get("Severity") or "")
    sev = normalize_severity(raw_sev) if raw_sev else "medium"
    if not raw_sev:
        sev = "medium"
    entities = obj.get("entities") or obj.get("evidence") or []
    host = user = proc = remote_ip = ""
    ent_summary: list[dict] = []
    for ent in entities if isinstance(entities, list) else []:
        if not isinstance(ent, dict):
            continue
        et = str(ent.get("entityType") or ent.get("type") or ent.get("Type") or "").lower()
        name = str(ent.get("deviceName") or ent.get("hostName") or ent.get("accountName") or
                   ent.get("userPrincipalName") or ent.get("mailboxAddress") or
                   ent.get("fileName") or ent.get("url") or ent.get("ipAddress") or
                   ent.get("address") or ent.get("name") or ent.get("Name") or "")
        ent_summary.append({"type": et, "name": name[:200]})
        if et in ("device", "machine", "host") and not host:
            host = name
        elif et in ("account", "user", "mailbox") and not user:
            user = str(ent.get("accountName") or ent.get("userPrincipalName") or name)
        elif et == "process" and not proc:
            proc = _basename(str(ent.get("imageFile") or ent.get("fileName") or name))
        elif et == "ip" and not remote_ip:
            remote_ip = extract_ip(str(ent.get("ipAddress") or ent.get("address") or name))
    if isinstance(obj.get("entities"), list) and not host:
        for ent in obj["entities"]:
            if isinstance(ent, dict) and str(ent.get("entityType") or "").lower() in ("device", "account"):
                if str(ent.get("entityType")).lower() == "account":
                    user = user or str(ent.get("accountName") or "")
                else:
                    host = host or str(ent.get("deviceName") or "")
    tech = _xdr_alert_technique(cat, title)
    alert_id = str(obj.get("id") or obj.get("alertId") or obj.get("AlertId") or "")
    incident_id = str(obj.get("incidentId") or obj.get("incidentID") or obj.get("IncidentId") or "")
    meta = {"alert_id": alert_id, "incident_id": incident_id, "title": title,
            "category": cat, "status": str(obj.get("status") or ""),
            "classification": str(obj.get("classification") or ""),
            "determination": str(obj.get("determination") or ""),
            "detection_source": str(obj.get("detectionSource") or obj.get("providerName") or ""),
            "alert_url": str(obj.get("alertWebUrl") or ""),
            "first_event_time": str(obj.get("firstEventTime") or ""),
            "last_event_time": str(obj.get("lastEventTime") or ""),
            "created_time": str(obj.get("createdTime") or ""),
            "entities": ent_summary[:30]}
    return _base(source_id, "defender-xdr", ts=parse_timestamp(
                     obj.get("createdTime") or obj.get("firstEventTime") or
                     obj.get("lastEventTime") or obj.get("TimeGenerated")),
                 host=host, asset=host or user or remote_ip, category="ids_alert",
                 action="defender_xdr_alert", outcome="detected", severity=sev, user=user,
                 process=proc, dst_ip=remote_ip, technique=tech, confidence=0.85,
                 raw_ref=raw_ref, raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=f"Defender XDR alert: {title} [{cat}] ({sev})", metadata=meta)


def parse_defender_event(obj: dict, *, source_id: str = "windows-defender",
                         raw_ref: str = "") -> dict | None:
    """Parse Windows Defender events and Microsoft Defender XDR alerts."""
    if not isinstance(obj, dict):
        return None
    if _looks_defender_xdr(obj):
        return _parse_defender_xdr(obj, source_id=source_id, raw_ref=raw_ref)
    ctx = _win_context(obj)
    eid, get = ctx["eid"], ctx["get"]
    base_meta = {"windows_event_id": eid, "channel": ctx["channel"] or "Windows Defender"}
    if eid not in _DEFENDER_EVENTS:
        base_meta["detail"] = str(get("Message", "detail") or "")[:500]
        return _base(source_id, "windows-defender", ts=parse_timestamp(ctx["ts"]),
                     host=ctx["host"], asset=ctx["host"], category="audit",
                     action=f"defender_event_{eid}", outcome="success", severity="info",
                     user=ctx["user"], confidence=0.45, raw_ref=raw_ref,
                     raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                     message=f"Windows Defender event {eid}", metadata=base_meta)
    action, category, base_sev, base_tech = _DEFENDER_EVENTS[eid]
    threat = str(get("ThreatName", "threat_name", "Threat", "ThreatID") or "")
    path = str(get("Path", "File_Path", "Resources", "Resource") or "")
    proc_name = str(get("ProcessName", "Process_Name", "Process") or "")
    action_name = str(get("ActionName", "Action_Name", "Action") or "")
    raw_sev = str(get("Severity", "Severity_Name", "severity", "Level") or "")
    sev_map = {"severe": "high", "high": "high", "moderate": "medium", "medium": "medium",
               "low": "low", "informational": "info", "info": "info"}
    sev = sev_map.get(raw_sev.lower(), base_sev)
    tech = _defender_threat_tech(threat, path, proc_name) if threat else base_tech
    base_meta.update({"threat_name": threat, "threat_id": str(get("ThreatID", "Threat_ID") or ""),
                      "path": path, "process": proc_name, "action_name": action_name,
                      "severity_raw": raw_sev, "error_code": str(get("ErrorCode") or ""),
                      "action_success": str(get("ActionSuccess") or "")})
    message = (f"Windows Defender {action}: {threat or 'configuration change'} "
               f"{path} {action_name}".strip())
    return _base(source_id, "windows-defender", ts=parse_timestamp(ctx["ts"]),
                 host=ctx["host"], asset=ctx["host"], category=category, action=action,
                 outcome="detected" if "detected" in action else "success", severity=sev,
                 user=ctx["user"], process=_basename(proc_name) or proc_name,
                 technique=tech, confidence=0.8 if "detected" in action else 0.6,
                 raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=message, metadata=base_meta)


def parse_defender_xdr(obj: dict, *, source_id: str = "defender-xdr",
                       raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    return _parse_defender_xdr(obj, source_id=source_id, raw_ref=raw_ref)


# ===========================================================================
# Microsoft Entra ID (sign-in logs + directory audit events)
# ===========================================================================
def _looks_entra(obj: dict) -> bool:
    if "activityDisplayName" in obj:
        return True
    if "targetResources" in obj and any(k in obj for k in ("category", "loggedByService",
                                                           "result", "initiatedBy")):
        return True
    if any(k in obj for k in ("userPrincipalName", "userDisplayName")):
        if any(k in obj for k in ("status", "resultType", "conditionalAccessStatus",
                                  "appDisplayName", "riskLevelDuringSignIn", "riskLevel",
                                  "clientAppUsed", "signInIdentifier", "ipAddress")):
            return True
    return False


def _parse_entra_audit(obj: dict, *, source_id: str, raw_ref: str = "") -> dict:
    activity = str(obj.get("activityDisplayName") or obj.get("activity") or "")
    al = activity.lower()
    result = str(obj.get("result") or obj.get("resultType") or "success").lower()
    outcome = "failure" if result in ("failure", "failed", "timeout", "error") else "success"
    initiator = obj.get("initiatedBy") if isinstance(obj.get("initiatedBy"), dict) else {}
    init_user = initiator.get("user") if isinstance(initiator.get("user"), dict) else {}
    init_app = initiator.get("app") if isinstance(initiator.get("app"), dict) else {}
    user = str(init_user.get("userPrincipalName") or init_user.get("displayName") or
               init_app.get("displayName") or obj.get("userPrincipalName") or "")
    ip = extract_ip(str(init_user.get("ipAddress") or obj.get("ipAddress") or ""))
    targets = obj.get("targetResources") if isinstance(obj.get("targetResources"), list) else []
    t_names: list[str] = []
    t_types: list[str] = []
    modified: list[dict] = []
    for t in targets:
        if not isinstance(t, dict):
            continue
        t_names.append(str(t.get("displayName") or t.get("userPrincipalName") or ""))
        t_types.append(str(t.get("type") or ""))
        for mp in (t.get("modifiedProperties") or [])[:10]:
            if isinstance(mp, dict):
                modified.append({"name": str(mp.get("displayName") or ""),
                                 "old": _truncate(mp.get("oldValue"), 200),
                                 "new": _truncate(mp.get("newValue"), 200)})
    if "role" in al and any(w in al for w in ("add", "assign", "grant", "eligible")):
        tech, sev = "T1098.003", "high"
    elif "consent" in al:
        tech, sev = "T1550.001", "high"
    elif ("application" in al or "service principal" in al) and any(
            w in al for w in ("credential", "certificate", "secret", "password")):
        tech, sev = "T1098.001", "high"
    elif "password" in al and any(w in al for w in ("reset", "change")):
        tech, sev = "T1098", "high"
    elif ("user" in al or "account" in al) and any(w in al for w in ("add", "create")):
        tech, sev = "T1136.003", "medium"
    elif "delete" in al and ("user" in al or "application" in al):
        tech, sev = "T1531", "medium"
    elif "policy" in al and any(w in al for w in ("update", "delete", "add")):
        tech, sev = "T1562", "medium"
    elif "application" in al and any(w in al for w in ("add", "create", "update")):
        tech, sev = "T1098", "medium"
    else:
        tech, sev = "", "medium"
    if outcome == "failure":
        sev = "low" if sev == "medium" else sev
    action = "entra_audit_" + (_snake(activity)[:60] or "unknown")
    meta = {"activity": activity, "category": str(obj.get("category") or ""),
            "logged_by_service": str(obj.get("loggedByService") or ""),
            "operation_type": str(obj.get("operationType") or ""),
            "result": result, "result_reason": str(obj.get("resultReason") or ""),
            "target_names": t_names[:20], "target_types": t_types[:20],
            "modified_properties": modified[:20],
            "initiated_by_app": str(init_app.get("displayName") or ""),
            "correlation_id": str(obj.get("correlationId") or ""),
            "id": str(obj.get("id") or "")}
    asset = next((n for n in t_names if n), "") or user
    return _base(source_id, "entra-audit", ts=parse_timestamp(
                     obj.get("activityDateTime") or obj.get("createdDateTime") or
                     obj.get("TimeGenerated")),
                 host="", asset=asset, category="identity", action=action,
                 outcome=outcome, severity=sev, user=user, src_ip=ip, technique=tech,
                 confidence=0.7 if tech else 0.55, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=f"Entra directory audit: {activity} by {user or 'unknown'} "
                         f"target={', '.join(n for n in t_names if n) or 'n/a'} ({result})",
                 metadata=meta)


def parse_entra_signin(obj: dict, *, source_id: str = "entra-id",
                       raw_ref: str = "") -> dict | None:
    """Parse Microsoft Entra ID sign-in logs and directory audit events."""
    if not isinstance(obj, dict):
        return None
    if "activityDisplayName" in obj:
        return _parse_entra_audit(obj, source_id=source_id, raw_ref=raw_ref)
    if not any(k in obj for k in (
            "userPrincipalName", "userDisplayName", "appDisplayName", "createdDateTime",
            "status", "ipAddress", "resourceDisplayName", "resultType", "errorCode",
            "clientAppUsed", "signInEventTypes", "riskLevelDuringSignIn")):
        # not an Entra sign-in record at all -> let the caller dead-letter it
        return None
    status = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    error_code = _as_int(status.get("errorCode", obj.get("errorCode",
                                                         obj.get("resultType", 0))))
    outcome = "success" if error_code == 0 else "failure"
    risk = str(obj.get("riskLevelDuringSignIn") or obj.get("riskLevel") or
               obj.get("riskLevelAggregated") or "").lower()
    risk_state = str(obj.get("riskState") or "").lower()
    risk_detail = str(obj.get("riskDetail") or "")
    ca = str(obj.get("conditionalAccessStatus") or "").lower()
    client_app = str(obj.get("clientAppUsed") or "")
    app = str(obj.get("appDisplayName") or obj.get("resourceDisplayName") or "")
    user = str(obj.get("userPrincipalName") or obj.get("userDisplayName") or
               obj.get("userPrincipalName") or "")
    ip_raw = str(obj.get("ipAddress") or "")
    ip = extract_ip(ip_raw)
    device = obj.get("deviceDetail") if isinstance(obj.get("deviceDetail"), dict) else {}
    host = str(device.get("displayName") or "")
    location = obj.get("location") if isinstance(obj.get("location"), dict) else {}
    auth_proto = str(obj.get("authenticationProtocol") or "").lower()
    legacy_apps = ("other clients", "imap4", "pop3", "smtp", "authenticated smtp")
    legacy = client_app.strip().lower() in legacy_apps or auth_proto in ("imap", "pop3", "smtp")
    action = "entra_signin"
    sev, tech = "low", "T1078.004"
    tags: list[str] = []
    if outcome == "failure":
        action = "entra_signin_failed"
        sev, tech = "medium", "T1110"
        tags.append("signin_failure")
        if ca == "failure":
            sev = "low"
            tags.append("conditional_access_blocked")
        if error_code in (50053, 50057, 50055, 50056):
            tags.append("disabled_or_locked_account")
    else:
        if risk in ("high", "medium"):
            sev = "high" if risk == "high" else "medium"
            tags.append("risky_signin")
        if risk_state in ("atrisk", "confirmedcompromised"):
            sev = "high"
            tags.append("risky_user")
        if legacy:
            sev = "medium" if sev == "low" else sev
            tags.append("legacy_auth")
        if ca == "failure" and outcome == "failure":
            pass
    if risk_state in ("atrisk", "confirmedcompromised") or risk == "high" or legacy:
        confidence = 0.75
    else:
        confidence = 0.65
    meta = {"app_display_name": app, "error_code": error_code,
            "error_message": str(status.get("failureReason") or
                                 status.get("additionalDetails") or ""),
            "risk_level": risk, "risk_state": risk_state, "risk_detail": risk_detail,
            "conditional_access_status": ca, "client_app_used": client_app,
            "is_interactive": obj.get("isInteractive"),
            "legacy_auth": legacy,
            "location": {"city": location.get("city", ""), "state": location.get("state", ""),
                         "country": location.get("countryOrRegion", "")},
            "device_os": str(device.get("operatingSystem") or ""),
            "device_browser": str(device.get("browser") or ""),
            "device_compliant": device.get("isCompliant"),
            "device_managed": device.get("isManaged"),
            "authentication_requirement": str(obj.get("authenticationRequirement") or ""),
            "resource_display_name": str(obj.get("resourceDisplayName") or ""),
            "ip_address": ip_raw, "tags": tags,
            "sign_in_id": str(obj.get("id") or ""),
            "user_principal_name": str(obj.get("userPrincipalName") or "")}
    msg = (f"Entra sign-in {outcome}: {user or 'unknown'} -> {app or 'unknown'} "
           f"from {ip or ip_raw or 'unknown'} (error={error_code}, risk={risk or 'none'}"
           f"{', legacy_auth' if legacy else ''})")
    return _base(source_id, "entra-signin", ts=parse_timestamp(
                     obj.get("createdDateTime") or obj.get("TimeGenerated") or
                     obj.get("@timestamp")),
                 host=host, asset=host or user, category="authentication",
                 action=action, outcome=outcome, severity=sev, user=user, src_ip=ip,
                 technique=tech, confidence=confidence, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


def parse_entra_audit(obj: dict, *, source_id: str = "entra-audit",
                      raw_ref: str = "") -> dict | None:
    if not isinstance(obj, dict):
        return None
    return _parse_entra_audit(obj, source_id=source_id, raw_ref=raw_ref)


# ===========================================================================
# Microsoft 365 Unified Audit Log
# ===========================================================================
_M365_RULES: list[tuple[str, str, str]] = [
    ("set-mailboxauditbypassassociation", "high", "T1562.008"),
    ("set-mailboxfolderpermission", "medium", "T1098"),
    ("set-casmailbox", "medium", "T1098"),
    ("new-inboxrule", "high", "T1564.008"),
    ("set-inboxrule", "high", "T1564.008"),
    ("enable-inboxrule", "medium", "T1564.008"),
    ("remove-inboxrule", "medium", "T1564.008"),
    ("new-transportrule", "high", "T1564.008"),
    ("set-transportrule", "high", "T1564.008"),
    ("remove-transportrule", "medium", "T1564.008"),
    ("add-mailboxpermission", "high", "T1098"),
    ("remove-mailboxpermission", "medium", "T1098"),
    ("add-recipientpermission", "high", "T1098"),
    ("add oauth2permissiongrant", "high", "T1550.001"),
    ("consenttoapplication", "high", "T1550.001"),
    ("add service principal", "high", "T1098.001"),
    ("add serviceprincipalcredentials", "high", "T1098.001"),
    ("update application", "medium", "T1098.001"),
    ("add eligible member to role", "high", "T1098.003"),
    ("add member to role", "high", "T1098.003"),
    ("remove member from role", "medium", "T1098.003"),
    ("set-adminauditlogconfig", "high", "T1562.008"),
    ("set domain authentication", "high", "T1556"),
    ("update domain", "medium", "T1556"),
    ("harddelete", "high", "T1070.004"),
    ("softdelete", "low", "T1070.004"),
    ("new-compliancesearchaction", "medium", "T1114.002"),
    ("mailitemsaccessed", "low", "T1114.002"),
    ("userloggedin", "low", "T1078.004"),
    ("mailboxlogin", "low", "T1078.004"),
    ("reset user password", "high", "T1098"),
    ("change user password", "high", "T1098"),
    ("reset password", "high", "T1098"),
    ("add user", "medium", "T1136.003"),
    ("delete user", "medium", "T1531"),
    ("set-user", "medium", "T1098"),
]


def _looks_m365(obj: dict) -> bool:
    if "Operation" in obj and any(k in obj for k in ("Workload", "RecordType", "UserId",
                                                    "CreationDate", "CreationTime",
                                                    "OrganizationId", "RecordType")):
        return True
    return "RecordType" in obj and "Operation" in obj


def _m365_params(obj: dict) -> dict:
    params = obj.get("Parameters")
    out: dict[str, str] = {}
    if isinstance(params, list):
        for p in params[:30]:
            if isinstance(p, dict) and p.get("Name") is not None:
                out[str(p.get("Name"))] = _truncate(p.get("Value"), 200)
    elif isinstance(params, dict):
        for k, v in list(params.items())[:30]:
            out[str(k)] = _truncate(v, 200)
    elif isinstance(params, str):
        out["_raw"] = params[:500]
    return out


def parse_m365_audit(obj: dict, *, source_id: str = "m365-audit",
                     raw_ref: str = "") -> dict | None:
    """Parse Microsoft 365 Unified Audit Log records."""
    if not isinstance(obj, dict):
        return None
    operation = str(obj.get("Operation") or obj.get("operation") or "")
    opl = operation.lower()
    workload = str(obj.get("Workload") or obj.get("workload") or "")
    record_type = str(obj.get("RecordType") or obj.get("recordType") or "")
    user = str(obj.get("UserId") or obj.get("UserKey") or obj.get("user") or "")
    if not user and isinstance(obj.get("UserId"), str):
        user = obj["UserId"]
    ip = extract_ip(str(obj.get("ClientIP") or obj.get("ActorIpAddress") or
                        obj.get("ClientIPAddress") or ""))
    params = _m365_params(obj)
    blob = (opl + " " + " ".join(f"{k}={v}" for k, v in params.items())).lower()
    sev, tech = "", ""
    for pattern, rsev, rtech in _M365_RULES:
        if pattern in opl:
            sev, tech = rsev, rtech
            break
    if "set-mailbox" in opl and not sev:
        if any(k in blob for k in ("forward", "redirect", "delivertomailboxandforward",
                                   "forwardingsmtpaddress", "forwardingaddress")):
            sev, tech = "high", "T1114.003"
        else:
            sev, tech = "medium", ""
    if "new-inboxrule" in opl or "set-inboxrule" in opl:
        if any(k in blob for k in ("deleteMessage", "delete", "movetofolder", "markasread",
                                   "forward")):
            sev, tech = "high", "T1564.008"
    if not sev:
        if any(opl.startswith(p) for p in ("set-", "new-", "remove-", "delete", "add-",
                                           "update-", "enable-", "disable-", "grant")):
            sev, tech = "medium", ""
        else:
            sev, tech = "low", ""
    rs = str(obj.get("ResultStatus") or obj.get("ResultStatus") or "Success")
    outcome = "failure" if "fail" in rs.lower() else "success"
    category = "identity" if ("azureactivedirectory" in workload.lower() or
                              "azureactivedirectory" in record_type.lower() or
                              workload.lower() in ("identity", "aad")) else "cloud"
    if "azureactivedirectory" in obj.get("RecordType", "").lower():
        category = "identity"
    meta = {"operation": operation, "workload": workload, "record_type": record_type,
            "object_id": str(obj.get("ObjectId") or ""),
            "result_status": rs, "parameters": params,
            "user_agent": str(obj.get("UserAgent") or ""),
            "organization_id": str(obj.get("OrganizationId") or ""),
            "record_id": str(obj.get("Id") or obj.get("RecordId") or ""),
            "client_ip": str(obj.get("ClientIP") or obj.get("ActorIpAddress") or "")}
    action = _snake(operation) or f"m365_{_snake(record_type)}" or "m365_event"
    ts_raw = (obj.get("CreationDate") or obj.get("CreationTime") or
              obj.get("CreationTimeUtc") or obj.get("TimeGenerated") or obj.get("@timestamp"))
    msg = (f"M365 UAL {operation or record_type}: {user or 'unknown'} "
           f"[{workload or record_type}] from {ip or 'unknown'} ({rs})")
    return _base(source_id, "m365-audit", ts=parse_timestamp(ts_raw),
                 host=workload or record_type, asset=workload or record_type or user,
                 category=category, action=action, outcome=outcome, severity=sev,
                 user=user, src_ip=ip, technique=tech,
                 confidence=0.7 if tech else 0.55, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


# ===========================================================================
# Azure Activity Log
# ===========================================================================
_AZURE_RULES: list[tuple[str, str, str]] = [
    ("roleassignments/write", "high", "T1098.003"),
    ("roleassignments/delete", "high", "T1098.003"),
    ("roleeligibilityschedules/write", "high", "T1098.003"),
    ("roleeligibilityscheduleinstances/write", "medium", "T1098.003"),
    ("listkeys/action", "high", "T1552"),
    ("listaccountsas/action", "high", "T1552"),
    ("keyvault/vaults/secrets", "high", "T1552"),
    ("diagnosticsettings/write", "high", "T1562.008"),
    ("diagnosticsettings/delete", "high", "T1562.008"),
    ("policyassignments/write", "medium", "T1562"),
    ("policyassignments/delete", "medium", "T1562"),
    ("networksecuritygroups/securityrules/write", "medium", "T1562.004"),
    ("networksecuritygroups/securityrules/delete", "medium", "T1562.004"),
    ("virtualmachines/runcommands/write", "high", "T1059"),
    ("virtualmachines/extensions/write", "medium", "T1543"),
    ("virtualmachines/delete", "medium", "T1578"),
    ("virtualmachines/write", "medium", "T1578"),
    ("snapshots/write", "medium", "T1578.001"),
    ("locks/delete", "high", "T1562"),
    ("locks/write", "medium", "T1562"),
]


def _looks_azure(obj: dict) -> bool:
    if "operationName" in obj and any(k in obj for k in ("category", "resourceId", "caller",
                                                        "resultType", "eventTimestamp",
                                                        "tenantId")):
        return True
    return "operationName" in obj and "resourceId" in obj


def parse_azure_activity(obj: dict, *, source_id: str = "azure-activity",
                         raw_ref: str = "") -> dict | None:
    """Parse Azure Activity Log records (monitor export / Log Analytics rows)."""
    if not isinstance(obj, dict):
        return None
    op_raw = obj.get("operationName")
    if isinstance(op_raw, dict):
        op = str(op_raw.get("value") or op_raw.get("localizedValue") or "")
        op_local = str(op_raw.get("localizedValue") or "")
    else:
        op = str(op_raw or "")
        op_local = ""
    opl = op.lower()
    caller = obj.get("caller") or obj.get("Caller")
    if isinstance(caller, dict):
        caller = caller.get("userPrincipalName") or caller.get("displayName") or ""
    caller = str(caller or obj.get("identity") or "")
    if caller.startswith("{"):
        caller = ""
    ip = extract_ip(str(obj.get("callerIpAddress") or obj.get("CallerIpAddress") or ""))
    resource_id = str(obj.get("resourceId") or obj.get("ResourceId") or "")
    category_orig = str(obj.get("category") or obj.get("Category") or "Administrative")
    result_raw = str(obj.get("resultType") or obj.get("ResultType") or "Success")
    rl = result_raw.lower()
    outcome = "failure" if rl in ("failure", "failed", "conflict", "timeout") else "success"
    subscription = str(obj.get("subscriptionId") or "")
    if not subscription and resource_id.lower().startswith("/subscriptions/"):
        subscription = resource_id.split("/")[2]
    tenant = str(obj.get("tenantId") or obj.get("TenantId") or "")
    level = str(obj.get("level") or "")
    correlation = str(obj.get("correlationId") or obj.get("CorrelationId") or "")
    sev, tech = "", ""
    for pattern, rsev, rtech in _AZURE_RULES:
        if pattern in opl:
            sev, tech = rsev, rtech
            break
    if not sev:
        if category_orig.lower() in ("administrative", "security", "policy"):
            sev = "medium"
        else:
            sev = "low"
    props = obj.get("properties")
    props_excerpt = ""
    if isinstance(props, dict):
        props_excerpt = _truncate(props, 500)
    elif props:
        props_excerpt = _truncate(str(props), 500)
    meta = {"operation": op, "localized_operation": op_local,
            "category": category_orig, "resource_id": resource_id,
            "subscription_id": subscription, "tenant_id": tenant,
            "caller": caller, "caller_ip": str(obj.get("callerIpAddress") or ""),
            "result_type": result_raw,
            "result_signature": str(obj.get("resultSignature") or ""),
            "level": level, "correlation_id": correlation,
            "properties": props_excerpt,
            "event_data_id": str(obj.get("eventDataId") or ""),
            "authorization": _truncate(obj.get("authorization"), 300)}
    action = opl or "azure_activity"
    asset = resource_id or caller or "azure"
    msg = (f"Azure Activity {op or 'unknown'}: {caller or 'unknown'} "
           f"from {ip or 'unknown'} ({result_raw})")
    return _base(source_id, "azure-activity", ts=parse_timestamp(
                     obj.get("time") or obj.get("eventTimestamp") or
                     obj.get("TimeGenerated") or obj.get("@timestamp")),
                 host="", asset=asset, category="cloud", action=action, outcome=outcome,
                 severity=sev, user=caller, src_ip=ip, technique=tech,
                 confidence=0.7 if tech else 0.55, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


# ===========================================================================
# GCP Cloud Audit Logs
# ===========================================================================
_GCP_RULES: list[tuple[str, str, str]] = [
    ("setiampolicy", "high", "T1098.003"),
    ("createserviceaccountkey", "high", "T1098.001"),
    ("deleteserviceaccountkey", "medium", "T1098.001"),
    ("createserviceaccount", "medium", "T1136.003"),
    ("deleteserviceaccount", "medium", "T1531"),
    ("computefirewalls.insert", "medium", "T1562.004"),
    ("computefirewalls.patch", "medium", "T1562.004"),
    ("computefirewalls.update", "medium", "T1562.004"),
    ("computenetworks.updatepolicy", "medium", "T1562.004"),
    ("compute.instances.setmetadata", "high", "T1098.004"),
    ("compute.instances.insert", "medium", "T1578.002"),
    ("compute.instances.delete", "medium", "T1578"),
    ("compute.instances.stop", "medium", "T1578"),
    ("compute.instances.start", "medium", "T1578"),
    ("compute.snapshots.insert", "medium", "T1578.001"),
    ("logging.sinks.delete", "high", "T1562.008"),
    ("logging.sinks.update", "high", "T1562.008"),
    ("logging.sinks.create", "medium", "T1562.008"),
    ("logging.exclusions.delete", "high", "T1562.008"),
    ("logging.exclusions.update", "high", "T1562.008"),
    ("logging.exclusions.create", "medium", "T1562.008"),
    ("secretmanager.versions.access", "high", "T1552"),
    ("secretmanager.versions.add", "medium", "T1552"),
    ("storage.objects.delete", "medium", "T1485"),
    ("storage.buckets.delete", "high", "T1485"),
    ("storage.buckets.update", "medium", "T1530"),
    ("storage.objects.get", "low", "T1530"),
    ("storage.objects.list", "low", "T1530"),
    ("container.clusters.create", "medium", "T1610"),
    ("container.clusters.update", "medium", "T1610"),
    ("run.services.create", "medium", "T1610"),
    ("cloudfunctions.functions.create", "medium", "T1610"),
]


def _looks_gcp(obj: dict) -> bool:
    if isinstance(obj.get("protoPayload"), dict):
        return True
    if "logName" in obj and "timestamp" in obj and (
            "resource" in obj or "insertId" in obj or "severity" in obj):
        return True
    return "AuditLog" in str(obj.get("@type") or "")


def parse_gcp_audit(obj: dict, *, source_id: str = "gcp-audit",
                    raw_ref: str = "") -> dict | None:
    """Parse GCP Cloud Audit Log entries (Logging export / Pub/Sub shape)."""
    if not isinstance(obj, dict):
        return None
    pp = obj.get("protoPayload") if isinstance(obj.get("protoPayload"), dict) else {}
    method = str(pp.get("methodName") or obj.get("methodName") or "")
    service = str(pp.get("serviceName") or obj.get("serviceName") or "")
    principal = str(_dig(pp, "authenticationInfo.principalEmail", "") or
                    pp.get("principalEmail") or obj.get("principalEmail") or
                    _dig(pp, "authenticationInfo.principalSubject", ""))
    caller_ip = str(_dig(pp, "requestMetadata.callerIp", "") or
                    obj.get("callerIp") or "")
    agent = str(_dig(pp, "requestMetadata.callerSuppliedUserAgent", "") or "")
    resource_name = str(pp.get("resourceName") or obj.get("resourceName") or "")
    status_code = _as_int(_dig(pp, "status.code", 0))
    status_message = str(_dig(pp, "status.message", "") or "")
    outcome = "failure" if status_code not in (0, None) else "success"
    log_name = str(obj.get("logName") or "")
    log_low = log_name.lower()
    data_access = "data_access" in log_low or "data_access" in log_low.replace("%2f", "_")
    ml = method.lower()
    sev, tech = "", ""
    for pattern, rsev, rtech in _GCP_RULES:
        if pattern in ml:
            sev, tech = rsev, rtech
            break
    if not sev:
        is_read = any(w in ml for w in (".get", ".list", ".watch", "get", "list"))
        is_delete = any(w in ml for w in ("delete", "destroy", "remove"))
        if data_access and is_read:
            sev = "low"
        elif is_delete:
            sev = "medium"
        elif data_access:
            sev = "low"
        else:
            sev = "medium"
    auth_info = pp.get("authorizationInfo")
    resource_info = obj.get("resource") if isinstance(obj.get("resource"), dict) else {}
    req = pp.get("request")
    meta = {"service_name": service, "method_name": method,
            "resource_name": resource_name, "principal_email": principal,
            "caller_ip": caller_ip, "caller_user_agent": agent,
            "status_code": status_code, "status_message": status_message,
            "log_name": log_name, "data_access": data_access,
            "authorization_info": _truncate(auth_info, 400) if auth_info else "",
            "request": _truncate(req, 400) if req else "",
            "resource": _truncate(resource_info, 300) if resource_info else "",
            "insert_id": str(obj.get("insertId") or ""),
            "receive_timestamp": str(obj.get("receiveTimestamp") or "")}
    action = ml or "gcp_audit_event"
    asset = resource_name or service or principal or "gcp"
    msg = (f"GCP Cloud Audit {method or 'event'} by {principal or 'unknown'} "
           f"on {resource_name or service or 'unknown'} (status {status_code})")
    return _base(source_id, "gcp-audit",
                 ts=parse_timestamp(obj.get("timestamp") or obj.get("@timestamp")),
                 host=service, asset=asset, category="cloud", action=action,
                 outcome=outcome, severity=sev, user=principal,
                 src_ip=extract_ip(caller_ip), technique=tech,
                 confidence=0.7 if tech else 0.55, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


# ===========================================================================
# Kubernetes audit logs
# ===========================================================================
_K8S_WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection"}


def _looks_k8s(obj: dict) -> bool:
    if "auditID" in obj and ("verb" in obj or "objectRef" in obj or "requestURI" in obj):
        return True
    if "audit.k8s.io" in str(obj.get("apiVersion") or ""):
        return True
    return isinstance(obj.get("objectRef"), dict) and "verb" in obj and isinstance(obj.get("user"), dict)


def _k8s_escape_flags(request_obj) -> list[str]:
    if not isinstance(request_obj, dict):
        return []
    flags: list[str] = []
    spec = request_obj.get("spec") if isinstance(request_obj.get("spec"), dict) else {}
    tmpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
    pod_spec = tmpl.get("spec") if isinstance(tmpl.get("spec"), dict) else spec
    if not isinstance(pod_spec, dict):
        return []
    if pod_spec.get("hostPID"):
        flags.append("hostPID")
    if pod_spec.get("hostIPC"):
        flags.append("hostIPC")
    if pod_spec.get("hostNetwork"):
        flags.append("hostNetwork")
    containers = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        v = pod_spec.get(key)
        if isinstance(v, list):
            containers.extend([c for c in v if isinstance(c, dict)])
    for c in containers:
        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        if sc.get("privileged"):
            flags.append("privileged")
        if sc.get("allowPrivilegeEscalation") is True:
            flags.append("allow_privilege_escalation")
        for vm in (c.get("volumeMounts") or []):
            if not isinstance(vm, dict):
                continue
            mp = str(vm.get("mountPath") or "")
            if mp.startswith("/host") or mp.startswith("/var/run/docker.sock") or \
                    mp.startswith("/etc/kubernetes"):
                flags.append("sensitive_host_mount")
        if isinstance(request_obj.get("spec"), dict) and request_obj["spec"].get("hostPID"):
            pass
    for vol in (pod_spec.get("volumes") or []):
        if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
            flags.append("hostPath")
        elif isinstance(vol, dict) and isinstance(vol.get("hostPID"), dict):
            pass
    return sorted(set(flags))


def _k8s_eval(verb: str, resource: str, sub: str, request_obj) -> tuple[str, str, list[str]]:
    flags = _k8s_escape_flags(request_obj)
    if verb in ("create", "update", "patch") and flags:
        return "high", "T1611", flags
    if verb == "create" and resource == "pods" and sub in ("exec", "attach", "portforward"):
        return "high", "T1609", flags
    if verb == "create" and resource == "pods":
        return "medium", "T1610", flags
    if verb in ("create", "update", "patch") and resource in (
            "daemonsets", "deployments", "statefulsets", "replicasets", "jobs", "cronjobs"):
        return "medium", "T1610", flags
    if verb in ("get", "list", "watch") and resource == "secrets":
        return "high", "T1552.007", flags
    if verb in ("create", "update", "patch", "delete", "deletecollection") and resource in (
            "clusterrolebindings", "rolebindings"):
        return "high", "T1098", flags
    if verb in ("create", "update", "patch", "escalate", "bind", "delete") and resource in (
            "clusterroles", "roles"):
        return "high", "T1098", flags
    if verb == "create" and resource == "serviceaccounts" and sub == "token":
        return "high", "T1550.001", flags
    if verb == "impersonate":
        return "high", "T1134", flags
    if verb == "create" and resource == "serviceaccounts":
        return "medium", "T1098", flags
    if verb == "create" and resource in ("clusterroles", "roles"):
        return "high", "T1098", flags
    if verb == "get" and resource in ("nodes",) and sub in ("proxy", "log"):
        return "medium", "T1613", flags
    if verb in ("delete", "deletecollection") and resource in (
            "namespaces", "pods", "secrets", "configmaps", "deployments", "daemonsets",
            "serviceaccounts"):
        return "medium", "T1485", flags
    if verb == "create" and resource in ("configmaps", "secrets", "serviceaccounts"):
        return "low", "", flags
    if verb in ("get", "list", "watch"):
        return "low", "", flags
    if verb in _K8S_WRITE_VERBS or verb in ("patch", "escalate", "bind"):
        return "medium", "", flags
    return "low", "", flags


def parse_k8s_audit(obj: dict, *, source_id: str = "k8s-audit",
                    raw_ref: str = "") -> dict | None:
    """Parse Kubernetes audit.k8s.io Event records."""
    if not isinstance(obj, dict):
        return None
    ref = obj.get("objectRef") if isinstance(obj.get("objectRef"), dict) else {}
    verb = str(obj.get("verb") or "").lower()
    resource = str(ref.get("resource") or "").lower()
    sub = str(ref.get("subresource") or "").lower()
    namespace = str(ref.get("namespace") or "")
    name = str(ref.get("name") or "")
    userd = obj.get("user") if isinstance(obj.get("user"), dict) else {}
    username = str(userd.get("username") or "")
    groups = [str(g) for g in (userd.get("groups") or [])][:20] if isinstance(userd.get("groups"), list) else []
    srcs = obj.get("sourceIPs") if isinstance(obj.get("sourceIPs"), list) else []
    src_ip = extract_ip(str(srcs[0])) if srcs else ""
    resp = obj.get("responseStatus") if isinstance(obj.get("responseStatus"), dict) else {}
    code = _as_int(resp.get("code", 0))
    annotations = obj.get("annotations") if isinstance(obj.get("annotations"), dict) else {}
    decision = str(annotations.get("authorization.k8s.io/decision") or "")
    if code:
        outcome = "failure" if code >= 400 else "success"
    else:
        outcome = "failure" if decision == "forbid" else "success"
    request_obj = obj.get("requestObject")
    sev, tech, flags = _k8s_eval(verb, resource, sub, request_obj)
    action = (f"{verb} {resource}" + (f"/{sub}" if sub else "")).strip() or "k8s_audit_event"
    meta = {"k8s_audit_id": str(obj.get("auditID") or ""), "verb": verb,
            "resource": resource, "subresource": sub, "namespace": namespace,
            "name": name, "api_group": str(ref.get("apiGroup") or ""),
            "api_version": str(ref.get("apiVersion") or ""),
            "username": username, "groups": groups, "decision": decision,
            "response_code": code, "response_reason": str(resp.get("reason") or ""),
            "response_message": str(resp.get("message") or "")[:300],
            "request_uri": str(obj.get("requestURI") or ""),
            "user_agent": str(obj.get("userAgent") or ""),
            "stage": str(obj.get("stage") or ""), "escape_flags": flags,
            "request_object": _truncate(request_obj, 500) if request_obj else "",
            "source_ips": [str(x) for x in srcs[:5]]}
    asset = namespace or name or "kubernetes"
    target = f"{namespace + '/' if namespace else ''}{name}"
    msg = (f"Kubernetes audit: {username or 'unknown'} {verb} {resource}"
           f"{'/' + sub if sub else ''} {target} -> {code or decision or 'ok'}"
           f"{' [' + ','.join(flags) + ']' if flags else ''}")
    return _base(source_id, "k8s-audit", ts=parse_timestamp(
                     obj.get("requestReceivedTimestamp") or obj.get("stageTimestamp") or
                     obj.get("timestamp") or obj.get("@timestamp")),
                 host="", asset=asset, category="cloud", action=action,
                 outcome=outcome, severity=sev, user=username, src_ip=src_ip,
                 technique=tech, confidence=0.75 if tech else 0.55, raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


# ===========================================================================
# Docker / container runtime events
# ===========================================================================
_DOCKER_TYPES = {"container", "image", "network", "volume", "daemon", "service", "node",
                 "secret", "config", "plugin", "build", "builder"}


def _looks_docker(obj: dict) -> bool:
    t = str(obj.get("Type") or obj.get("type") or "").lower()
    if t not in _DOCKER_TYPES:
        return False
    if any(k in obj for k in ("Action", "action", "status")):
        return bool(obj.get("Actor") or obj.get("actor") or obj.get("time") or
                    obj.get("timeNano") or obj.get("id"))
    return False


def _docker_exec_eval(cmd: str) -> tuple[str, str, list[str]]:
    low = (cmd or "").lower()
    if any(k in low for k in ("nsenter", "/var/run/docker.sock", "docker.sock",
                              "/proc/1/root", "containerd.sock", "mount ", "--privileged",
                              "chroot ", "/host")):
        return "high", "T1611", ["container_escape"]
    if any(k in low for k in ("bash -i", "/dev/tcp", "nc -e", "ncat ", "socat ",
                              "python -c", "perl -e", "sh -i")):
        return "high", "T1059", ["reverse_shell"]
    if any(k in low for k in ("/etc/shadow", "/etc/passwd", "mimikatz", "lsass",
                              "/etc/kubernetes", "/root/.ssh", "id_rsa", "printenv",
                              "cat /proc/")):
        return "high", "T1552", ["credential_access"]
    if any(k in low for k in ("curl ", "wget ", "base64 -d", "chmod +x")):
        return "medium", "T1105", ["download"]
    return "medium", "T1609", ["exec"]


def parse_docker_event(obj: dict, *, source_id: str = "docker-events",
                       raw_ref: str = "") -> dict | None:
    """Parse Docker Engine events (``docker events --format '{{json .}}'``)."""
    if not isinstance(obj, dict):
        return None
    etype = str(obj.get("Type") or obj.get("type") or "").lower()
    raw_action = str(obj.get("Action") or obj.get("action") or obj.get("status") or "")
    base_action, _, detail = raw_action.partition(":")
    base_action = base_action.strip().lower() or "event"
    detail = detail.strip()
    actor = obj.get("Actor") if isinstance(obj.get("Actor"), dict) else \
        obj.get("actor") if isinstance(obj.get("actor"), dict) else {}
    attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else \
        actor.get("attributes") if isinstance(actor.get("attributes"), dict) else {}
    attrs = attrs if isinstance(attrs, dict) else {}
    actor_id = str(actor.get("ID") or actor.get("id") or obj.get("id") or "")
    name = str(attrs.get("name") or obj.get("name") or actor_id[:12])
    image = str(attrs.get("image") or obj.get("from") or "")
    exit_code = attrs.get("exitCode")
    ts_raw = obj.get("time") or obj.get("timeNano") or obj.get("timestamp") or obj.get("@timestamp")
    tags: list[str] = []
    tech = ""
    if etype == "container":
        action = base_action
        category = "process"
        if base_action in ("exec_start", "exec_create"):
            sev, tech, tags = _docker_exec_eval(detail)
        elif base_action == "create":
            priv = str(attrs.get("privileged") or "").lower() in ("true", "1")
            if priv:
                sev, tech, tags = "high", "T1611", ["privileged_container"]
            else:
                sev, tech, tags = "low", "T1610", []
        elif base_action in ("start", "restart"):
            sev, tech = "low", "T1610"
        elif base_action == "oom":
            sev, tech, tags = "medium", "T1499", ["oom_killed"]
        elif base_action == "kill":
            sev = "medium"
        elif base_action == "die" and exit_code not in (None, 0, "0"):
            sev = "low"
        elif base_action in ("attach", "commit", "update", "rename", "pause", "unpause",
                             "stop", "destroy"):
            sev = "low"
        else:
            sev = "low" if base_action not in ("health_status",) else "info"
    elif etype == "network":
        action = "network_" + base_action
        category = "network"
        sev = "low"
    elif etype == "image":
        action = "image_" + base_action
        category = "cloud"
        sev = "info" if base_action in ("pull", "load", "save", "tag", "push") else "low"
    elif etype == "volume":
        action = "volume_" + base_action
        category = "file"
        sev = "low"
    else:
        action = f"{etype}_{base_action}".strip("_")
        category = "cloud" if etype not in ("daemon",) else "audit"
        sev = "low"
    proc = ""
    if base_action in ("exec_start", "exec_create") and detail:
        proc = _basename(detail.split()[0])
    safe_attrs = {str(k): _truncate(v, 200) for k, v in list(attrs.items())[:30]}
    meta = {"docker_type": etype, "action_raw": raw_action,
            "action_detail": detail[:800], "actor_id": actor_id, "name": name,
            "image": image, "exit_code": exit_code, "scope": str(obj.get("scope") or ""),
            "attributes": safe_attrs, "tags": tags}
    msg = f"Docker {etype} {base_action}: {name or actor_id}".strip()
    if detail:
        msg += f" :: {detail[:250]}"
    return _base(source_id, "docker-events", ts=parse_timestamp(ts_raw),
                 host="", asset=name or image or actor_id or "docker", category=category,
                 action=action, outcome="success",
                 severity=sev, user=str(attrs.get("user") or attrs.get("username") or ""),
                 process=proc, technique=tech, confidence=0.7 if tech else 0.5,
                 raw_ref=raw_ref,
                 raw_preview=redact_preview(json.dumps(obj, default=str)[:1800]),
                 message=msg, metadata=meta)


# ===========================================================================
# Splunk HEC / Microsoft Sentinel wrappers
# ===========================================================================
def _looks_splunk(obj: dict) -> bool:
    return isinstance(obj.get("event"), (dict, str)) and any(
        k in obj for k in ("sourcetype", "source", "index", "fields", "host", "time"))


def parse_splunk_hec(obj: dict, *, source_id: str = "splunk",
                     raw_ref: str = "") -> dict | None:
    """Parse a Splunk HTTP Event Collector payload / search-result wrapper."""
    if not isinstance(obj, dict) or "event" not in obj:
        return None
    inner = obj.get("event")
    sid = source_id or "splunk"
    if isinstance(inner, dict):
        events = parse_ext_auto(inner, source_id=sid, raw_ref=raw_ref)
        ev = events[0] if events else None
        if ev is None:
            from .connectors import parse_generic_json
            ev = parse_generic_json(inner, source_id=sid, source_kind="splunk",
                                    raw_ref=raw_ref)
        if ev is not None:
            meta = ev.setdefault("metadata", {})
            for key in ("sourcetype", "source", "index"):
                if key in obj:
                    meta[f"splunk_{key}"] = str(obj.get(key) or "")
            if obj.get("host") and not ev.get("host"):
                ev["host"] = str(obj["host"])
                ev["asset"] = ev.get("asset") or ev["host"]
            if obj.get("time") and not ev.get("ts"):
                ev["ts"] = parse_timestamp(obj["time"])
        return ev
    if isinstance(inner, str):
        s = inner.strip()
        if not s:
            return None
        try:
            parsed = json.loads(s)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            events = parse_ext_auto(parsed, source_id=sid, raw_ref=raw_ref)
            if events:
                return events[0]
            from .connectors import parse_generic_json
            return parse_generic_json(parsed, source_id=sid, source_kind="splunk",
                                      raw_ref=raw_ref)
        from .connectors import parse_cef_line, parse_syslog_line
        if s.startswith("CEF:"):
            return parse_cef_line(s, source_id=sid, raw_ref=raw_ref)
        ev = parse_syslog_line(s, host=str(obj.get("host") or ""), source_id=sid,
                               raw_ref=raw_ref)
        if ev is not None and obj.get("time"):
            ev["ts"] = parse_timestamp(obj["time"])
        return ev
    return None


_SENTINEL_ENTRA_KEYS = (
    ("UserPrincipalName", "userPrincipalName"), ("UserDisplayName", "userDisplayName"),
    ("AppDisplayName", "appDisplayName"), ("IPAddress", "ipAddress"),
    ("ResultType", "resultType"), ("ResultDescription", "resultDescription"),
    ("RiskLevelDuringSignIn", "riskLevelDuringSignIn"), ("RiskLevel", "riskLevel"),
    ("RiskState", "riskState"), ("RiskDetail", "riskDetail"),
    ("ConditionalAccessStatus", "conditionalAccessStatus"),
    ("ClientAppUsed", "clientAppUsed"), ("CreatedDateTime", "createdDateTime"),
    ("DeviceDetail", "deviceDetail"), ("Location", "location"), ("Status", "status"),
    ("ActivityDisplayName", "activityDisplayName"), ("LoggedByService", "loggedByService"),
    ("InitiatedBy", "initiatedBy"), ("TargetResources", "targetResources"),
    ("OperationType", "operationType"), ("CorrelationId", "correlationId"),
    ("Category", "category"), ("Result", "result"), ("Id", "id"),
    ("AuthenticationRequirement", "authenticationRequirement"),
    ("IsInteractive", "isInteractive"),
)


def _sentinel_entra_adapt(obj: dict) -> dict:
    w = dict(obj)
    for src, dst in _SENTINEL_ENTRA_KEYS:
        if src in w and dst not in w:
            w[dst] = w[src]
    if "TimeGenerated" in w and "createdDateTime" not in w and "activityDateTime" not in w:
        w["createdDateTime"] = w["TimeGenerated"]
    return w


def _sentinel_azure_adapt(obj: dict) -> dict:
    w = dict(obj)
    for src, dst in (("OperationNameValue", "operationName"), ("OperationName", "operationName"),
                     ("ResourceId", "resourceId"), ("Caller", "caller"),
                     ("CallerIpAddress", "callerIpAddress"), ("ResultType", "resultType"),
                     ("Category", "category"), ("TenantId", "tenantId"),
                     ("SubscriptionId", "subscriptionId"), ("CorrelationId", "correlationId"),
                     ("Level", "level"), ("EventDataId", "eventDataId")):
        if src in w and dst not in w:
            w[dst] = w[src]
    if "TimeGenerated" in w and "time" not in w:
        w["time"] = w["TimeGenerated"]
    return w


_SENTINEL_WINDOWS_TYPES = {"securityevent", "windowssecurityevent", "windowsevent"}
_SENTINEL_DEFENDER_PREFIXES = ("device", "deviceevents", "deviceprocessevents",
                               "devicenetworkevents", "devicefileevents",
                               "deviceregistryevents", "deviceimageloadevents",
                               "devicelogonevents", "devicefilecertificateevents",
                               "devicealertevents")
_SENTINEL_K8S_TYPES = {"kubeauditlogs", "kubeauditevent", "containerauditlogs",
                       "kubernetesauditlogs"}


def _looks_sentinel(obj: dict) -> bool:
    if "TimeGenerated" not in obj:
        return False
    t = str(obj.get("Type") or obj.get("type") or "")
    if t:
        return True
    return any(k in obj for k in ("Computer", "TenantId", "SourceSystem", "ManagementGroupName"))


def parse_sentinel_record(obj: dict, *, source_id: str = "sentinel",
                          raw_ref: str = "") -> dict | None:
    """Parse Microsoft Sentinel / Log Analytics export rows by ``Type``."""
    if not isinstance(obj, dict):
        return None
    t = str(obj.get("Type") or obj.get("type") or "").strip()
    tl = t.lower()
    sid = source_id or "sentinel"
    if tl in _SENTINEL_WINDOWS_TYPES:
        w = dict(obj)
        if "Account" in w and "TargetUserName" not in w:
            w["TargetUserName"] = w.get("Account")
        return parse_windows_event(w, source_id=sid, raw_ref=raw_ref)
    if tl in ("signinlogs", "auditlogs"):
        return parse_entra_signin(_sentinel_entra_adapt(obj), source_id=sid, raw_ref=raw_ref)
    if tl == "azureactivity":
        return parse_azure_activity(_sentinel_azure_adapt(obj), source_id=sid, raw_ref=raw_ref)
    if tl == "officeactivity":
        w = dict(obj)
        if "Workload" not in w and "OfficeWorkload" in w:
            w["Workload"] = w.get("OfficeWorkload")
        if "CreationDate" not in w and "TimeGenerated" in w:
            w["CreationDate"] = w.get("TimeGenerated")
        return parse_m365_audit(w, source_id=sid, raw_ref=raw_ref)
    if tl in _SENTINEL_DEFENDER_PREFIXES or tl.startswith("device"):
        return parse_defender_xdr(obj, source_id=sid, raw_ref=raw_ref)
    if tl in _SENTINEL_K8S_TYPES:
        return parse_k8s_audit(obj, source_id=sid, raw_ref=raw_ref)
    if tl == "syslog":
        from .connectors import parse_syslog_line
        ev = parse_syslog_line(str(obj.get("SyslogMessage") or obj.get("Message") or
                                   obj.get("RenderedDescription") or ""),
                               host=str(obj.get("Computer") or obj.get("HostName") or ""),
                               source_id=sid, raw_ref=raw_ref)
        if ev is not None:
            ev["ts"] = parse_timestamp(obj.get("TimeGenerated") or ev.get("ts"))
        return ev
    if tl == "commonsecuritylog":
        from .connectors import parse_generic_json
        sev = normalize_severity(obj.get("LogSeverity")) if obj.get("LogSeverity") not in (
            None, "") else "medium"
        w = dict(obj)
        w.setdefault("severity", sev)
        w.setdefault("action", str(obj.get("Activity") or obj.get("DeviceAction") or "cef"))
        w.setdefault("category", "ids_alert" if obj.get("DeviceProduct") else "network")
        w.setdefault("message", str(obj.get("Message") or obj.get("Activity") or ""))
        w.setdefault("src_ip", str(obj.get("SourceIP") or ""))
        w.setdefault("dst_ip", str(obj.get("DestinationIP") or ""))
        w.setdefault("dst_port", obj.get("DestinationPort") or 0)
        w.setdefault("user", str(obj.get("SourceUserName") or obj.get("DestinationUserName") or ""))
        w.setdefault("protocol", str(obj.get("Protocol") or ""))
        w.setdefault("timestamp", obj.get("TimeGenerated"))
        ev = parse_generic_json(w, source_id=sid, source_kind="sentinel-cef",
                                raw_ref=raw_ref)
        if ev is not None:
            ev["metadata"].update({"sentinel_type": t, "device_vendor": str(obj.get("DeviceVendor") or ""),
                                   "device_product": str(obj.get("DeviceProduct") or ""),
                                   "device_action": str(obj.get("DeviceAction") or ""),
                                   "request_url": str(obj.get("RequestURL") or ""),
                                   "sentinel_activity": str(obj.get("Activity") or "")})
        return ev
    from .connectors import parse_generic_json
    w = dict(obj)
    w.setdefault("timestamp", obj.get("TimeGenerated"))
    ev = parse_generic_json(w, source_id=sid, source_kind="sentinel", raw_ref=raw_ref)
    if ev is not None:
        ev["metadata"]["sentinel_type"] = t
    return ev


# ===========================================================================
# auto-detection + explicit-kind routing
# ===========================================================================
def _looks_windows_any(obj: dict) -> bool:
    if isinstance(obj.get("winlog"), dict):
        return True
    if any(k in obj for k in ("EventID", "EventCode", "event_id")):
        if isinstance(obj.get("EventData"), dict):
            return True
        return any(k in obj for k in (
            "Computer", "Channel", "TimeCreated", "Provider", "Provider_Name",
            "ExecutionProcessID", "SubjectUserName", "TargetUserName",
            "ScriptBlockText", "ThreatName", "Image", "CommandLine", "Hostname"))
    return False


def _windows_auto(obj: dict, *, source_id: str = "", raw_ref: str = "") -> dict | None:
    if _looks_defender_xdr(obj):
        return parse_defender_event(obj, source_id=source_id or "defender-xdr", raw_ref=raw_ref)
    ctx = _win_context(obj)
    eid, chan = ctx["eid"], ctx["channel"].lower()
    if "powershell" in chan or eid in (400, 403, 4103, 4104, 600) or \
            "ScriptBlockText" in obj:
        return parse_powershell_event(obj, source_id=source_id or "powershell", raw_ref=raw_ref)
    if "defender" in chan or "windefend" in chan or eid in _DEFENDER_EVENTS or \
            "ThreatName" in obj:
        return parse_defender_event(obj, source_id=source_id or "windows-defender",
                                    raw_ref=raw_ref)
    if "sysmon" in chan or (eid in _SYSMON_EVENTS and any(
            k in obj for k in ("Image", "TargetImage", "QueryName", "Hashes", "CommandLine",
                               "SourceImage", "TargetFilename"))):
        return parse_sysmon_event(obj, source_id=source_id or "sysmon", raw_ref=raw_ref)
    return parse_windows_event(obj, source_id=source_id or "windows-security",
                               raw_ref=raw_ref)


def parse_ext_auto(obj: dict, *, source_id: str = "", raw_ref: str = "") -> list[dict] | None:
    """Shape detection across extended connectors; returns None if unknown."""
    if not isinstance(obj, dict):
        return None
    ev = None
    try:
        if _looks_sentinel(obj):
            ev = parse_sentinel_record(obj, source_id=source_id or "sentinel", raw_ref=raw_ref)
        elif _looks_splunk(obj):
            ev = parse_splunk_hec(obj, source_id=source_id or "splunk", raw_ref=raw_ref)
        elif _looks_windows_any(obj) or _looks_defender_xdr(obj):
            ev = _windows_auto(obj, source_id=source_id, raw_ref=raw_ref)
        elif _looks_docker(obj):
            ev = parse_docker_event(obj, source_id=source_id or "docker-events",
                                    raw_ref=raw_ref)
        elif _looks_k8s(obj):
            ev = parse_k8s_audit(obj, source_id=source_id or "k8s-audit", raw_ref=raw_ref)
        elif _looks_entra(obj):
            ev = parse_entra_signin(obj, source_id=source_id or "entra-id", raw_ref=raw_ref)
        elif _looks_m365(obj):
            ev = parse_m365_audit(obj, source_id=source_id or "m365-audit", raw_ref=raw_ref)
        elif _looks_azure(obj):
            ev = parse_azure_activity(obj, source_id=source_id or "azure-activity",
                                      raw_ref=raw_ref)
        elif _looks_gcp(obj):
            ev = parse_gcp_audit(obj, source_id=source_id or "gcp-audit", raw_ref=raw_ref)
    except Exception:
        ev = None
    return [ev] if ev else None


EXT_KIND_ALIASES: dict[str, str] = {
    "windows": "windows", "windows-event": "windows", "windows-event-log": "windows",
    "windows-security": "windows", "windows_security": "windows", "security-event": "windows",
    "securityevent": "windows", "wef": "windows", "windows-event-forwarding": "windows",
    "eventlog": "windows", "winlog": "windows",
    "sysmon": "sysmon", "windows-sysmon": "sysmon",
    "powershell": "powershell", "powershell-operational": "powershell", "ps": "powershell",
    "defender": "defender", "windows-defender": "defender", "windefend": "defender",
    "microsoft-defender": "defender",
    "defender-xdr": "defender_xdr", "mde": "defender_xdr",
    "microsoft-defender-xdr": "defender_xdr",
    "entra": "entra", "entra-id": "entra", "entra-signin": "entra", "entra_signin": "entra",
    "signin-logs": "entra", "signinlogs": "entra", "azuread": "entra", "aad": "entra",
    "entra-audit": "entra_audit", "directory-audit": "entra_audit", "auditlogs": "entra_audit",
    "m365": "m365", "m365-audit": "m365", "office365": "m365", "o365": "m365", "ual": "m365",
    "unified-audit": "m365", "m365-ual": "m365", "officeactivity": "m365",
    "azure": "azure", "azure-activity": "azure", "azure-activity-log": "azure",
    "azureactivity": "azure",
    "gcp": "gcp", "gcp-audit": "gcp", "gcp-cloud-audit": "gcp", "gcp_audit": "gcp",
    "google-cloud-audit": "gcp",
    "k8s": "k8s", "kubernetes": "k8s", "k8s-audit": "k8s", "kubernetes-audit": "k8s",
    "kubeauditlogs": "k8s",
    "docker": "docker", "docker-events": "docker", "docker_events": "docker",
    "container": "docker", "containers": "docker",
    "splunk": "splunk", "splunk-hec": "splunk", "splunk_hec": "splunk", "hec": "splunk",
    "sentinel": "sentinel", "microsoft-sentinel": "sentinel",
    "sentinel-log-analytics": "sentinel", "log-analytics": "sentinel",
}

# Human-readable kind help for CLI ``--kind`` documentation.
EXT_KIND_HELP = (
    "windows (Security/System JSON or XML, WEF), sysmon, powershell, defender, "
    "defender-xdr, entra (sign-in + directory audit), m365 (Unified Audit Log), "
    "azure (Activity Log), gcp (Cloud Audit Logs), k8s (audit), docker (events), "
    "splunk (HEC), sentinel (Log Analytics rows)"
)


def parse_ext_record(record, kind: str, *, source_id: str = "", host: str = "",
                     raw_ref: str = "") -> list[dict] | None:
    """Parse a record with an explicit extended kind; None if kind unknown here."""
    k = str(kind or "").strip().lower()
    canon = EXT_KIND_ALIASES.get(k)
    if canon is None:
        return None
    ev = None
    if isinstance(record, str):
        s = record.strip()
        if not s:
            return []
        if s.startswith("<") and "<Event" in s:
            obj = _win_fields_xml(s)
            if obj is None:
                return []
            ev = _windows_auto(obj, source_id=source_id, raw_ref=raw_ref)
            if ev is not None and host and not ev.get("host"):
                ev["host"] = host
                ev["asset"] = ev.get("asset") or host
            return [ev] if ev else []
        try:
            obj = json.loads(s)
        except Exception:
            if canon == "splunk":
                ev = parse_splunk_hec({"event": s}, source_id=source_id or "splunk",
                                      raw_ref=raw_ref)
                return [ev] if ev else []
            return []
        if not isinstance(obj, dict):
            return []
        record = obj
    if not isinstance(record, dict):
        return []
    if canon == "windows":
        ev = _windows_auto(record, source_id=source_id or "", raw_ref=raw_ref)
    elif canon == "sysmon":
        ev = parse_sysmon_event(record, source_id=source_id or "sysmon", raw_ref=raw_ref)
    elif canon == "powershell":
        ev = parse_powershell_event(record, source_id=source_id or "powershell", raw_ref=raw_ref)
    elif canon == "defender":
        ev = parse_defender_event(record, source_id=source_id or "windows-defender",
                                  raw_ref=raw_ref)
    elif canon == "defender_xdr":
        ev = parse_defender_xdr(record, source_id=source_id or "defender-xdr", raw_ref=raw_ref)
    elif canon == "entra":
        ev = parse_entra_signin(record, source_id=source_id or "entra-id", raw_ref=raw_ref)
    elif canon == "entra_audit":
        ev = parse_entra_audit(record, source_id=source_id or "entra-audit", raw_ref=raw_ref)
    elif canon == "m365":
        ev = parse_m365_audit(record, source_id=source_id or "m365-audit", raw_ref=raw_ref)
    elif canon == "azure":
        ev = parse_azure_activity(record, source_id=source_id or "azure-activity",
                                  raw_ref=raw_ref)
    elif canon == "gcp":
        ev = parse_gcp_audit(record, source_id=source_id or "gcp-audit", raw_ref=raw_ref)
    elif canon == "k8s":
        ev = parse_k8s_audit(record, source_id=source_id or "k8s-audit", raw_ref=raw_ref)
    elif canon == "docker":
        ev = parse_docker_event(record, source_id=source_id or "docker-events", raw_ref=raw_ref)
    elif canon == "splunk":
        ev = parse_splunk_hec(record, source_id=source_id or "splunk", raw_ref=raw_ref)
    elif canon == "sentinel":
        ev = parse_sentinel_record(record, source_id=source_id or "sentinel", raw_ref=raw_ref)
    if ev is not None and host and not ev.get("host"):
        ev["host"] = host
        ev["asset"] = ev.get("asset") or host
    return [ev] if ev else []


def parse_ext_json_string_kind(kind: str) -> bool:
    return str(kind or "").strip().lower() in EXT_KIND_ALIASES

