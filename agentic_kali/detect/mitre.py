"""MITRE ATT&CK technique catalog + curated Sigma-rule-to-ATT&CK mapping.

A small, explicit, reviewable table (not hand-waved): every starter detection
rule maps to at least one technique ID through the rule ``tags`` (``attack.tXXXX``)
and/or the keyword table below. The catalog is used for the purple-team
coverage matrix and DEFENSE_COVERAGE.md.
"""
from __future__ import annotations

import re

# technique id -> (name, tactic, short description)
TECHNIQUES: dict[str, dict] = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access",
              "description": "Repeated authentication attempts to guess credentials"},
    "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion / Persistence / Privilege Escalation",
              "description": "Use of legitimate credentials (local, domain, cloud)"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution",
              "description": "Abuse of command/script interpreters"},
    "T1059.004": {"name": "Unix Shell", "tactic": "Execution",
                  "description": "Unix shell execution, including reverse shells"},
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement",
              "description": "Remote login / lateral movement over remote services"},
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation",
              "description": "Exploiting a vulnerability to gain privileges"},
    "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation",
              "description": "sudo/su/setuid abuse"},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence",
              "description": "Modifying accounts, permissions or credentials"},
    "T1136": {"name": "Create Account", "tactic": "Persistence",
              "description": "Creation of a local/domain/cloud account"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence / Execution",
              "description": "cron/at/systemd timer/scheduled task persistence"},
    "T1053.003": {"name": "Cron", "tactic": "Persistence / Execution",
                  "description": "Cron-based scheduled execution"},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence",
              "description": "New/modified systemd unit or service"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence",
              "description": "Autostart entries (rc.local, profile, systemd user units)"},
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access",
              "description": "Reading credential stores (shadow, SAM, LSASS)"},
    "T1552": {"name": "Unsecured Credentials", "tactic": "Credential Access",
              "description": "Accessing secrets in files/env/history"},
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery",
              "description": "Port scanning / service enumeration"},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration",
              "description": "Data exfiltration over an existing C2 channel"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration",
              "description": "Exfiltration over an alternate protocol"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control",
              "description": "C2 over HTTP/DNS/etc., including beaconing"},
    "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control",
                  "description": "C2 over HTTP/HTTPS"},
    "T1071.004": {"name": "DNS", "tactic": "Command and Control",
                  "description": "C2 or tunneling over DNS"},
    "T1571": {"name": "Non-Standard Port", "tactic": "Command and Control",
              "description": "C2 on non-standard ports"},
    "T1572": {"name": "Protocol Tunneling", "tactic": "Command and Control",
              "description": "Tunneling traffic inside another protocol"},
    "T1568": {"name": "Dynamic Resolution", "tactic": "Command and Control",
              "description": "DGA / fast-flux / dynamic C2 resolution"},
    "T1568.002": {"name": "Domain Generation Algorithms", "tactic": "Command and Control",
                  "description": "DGA domains"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access",
              "description": "Exploiting a web/API/service vulnerability"},
    "T1203": {"name": "Exploitation for Client Execution", "tactic": "Execution",
              "description": "Client-side exploitation"},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion",
              "description": "Disabling/altering security controls or logs"},
    "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion",
              "description": "Clearing logs / deleting artifacts"},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion",
              "description": "Encoding/obfuscation (e.g. base64 payloads)"},
    "T1036": {"name": "Masquerading", "tactic": "Defense Evasion",
              "description": "Impersonating legitimate names/paths"},
    "T1087": {"name": "Account Discovery", "tactic": "Discovery",
              "description": "Enumerating local/domain/cloud accounts"},
    "T1082": {"name": "System Information Discovery", "tactic": "Discovery",
              "description": "Host/system fingerprinting"},
    "T1018": {"name": "Remote System Discovery", "tactic": "Discovery",
              "description": "Discovering other hosts on the network"},
    "T1057": {"name": "Process Discovery", "tactic": "Discovery",
              "description": "Listing processes"},
    "T1055": {"name": "Process Injection", "tactic": "Privilege Escalation / Defense Evasion",
              "description": "Injecting code into other processes"},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control",
              "description": "Downloading tools/payloads"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact",
              "description": "Ransomware encryption behavior"},
    "T1490": {"name": "Inhibit System Recovery", "tactic": "Impact",
              "description": "Deleting shadow copies/backups"},
    "T1499": {"name": "Endpoint Denial of Service", "tactic": "Impact",
              "description": "Denial of service"},
    "T1078.004": {"name": "Cloud Accounts", "tactic": "Initial Access / Persistence",
                  "description": "Abuse of cloud identities"},
    "T1539": {"name": "Steal Web Session Cookie", "tactic": "Credential Access",
              "description": "Session cookie theft"},
    "T1550": {"name": "Use Alternate Authentication Material", "tactic": "Defense Evasion",
              "description": "Pass-the-hash/ticket/token"},
    "T1134": {"name": "Access Token Manipulation", "tactic": "Privilege Escalation / Defense Evasion",
              "description": "Token impersonation/manipulation"},
    "T1606": {"name": "Forge Web Credentials", "tactic": "Credential Access",
              "description": "Forging cookies/SAML tokens"},
    "T1222": {"name": "File and Directory Permissions Modification", "tactic": "Defense Evasion",
              "description": "chmod/chown/ACL changes"},
}

# Curated keyword -> technique mapping used when a rule carries no explicit
# attack.tXXXX tag (Sigma rule-to-ATT&CK mapping table).
KEYWORD_TECHNIQUE_MAP: list[tuple[str, str]] = [
    ("brute", "T1110"), ("password spray", "T1110"), ("credential stuffing", "T1110"),
    ("valid account", "T1078"), ("successful login", "T1078"), ("impossible travel", "T1078"),
    ("sudo", "T1548"), ("su ", "T1548"), ("privilege escalation", "T1068"),
    ("reverse shell", "T1059.004"), ("shell", "T1059"), ("command", "T1059"),
    ("credential dump", "T1003"), ("shadow", "T1003"), ("/etc/passwd", "T1003"),
    ("port scan", "T1046"), ("scan", "T1046"), ("sweep", "T1046"),
    ("service discovery", "T1046"), ("recon", "T1046"),
    ("exfil", "T1041"), ("data transfer", "T1048"),
    ("beacon", "T1071"), ("c2", "T1071"), ("command and control", "T1071"),
    ("dns tunnel", "T1071.004"), ("dga", "T1568.002"),
    ("sql injection", "T1190"), ("xss", "T1190"), ("web exploit", "T1190"),
    ("traversal", "T1190"), ("exploit public", "T1190"),
    ("cron", "T1053.003"), ("scheduled", "T1053"),
    ("useradd", "T1136"), ("account created", "T1136"), ("new account", "T1136"),
    ("account manipulation", "T1098"), ("systemd", "T1543"), ("service", "T1543"),
    ("ransom", "T1486"), ("encrypt", "T1486"),
    ("log tamper", "T1070"), ("indicator removal", "T1070"), ("clear log", "T1070"),
    ("defense evasion", "T1562"), ("disable", "T1562"), ("auditd", "T1562"),
    ("obfuscat", "T1027"), ("base64", "T1027"), ("masquerad", "T1036"),
    ("lateral", "T1021"), ("remote service", "T1021"), ("ssh", "T1021"),
    ("credential access", "T1552"), ("unsecured credential", "T1552"),
    ("ransomware", "T1486"), ("shadow cop", "T1490"),
    ("cloud", "T1078.004"), ("session cookie", "T1539"), ("pass-the", "T1550"),
    ("token", "T1134"), ("discovery", "T1082"), ("network service", "T1046"),
    ("denial", "T1499"), ("dos", "T1499"), ("download", "T1105"),
]

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
_TAG_TECH_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.I)


def normalize_technique(tech: str) -> str:
    t = str(tech or "").strip().upper()
    m = _TECH_RE.search(t)
    return m.group(0).upper() if m else ""


def technique_info(tech: str) -> dict:
    t = normalize_technique(tech)
    base = t.split(".", 1)[0]
    return TECHNIQUES.get(t) or TECHNIQUES.get(base) or {
        "name": t or "Unknown", "tactic": "Unmapped", "description": ""}


def map_rule_to_attack(*, tags: list | None = None, title: str = "", rule_id: str = "",
                       description: str = "") -> list[str]:
    """Curated Sigma-rule -> ATT&CK mapping: explicit tags first, then keywords."""
    out: list[str] = []
    for tag in tags or []:
        s = str(tag or "")
        m = _TAG_TECH_RE.search(s)
        if m:
            tid = normalize_technique(m.group(1))
            if tid and tid not in out:
                out.append(tid)
        else:
            m2 = _TECH_RE.search(s)
            if m2:
                tid = normalize_technique(m2.group(0))
                if tid and tid not in out:
                    out.append(tid)
    if out:
        return out
    hay = f"{title} {rule_id} {description}".lower()
    for kw, tid in KEYWORD_TECHNIQUE_MAP:
        if kw in hay and tid not in out:
            out.append(tid)
    return out


def primary_technique(techs: list[str]) -> str:
    """Prefer a specific sub-technique when one exists in the list."""
    if not techs:
        return ""
    for t in techs:
        if "." in t:
            return t
    return techs[0]


def coverage_table(covered: set[str] | None = None) -> list[dict]:
    """Full MITRE technique table annotated with detection status."""
    covered = {normalize_technique(x) for x in (covered or set()) if x}
    rows = []
    for tid in sorted(TECHNIQUES):
        info = TECHNIQUES[tid]
        rows.append({"technique": tid, "name": info["name"], "tactic": info["tactic"],
                     "description": info["description"], "detected": tid in covered})
    return rows
