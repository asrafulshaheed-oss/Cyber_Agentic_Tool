"""Detection engine: signature + behavioral baseline + correlation + fusion.

Pipeline (runs on ingest and on demand):

  1. Scope invariant: an event whose asset is not in the confirmed scope /
     asset graph is logged as ``out_of_scope`` and never detected or acted on.
  2. Signature rules: Sigma-style YAML rules (starter pack + operator rules +
     auto-generated rules from red-team findings).
  3. Behavioral baselines: per-host/per-user login hours, process sets,
     destination sets, DNS DGA patterns, new sudo users.
  4. Correlation chains: SSH brute-force -> success -> sudo -> outbound,
     port scans, DNS tunneling, C2 beacon regularity, exfil volume,
     multi-source logins.
  5. Confidence fusion: signature + behavioral + threat-intel + correlation
     signals combine into one confidence score; a single weak signal never
     raises an alert.
  6. Alerts written into the SAME asset graph as red-team findings; existing
     verified findings on the asset raise alert priority and vice versa.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import time
from collections import defaultdict
from pathlib import Path

from .connectors import ingest_file, ingest_lines, ingest_traffic
from .mitre import (TECHNIQUES, coverage_table, map_rule_to_attack, normalize_technique,
                    primary_technique)
from .schema import (canonical_event, event_dedupe_id, normalize_severity, severity_rank)
from .scope import ScopeResolver
from .sigma import SigmaRule, parse_sigma_yaml, rule_to_dict
from .threat_intel import ThreatIntel
from .behaviors import behavior_signals, rule_by_id as behavior_rule_by_id

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "tools" / "detection_rules"

_RULE_BASE_CONF = {"critical": 0.9, "high": 0.8, "medium": 0.65, "low": 0.5, "info": 0.35}
_SEV_PRIORITY = {"critical": 1, "high": 2, "medium": 4, "low": 6, "info": 8}
_SIGNAL_WEIGHT = {"signature": 1.0, "correlation": 0.95, "behavioral": 0.6,
                  "threat_intel": 0.9, "behavior": 0.9}

_STARTER_RULES: list[tuple[str, str]] = [
    ("ssh_bruteforce.yml", """title: SSH Brute Force - Repeated Failed Logins
id: sigma-ssh-bruteforce-001
status: stable
description: Detects repeated failed SSH authentication attempts from one source IP.
author: Cyber_Agentic_Tool
level: high
logsource:
  category: authentication
  product: linux
detection:
  selection:
    category: authentication
    action: ssh_failed
    outcome: failure
  timeframe: 60
  condition: selection | count(selection) by src_ip >= 5
tags:
  - attack.credential_access
  - attack.t1110
"""),
    ("ssh_accepted.yml", """title: Successful SSH Login
id: sigma-ssh-accepted-001
description: A successful SSH authentication (correlates with brute force and sudo).
level: medium
logsource:
  category: authentication
  product: linux
detection:
  selection:
    category: authentication
    action: ssh_accepted
    outcome: success
  condition: selection
tags:
  - attack.initial_access
  - attack.t1078
"""),
    ("sudo_privilege_use.yml", """title: Sudo Privilege Escalation Attempt
id: sigma-sudo-use-001
description: A user invoked sudo or su to elevate privileges.
level: medium
logsource:
  category: authentication
detection:
  selection:
    category: authentication
    action|contains:
      - sudo
      - su
  condition: selection
tags:
  - attack.privilege_escalation
  - attack.t1548
"""),
    ("reverse_shell.yml", """title: Reverse Shell or Suspicious Shell Execution
id: sigma-reverse-shell-001
description: Detects common reverse-shell command patterns.
level: critical
logsource:
  category: process
detection:
  selection:
    category: process
    message|contains:
      - "bash -i"
      - "/dev/tcp/"
      - "nc -e"
      - "ncat -e"
      - "socat exec"
      - "python -c"
      - "python3 -c"
  condition: selection
tags:
  - attack.execution
  - attack.t1059.004
"""),
    ("credential_access.yml", """title: Credential Store Access
id: sigma-cred-access-001
description: A process accessed /etc/shadow or /etc/passwd (credential dumping).
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    message|contains:
      - "/etc/shadow"
      - "/etc/gshadow"
      - "id_rsa"
  condition: selection
tags:
  - attack.credential_access
  - attack.t1003
"""),
    ("web_exploit_attempt.yml", """title: Web Exploitation Attempt (SQLi / XSS / Traversal)
id: sigma-web-exploit-001
description: Detects classic SQL injection, XSS and path traversal payloads in web telemetry.
level: high
logsource:
  category: web
detection:
  selection:
    category: web
    message|contains:
      - "union select"
      - "' or '1'='1"
      - "<script>"
      - "../"
      - "/etc/passwd"
  condition: selection
tags:
  - attack.initial_access
  - attack.t1190
"""),
    ("ids_scan.yml", """title: IDS Alert - Network Scan or Reconnaissance
id: sigma-ids-scan-001
description: Suricata/Wazuh/Zeek IDS alert describing scanning or reconnaissance.
level: medium
logsource:
  category: ids_alert
detection:
  selection:
    category: ids_alert
    message|contains:
      - "scan"
      - "recon"
      - "sweep"
      - "probe"
  condition: selection
tags:
  - attack.discovery
  - attack.t1046
"""),
    ("dns_tunnel.yml", """title: DNS Tunneling - Long Encoded Subdomains
id: sigma-dns-tunnel-001
description: Repeated DNS queries with long encoded labels (tunneling/exfil).
level: high
logsource:
  category: dns
detection:
  selection:
    category: dns
    query|re: "^[a-z0-9_-]{28,}\\."
  timeframe: 120
  condition: selection | count(selection) by host >= 3
tags:
  - attack.command_and_control
  - attack.t1071.004
"""),
    ("account_created.yml", """title: Local Account Created
id: sigma-account-created-001
description: A new local user account was created (useradd/adduser).
level: high
logsource:
  category: authentication
detection:
  selection:
    category: authentication
    action: user_created
  condition: selection
tags:
  - attack.persistence
  - attack.t1136
"""),
    ("cron_persistence.yml", """title: Suspicious Cron Persistence Command
id: sigma-cron-001
description: A cron job executed a suspicious download/execute or obfuscated command (possible persistence).
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: cron
    message|contains:
      - "curl "
      - "wget "
      - "| sh"
      - "| bash"
      - "/dev/tcp/"
      - "base64 -d"
      - "chmod +x"
  condition: selection
tags:
  - attack.persistence
  - attack.t1053.003
"""),
    ("c2_beacon.yml", """title: Command and Control Beacon or DNS Tunneling Signal
id: sigma-c2-beacon-001
description: IDS/NSM alert describing C2 beaconing, DNS tunneling or command-and-control traffic.
level: high
logsource:
  category: ids_alert
detection:
  selection:
    category: ids_alert
    message|contains:
      - "c2"
      - "beacon"
      - "command and control"
      - "dns tunnel"
      - "tunneling"
  condition: selection
tags:
  - attack.command_and_control
  - attack.t1071
"""),
    ("log_tamper.yml", """title: Security Log Tampering or Deletion
id: sigma-log-tamper-001
description: Attempts to clear, vacuum or delete security logs.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    message|contains:
      - "journalctl --vacuum"
      - "rm -rf /var/log"
      - "shred"
      - "> /var/log"
  condition: selection
tags:
  - attack.defense_evasion
  - attack.t1070
"""),
    ("ransomware_extension.yml", """title: Ransomware Encryption File Extension
id: sigma-ransomware-001
description: File event with a known ransomware-style encrypted extension.
level: critical
logsource:
  category: file
detection:
  selection:
    category: file
    message|endswith:
      - ".encrypted"
      - ".locked"
      - ".crypt"
      - ".ransom"
  condition: selection
tags:
  - attack.impact
  - attack.t1486
"""),
    ("cloudtrail_suspicious.yml", """title: Suspicious Cloud Control-Plane Activity
id: sigma-cloudtrail-001
description: CloudTrail events that disable logging or create persistent access.
level: high
logsource:
  category: cloud
detection:
  selection:
    category: cloud
    action|contains:
      - "stoplogging"
      - "deletetrail"
      - "createaccesskey"
      - "attachuserpolicy"
      - "attachrolepolicy"
      - "putuserpolicy"
  condition: selection
tags:
  - attack.defense_evasion
  - attack.t1562
"""),
    ("remote_services_lateral.yml", """title: Lateral Movement via Remote Service Login
id: sigma-lateral-remote-service-001
description: A successful remote service login (SSH/SMB/RDP/WinRM) indicating lateral movement.
level: high
logsource:
  category: authentication
detection:
  selection:
    category: authentication
    action: remote_login
    outcome: success
  condition: selection
tags:
  - attack.lateral_movement
  - attack.t1021
"""),
    ("exfil_over_c2.yml", """title: Data Exfiltration Over C2 Channel
id: sigma-exfil-c2-001
description: Large outbound data transfer over an existing command-and-control channel.
level: high
logsource:
  category: network
detection:
  selection:
    category: network
    action: data_transfer
    direction: outbound
    bytes_out|gte: 5000000
  condition: selection
tags:
  - attack.exfiltration
  - attack.t1041
"""),
    ("exfil_alt_protocol.yml", """title: Exfiltration Over Alternative Protocol
id: sigma-exfil-alt-proto-001
description: Outbound transfer over an alternative protocol (DNS/ICMP/FTP/SMTP) used for exfiltration.
level: high
logsource:
  category: network
detection:
  selection:
    category: network
    action: alt_protocol_transfer
    protocol|contains:
      - dns
      - icmp
      - ftp
      - smtp
  condition: selection
tags:
  - attack.exfiltration
  - attack.t1048
"""),
    ("ingress_tool_transfer.yml", """title: Ingress Tool Transfer via Download Utility
id: sigma-ingress-tool-001
description: A download utility fetched a remote payload/tool into a staging path.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "wget http"
      - "curl -o /tmp/"
      - "curl -s http"
      - "chmod +x /tmp/"
  condition: selection
tags:
  - attack.command_and_control
  - attack.t1105
"""),
    ("systemd_service_persistence.yml", """title: Suspicious Systemd Service or Unit Modification
id: sigma-systemd-persist-001
description: A new or modified systemd unit/service was created for persistence.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: service_modify
  condition: selection
tags:
  - attack.persistence
  - attack.t1543
"""),
    ("autostart_persistence.yml", """title: Boot or Logon Autostart Modification
id: sigma-autostart-persist-001
description: Modification of boot/logon autostart files (rc.local, profile.d, shell rc files).
level: high
logsource:
  category: file
detection:
  selection:
    category: file
    action: file_write
    message|contains:
      - "/etc/rc.local"
      - "/etc/profile.d/"
      - ".bashrc"
      - ".profile"
      - "cron.d/"
  condition: selection
tags:
  - attack.persistence
  - attack.t1547
"""),
    ("account_manipulation.yml", """title: Account Manipulation - Privilege Group or Authorized Keys Change
id: sigma-account-manip-001
description: An account was added to a privileged group or SSH authorized_keys was modified.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "usermod -aG sudo"
      - "usermod -aG wheel"
      - "gpasswd -a"
      - ".ssh/authorized_keys"
      - "passwd -l"
  condition: selection
tags:
  - attack.persistence
  - attack.t1098
"""),
    ("unsecured_credentials.yml", """title: Access to Unsecured Credentials
id: sigma-unsecured-creds-001
description: A process accessed secrets stored in files, environment or history.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - ".ssh/id_rsa"
      - ".aws/credentials"
      - ".netrc"
      - "env | grep -i"
      - "cat .env"
      - "/proc/self/environ"
  condition: selection
tags:
  - attack.credential_access
  - attack.t1552
"""),
    ("inhibit_recovery.yml", """title: Inhibit System Recovery - Backup or Shadow Copy Deletion
id: sigma-inhibit-recovery-001
description: Deletion of backups or shadow copies to prevent system recovery.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "vssadmin delete shadows"
      - "wbadmin delete catalog"
      - "rm -rf /var/backups"
      - "rm -rf /backup"
      - "btrfs subvolume delete"
  condition: selection
tags:
  - attack.impact
  - attack.t1490
"""),
    ("permission_modification.yml", """title: File Permission Modification to World-Writable or Setuid
id: sigma-perm-mod-001
description: chmod/chown granting world-writable or setuid privileges (privilege escalation/defense evasion).
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "chmod 777"
      - "chmod -R 777"
      - "chmod u+s"
      - "chmod 4755"
      - "chmod +s"
      - "chown root:root /tmp/"
  condition: selection
tags:
  - attack.defense_evasion
  - attack.t1222
"""),
    ("session_cookie_theft.yml", """title: Web Session Cookie File Access
id: sigma-cookie-theft-001
description: A process accessed browser or application session cookie stores.
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "cookies.sqlite"
      - "Cookies"
      - "session.cookie"
      - "document.cookie"
      - "Login Data"
  condition: selection
tags:
  - attack.credential_access
  - attack.t1539
"""),
    ("account_discovery.yml", """title: Account Discovery via Local Account Enumeration
id: sigma-account-discovery-001
description: Enumeration of local accounts (passwd/getent/net user/dsquery).
level: high
logsource:
  category: process
detection:
  selection:
    category: process
    action: execve
    message|contains:
      - "cat /etc/passwd"
      - "getent passwd"
      - "net user"
      - "dsquery user"
      - "cut -d: -f1 /etc/passwd"
  condition: selection
tags:
  - attack.discovery
  - attack.t1087
"""),
    ("dga_dns_query.yml", """title: DGA-Like Domain Generation Algorithm DNS Query
id: sigma-dga-dns-001
description: DNS query for a long, high-entropy alphanumeric label typical of a domain generation algorithm.
level: medium
logsource:
  category: dns
detection:
  selection:
    category: dns
    action: dns_query
    message|re: '^[a-z0-9]{20,}\\.[a-z]{2,}'
  condition: selection
tags:
  - attack.command_and_control
  - attack.t1568.002
"""),
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_private_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


def _event_in_scope(ev: dict) -> bool:
    """Out-of-scope telemetry is auditable but inert (never detected or acted on).

    Rows persisted by ``ingest`` carry an explicit ``in_scope`` flag (0/1); synthetic
    events that never went through the scope resolver default to in-scope.
    """
    val = ev.get("in_scope", True)
    if val is None:
        return True
    if isinstance(val, str):
        return val.strip().lower() not in ("0", "false", "no", "")
    return bool(val)


def fuse_confidence(signals: list[dict]) -> float:
    """Noisy-OR fusion of independent signals; a single signal is never inflated."""
    if not signals:
        return 0.0
    if len(signals) == 1:
        return round(max(0.0, min(0.99, float(signals[0].get("confidence") or 0.0))), 4)
    miss = 1.0
    for sig in signals:
        w = _SIGNAL_WEIGHT.get(sig.get("kind") or "signature", 1.0)
        c = max(0.0, min(1.0, float(sig.get("confidence") or 0.0)))
        miss *= (1.0 - w * c)
    return round(max(0.0, min(0.99, 1.0 - miss)), 4)


class DetectionEngine:
    def __init__(self, store, ctx=None, *, scope: ScopeResolver | None = None,
                 rules_dir: str | Path | None = None, alert_threshold: float = 0.5,
                 single_signal_threshold: float = 0.7, incident_threshold: float = 0.8,
                 window_s: float = 900.0, iocs: list[str] | None = None,
                 notifier=None):
        self.store = store
        self.ctx = ctx
        self.scope = scope or ScopeResolver(ctx=ctx, store=store)
        self.rules_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
        self.alert_threshold = float(alert_threshold)
        self.single_signal_threshold = float(single_signal_threshold)
        self.incident_threshold = float(incident_threshold)
        self.window_s = float(window_s)
        self.notifier = notifier
        self.rules: list[SigmaRule] = []
        self.iocs: set[str] = {str(x).strip().lower() for x in (iocs or []) if str(x).strip()}
        self._load_iocs_from_disk()
        self.threat_intel = ThreatIntel(store, static_iocs=sorted(self.iocs))
        self.load_rules(sync_starter=True)

    # ------------------------------------------------------------------
    # rule management
    # ------------------------------------------------------------------
    def _load_iocs_from_disk(self) -> None:
        try:
            data_dir = getattr(getattr(self.ctx, "settings", None), "data_dir", None)
            if not data_dir:
                return
            p = Path(data_dir) / "iocs.json"
            if p.is_file():
                raw = json.loads(p.read_text(errors="replace"))
                vals = raw if isinstance(raw, list) else raw.get("iocs") if isinstance(raw, dict) else []
                for v in vals or []:
                    s = str(v).strip().lower()
                    if s:
                        self.iocs.add(s)
        except Exception:
            pass

    def _sync_starter_rules(self) -> None:
        """Install the starter rule pack into detection_rules once (idempotent)."""
        existing = self.store.list_rules(limit=2000)
        existing_by_id = {str(r.get("id")): r for r in existing}
        for fname, text in _STARTER_RULES:
            try:
                rule = SigmaRule.from_yaml(text, source="starter")
            except Exception:
                continue
            row = existing_by_id.get(rule.id)
            if row is not None:
                # Keep shipped starter rules current when their definition is
                # fixed/improved; never overwrite operator or auto-generated rules.
                if (str(row.get("source") or "") == "starter"
                        and str(row.get("rule_text") or "") != text):
                    self.store.upsert_rule({
                        "id": rule.id, "source": "starter", "rule_text": text, "language": "sigma",
                        "enabled": bool(row.get("enabled", 1)), "mitre_technique": rule.technique,
                        "severity": rule.severity, "description": rule.description,
                        "title": rule.title, "auto_generated": False})
                continue
            self.store.upsert_rule({
                "id": rule.id, "source": "starter", "rule_text": text, "language": "sigma",
                "enabled": True, "mitre_technique": rule.technique, "severity": rule.severity,
                "description": rule.description, "title": rule.title, "auto_generated": False})
            existing_by_id[rule.id] = {"id": rule.id, "source": "starter", "rule_text": text}
        existing_ids = set(existing_by_id)
        # Also load any additional YAML files present in the rules dir.
        try:
            if self.rules_dir.is_dir():
                for p in sorted(self.rules_dir.glob("*.y*ml")):
                    txt = p.read_text(errors="replace")
                    rule = SigmaRule.from_yaml(txt, source="file")
                    if rule.id not in existing_ids and not any(
                            f == p.name for f, _ in _STARTER_RULES):
                        self.store.upsert_rule({
                            "id": rule.id, "source": "file", "rule_text": txt, "language": "sigma",
                            "enabled": True, "mitre_technique": rule.technique,
                            "severity": rule.severity, "description": rule.description,
                            "title": rule.title, "auto_generated": False})
        except Exception:
            pass

    def load_rules(self, sync_starter: bool = False) -> None:
        if sync_starter:
            self._sync_starter_rules()
        self.rules = []
        for row in self.store.list_rules(enabled=True, limit=2000):
            text = str(row.get("rule_text") or "")
            try:
                rule = SigmaRule.from_yaml(
                    text, source=str(row.get("source") or "local"),
                    auto_generated=bool(row.get("auto_generated")))
            except Exception:
                continue
            rule.id = str(row.get("id") or rule.id)
            rule.enabled = bool(row.get("enabled", 1))
            rule.severity = str(row.get("severity") or rule.severity).lower()
            if row.get("mitre_technique"):
                rule.mitre_techniques = [normalize_technique(row["mitre_technique"])] + [
                    t for t in rule.mitre_techniques if t != row["mitre_technique"]]
            self.rules.append(rule)

    def add_rule(self, rule_text: str, *, source: str = "operator", auto_generated: bool = False) -> dict:
        # Reject malformed/unusable rules before they enter the active rule set
        # (an empty detection would silently never fire and hide the mistake).
        parsed = parse_sigma_yaml(str(rule_text or ""))
        if not isinstance(parsed, dict) or not str(parsed.get("title") or "").strip():
            raise ValueError("invalid Sigma rule: missing title")
        det = parsed.get("detection")
        if not isinstance(det, dict) or not any(
                k not in ("condition", "timeframe") and v for k, v in det.items()):
            raise ValueError("invalid Sigma rule: missing detection selection")
        rule = SigmaRule.from_yaml(rule_text, source=source, auto_generated=auto_generated)
        rid = self.store.upsert_rule({
            "id": rule.id, "source": source, "rule_text": rule_text, "language": "sigma",
            "enabled": True, "mitre_technique": rule.technique, "severity": rule.severity,
            "description": rule.description, "title": rule.title,
            "auto_generated": bool(auto_generated)})
        self.load_rules()
        return {"rule_id": rid, "title": rule.title, "technique": rule.technique,
                "severity": rule.severity, "mitre_techniques": rule.mitre_techniques}

    def test_rule(self, rule_text: str, events: list[dict]) -> dict:
        """Evaluate a rule against supplied events without persisting anything."""
        rule = SigmaRule.from_yaml(rule_text, source="test")
        matched = [ev.get("id") or event_dedupe_id("test", ev.get("ts", 0), str(ev))
                   for ev in events if rule.evaluate(ev)]
        groups = rule.aggregate(events) if rule.aggregation else []
        return {"rule_id": rule.id, "title": rule.title, "matched": len(matched),
                "event_ids": matched, "groups": [{"group": g["group"], "value": g["value"]}
                                                 for g in groups],
                "technique": rule.technique, "mitre_techniques": rule.mitre_techniques}

    def list_rules(self, enabled: bool | None = None) -> list[dict]:
        out = []
        for row in self.store.list_rules(enabled=enabled, limit=2000):
            try:
                rule = SigmaRule.from_yaml(str(row.get("rule_text") or ""))
                d = rule_to_dict(rule)
                d.update({"id": row.get("id"), "source": row.get("source"),
                          "enabled": bool(row.get("enabled", 1)),
                          "version": row.get("version"),
                          "technique": d.get("mitre_technique") or rule.technique,
                          "auto_generated": bool(row.get("auto_generated"))})
                out.append(d)
            except Exception:
                out.append({"id": row.get("id"), "title": row.get("title"),
                            "severity": row.get("severity"), "source": row.get("source"),
                            "enabled": bool(row.get("enabled", 1)),
                            "rule_text": row.get("rule_text")})
        return out

    def coverage(self) -> dict:
        """MITRE technique x detection coverage from loaded rules + alerts."""
        covered: dict[str, list[str]] = defaultdict(list)
        for rule in self.rules:
            for t in rule.mitre_techniques:
                covered[t].append(rule.id)
        try:
            for a in self.store.list_alerts(limit=2000):
                t = normalize_technique(a.get("mitre_technique") or "")
                if t and "observed" not in covered.setdefault(t + "::observed", []):
                    covered[t + "::observed"].append(a.get("id"))
        except Exception:
            pass
        observed = {k.split("::")[0] for k in covered if "::observed" in k}
        detected = {t for t in covered if "::" not in t}
        table = coverage_table(detected)
        for row in table:
            row["rules"] = covered.get(row["technique"], [])
            row["observed_in_alerts"] = row["technique"] in observed
        return {"covered": sorted(detected), "observed": sorted(observed),
                "rules": len(self.rules), "techniques": table,
                "coverage_ratio": round(len(detected) / max(1, len(TECHNIQUES)), 3)}

    # ------------------------------------------------------------------
    # ingestion + evaluation
    # ------------------------------------------------------------------
    def ingest(self, events: list[dict], *, source_id: str = "") -> dict:
        events = [ev for ev in (events or []) if isinstance(ev, dict)]
        if not events:
            return {"events": 0, "in_scope": 0, "out_of_scope": [], "detections": [],
                    "alerts": [], "incidents": []}
        sid = source_id or str(events[0].get("source_id") or "ingest")
        for ev in events:
            ev.setdefault("source_id", sid)
            if not ev.get("id"):
                ev["id"] = event_dedupe_id(sid, ev.get("ts", 0), ev.get("raw_preview", ""),
                                           ev.get("host", ""), ev.get("user", ""),
                                           ev.get("action", ""))
            if not ev.get("asset"):
                ev["asset"] = ev.get("host") or ev.get("dst_ip") or ev.get("src_ip") or ""
        in_scope_events, out_events = [], []
        for ev in events:
            decision = self.scope.resolve(str(ev.get("asset") or ev.get("host") or ""))
            ev["in_scope"] = bool(decision.get("in_scope"))
            if ev["in_scope"]:
                in_scope_events.append(ev)
            else:
                out_events.append((ev, decision))

        # Out-of-scope telemetry: log + surface, never detect/act (Section 0).
        out_report = []
        if out_events:
            self.store.add_events([ev for ev, _ in out_events])
            for ev, decision in out_events:
                alert_id = self.store.add_alert({
                    "title": f"Out-of-scope telemetry ignored: {ev.get('action') or ev.get('category')}",
                    "asset": str(ev.get("asset") or ""), "severity": "info", "priority": 9,
                    "status": "out_of_scope", "confidence": 0.0,
                    "mitre_technique": str(ev.get("technique") or ""), "in_scope": False,
                    "event_ids": [ev.get("id")],
                    "detail": {"reason": decision.get("reason"), "event_id": ev.get("id"),
                               "message": "out of scope, no action taken"},
                })
                self.store.append_audit(
                    "detection_engine", "out_of_scope_ignored", str(ev.get("asset") or ""),
                    str(decision.get("reason") or "out of scope, no action taken"),
                    detail={"event_id": ev.get("id"), "alert_id": alert_id})
                out_report.append({"event_id": ev.get("id"), "asset": ev.get("asset"),
                                   "reason": decision.get("reason"), "alert_id": alert_id,
                                   "message": "out of scope, no action taken"})
        if not in_scope_events:
            self._touch_source(sid, 0)
            return {"events": len(events), "in_scope": 0, "out_of_scope": out_report,
                    "detections": [], "alerts": [], "incidents": []}

        # Register assets in the shared persistent graph + store events.
        for ev in in_scope_events:
            asset = str(ev.get("asset") or "")
            if asset:
                self.scope.register_asset(asset, "host", {"host": ev.get("host") or asset,
                                                          "source": sid})
        self.store.add_events(in_scope_events)
        self._touch_source(sid, len(in_scope_events))
        result = self.evaluate(in_scope_events)
        result.update({"events": len(events), "in_scope": len(in_scope_events),
                       "out_of_scope": out_report})
        return result

    def _touch_source(self, sid: str, added: int) -> None:
        try:
            if not self.store.get_source(sid):
                self.store.upsert_source(sid, "ingest", sid)
            self.store.touch_source(sid, added=added)
        except Exception:
            pass

    def _window_events(self, events: list[dict]) -> list[dict]:
        ts_vals = [float(ev.get("ts") or 0) for ev in events]
        if not ts_vals:
            return list(events)
        end = max(ts_vals)
        start = end - self.window_s
        try:
            stored = self.store.list_events(since=start, until=end, limit=5000)
        except Exception:
            stored = []
        by_id = {}
        for ev in stored + list(events):
            if not _event_in_scope(ev):
                continue
            by_id[ev.get("id") or id(ev)] = ev
        return sorted(by_id.values(), key=lambda e: float(e.get("ts") or 0))

    def evaluate(self, events: list[dict]) -> dict:
        # Never detect on out-of-scope telemetry, even when re-evaluating stored rows
        # (detect run / scheduled sweeps) rather than fresh ingest.
        events = [ev for ev in (events or []) if isinstance(ev, dict) and _event_in_scope(ev)]
        if not events:
            return {"detections": [], "alerts": [], "incidents": [], "signals": 0}
        window = self._window_events(events)
        signals: list[dict] = []
        signals.extend(self._signature_signals(events, window))
        signals.extend(self._baseline_signals(events, window))
        signals.extend(self._correlation_signals(window))
        signals.extend(self._behavior_signals(events, window))
        signals.extend(self._threat_intel_signals(events))
        fused = self._fuse(signals)
        detections, alerts, incidents = [], [], []
        for group in fused:
            conf = group["confidence"]
            n_sig = len(group["signals"])
            if n_sig == 1 and conf < self.single_signal_threshold:
                # Single weak signal: keep the detection record, never alert.
                det = self._store_detection(group, alerted=False)
                detections.append(det)
                continue
            if conf < self.alert_threshold:
                det = self._store_detection(group, alerted=False)
                detections.append(det)
                continue
            det = self._store_detection(group, alerted=True)
            detections.append(det)
            alert = self._create_alert(det, group)
            alerts.append(alert)
            if self._should_open_incident(group, alert):
                inc = self._open_incident(alert, group)
                if inc:
                    incidents.append(inc)
        return {"detections": detections, "alerts": alerts, "incidents": incidents,
                "signals": len(signals)}

    # ------------------------------------------------------------------
    # signal producers
    # ------------------------------------------------------------------
    def _signature_signals(self, events: list[dict], window: list[dict]) -> list[dict]:
        out: list[dict] = []
        by_rule_asset: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for rule in self.rules:
            if rule.aggregation:
                tf = float(rule.timeframe or 300)
                pool = [ev for ev in window if float(ev.get("ts") or 0) >=
                        max((float(e.get("ts") or 0) for e in events), default=0) - tf] or window
                for g in rule.aggregate(pool):
                    evs = g.get("events") or []
                    asset = str((evs[-1] if evs else {}).get("asset") or "")
                    if not asset:
                        continue
                    detail = {"group": g.get("group"), "by": g.get("by"), "value": g.get("value"),
                              "timeframe": tf, "aggregation": rule.aggregation}
                    title = rule.title
                    if g.get("by"):
                        title = f"{rule.title} ({g.get('by')}={g.get('group')}, {g.get('value')})"
                    out.append({
                        "kind": "signature", "rule_id": rule.id, "title": title,
                        "asset": asset, "technique": rule.technique,
                        "severity": rule.severity,
                        "confidence": _RULE_BASE_CONF.get(rule.severity, 0.6),
                        "event_ids": [str(e.get("id")) for e in evs if e.get("id")],
                        "detail": detail,
                    })
                continue
            for ev in events:
                try:
                    if rule.evaluate(ev):
                        by_rule_asset[(rule.id, str(ev.get("asset") or ev.get("host") or ""))].append(ev)
                except Exception:
                    continue
        for (rule_id, asset), evs in by_rule_asset.items():
            rule = next((r for r in self.rules if r.id == rule_id), None)
            if rule is None or not asset:
                continue
            base = _RULE_BASE_CONF.get(rule.severity, 0.6)
            # Multiple independent hits of the same signature slightly raise confidence.
            conf = min(0.97, base + min(0.08, 0.02 * (len(evs) - 1)))
            out.append({
                "kind": "signature", "rule_id": rule.id, "title": rule.title,
                "asset": asset, "technique": rule.technique, "severity": rule.severity,
                "confidence": conf, "event_ids": [str(e.get("id")) for e in evs if e.get("id")],
                "detail": {"rule_id": rule.id, "matches": len(evs),
                           "mitre_techniques": rule.mitre_techniques},
            })
        return out

    def _baseline_signals(self, events: list[dict], window: list[dict]) -> list[dict]:
        out: list[dict] = []
        # Cache prior context per asset/user to keep queries bounded.
        prior_cache: dict[tuple[str, str], list[dict]] = {}

        def prior(asset: str, category: str, before_ts: float) -> list[dict]:
            key = (asset, category)
            if key not in prior_cache:
                try:
                    prior_cache[key] = [e for e in self.store.list_events(
                        asset=asset, category=category, until=before_ts - 1, limit=1000)
                        if _event_in_scope(e)]
                except Exception:
                    prior_cache[key] = []
            return prior_cache[key]

        for ev in events:
            asset = str(ev.get("asset") or ev.get("host") or "")
            ts = float(ev.get("ts") or 0)
            if not asset:
                continue
            category = str(ev.get("category") or "")
            # 1) Login outside the user's historical hours.
            if category == "authentication" and ev.get("user"):
                hist = [e for e in prior(asset, "authentication", ts)
                        if e.get("user") == ev.get("user") and e.get("outcome") == "success"]
                if len(hist) >= 3:
                    hours = {time.gmtime(float(e.get("ts") or 0)).tm_hour for e in hist}
                    hour = time.gmtime(ts).tm_hour
                    if hour not in hours and min(
                            (min(abs(hour - h), 24 - abs(hour - h)) for h in hours), default=99) >= 3:
                        out.append({
                            "kind": "behavioral", "rule_id": "baseline-login-hours",
                            "title": f"Login outside baseline hours for {ev.get('user')}",
                            "asset": asset, "technique": "T1078", "severity": "low",
                            "confidence": 0.4, "event_ids": [ev.get("id")],
                            "detail": {"hour_utc": hour, "baseline_hours": sorted(hours)}})
            # 2) New process never seen before on this host.
            if category == "process" and ev.get("process"):
                hist = prior(asset, "process", ts)
                if len(hist) >= 5:
                    seen = {str(e.get("process") or "") for e in hist}
                    if ev.get("process") not in seen:
                        out.append({
                            "kind": "behavioral", "rule_id": "baseline-new-process",
                            "title": f"New process on {asset}: {ev.get('process')}",
                            "asset": asset, "technique": "T1059", "severity": "low",
                            "confidence": 0.4, "event_ids": [ev.get("id")],
                            "detail": {"process": ev.get("process")}})
            # 3) New external destination for this host.
            if category == "network" and ev.get("dst_ip"):
                hist = prior(asset, "network", ts)
                if len(hist) >= 5:
                    seen = {str(e.get("dst_ip") or "") for e in hist}
                    if ev.get("dst_ip") not in seen and not _is_private_ip(ev["dst_ip"]):
                        out.append({
                            "kind": "behavioral", "rule_id": "baseline-new-destination",
                            "title": f"New external destination from {asset}: {ev.get('dst_ip')}",
                            "asset": asset, "technique": "T1071", "severity": "low",
                            "confidence": 0.4, "event_ids": [ev.get("id")],
                            "detail": {"dst_ip": ev.get("dst_ip")}})
            # 4) DGA-like DNS query.
            if category == "dns":
                q = str((ev.get("metadata") or {}).get("query") or ev.get("message") or "")
                label = q.split(".", 1)[0] if q else ""
                digits = sum(ch.isdigit() for ch in label)
                if label and (len(label) >= 20 and _shannon_entropy(label) >= 3.4) or \
                        (len(label) >= 16 and digits / max(1, len(label)) >= 0.35):
                    out.append({
                        "kind": "behavioral", "rule_id": "baseline-dga-dns",
                        "title": f"DGA-like DNS query from {asset}: {q[:60]}",
                        "asset": asset, "technique": "T1568.002", "severity": "medium",
                        "confidence": 0.5, "event_ids": [ev.get("id")],
                        "detail": {"query": q, "entropy": round(_shannon_entropy(label), 2)}})
            # 5) New sudo user on this host.
            if category == "authentication" and ev.get("action") in ("sudo", "su") and ev.get("user"):
                hist = prior(asset, "authentication", ts)
                sudo_users = {e.get("user") for e in hist if e.get("action") in ("sudo", "su")}
                if len(sudo_users) >= 2 and ev.get("user") not in sudo_users:
                    out.append({
                        "kind": "behavioral", "rule_id": "baseline-new-sudo-user",
                        "title": f"New sudo user on {asset}: {ev.get('user')}",
                        "asset": asset, "technique": "T1548", "severity": "medium",
                        "confidence": 0.45, "event_ids": [ev.get("id")],
                        "detail": {"user": ev.get("user"), "known": sorted(u for u in sudo_users if u)}})
        return out

    def _correlation_signals(self, window: list[dict]) -> list[dict]:
        out: list[dict] = []
        if not window:
            return out

        def _ssh_fail(ev):
            return ev.get("category") == "authentication" and (
                ev.get("action") in ("ssh_failed", "ssh_invalid_user", "pam_auth_failure",
                                     "auth_failure") or
                (ev.get("action") == "ssh" and ev.get("outcome") == "failure"))

        def _ssh_ok(ev):
            return ev.get("category") == "authentication" and (
                ev.get("action") == "ssh_accepted" or
                (ev.get("action") == "ssh" and ev.get("outcome") == "success"))

        def _sudo(ev):
            return ev.get("category") == "authentication" and ev.get("action") in ("sudo", "su")

        def _net(ev):
            return ev.get("category") == "network" and bool(ev.get("dst_ip"))

        def _asset(evs):
            for e in reversed(evs):
                if e.get("asset") or e.get("host"):
                    return str(e.get("asset") or e.get("host"))
            return ""

        # --- SSH failures by source IP (brute force / credential stuffing) ---
        fails_by_ip: dict[str, list[dict]] = defaultdict(list)
        ok_by_ip: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if _ssh_fail(ev) and ev.get("src_ip"):
                fails_by_ip[ev["src_ip"]].append(ev)
            if _ssh_ok(ev) and ev.get("src_ip"):
                ok_by_ip[ev["src_ip"]].append(ev)
        for ip, evs in fails_by_ip.items():
            evs = sorted(evs, key=lambda e: float(e.get("ts") or 0))
            # sliding 60s window, O(n)
            best: list[dict] = []
            left = 0
            for right in range(len(evs)):
                while float(evs[right].get("ts") or 0) - float(evs[left].get("ts") or 0) > 60:
                    left += 1
                if right - left + 1 > len(best):
                    best = evs[left:right + 1]
            if len(best) >= 5:
                users = {e.get("user") for e in best if e.get("user")}
                title = f"SSH brute force from {ip} ({len(best)} failures)"
                if len(users) >= 3:
                    title = f"SSH credential stuffing from {ip} ({len(users)} users)"
                out.append({
                    "kind": "correlation", "rule_id": "corr-ssh-bruteforce",
                    "title": title, "asset": _asset(best), "technique": "T1110",
                    "severity": "high", "confidence": 0.78,
                    "event_ids": [e.get("id") for e in best],
                    "detail": {"src_ip": ip, "failures": len(best), "users": sorted(u for u in users if u)}})
            # brute force followed by a successful login from the same IP
            oks = sorted(ok_by_ip.get(ip, []), key=lambda e: float(e.get("ts") or 0))
            if len(evs) >= 3 and oks:
                first_fail = float(evs[0].get("ts") or 0)
                last_fail = float(evs[-1].get("ts") or 0)
                succ = [e for e in oks if float(e.get("ts") or 0) >= first_fail - 1
                        and float(e.get("ts") or 0) <= last_fail + 600]
                if succ:
                    chain = evs[:3] + [succ[0]]
                    out.append({
                        "kind": "correlation", "rule_id": "corr-brute-then-success",
                        "title": f"Successful SSH login after brute-force burst from {ip}",
                        "asset": _asset(succ), "technique": "T1078", "severity": "critical",
                        "confidence": 0.9,
                        "event_ids": [e.get("id") for e in chain],
                        "detail": {"src_ip": ip, "failures": len(evs),
                                   "user": succ[0].get("user"), "success_event": succ[0].get("id")}})

        # --- successful login -> sudo -> outbound connection chain ---
        auth_ok = [ev for ev in window if _ssh_ok(ev) or (
            ev.get("category") == "authentication" and ev.get("outcome") == "success"
            and ev.get("action") in ("session_opened", "ssh_accepted"))]
        sudos = [ev for ev in window if _sudo(ev)]
        nets = [ev for ev in window if _net(ev)]
        for ok in auth_ok:
            user = ok.get("user")
            t_ok = float(ok.get("ts") or 0)
            host = str(ok.get("asset") or ok.get("host") or "")
            s_ev = next((s for s in sudos if s.get("user") == user and
                         0 <= float(s.get("ts") or 0) - t_ok <= 300), None)
            if s_ev:
                out.append({
                    "kind": "correlation", "rule_id": "corr-success-then-sudo",
                    "title": f"Successful login then sudo by {user} on {host}",
                    "asset": host or _asset([s_ev]), "technique": "T1548",
                    "severity": "high", "confidence": 0.7,
                    "event_ids": [ok.get("id"), s_ev.get("id")],
                    "detail": {"user": user, "sudo_event": s_ev.get("id")}})
                t_s = float(s_ev.get("ts") or 0)
                n_ev = next((n for n in nets if str(n.get("asset") or n.get("host") or "") == host
                             and 0 <= float(n.get("ts") or 0) - t_s <= 300), None)
                if n_ev:
                    out.append({
                        "kind": "correlation", "rule_id": "corr-sudo-then-outbound",
                        "title": f"Sudo then outbound connection from {host} to {n_ev.get('dst_ip')}",
                        "asset": host, "technique": "T1041", "severity": "high",
                        "confidence": 0.65,
                        "event_ids": [s_ev.get("id"), n_ev.get("id")],
                        "detail": {"user": user, "dst_ip": n_ev.get("dst_ip"),
                                   "dst_port": n_ev.get("dst_port")}})

        # --- port scan: many distinct destination ports from one source ---
        ports_by_src: dict[str, dict[int, float]] = defaultdict(dict)
        ev_by_src: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") in ("network", "ids_alert") and ev.get("src_ip") and ev.get("dst_port"):
                src = str(ev["src_ip"])
                ports_by_src[src][int(ev["dst_port"])] = float(ev.get("ts") or 0)
                ev_by_src[src].append(ev)
        for src, portmap in ports_by_src.items():
            if len(portmap) >= 10:
                evs = sorted(ev_by_src[src], key=lambda e: float(e.get("ts") or 0))
                span = float(evs[-1].get("ts") or 0) - float(evs[0].get("ts") or 0) if evs else 0
                if span <= 120:
                    out.append({
                        "kind": "correlation", "rule_id": "corr-port-scan",
                        "title": f"Port scan from {src} ({len(portmap)} ports)",
                        "asset": _asset(evs), "technique": "T1046", "severity": "medium",
                        "confidence": 0.8, "event_ids": [e.get("id") for e in evs[:60]],
                        "detail": {"src_ip": src, "distinct_ports": len(portmap),
                                   "ports": sorted(portmap)[:30]}})

        # --- DNS tunneling: long labels or TXT query bursts ---
        dns_by_host: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") == "dns":
                dns_by_host[str(ev.get("asset") or ev.get("host") or "")].append(ev)
        for host, evs in dns_by_host.items():
            long_q = []
            for e in evs:
                q = str((e.get("metadata") or {}).get("query") or e.get("message") or "")
                label = q.split(".", 1)[0] if q else ""
                if len(label) >= 25:
                    long_q.append(e)
            txt = [e for e in evs if str((e.get("metadata") or {}).get("qtype") or "").upper() == "TXT"]
            if len(long_q) >= 3 or len(txt) >= 5:
                chosen = long_q or txt
                out.append({
                    "kind": "correlation", "rule_id": "corr-dns-tunnel",
                    "title": f"Possible DNS tunneling from {host} ({len(chosen)} queries)",
                    "asset": host, "technique": "T1071.004", "severity": "high",
                    "confidence": 0.72, "event_ids": [e.get("id") for e in chosen[:30]],
                    "detail": {"long_label_queries": len(long_q), "txt_queries": len(txt),
                               "sample": str((chosen[0].get("metadata") or {}).get("query") or "")[:80]}})

        # --- C2 beaconing: regular intervals to the same destination ---
        beacon_groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") == "network" and ev.get("dst_ip"):
                key = (str(ev.get("asset") or ev.get("host") or ev.get("src_ip") or ""),
                       str(ev.get("dst_ip")))
                beacon_groups[key].append(ev)
        for (host, dst), evs in beacon_groups.items():
            if len(evs) < 4:
                continue
            ts_list = sorted(float(e.get("ts") or 0) for e in evs)
            intervals = [b - a for a, b in zip(ts_list, ts_list[1:]) if b - a > 0]
            if len(intervals) < 3:
                continue
            mean = sum(intervals) / len(intervals)
            var = sum((x - mean) ** 2 for x in intervals) / len(intervals)
            cv = (var ** 0.5) / mean if mean > 0 else 1.0
            if mean >= 1.0 and cv <= 0.25:
                out.append({
                    "kind": "correlation", "rule_id": "corr-c2-beacon",
                    "title": f"Possible C2 beaconing: {host} -> {dst} every {round(mean, 1)}s",
                    "asset": host, "technique": "T1071", "severity": "medium",
                    "confidence": 0.6, "event_ids": [e.get("id") for e in evs[:20]],
                    "detail": {"dst_ip": dst, "connections": len(evs),
                               "interval_mean_s": round(mean, 2), "interval_cv": round(cv, 3)}})

        # --- exfiltration volume spike ---
        bytes_by_host: dict[str, float] = defaultdict(float)
        ev_by_host: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") in ("network", "web"):
                md = ev.get("metadata") or {}
                b = float(md.get("bytes_toserver") or md.get("bytes_out") or md.get("resp_size") or 0)
                if b > 0:
                    host = str(ev.get("asset") or ev.get("host") or "")
                    bytes_by_host[host] += b
                    ev_by_host[host].append(ev)
        for host, total in bytes_by_host.items():
            if total >= 10_000_000:
                out.append({
                    "kind": "correlation", "rule_id": "corr-exfil-volume",
                    "title": f"Outbound data volume spike from {host} ({int(total)} bytes)",
                    "asset": host, "technique": "T1041", "severity": "high",
                    "confidence": 0.6, "event_ids": [e.get("id") for e in ev_by_host[host][:20]],
                    "detail": {"bytes_out": int(total)}})

        # --- same user logged in from multiple source IPs in a short window ---
        ok_by_user: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") == "authentication" and ev.get("outcome") == "success" \
                    and ev.get("user") and ev.get("src_ip"):
                ok_by_user[str(ev["user"])].append(ev)
        for user, evs in ok_by_user.items():
            ips = {e.get("src_ip") for e in evs}
            if len(ips) >= 2:
                out.append({
                    "kind": "correlation", "rule_id": "corr-multi-source-login",
                    "title": f"User {user} logged in from multiple source IPs ({', '.join(sorted(ips)[:4])})",
                    "asset": _asset(evs), "technique": "T1078", "severity": "medium",
                    "confidence": 0.55, "event_ids": [e.get("id") for e in evs[:10]],
                    "detail": {"user": user, "source_ips": sorted(ips)[:10]}})

        # --- file-write burst (ransomware-like) ---
        file_by_host: dict[str, list[dict]] = defaultdict(list)
        for ev in window:
            if ev.get("category") == "file":
                file_by_host[str(ev.get("asset") or ev.get("host") or "")].append(ev)
        for host, evs in file_by_host.items():
            ts_list = sorted(float(e.get("ts") or 0) for e in evs)
            left = 0
            best = []
            for right in range(len(ts_list)):
                while ts_list[right] - ts_list[left] > 60:
                    left += 1
                if right - left + 1 > len(best):
                    best = ts_list[left:right + 1]
            if len(best) >= 20:
                out.append({
                    "kind": "correlation", "rule_id": "corr-file-write-burst",
                    "title": f"File-write burst on {host} ({len(best)} writes/min)",
                    "asset": host, "technique": "T1486", "severity": "high",
                    "confidence": 0.6, "event_ids": [e.get("id") for e in evs[:30]],
                    "detail": {"writes_per_minute": len(best)}})
        return out

    def _threat_intel_signals(self, events: list[dict]) -> list[dict]:
        """Match normalized events against the threat-intel store + static IOCs.

        Enrichment failures are isolated per event and per batch: an unavailable
        or corrupt indicator feed must never stop signature/behavioral/correlation
        detection from running.
        """
        ti = getattr(self, "threat_intel", None)
        if ti is None:
            return []
        out: list[dict] = []
        for ev in events:
            try:
                enriched = ti.enrich_event(ev)
            except Exception:
                continue
            hits = enriched.get("hits") or []
            if not hits:
                continue
            try:
                max_conf = max(float(h.get("confidence") or 0.0) for h in hits)
                # High-confidence indicator -> single strong signal; low confidence
                # stays below the single-signal alert threshold and needs corroboration.
                conf = round(min(0.95, max(0.5, 0.5 + 0.45 * max_conf)), 4)
                labels = [str(h.get("match") or f"{h.get('kind')}:{h.get('value')}") for h in hits]
                technique = ""
                for h in hits:
                    for t in (h.get("techniques") or []):
                        nt = normalize_technique(str(t))
                        if nt:
                            technique = nt
                            break
                    if technique:
                        break
                technique = technique or normalize_technique(str(ev.get("technique") or "")) or "T1071"
                sources = sorted({s for h in hits for s in (h.get("sources") or [])})
                out.append({
                    "kind": "threat_intel", "rule_id": "ti-ioc-match",
                    "title": f"Threat-intel IOC match: {', '.join(labels[:3])}",
                    "asset": str(ev.get("asset") or ev.get("host") or ""),
                    "technique": technique,
                    "severity": "high" if max_conf >= 0.5 else "medium",
                    "confidence": conf,
                    "event_ids": [ev.get("id")],
                    "detail": {
                        "ioc_hits": labels,
                        "hits": hits[:10],
                        "sources": sources,
                        "max_indicator_confidence": max_conf,
                        "suppressed_allowlisted": int(enriched.get("suppressed_allowlisted") or 0),
                    }})
            except Exception:
                continue
        return out

    def _behavior_signals(self, events: list[dict], window: list[dict]) -> list[dict]:
        """AI-agent behavioural detection axis (behaviors/ adapted from AAD)."""
        try:
            return behavior_signals(events, window)
        except Exception:
            return []

    # ------------------------------------------------------------------
    # fusion + persistence
    # ------------------------------------------------------------------
    def _fuse(self, signals: list[dict]) -> list[dict]:
        groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for sig in signals:
            asset = str(sig.get("asset") or "")
            key2 = normalize_technique(str(sig.get("technique") or "")) or str(sig.get("rule_id") or "")
            groups[(asset, key2)].append(sig)
        out = []
        for (asset, key2), sigs in groups.items():
            # De-duplicate identical (rule_id,title) signals.
            uniq, seen = [], set()
            for s in sigs:
                k = (s.get("rule_id"), s.get("title"), tuple(s.get("event_ids") or []))
                if k in seen:
                    continue
                seen.add(k)
                uniq.append(s)
            conf = fuse_confidence(uniq)
            sev = max((str(s.get("severity") or "info") for s in uniq),
                      key=lambda x: severity_rank(x))
            tech = primary_technique([normalize_technique(str(s.get("technique") or ""))
                                      for s in uniq if s.get("technique")])
            title = uniq[0].get("title") or key2
            if len(uniq) > 1:
                title = f"{title} (+{len(uniq) - 1} correlated signal(s))"
            event_ids = []
            for s in uniq:
                for eid in (s.get("event_ids") or []):
                    if eid and eid not in event_ids:
                        event_ids.append(eid)
            out.append({
                "asset": asset, "technique": tech, "severity": sev,
                "confidence": conf, "title": title, "signals": uniq,
                "event_ids": event_ids,
                "rule_ids": sorted({str(s.get("rule_id")) for s in uniq if s.get("rule_id")}),
                "kinds": sorted({str(s.get("kind")) for s in uniq}),
            })
        out.sort(key=lambda g: (-g["confidence"], severity_rank(g["severity"])))
        return out

    def red_context(self, asset: str) -> list[dict]:
        """Verified red-team findings on the same asset (shared graph boost)."""
        if not asset:
            return []
        host = asset.lower()
        if "://" in host:
            try:
                from urllib.parse import urlsplit
                host = urlsplit(asset).hostname or host
            except Exception:
                pass
        out = []
        try:
            rows = self.store.conn.execute(
                "SELECT id, asset, title, severity, status, evidence_json FROM findings "
                "WHERE status IN ('verified','reported','retested','fixed','still_present','regressed') "
                "ORDER BY created DESC LIMIT 1000").fetchall()
        except Exception:
            rows = []
        for r in rows:
            fa = str(r["asset"] or "").lower()
            if not fa:
                continue
            fhost = fa
            if "://" in fa:
                try:
                    from urllib.parse import urlsplit
                    fhost = urlsplit(fa).hostname or fa
                except Exception:
                    pass
            if fa == host or fhost == host or host in fa or fhost in fa:
                out.append({"id": r["id"], "title": r["title"], "severity": r["severity"],
                            "status": r["status"], "asset": r["asset"]})
        return out[:10]

    @staticmethod
    def _group_signature(group: dict) -> str:
        basis = "|".join([
            ",".join(sorted(str(x) for x in (group.get("rule_ids") or []))),
            str(group.get("asset") or ""), str(group.get("technique") or ""),
            ",".join(sorted(str(x) for x in (group.get("event_ids") or []))),
        ])
        return hashlib.sha1(basis.encode("utf-8", errors="replace")).hexdigest()[:12]

    def _store_detection(self, group: dict, *, alerted: bool) -> dict:
        det = {
            "id": "D-" + self._group_signature(group),
            "rule_id": ",".join(group.get("rule_ids") or [])[:300],
            "title": group["title"][:400], "event_ids": group.get("event_ids") or [],
            "asset": group.get("asset") or "", "confidence": group["confidence"],
            "mitre_technique": group.get("technique") or "", "status": "alerted" if alerted else "observed",
            "severity": group.get("severity") or "medium",
            "kind": "+".join(group.get("kinds") or ["signature"]),
            "detail": {"signals": [{k: v for k, v in s.items() if k != "event_ids"}
                                   for s in group.get("signals") or []],
                       "event_ids": group.get("event_ids") or []},
        }
        det["id"] = self.store.add_detection(det)
        return det

    def _create_alert(self, detection: dict, group: dict) -> dict:
        asset = str(group.get("asset") or "")
        severity = str(group.get("severity") or "medium")
        priority = _SEV_PRIORITY.get(severity, 4)
        confidence = float(group.get("confidence") or 0.0)
        red = self.red_context(asset)
        detail = {"signals": detection.get("detail", {}).get("signals", []),
                  "rule_ids": group.get("rule_ids") or [], "kinds": group.get("kinds") or [],
                  "red_findings": [r["id"] for r in red],
                  "recommended_actions": self._recommended_actions(group)}
        if red:
            priority = max(1, priority - 2)
            confidence = round(min(0.99, confidence + 0.1), 4)
        # CMDB asset context: critical/valuable assets raise alert priority.
        cmdb_asset = None
        try:
            cmdb_asset = self.store.get_cmdb_asset(asset)
        except Exception:
            cmdb_asset = None
        if cmdb_asset:
            from ..cmdb import criticality_priority_boost
            crit = int(cmdb_asset.get("criticality") or 3)
            priority = max(1, priority - criticality_priority_boost(crit))
            detail["asset_context"] = {
                "asset": asset, "asset_class": cmdb_asset.get("asset_class") or "default",
                "criticality": crit, "owner": cmdb_asset.get("owner") or "",
                "owner_team": cmdb_asset.get("owner_team") or "",
                "environment": cmdb_asset.get("environment") or "",
                "tags": cmdb_asset.get("tags") or [],
            }
        alert_id = "AL-" + self._group_signature(group)
        existing = self.store.get_alert(alert_id)
        self.store.add_alert({
            "id": alert_id,
            "detection_id": detection["id"], "rule_id": detection["rule_id"],
            "title": detection["title"], "asset": asset, "severity": severity,
            "priority": priority, "status": "new", "confidence": confidence,
            "mitre_technique": detection.get("mitre_technique") or "",
            "in_scope": True, "event_ids": detection.get("event_ids") or [],
            "evidence": {"event_ids": detection.get("event_ids") or [],
                         "detection_id": detection["id"]},
            "detail": detail,
        })
        if existing and existing.get("incident_id"):
            # Keep an existing incident binding on re-ingest (idempotent).
            self.store.update_alert(alert_id, incident_id=existing["incident_id"])
        # Shared asset graph: link alert to the asset and to red findings on it.
        try:
            root = self.store.upsert_asset(asset, "target", asset, {})
            a_alert = self.store.upsert_asset(asset, "alert", alert_id, {
                "title": detection["title"], "severity": severity, "confidence": confidence,
                "technique": detection.get("mitre_technique") or ""})
            self.store.add_asset_edge(asset, root, a_alert, "has_alert")
            for r in red:
                fa = self.store.upsert_asset(asset, "finding", r["id"], {"title": r.get("title")})
                self.store.add_asset_edge(asset, fa, a_alert, "blue_alert_raised_on_finding")
        except Exception:
            pass
        self.store.append_audit(
            "detection_engine", "alert_created", asset,
            f"{detection['title']} conf={confidence} tech={detection.get('mitre_technique')}",
            detail={"alert_id": alert_id, "detection_id": detection["id"],
                    "severity": severity, "priority": priority,
                    "red_findings": [r["id"] for r in red]})
        alert = self.store.get_alert(alert_id) or {"id": alert_id}
        if not existing and self.notifier:
            try:
                self.notifier("alert", alert)
            except Exception:
                pass
        return alert

    def _recommended_actions(self, group: dict) -> list[str]:
        tech = normalize_technique(group.get("technique") or "")
        recs = []
        if tech == "T1110":
            recs = ["block_src_ip (TTL, SAFE)", "rate_limit_src_ip (SAFE)",
                    "open incident and investigate"]
        elif tech in ("T1071", "T1071.001", "T1071.004", "T1041"):
            recs = ["block_dst_ip_or_domain (TTL, SAFE)", "snapshot evidence",
                    "open incident and investigate"]
        elif tech in ("T1190", "T1003", "T1548", "T1136", "T1486", "T1078"):
            recs = ["snapshot forensic evidence", "open incident",
                    "propose containment (CAUTION approval required)"]
        elif tech == "T1046":
            recs = ["rate_limit_src_ip (SAFE)", "raise alert priority"]
        else:
            recs = ["open incident", "investigate timeline", "notify operator"]
        return recs

    def _should_open_incident(self, group: dict, alert: dict) -> bool:
        if not alert.get("in_scope"):
            return False
        conf = float(group.get("confidence") or 0.0)
        n = len(group.get("signals") or [])
        sev = str(group.get("severity") or "")
        if conf >= self.incident_threshold and (n >= 2 or sev in ("critical", "high")):
            return True
        if sev == "critical" and conf >= 0.8:
            return True
        return False

    def _open_incident(self, alert: dict, group: dict) -> dict | None:
        try:
            from ..respond.incident import IncidentManager
            im = IncidentManager(self.store, ctx=self.ctx, scope=self.scope)
            return im.open_from_alert(alert["id"], group=group)
        except Exception:
            return None

    # ------------------------------------------------------------------
    # red-team finding -> Sigma rule + shared graph link
    # ------------------------------------------------------------------
    def rule_from_finding(self, finding: dict) -> dict:
        """Auto-generate a Sigma-style detection rule from a red-team finding."""
        title = str(finding.get("title") or "")
        detail = finding.get("detail") or {}
        asset = str(finding.get("asset") or detail.get("url") or "")
        low = f"{title} {detail.get('param', '')} {detail.get('payload', '')} {detail.get('technique', '')}".lower()
        if "sqli" in low or "sql injection" in low or "sql" in low:
            patterns, tech, sev = ["union select", "' or '1'='1", "sleep(", "sql syntax"], "T1190", "high"
        elif "xss" in low or "cross-site" in low:
            patterns, tech, sev = ["<script>", "javascript:", "onerror="], "T1190", "high"
        elif "traversal" in low or "lfi" in low:
            patterns, tech, sev = ["../", "..%2f", "/etc/passwd"], "T1190", "high"
        elif "redirect" in low:
            patterns, tech, sev = ["redirect=", "//evil", "http://"], "T1190", "medium"
        elif "header" in low or "csp" in low or "hsts" in low:
            patterns, tech, sev = ["<script>", "javascript:"], "T1190", "medium"
        elif "ssrf" in low:
            patterns, tech, sev = ["169.254.169.254", "127.0.0.1", "file://"], "T1190", "high"
        else:
            patterns, tech, sev = [str(detail.get("payload") or title or "exploit")[:60]], "T1190", "medium"
        path = ""
        try:
            from urllib.parse import urlsplit
            path = urlsplit(asset).path or ""
        except Exception:
            pass
        rid = "auto-" + hashlib.sha1(
            f"{finding.get('finding_id') or finding.get('id') or ''}|{asset}|{title}".encode()
        ).hexdigest()[:10]
        lines = [
            f"title: 'Auto rule: {title[:90]}'",
            f"id: {rid}",
            "description: 'Auto-generated from verified red-team finding (purple-team loop).'",
            "level: " + sev,
            "logsource:",
            "  category: web",
            "detection:",
            "  selection:",
            "    category: web",
            "    message|contains:",
        ]
        for p in patterns:
            safe = str(p).replace("'", "''")
            lines.append(f"      - \"{safe}\"")
        lines += [
            "  condition: selection",
            "tags:",
            "  - attack.initial_access",
            f"  - attack.{tech.lower()}",
        ]
        rule_text = "\n".join(lines) + "\n"
        rule = SigmaRule.from_yaml(rule_text, source="red-team-finding", auto_generated=True)
        rule.id = rid
        rid_store = self.store.upsert_rule({
            "id": rid, "source": "red-team-finding", "rule_text": rule_text, "language": "sigma",
            "enabled": True, "mitre_technique": tech, "severity": sev,
            "description": f"Auto-generated from finding: {title}"[:500],
            "title": f"Auto rule: {title[:90]}", "auto_generated": True})
        self.load_rules()
        self.store.append_audit(
            "detection_engine", "rule_auto_generated", asset,
            f"from finding {finding.get('finding_id') or finding.get('id')}: {title[:120]}",
            detail={"rule_id": rid_store, "technique": tech, "patterns": patterns})
        return {"rule_id": rid_store, "rule_text": rule_text, "technique": tech,
                "title": f"Auto rule: {title[:90]}", "patterns": patterns,
                "mitre_techniques": rule.mitre_techniques}

    def telemetry_health(self) -> dict:
        now = time.time()
        sources = self.store.list_sources(limit=200)
        for s in sources:
            lag = max(0.0, now - float(s.get("last_seen") or 0)) if s.get("last_seen") else None
            s["lag_s"] = round(lag, 1) if lag is not None else None
            if s.get("error"):
                s["health"] = "error"
            elif lag is not None and lag > 3600:
                s["health"] = "stale"
            else:
                s["health"] = "ok"
        stats = self.store.event_stats()
        return {"sources": sources, "events_total": stats["total"],
                "events_by_severity": stats["by_severity"],
                "alerts": self.store.alert_counts(),
                "incidents": self.store.incident_counts(),
                "rules": len(self.rules),
                "out_of_scope_alerts": int(self.store.conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE in_scope=0").fetchone()[0])}


# ---------------------------------------------------------------------------
# red -> blue bridge (called when a red-team finding is persisted)
# ---------------------------------------------------------------------------
def link_finding_to_blue(store, finding: dict) -> list[str]:
    """Raise the priority of any existing alerts on the same asset and link the
    finding into the shared asset graph (the "vice versa" direction)."""
    fid = str(finding.get("finding_id") or finding.get("id") or "")
    asset = str(finding.get("asset") or "")
    if not store or not asset:
        return []
    host = asset.lower()
    if "://" in host:
        try:
            from urllib.parse import urlsplit
            host = urlsplit(asset).hostname or host
        except Exception:
            pass
    updated: list[str] = []
    try:
        for a in store.list_alerts(limit=1000):
            aa = str(a.get("asset") or "").lower()
            if not aa:
                continue
            ahost = aa
            if "://" in aa:
                try:
                    from urllib.parse import urlsplit
                    ahost = urlsplit(aa).hostname or aa
                except Exception:
                    pass
            if aa == host or ahost == host or host in aa or ahost in aa:
                detail = a.get("detail") or {}
                rf = list(detail.get("red_findings") or [])
                if fid and fid not in rf:
                    rf.append(fid)
                detail["red_findings"] = rf
                store.update_alert(a["id"], priority=max(1, int(a.get("priority") or 5) - 2),
                                   evidence_json=json.dumps(detail, default=str))
                updated.append(a["id"])
                try:
                    root = store.upsert_asset(asset, "target", asset, {})
                    fa = store.upsert_asset(asset, "finding", fid or asset,
                                            {"title": finding.get("title")})
                    a_alert = store.upsert_asset(asset, "alert", a["id"], {})
                    store.add_asset_edge(asset, fa, a_alert, "finding_related_alert")
                    store.add_asset_edge(asset, root, fa, "has_finding")
                except Exception:
                    pass
    except Exception:
        pass
    if updated:
        try:
            store.append_audit("blue_bridge", "alert_priority_raised", asset,
                               f"red finding {fid} linked to alerts {updated}",
                               detail={"finding_id": fid, "alerts": updated})
        except Exception:
            pass
    return updated


def bridge_finding(store, finding: dict, *, ctx=None, engine=None,
                   generate_rule: bool = False) -> dict:
    """Red -> blue bridge called after a finding is persisted/verified.

    Raises priority of existing alerts on the same asset (shared graph) and,
    when the finding is verified, auto-generates a Sigma detection rule for it.
    """
    boosted = link_finding_to_blue(store, finding)
    rule = None
    if generate_rule:
        try:
            eng = engine or DetectionEngine(store, ctx)
            rule = eng.rule_from_finding(finding)
        except Exception:
            rule = None
    return {"alerts_boosted": boosted, "rule": rule}
