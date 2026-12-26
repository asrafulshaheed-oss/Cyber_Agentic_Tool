"""Beyond-web security engines: server pentesting, local Linux hardening (blue team),
and source-code / software vulnerability auditing.

All remote checks stay inside ScopeManager/PolicyEngine; fixes stay read-only unless
the user explicitly runs a command. Findings are evidence-backed and ready for reports.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import shutil
import socket
import ssl
import stat
import tempfile
import time
import urllib.parse
from pathlib import Path

from .security import redact
from .swarm import SwarmAgent, SwarmRunner
from .websec_passive import make_finding

SERVICE_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
                 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https",
                 445: "microsoft-ds", 993: "imaps", 995: "pop3s", 1433: "ms-sql", 1521: "oracle",
                 2049: "nfs", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
                 5900: "vnc", 5984: "couchdb", 6379: "redis", 8080: "http-proxy", 8086: "influxdb",
                 8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 11211: "memcached",
                 27017: "mongodb", 2375: "docker-api"}
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521,
                2049, 3000, 3306, 3389, 5432, 5900, 5984, 6379, 8080, 8086, 8443, 8888, 9200, 11211, 27017, 2375]
RISKY_SERVICES = {
    21: ("FTP (cleartext credentials)", "medium", "Disable FTP or switch to SFTP/FTPS and restrict access."),
    23: ("Telnet (cleartext remote shell)", "high", "Disable Telnet and use SSH with keys."),
    445: ("SMB file sharing exposed", "medium", "Restrict SMB to trusted networks or disable it at the perimeter."),
    3389: ("RDP exposed", "medium", "Limit RDP to VPN/bastion hosts and enable NLA."),
    5900: ("VNC exposed", "medium", "Bind VNC to localhost / tunnel over SSH and use strong auth."),
    5984: ("CouchDB exposed", "high", "Bind CouchDB to localhost or require authentication behind a reverse proxy."),
    6379: ("Redis exposed", "high", "Bind Redis to 127.0.0.1, enable requirepass/ACLs and firewall the port."),
    9200: ("Elasticsearch exposed", "high", "Enable security/auth and keep Elasticsearch off public interfaces."),
    11211: ("Memcached exposed", "high", "Disable UDP and bind Memcached to localhost/firewalled interfaces."),
    2375: ("Docker daemon API exposed (often unauthenticated = host takeover)", "critical",
           "Never expose Docker TCP without mTLS; bind to unix socket only."),
    27017: ("MongoDB exposed", "high", "Enable authentication and bind MongoDB to localhost/private interfaces."),
}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _dedupe(findings: list[dict]) -> list[dict]:
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out, seen = [], set()
    for f in findings:
        d = f.get("detail") or {}
        key = (f.get("title"), f.get("asset"), d.get("port"), d.get("file"), d.get("line"), d.get("payload"))
        if key in seen:
            continue
        seen.add(key); out.append(f)
    return sorted(out, key=lambda f: (sev.get(str(f.get("severity", "info")).lower(), 9),
                                      -float(f.get("confidence", 0) or 0)))


# ---------------------------------------------------------------------------
# Server pentesting
# ---------------------------------------------------------------------------
async def tcp_connect_scan(host: str, ports: list[int], timeout: float = 0.5, concurrency: int = 80):
    sem = asyncio.Semaphore(concurrency)

    async def probe(p: int):
        async with sem:
            try:
                fut = asyncio.open_connection(host, p)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return {"port": p, "proto": "tcp", "state": "open",
                        "service": SERVICE_NAMES.get(p, ""), "version": ""}
            except Exception:
                return None
    res = await asyncio.gather(*(probe(p) for p in ports))
    return [r for r in res if r]


def analyze_services(host: str, ports: list[dict]) -> list[dict]:
    out = []
    for p in ports:
        if str(p.get("state", "")) != "open":
            continue
        port = int(p.get("port") or 0)
        svc = str(p.get("service") or SERVICE_NAMES.get(port, "unknown"))
        ver = str(p.get("version") or "").strip()
        asset = f"{host}:{port}"
        out.append(make_finding(
            asset, f"Open port {port}/tcp ({svc})", "info", "info", confidence=0.95,
            detail={"host": host, "port": port, "service": svc, "version": ver},
            proof=f"{host}:{port} is open — service={svc}" + (f" version={ver}" if ver else ""),
            explanation="The service is reachable from the network.", impact="Increases attack surface.",
            remediation="Close ports that are not required or restrict them with a firewall/allow-list."))
        if port in RISKY_SERVICES:
            label, sev, fix = RISKY_SERVICES[port]
            out.append(make_finding(
                asset, f"Sensitive service exposed: {label}", sev, "service_exposure", confidence=0.85,
                detail={"host": host, "port": port, "service": svc, "version": ver},
                proof=f"TCP connect to {host}:{port} succeeded; nmap/service={svc} {ver}".strip(),
                explanation=f"A {svc} service is reachable on this host and is commonly abused when exposed.",
                impact="Attackers can reach an internal/state service directly (data theft, auth bypass or host takeover).",
                remediation=fix))
        if ver and re.search(r"\d+\.\d+", ver):
            out.append(make_finding(
                asset, f"Service version disclosed on port {port}", "info", "info", confidence=0.8,
                detail={"port": port, "service": svc, "version": ver},
                proof=f"{svc} version banner: {ver}",
                explanation="The service advertises its exact version.",
                impact="Helps an attacker match known CVEs to this version; verify against a vulnerability feed.",
                remediation="Hide version banners where possible and keep the service patched."))
    return out


def tls_findings(host: str, port: int, info: dict) -> list[dict]:
    out = []
    asset = f"{host}:{port}"
    ver = str(info.get("version") or "")
    cert = info.get("cert") or {}
    if ver and ver not in ("TLSv1.2", "TLSv1.3"):
        out.append(make_finding(
            asset, f"Legacy TLS protocol negotiated ({ver})", "medium", "tls", confidence=0.9,
            detail={"version": ver, "cipher": info.get("cipher", "")},
            proof=f"TLS handshake with {host}:{port} negotiated {ver} ({info.get('cipher','')})",
            explanation="The server still accepts an outdated TLS version.", impact="Traffic can be downgraded/decrypted.",
            remediation="Disable TLS 1.0/1.1 and require TLS 1.2+ with modern ciphers."))
    if cert:
        not_after = cert.get("notAfter", "")
        try:
            exp = ssl.cert_time_to_seconds(not_after)
            days = int((exp - time.time()) / 86400)
            if days < 0:
                out.append(make_finding(asset, "TLS certificate has expired", "high", "tls", confidence=0.95,
                                        detail={"notAfter": not_after, "days_left": days},
                                        proof=f"Certificate notAfter={not_after} ({days} days)",
                                        explanation="The certificate is past its validity date.",
                                        impact="Browsers warn users and traffic trust is broken.",
                                        remediation="Renew and deploy a valid certificate; automate renewal."))
            elif days < 30:
                out.append(make_finding(asset, f"TLS certificate expires in {days} day(s)", "medium", "tls",
                                        confidence=0.9, detail={"notAfter": not_after, "days_left": days},
                                        proof=f"Certificate notAfter={not_after} ({days} days left)",
                                        explanation="The certificate expires soon.", impact="Outage/trust errors soon.",
                                        remediation="Renew now and automate certificate renewal."))
        except Exception:
            pass
        subj = dict(x[0] for x in cert.get("subject", []) if x)
        iss = dict(x[0] for x in cert.get("issuer", []) if x)
        if subj and iss and subj == iss:
            out.append(make_finding(asset, "TLS certificate is self-signed", "low", "tls", confidence=0.8,
                                    detail={"subject": subj, "issuer": iss},
                                    proof=f"subject == issuer: {subj}",
                                    explanation="The certificate is not issued by a trusted CA.",
                                    impact="Clients cannot verify authenticity without manual trust.",
                                    remediation="Use a certificate from a trusted CA (e.g. Let's Encrypt)."))
    return out


async def inspect_tls(host: str, port: int) -> dict:
    def _do():
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5) as sock:
            with c.wrap_socket(sock, server_hostname=host) as ss:
                ver, cipher, der = ss.version(), ss.cipher(), ss.getpeercert(binary_form=True)
        cert = {}
        if der:
            pem = ssl.DER_cert_to_PEM_cert(der)
            fd, p = tempfile.mkstemp(suffix=".pem")
            try:
                os.write(fd, pem.encode()); os.close(fd)
                cert = ssl._ssl._test_decode_cert(p)  # type: ignore[attr-defined]
            finally:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        return {"version": ver, "cipher": cipher[0] if cipher else "", "cert": cert}
    try:
        return await asyncio.to_thread(_do)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"[:160]}


class ServerEngine:
    """Multi-agent host/server assessment: DNS, port/service scan, risky services,
    TLS/certificate review and (when a web port exists) the full web swarm."""

    def __init__(self, ctx, emit=None):
        self.ctx = ctx
        self.emit = emit or (lambda *a: None)
        self.settings = ctx.settings

    def _emit(self, ev, msg):
        try:
            self.emit(ev, msg)
        except Exception:
            pass

    async def run(self, target: str, aid: str = "", ports_override: list[int] | None = None) -> dict:
        t0 = time.monotonic()
        raw = (target or "").strip()
        scheme, host = "", raw
        if raw.startswith(("http://", "https://")):
            u = urllib.parse.urlsplit(raw)
            scheme, host = u.scheme, (u.hostname or "")
            base_url = f"{u.scheme}://{u.netloc}"
        else:
            host = raw.split("/", 1)[0].split(":", 1)[0]
            base_url = ""
        if not host:
            raise ValueError("invalid server target")
        self.ctx.policy.check_target(host)
        self._emit("server_start", f"{host} (server pentest swarm)")
        width = max(2, int(getattr(self.settings, "swarm_width", 8) or 8))
        all_records, phases = [], {}

        def summarize(sw):
            return {"width": sw["width"], "elapsed_s": sw["elapsed_s"], "serial_sum_s": sw["serial_sum_s"],
                    "speedup": sw["speedup"], "max_concurrent": sw["max_concurrent"],
                    "completed": sw["completed"], "failed": sw["failed"], "agents": len(sw["agents"])}

        is_ip = _is_ip(host)

        async def dns_job():
            if is_ip:
                return {"findings": [], "dns": {}}
            rec = {}
            if shutil.which("dig"):
                for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
                    try:
                        r = await self.ctx.supervisor.run(["dig", "+short", rtype, host], timeout=8, network=True)
                        vals = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
                        if vals:
                            rec[rtype] = vals[:6]
                    except Exception:
                        pass
            if not rec:
                try:
                    infos = await asyncio.to_thread(socket.getaddrinfo, host, None)
                    rec["A"] = sorted({i[4][0] for i in infos if ":" not in str(i[4][0])})[:6]
                except Exception:
                    pass
            return {"findings": [], "dns": rec}

        async def ports_job():
            if ports_override is not None:
                return {"findings": [], "ports": [{"port": int(p), "proto": "tcp", "state": "open",
                                                   "service": SERVICE_NAMES.get(int(p), ""), "version": ""}
                                                  for p in ports_override]}
            top = int(getattr(self.settings, "server_top_ports", 100) or 100)
            nmap_ports = []
            if shutil.which("nmap"):
                argv = ["nmap", "-sV", "-T3", "--top-ports", str(max(1, min(top, 1000))),
                        "--max-retries", "1", host]
                try:
                    decision = self.ctx.policy.check_argv(argv)
                    if decision.allowed:
                        r = await self.ctx.supervisor.run(argv, timeout=90, network=True)
                        from .agents import parse_nmap_ports
                        nmap_ports = parse_nmap_ports(r.stdout)
                except Exception:
                    nmap_ports = []
            if not nmap_ports:
                plist = COMMON_PORTS if top <= 100 else list(range(1, min(top, 1025)))
                nmap_ports = await tcp_connect_scan(host, plist)
            return {"findings": [], "ports": nmap_ports}

        phase1 = await SwarmRunner(width=min(width, 2)).run([
            SwarmAgent("dns-agent", "DNS/recon specialist", "DNS records (A/AAAA/MX/NS/TXT) & resolution", dns_job, "recon"),
            SwarmAgent("port-scanner", "Port & service scanner", f"nmap -sV / TCP fallback scan of top {getattr(self.settings,'server_top_ports',100)} ports", ports_job, "recon"),
        ])
        all_records.extend(phase1["agents"]); phases["recon"] = summarize(phase1)
        dns = phase1["results"][0].get("dns") or {}
        ports = phase1["results"][1].get("ports") or []
        open_ports = [p for p in ports if str(p.get("state")) == "open"]
        open_nums = {int(p["port"]) for p in open_ports}
        self._emit("server_ports", f"{len(open_ports)} open port(s): "
                                   + ", ".join(f"{p['port']}/{p.get('service') or '?'}" for p in open_ports[:12]))

        tls_port = 443 if 443 in open_nums else (8443 if 8443 in open_nums else None)
        if scheme == "https" and not tls_port:
            tls_port = 443
        web_ports = sorted(p for p in open_nums if p in (80, 443, 8000, 8080, 8443, 8888, 3000, 5000))
        web_url = ""
        if base_url:
            web_url = base_url
        elif web_ports:
            p0 = 443 if 443 in web_ports else (8443 if 8443 in web_ports else web_ports[0])
            web_url = (("https://" if p0 in (443, 8443) else "http://") + host +
                       ("" if p0 in (80, 443) else f":{p0}"))

        async def service_job():
            return {"findings": analyze_services(host, ports)}

        async def tls_job():
            if not tls_port:
                return {"findings": [], "tls": {}}
            info = await inspect_tls(host, tls_port)
            if info.get("error"):
                return {"findings": [], "tls": info}
            return {"findings": tls_findings(host, tls_port, info), "tls": info}

        async def web_job():
            if not web_url:
                return {"findings": [], "web": {}}
            if not self.ctx.scope_manager.is_allowed(web_url)[0]:
                return {"findings": [], "web": {"skipped": "web URL outside authorized scope"}}
            from .websec_engine import WebSecEngine
            eng = WebSecEngine(self.ctx, emit=self.emit)
            res = await eng.run(web_url, aid)
            return {"findings": res.get("findings") or [], "web": {
                "url": web_url, "stats": res.get("stats") or {}, "summary": res.get("summary", ""),
                "next_steps": res.get("next_steps") or []}}

        agents = [
            SwarmAgent("service-risk-agent", "Service exposure specialist",
                       "classify open services, flag risky/cleartext/state services and version disclosure", service_job, "active"),
            SwarmAgent("tls-agent", "TLS/certificate specialist",
                       f"TLS protocol, cipher and certificate checks on port {tls_port or 443}", tls_job, "active"),
            SwarmAgent("web-agent", "Web application swarm",
                       f"full web assessment of {web_url or 'detected web service'}", web_job, "active"),
        ]
        phase2 = await SwarmRunner(width=width).run(agents)
        all_records.extend(phase2["agents"]); phases["active"] = summarize(phase2)
        findings = _dedupe(phase2["findings"])
        web_info = phase2["results"][2].get("web") or {}
        self._emit("server_done", f"{len(open_ports)} open port(s), {len(findings)} finding(s) "
                                  f"from {len(phase2['agents'])} active sub-agents in {phase2['elapsed_s']}s")

        elapsed = round(time.monotonic() - t0, 2)
        swarm = {"width": width, "agents": all_records, "phases": phases,
                 "total_agents": len(all_records),
                 "completed": sum(1 for a in all_records if a["status"] == "completed"),
                 "failed": sum(1 for a in all_records if a["status"] == "failed"),
                 "max_concurrent": max([p.get("max_concurrent", 0) for p in phases.values()] or [0]),
                 "phase_serial_sum_s": round(sum(p["serial_sum_s"] for p in phases.values()), 2),
                 "phase_elapsed_sum_s": round(sum(p["elapsed_s"] for p in phases.values()), 2)}
        stats = {"kind": "server", "ports": ports, "open_ports": sorted(open_nums), "dns": dns,
                 "tls": phase2["results"][1].get("tls") or {}, "web": web_info,
                 "injection_points": 0, "http_requests": (web_info.get("stats") or {}).get("http_requests", 0),
                 "pages_crawled": (web_info.get("stats") or {}).get("pages_crawled", 0),
                 "elapsed_s": elapsed, "swarm": swarm,
                 "llm_plan": (web_info.get("stats") or {}).get("llm_plan", {}),
                 "llm_analysis": (web_info.get("stats") or {}).get("llm_analysis", {})}
        top = "; ".join(f"{f.get('severity')}: {f.get('title')}" for f in findings[:5]) or "no findings"
        summary = (web_info.get("summary") or f"Server assessment of {host}: {len(open_ports)} open port(s), "
                                              f"{len(findings)} finding(s). Top: {top}.")
        return {"url": f"server://{host}", "target": host, "findings": findings, "summary": summary,
                "next_steps": web_info.get("next_steps") or [], "stats": stats,
                "pages": [], "seed_status": 200 if open_ports else 0, "seed_headers": {},
                "crawl_summary": f"Host {host}; DNS={dns}; open ports={sorted(open_nums)}"}


# ---------------------------------------------------------------------------
# Local Linux hardening audit (blue team) — read-only
# ---------------------------------------------------------------------------
def analyze_sshd_config(text: str, asset: str) -> list[dict]:
    out = []
    opts = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            opts[parts[0].lower()] = parts[1].lower()
    if opts.get("permitrootlogin", "no") in ("yes", "without-password", "prohibit-password", "forced-commands-only"):
        if opts.get("permitrootlogin") == "yes":
            out.append(make_finding(asset, "SSH allows direct root login (PermitRootLogin yes)", "medium", "hardening",
                                    confidence=0.9, detail={"option": "PermitRootLogin", "value": "yes"},
                                    proof="sshd_config: PermitRootLogin yes", explanation="Root can log in over SSH directly.",
                                    impact="Brute-force/credential attacks against root get direct superuser access.",
                                    remediation="Set 'PermitRootLogin no' (or 'prohibit-password') and use a non-root sudo user."))
    if opts.get("passwordauthentication", "yes") == "yes":
        out.append(make_finding(asset, "SSH password authentication is enabled", "low", "hardening", confidence=0.85,
                                detail={"option": "PasswordAuthentication", "value": "yes"},
                                proof="sshd_config: PasswordAuthentication yes",
                                explanation="SSH accepts passwords instead of keys only.",
                                impact="Enables password guessing/credential stuffing against SSH accounts.",
                                remediation="Set 'PasswordAuthentication no' and deploy SSH keys (with a passphrase)."))
    if opts.get("permitemptypasswords", "no") == "yes":
        out.append(make_finding(asset, "SSH allows empty passwords", "high", "hardening", confidence=0.95,
                                detail={"option": "PermitEmptyPasswords", "value": "yes"},
                                proof="sshd_config: PermitEmptyPasswords yes",
                                explanation="Accounts with empty passwords can log in over SSH.",
                                impact="Trivial remote login.", remediation="Set 'PermitEmptyPasswords no'."))
    return out


def parse_proc_listening(asset: str) -> tuple[list[int], list[dict]]:
    """Read /proc/net/tcp* (no privileges needed) for LISTEN sockets."""
    ports, findings = set(), []
    for fname in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(fname).read_text().splitlines()[1:]
        except Exception:
            continue
        for ln in lines:
            parts = ln.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            try:
                port = int(parts[1].split(":")[1], 16)
                ports.add(port)
            except Exception:
                continue
    for p in sorted(ports):
        if p in RISKY_SERVICES:
            label, sev, fix = RISKY_SERVICES[p]
            findings.append(make_finding(asset, f"Local sensitive service listening: {label}", sev,
                                         "service_exposure", confidence=0.7,
                                         detail={"port": p, "service": SERVICE_NAMES.get(p, ""), "source": "/proc/net/tcp"},
                                         proof=f"LISTEN socket on 0.0.0.0/:: port {p} ({SERVICE_NAMES.get(p,'')})",
                                         explanation=f"A sensitive service ({SERVICE_NAMES.get(p, p)}) is listening on this host.",
                                         impact="If reachable from untrusted networks it can be abused for data theft or takeover.",
                                         remediation=fix))
    return sorted(ports), findings


class HostAuditEngine:
    """Blue-team hardening audit of the local Linux machine (read-only)."""

    def __init__(self, ctx, emit=None):
        self.ctx = ctx
        self.emit = emit or (lambda *a: None)
        self.settings = ctx.settings

    def _emit(self, ev, msg):
        try:
            self.emit(ev, msg)
        except Exception:
            pass

    async def run(self, aid: str = "") -> dict:
        t0 = time.monotonic()
        hostname = socket.gethostname()
        asset = f"local://{hostname}"
        self._emit("host_start", f"local hardening audit of {hostname} (blue-team swarm)")

        async def ssh_job():
            fs = []
            p = Path("/etc/ssh/sshd_config")
            try:
                if p.is_file():
                    fs += analyze_sshd_config(p.read_text(errors="replace"), asset)
            except Exception:
                pass
            extra = Path("/etc/ssh/sshd_config.d")
            if extra.is_dir():
                try:
                    for f in sorted(extra.glob("*.conf"))[:20]:
                        fs += analyze_sshd_config(f.read_text(errors="replace"), asset)
                except Exception:
                    pass
            return {"findings": fs, "ssh_config_readable": p.is_file()}

        async def accounts_job():
            fs = []
            try:
                passwd = Path("/etc/passwd").read_text(errors="replace").splitlines()
                root_uids = []
                for ln in passwd:
                    parts = ln.split(":")
                    if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
                        root_uids.append(parts[0])
                if root_uids:
                    fs.append(make_finding(asset, f"Extra UID 0 (root-equivalent) account(s): {', '.join(root_uids)}",
                                           "high", "hardening", confidence=0.95,
                                           detail={"accounts": root_uids}, proof=f"/etc/passwd UID 0 accounts: {root_uids}",
                                           explanation="More than one account has superuser UID 0.",
                                           impact="Backdoor/persistence account has full root powers.",
                                           remediation="Remove unexpected UID 0 accounts and audit sudoers."))
            except Exception:
                pass
            try:
                sp = Path("/etc/shadow")
                st = sp.stat()
                if stat.S_IMODE(st.st_mode) & 0o077:
                    fs.append(make_finding(asset, f"/etc/shadow permissions too open ({oct(stat.S_IMODE(st.st_mode))})",
                                           "high", "hardening", confidence=0.9,
                                           proof=f"stat /etc/shadow mode={oct(stat.S_IMODE(st.st_mode))}",
                                           explanation="/etc/shadow should only be readable by root/shadow group.",
                                           impact="Unprivileged users may read password hashes.",
                                           remediation="chmod 640 /etc/shadow && chown root:shadow /etc/shadow"))
                if os.access(sp, os.R_OK):
                    for ln in sp.read_text(errors="replace").splitlines():
                        parts = ln.split(":")
                        if len(parts) > 2 and parts[1] == "":
                            fs.append(make_finding(asset, f"Account '{parts[0]}' has an empty password", "critical",
                                                   "hardening", confidence=0.95, proof=f"/etc/shadow: {parts[0]}::...",
                                                   explanation="Empty password hash.", impact="Passwordless login.",
                                                   remediation="Lock the account (passwd -l) or set a strong password."))
            except Exception:
                pass
            for sf in ("/etc/sudoers",):
                try:
                    p = Path(sf)
                    if p.is_file() and os.access(p, os.R_OK):
                        for i, ln in enumerate(p.read_text(errors="replace").splitlines(), 1):
                            if "nopasswd" in ln.lower() and not ln.strip().startswith("#"):
                                fs.append(make_finding(asset, "sudoers grants NOPASSWD sudo", "medium", "hardening",
                                                       confidence=0.8, detail={"file": sf, "line": i},
                                                       proof=f"{sf}:{i}: {ln.strip()[:160]}",
                                                       explanation="A sudo rule lets a user run commands without a password.",
                                                       impact="Any session/code execution as that user becomes immediate root.",
                                                       remediation="Require passwords for sudo and restrict commands per user."))
                                break
                except Exception:
                    pass
            return {"findings": fs}

        async def kernel_job():
            fs = []
            checks = [
                ("/proc/sys/kernel/randomize_va_space", lambda v: v.strip() == "2", "ASLR is disabled/partial",
                 "low", "Enable ASLR: sysctl -w kernel.randomize_va_space=2 and persist in /etc/sysctl.d."),
                ("/proc/sys/kernel/kptr_restrict", lambda v: v.strip() in ("1", "2"), "Kernel pointers are exposed (kptr_restrict=0)",
                 "low", "Set kernel.kptr_restrict=1 (or 2) in /etc/sysctl.d."),
                ("/proc/sys/net/ipv4/ip_forward", lambda v: v.strip() == "0", "IP forwarding is enabled",
                 "low", "Set net.ipv4.ip_forward=0 unless this host is a router."),
            ]
            for path, good, msg, sev, fix in checks:
                try:
                    v = Path(path).read_text().strip()
                    if not good(v):
                        fs.append(make_finding(asset, msg, sev, "hardening", confidence=0.8,
                                               detail={"sysctl": path, "value": v},
                                               proof=f"{path} = {v}", explanation="Kernel hardening parameter is weak.",
                                               impact="Makes exploitation of memory/kernel bugs easier.",
                                               remediation=fix))
                except Exception:
                    pass
            return {"findings": fs}

        async def firewall_job():
            fs, info = [], {}

            async def quick(argv, timeout=4):
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
                    out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
                    return proc.returncode, out.decode(errors="replace")[:3000]
                except Exception:
                    return None, ""
            if shutil.which("ufw"):
                rc, out = await quick(["ufw", "status"])
                info["ufw"] = out.strip()[:200]
                if "status: inactive" in out.lower():
                    fs.append(make_finding(asset, "UFW firewall is installed but inactive", "medium", "hardening",
                                           confidence=0.85, proof=f"ufw status: {out.strip()[:120]}",
                                           explanation="The host firewall is disabled.", impact="Exposed ports are not filtered.",
                                           remediation="Enable it: ufw default deny incoming && ufw allow OpenSSH && ufw enable"))
                elif "status: active" in out.lower():
                    info["firewall_active"] = True
            if shutil.which("firewall-cmd"):
                rc, out = await quick(["firewall-cmd", "--state"])
                info["firewalld"] = out.strip()[:120]
                if "not running" in out.lower() and not info.get("firewall_active"):
                    fs.append(make_finding(asset, "firewalld is not running", "medium", "hardening", confidence=0.8,
                                           proof=f"firewall-cmd --state: {out.strip()[:120]}",
                                           explanation="No active firewalld firewall detected.",
                                           impact="Services may be reachable from untrusted networks.",
                                           remediation="Start/enable firewalld with a minimal allowed-services set."))
            if not fs and not info.get("firewall_active"):
                for argv in (["nft", "list", "ruleset"], ["iptables", "-S"]):
                    if shutil.which(argv[0]):
                        rc, out = await quick(argv)
                        if out.strip() and (len(out.splitlines()) > 2):
                            info["firewall_active"] = True
                            info[argv[0]] = "rules present"
                            break
                if not info.get("firewall_active"):
                    info["firewall"] = "could not verify (no readable rules / no tool)"
            return {"findings": fs, "info": info}

        async def listeners_job():
            ports, fs = parse_proc_listening(asset)
            return {"findings": fs, "listening_ports": ports}

        async def suid_job():
            known = {"sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "ping",
                     "pkexec", "fusermount", "fusermount3", "bwrap", "Xorg", "chrome-sandbox", "snap-confine",
                     "unix_chkpwd", "pam_extrausers_chkpwd", "ssh-keysign", "dbus-daemon-launch-helper"}
            found = []
            for d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"):
                try:
                    for e in os.scandir(d):
                        try:
                            st = e.stat(follow_symlinks=False)
                            if st.st_mode & stat.S_ISUID and e.name not in known:
                                found.append(f"{d}/{e.name}")
                        except OSError:
                            continue
                except OSError:
                    continue
            fs = []
            if found:
                fs.append(make_finding(asset, f"Unusual SUID binaries present ({len(found)})", "low", "hardening",
                                       confidence=0.6, validation="potential", detail={"binaries": found[:25]},
                                       proof="SUID binaries: " + ", ".join(found[:12]),
                                       explanation="SUID binaries run with elevated privileges; unexpected ones can allow privilege escalation.",
                                       impact="A vulnerable custom SUID binary can yield root.",
                                       remediation="Review each SUID binary; remove the SUID bit unless strictly required."))
            return {"findings": fs, "suid_count": len(found)}

        phase = await SwarmRunner(width=max(2, int(getattr(self.settings, "swarm_width", 8) or 8))).run([
            SwarmAgent("ssh-hardening-agent", "SSH hardening specialist", "sshd_config checks", ssh_job, "blue"),
            SwarmAgent("accounts-agent", "Account & sudo auditor", "UID 0 accounts, shadow permissions, NOPASSWD sudo", accounts_job, "blue"),
            SwarmAgent("kernel-agent", "Kernel sysctl auditor", "ASLR, kptr_restrict, ip_forward", kernel_job, "blue"),
            SwarmAgent("firewall-agent", "Firewall auditor", "ufw / firewalld / nftables / iptables status", firewall_job, "blue"),
            SwarmAgent("listener-agent", "Local service exposure auditor", "/proc/net/tcp listeners + risky services", listeners_job, "blue"),
            SwarmAgent("suid-agent", "SUID privilege auditor", "unexpected SUID binaries", suid_job, "blue"),
        ])
        findings = _dedupe(phase["findings"])
        info = {k: v for k, v in (phase["results"][3].get("info") or {}).items()}
        ports = phase["results"][4].get("listening_ports") or []
        elapsed = round(time.monotonic() - t0, 2)
        agents = phase["agents"]
        width = phase["width"]
        swarm = {"width": width, "agents": agents, "phases": {"blue": {
            "width": width, "elapsed_s": phase["elapsed_s"], "serial_sum_s": phase["serial_sum_s"],
            "speedup": phase["speedup"], "max_concurrent": phase["max_concurrent"],
            "completed": phase["completed"], "failed": phase["failed"], "agents": len(agents)}},
            "total_agents": len(agents), "completed": phase["completed"], "failed": phase["failed"],
            "max_concurrent": phase["max_concurrent"],
            "phase_serial_sum_s": phase["serial_sum_s"], "phase_elapsed_sum_s": phase["elapsed_s"]}
        sev_counts = {}
        for f in findings:
            sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1
        stats = {"kind": "host", "hostname": hostname, "listening_ports": ports, "firewall": info,
                 "severity_counts": sev_counts, "elapsed_s": elapsed, "swarm": swarm, "llm_plan": {}, "llm_analysis": {},
                 "http_requests": 0, "injection_points": 0}
        self._emit("host_done", f"{len(agents)} blue-team sub-agents: {len(findings)} hardening finding(s) in {elapsed}s")
        summary = (f"Local Linux hardening audit of {hostname}: {len(findings)} finding(s) "
                   f"({', '.join(f'{v} {k}' for k, v in sev_counts.items()) or 'none'}). "
                   f"Listening ports: {', '.join(map(str, ports[:15])) or 'none detected'}.")
        return {"url": asset, "target": hostname, "findings": findings, "summary": summary,
                "next_steps": ["Fix critical/high items first (empty passwords, UID 0 accounts, exposed services).",
                               "Review SSH and firewall settings, then re-run the host audit."],
                "stats": stats, "pages": [], "seed_status": 200, "seed_headers": {}, "crawl_summary": summary}


# ---------------------------------------------------------------------------
# Source code / software vulnerability audit (SAST-lite, workspace-confined)
# ---------------------------------------------------------------------------
_SECRET_RES = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]
_GENERIC_SECRET = re.compile(
    r"""(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{8,})["']""")
_CODE_PATTERNS = [
    (re.compile(r"\beval\s*\("), "Code execution via eval()", "high", "code_exec", 0.75),
    (re.compile(r"\bexec\s*\("), "Dynamic code execution via exec()", "medium", "code_exec", 0.65),
    (re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|os\.system\s*\("), "Shell command execution (possible command injection)", "medium", "command_injection", 0.7),
    (re.compile(r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\("), "Unsafe deserialization", "medium", "deserialization", 0.7),
    (re.compile(r"\.execute\s*\([^)]*(?:f[\"']|%|\.format\(|\+)"), "SQL query built by string formatting/concatenation (possible SQL injection)", "high", "sqli", 0.7),
    (re.compile(r"(?:mysqli?_query|->query|mysql_query)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"), "SQL injection: request input used directly in query()", "high", "sqli", 0.8),
    (re.compile(r"include(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST)", ), "Local/remote file inclusion from request input", "high", "path_traversal", 0.8),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\("), "Java command execution (possible command injection)", "medium", "command_injection", 0.65),
    (re.compile(r"innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML"), "DOM XSS sink (innerHTML/document.write)", "medium", "xss", 0.6),
    (re.compile(r"child_process\.(?:exec|execSync)\s*\("), "Node.js child_process exec (possible command injection)", "medium", "command_injection", 0.65),
    (re.compile(r"requests\.(?:get|post|put|delete|request)\s*\([^)]*verify\s*=\s*False|rejectUnauthorized\s*:\s*false"), "TLS certificate verification disabled", "medium", "tls", 0.8),
    (re.compile(r"debug\s*=\s*True"), "Debug mode enabled", "low", "hardening", 0.55),
    (re.compile(r"\bchmod\s+777\b|chmod\s*\(\s*[^,]+,\s*0o?777\s*\)"), "World-writable permissions (chmod 777)", "low", "hardening", 0.7),
    (re.compile(r"curl[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|wget[^\n|]*\|\s*(?:ba)?sh\b"), "Remote script piped directly to shell", "medium", "command_injection", 0.7),
]
_SECRET_SKIP = re.compile(r"(?i)example|placeholder|your[_-]|changeme|dummy|test|sample|xxxx|redacted|os\.environ|process\.env|\$\{")
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".pytest_cache", "data", ".venv", "venv", "dist", "build"}
_CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".java", ".rb", ".go", ".c", ".h",
             ".cpp", ".hpp", ".sh", ".bash", ".yml", ".yaml", ".json", ".env", ".ini", ".conf", ".sql"}


def _mask(v: str) -> str:
    return (v[:4] + "…(" + str(len(v)) + " chars)") if len(v) > 8 else "***"


class CodeAuditEngine:
    """Static source/software audit: hardcoded secrets, injection sinks, insecure configs."""

    def __init__(self, ctx, emit=None):
        self.ctx = ctx
        self.emit = emit or (lambda *a: None)
        self.settings = ctx.settings

    def _emit(self, ev, msg):
        try:
            self.emit(ev, msg)
        except Exception:
            pass

    async def run(self, path: str = "", aid: str = "") -> dict:
        from . import search_tools
        t0 = time.monotonic()
        root = Path(self.settings.root).resolve()
        target = search_tools._resolve(root, path or "")
        if not target.exists():
            raise FileNotFoundError(f"code audit path not found: {path}")
        files: list[Path] = []
        if target.is_file():
            files = [target]
        else:
            max_files = int(getattr(self.settings, "code_audit_max_files", 400) or 400)
            for p in sorted(target.rglob("*")):
                if len(files) >= max_files:
                    break
                if not p.is_file() or any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
                    continue
                if p.suffix.lower() in _CODE_EXT or p.name in (".env", "Dockerfile", "Makefile"):
                    files.append(p)
        self._emit("code_start", f"static audit of {len(files)} file(s) under "
                                 f"{target.relative_to(root) if target != root else '.'}")

        # preload text once (bounded) → O(total bytes) shared by the specialist agents
        corpus: list[tuple[str, str]] = []
        total_bytes = 0
        for p in files:
            try:
                sz = p.stat().st_size
                if sz > 400_000 or total_bytes + sz > 8_000_000:
                    continue
                data = p.read_bytes()
                if b"\x00" in data[:4096]:
                    continue
                corpus.append((str(p.relative_to(root)), data.decode(errors="replace")))
                total_bytes += sz
            except Exception:
                continue
        asset = f"file://{target.relative_to(root) if target != root else '.'}"

        async def secrets_job():
            fs = []
            for rel, text in corpus:
                for i, line in enumerate(text.splitlines(), 1):
                    if len(line) > 4000:
                        continue
                    for label, rx in _SECRET_RES:
                        m = rx.search(line)
                        if m:
                            val = m.group(0)
                            fs.append(make_finding(
                                f"file://{rel}", f"Hardcoded {label} in source code", "high", "secrets",
                                confidence=0.9, detail={"file": rel, "line": i, "type": label,
                                                        "preview": _mask(val)},
                                proof=f"{rel}:{i}: {redact(line).replace(val, _mask(val))[:180]}",
                                explanation=f"A {label} appears hardcoded in the repository.",
                                impact="Anyone with repository/artifact access can reuse the credential.",
                                remediation="Remove the secret from code, rotate it immediately, load it from env/secret manager, and purge git history."))
                    gm = _GENERIC_SECRET.search(line)
                    if gm and not _SECRET_SKIP.search(gm.group(2)):
                        val = gm.group(2)
                        classes = sum(bool(re.search(p, val)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
                        if classes >= 2 and not any(rx.search(line) for _, rx in _SECRET_RES):
                            fs.append(make_finding(
                                f"file://{rel}", "Possible hardcoded password/secret assignment", "medium", "secrets",
                                confidence=0.65, validation="potential", detail={"file": rel, "line": i,
                                                                                  "key": gm.group(1), "preview": _mask(val)},
                                proof=f"{rel}:{i}: {gm.group(1)} = {_mask(val)}",
                                explanation="A literal credential-like value is assigned in code/config.",
                                impact="If real, anyone reading the code/config can reuse it.",
                                remediation="Move secrets to environment variables or a secret manager and rotate exposed values."))
            return {"findings": fs[:60]}

        async def sinks_job():
            fs = []
            for rel, text in corpus:
                suffix = Path(rel).suffix.lower()
                if suffix not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".java", ".rb", ".go", ".sh", ".bash", ".yml", ".yaml", ".env", ".json", ".ini", ".conf"}:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    if len(line) > 2000 or line.strip().startswith(("#", "//", "*")):
                        continue
                    for rx, label, sev, cat, conf in _CODE_PATTERNS:
                        if rx.search(line):
                            fs.append(make_finding(
                                f"file://{rel}", label, sev, cat, confidence=conf, validation="potential",
                                detail={"file": rel, "line": i, "pattern": label},
                                proof=f"{rel}:{i}: {redact(line.strip())[:200]}",
                                explanation=f"Static pattern matched: {label}. This is a review candidate — confirm whether input is attacker-controlled.",
                                impact="If the data is user-controlled, this pattern can lead to exploitation.",
                                remediation={"sqli": "Use parameterized queries / prepared statements.",
                                             "command_injection": "Use argv arrays without shell=True; validate inputs.",
                                             "code_exec": "Remove eval/exec; use safe parsing/allow-lists.",
                                             "deserialization": "Use safe formats (JSON) or yaml.safe_load; never deserialize untrusted data.",
                                             "xss": "Escape output / avoid innerHTML; use textContent or framework sanitization.",
                                             "path_traversal": "Resolve paths under an allow-listed base dir and reject traversal.",
                                             "tls": "Re-enable certificate verification.",
                                             "hardening": "Disable debug mode in production and use least-privilege permissions."}.get(cat, "Review and fix the risky pattern.")))
                            if len(fs) >= 80:
                                return {"findings": fs}
            return {"findings": fs}

        async def config_job():
            fs = []
            names = {rel: text for rel, text in corpus}
            manifests = [rel for rel in names if Path(rel).name in ("requirements.txt", "package.json", "pom.xml", "go.mod", "Gemfile", "composer.json")]
            lock = [rel for rel in names if Path(rel).name in ("package-lock.json", "yarn.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock")]
            if manifests and not lock:
                fs.append(make_finding(
                    asset, f"No dependency lockfile found alongside {len(manifests)} manifest(s)", "low",
                    "software", confidence=0.7, validation="potential",
                    detail={"manifests": manifests[:10]},
                    proof="Manifests: " + ", ".join(manifests[:8]) + "; no lockfile detected",
                    explanation="Dependencies are not pinned to exact versions.",
                    impact="Builds are non-reproducible and vulnerable transitive versions can slip in unnoticed.",
                    remediation="Commit a lockfile and run dependency/CVE scanning in CI (pip-audit, npm audit, Dependabot)."))
            for rel, text in names.items():
                if rel.endswith(".env") or rel.endswith(".env.example"):
                    for i, line in enumerate(text.splitlines(), 1):
                        m = re.match(r"\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PWD)[A-Z0-9_]*)\s*=\s*(.+)", line, re.I)
                        if m and m.group(2).strip() and not _SECRET_SKIP.search(m.group(2)) and m.group(2).strip("'\"").lower() not in ("", "changeme"):
                            val = m.group(2).strip().strip("'\"")
                            if len(val) >= 6:
                                fs.append(make_finding(
                                    f"file://{rel}", "Secret-like value committed in .env file", "medium", "secrets",
                                    confidence=0.7, validation="potential", detail={"file": rel, "line": i, "key": m.group(1)},
                                    proof=f"{rel}:{i}: {m.group(1)}=<masked {len(val)} chars>",
                                    explanation="An env file contains a non-placeholder secret-like value.",
                                    impact="Secrets committed to a repository can leak to anyone with access.",
                                    remediation="Do not commit .env files; rotate the values and use CI/secret-manager injection."))
            return {"findings": fs}

        width = max(2, int(getattr(self.settings, "swarm_width", 8) or 8))
        phase = await SwarmRunner(width=width).run([
            SwarmAgent("secret-hunter", "Secrets specialist", "hardcoded API keys/passwords/private keys", secrets_job, "code"),
            SwarmAgent("injection-reviewer", "Injection/sink reviewer", "SQLi, command/code injection, XSS, deserialization, TLS/debug patterns", sinks_job, "code"),
            SwarmAgent("supply-chain-reviewer", "Software/supply-chain reviewer", "manifests, lockfiles, committed env secrets", config_job, "code"),
        ])
        findings = _dedupe(phase["findings"])
        elapsed = round(time.monotonic() - t0, 2)
        sw = {"width": width, "agents": phase["agents"], "phases": {"code": {
            "width": width, "elapsed_s": phase["elapsed_s"], "serial_sum_s": phase["serial_sum_s"],
            "speedup": phase["speedup"], "max_concurrent": phase["max_concurrent"],
            "completed": phase["completed"], "failed": phase["failed"], "agents": len(phase["agents"])}},
            "total_agents": len(phase["agents"]), "completed": phase["completed"], "failed": phase["failed"],
            "max_concurrent": phase["max_concurrent"], "phase_serial_sum_s": phase["serial_sum_s"],
            "phase_elapsed_sum_s": phase["elapsed_s"]}
        stats = {"kind": "code", "path": str(target.relative_to(root)) if target != root else ".",
                 "files_scanned": len(corpus), "bytes_scanned": total_bytes, "elapsed_s": elapsed,
                 "swarm": sw, "http_requests": 0, "injection_points": 0, "llm_plan": {}, "llm_analysis": {}}
        self._emit("code_done", f"{len(corpus)} files scanned by 3 specialist sub-agents: {len(findings)} finding(s) in {elapsed}s")
        summary = (f"Source-code audit of {stats['path']} ({len(corpus)} files, {total_bytes} bytes): "
                   f"{len(findings)} finding(s). Static pattern findings are review candidates — confirm taint/data-flow before reporting.")
        return {"url": asset, "target": stats["path"], "findings": findings, "summary": summary,
                "next_steps": ["Manually verify each pattern finding (is the input attacker-controlled?).",
                               "Rotate any real secret found in code and remove it from git history.",
                               "Run dependency CVE scanning and SAST in CI."],
                "stats": stats, "pages": [], "seed_status": 200, "seed_headers": {}, "crawl_summary": summary}
