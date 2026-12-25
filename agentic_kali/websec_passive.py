"""Passive web checks: headers, cookies, CORS, exposed files, client secrets.

All checks are read-only, rate-limited, scope-checked and evidence-backed.
Findings are plain dicts consumed by agents.agent_web -> SQLite store/report.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse

from .security import redact
from .websec_http import CrawlResult, HttpResp, HttpSession, normalize_url, parse_html

CWE = {
    "xss": ("CWE-79", "OWASP A03:2021 Injection"),
    "sqli": ("CWE-89", "OWASP A03:2021 Injection"),
    "sqli_auth_bypass": ("CWE-89", "OWASP A07:2021 Identification and Authentication Failures"),
    "open_redirect": ("CWE-601", "OWASP A01:2021 Broken Access Control"),
    "path_traversal": ("CWE-22", "OWASP A01:2021 Broken Access Control"),
    "headers": ("CWE-693", "OWASP A05:2021 Security Misconfiguration"),
    "clickjacking": ("CWE-1021", "OWASP A05:2021 Security Misconfiguration"),
    "cookie": ("CWE-614", "OWASP A05:2021 Security Misconfiguration"),
    "exposed_files": ("CWE-538", "OWASP A05:2021 Security Misconfiguration"),
    "dir_listing": ("CWE-548", "OWASP A05:2021 Security Misconfiguration"),
    "cors": ("CWE-942", "OWASP A05:2021 Security Misconfiguration"),
    "secrets": ("CWE-798", "OWASP A02:2021 Cryptographic Failures"),
    "api_exposure": ("CWE-306", "OWASP A01:2021 Broken Access Control"),
    "csrf": ("CWE-352", "OWASP A01:2021 Broken Access Control"),
    "info": ("CWE-200", "OWASP A05:2021 Security Misconfiguration"),
    "code_exec": ("CWE-94", "OWASP A03:2021 Injection"),
    "command_injection": ("CWE-78", "OWASP A03:2021 Injection"),
    "deserialization": ("CWE-502", "OWASP A08:2021 Software and Data Integrity Failures"),
    "tls": ("CWE-295", "OWASP A02:2021 Cryptographic Failures"),
    "hardening": ("CWE-693", "OWASP A05:2021 Security Misconfiguration"),
    "service_exposure": ("CWE-1327", "OWASP A05:2021 Security Misconfiguration"),
    "software": ("CWE-1104", "OWASP A06:2021 Vulnerable and Outdated Components"),
}

REMEDIATION = {
    "xss": "Contextually encode output (HTML/attribute/JS/URL), use a strict Content-Security-Policy, and avoid inserting user input into innerHTML or inline scripts.",
    "sqli": "Use parameterized queries / prepared statements with bound parameters; never concatenate input into SQL. Add least-privilege DB accounts and input validation.",
    "sqli_auth_bypass": "Use parameterized queries for authentication lookups, verify hashes with a slow KDF, and add rate limiting/lockout on login.",
    "open_redirect": "Only redirect to relative paths or allow-listed destinations; never trust the raw redirect parameter.",
    "path_traversal": "Resolve paths under an allow-listed base directory, reject '..' and absolute paths, and serve files by opaque IDs.",
    "headers": "Add HSTS (HTTPS), Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy at the web server/app layer.",
    "clickjacking": "Send X-Frame-Options: DENY or SAMEORIGIN and a CSP frame-ancestors directive.",
    "cookie": "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.",
    "exposed_files": "Remove backup/config/source files and directory listings from the web root; deny dotfiles and restrict access at the reverse proxy.",
    "dir_listing": "Disable auto-indexing (Apache Options -Indexes, Nginx autoindex off) and remove sensitive files from public directories.",
    "cors": "Allow only explicit trusted origins; never reflect arbitrary Origin headers, especially with Access-Control-Allow-Credentials: true.",
    "secrets": "Move secrets server-side, rotate exposed credentials, and use short-lived tokens minted by a backend.",
    "api_exposure": "Require authentication/authorization on every API route and return only the fields the caller needs.",
    "csrf": "Require a per-session anti-CSRF token (or SameSite cookies + custom header) on state-changing forms.",
    "info": "Reduce information disclosure (server banners, comments, verbose errors).",
    "code_exec": "Remove dynamic code execution (eval/exec); use safe parsers, allow-lists or dispatch tables.",
    "command_injection": "Avoid shell=True / string-built shell commands; pass argument arrays to subprocess and validate inputs.",
    "deserialization": "Never deserialize untrusted data with pickle/yaml.load/unserialize; use yaml.safe_load and signed/typed formats.",
    "tls": "Use TLS 1.2+ with a valid certificate, keep it renewed, and never disable certificate verification.",
    "hardening": "Apply CIS-style Linux hardening: lock down SSH, enable a firewall, restrict sudo, and tune kernel sysctls.",
    "service_exposure": "Bind internal/state services to localhost or firewall them; require authentication and encryption.",
    "software": "Audit dependencies, pin/update versions, and add SAST/secret scanning to CI.",
}


def make_finding(asset: str, title: str, severity: str, category: str, *, confidence: float = 0.9,
                 validation: str = "validated", detail: dict | None = None, proof: str = "",
                 explanation: str = "", impact: str = "", remediation: str = "") -> dict:
    cwe, owasp = CWE.get(category, CWE["info"])
    d = dict(detail or {})
    if proof:
        d.setdefault("evidence", proof[:1200])
    return {
        "asset": asset, "title": title, "severity": severity, "confidence": round(confidence, 2),
        "validation_status": validation, "source_tool": "websec", "category": category,
        "detail": d, "cwe": cwe, "owasp": owasp,
        "explanation": explanation, "impact": impact,
        "remediation": remediation or REMEDIATION.get(category, ""),
        "proof": proof,
    }


def check_headers(seed_resp: HttpResp, seed: str) -> list[dict]:
    if not seed_resp or not seed_resp.status:
        return []
    h = seed_resp.headers
    out: list[dict] = []
    missing = []
    for hdr, label in (("content-security-policy", "Content-Security-Policy"),
                       ("x-content-type-options", "X-Content-Type-Options"),
                       ("referrer-policy", "Referrer-Policy"),
                       ("permissions-policy", "Permissions-Policy")):
        if hdr not in h:
            missing.append(label)
    if seed.startswith("https://") and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    if missing:
        out.append(make_finding(
            seed, f"Missing HTTP security headers ({len(missing)})", "low", "headers",
            confidence=0.95, detail={"missing": missing,
                                     "present": {k: v[:120] for k, v in h.items()
                                                 if k in ("content-security-policy", "x-frame-options",
                                                          "strict-transport-security", "server")}},
            proof=f"HTTP {seed_resp.status}; headers present: " +
                  ", ".join(sorted(k for k in h if k in (
                      "content-security-policy", "x-frame-options", "strict-transport-security",
                      "x-content-type-options", "referrer-policy", "permissions-policy"))) or "(none)",
            explanation="The response omits commonly recommended browser hardening headers.",
            impact="Weakens defense-in-depth: easier XSS exploitation, MIME sniffing, clickjacking and referrer leakage."))
    csp = h.get("content-security-policy", "").lower()
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        out.append(make_finding(
            seed, "Clickjacking: page can be framed (no X-Frame-Options / frame-ancestors)", "medium",
            "clickjacking", confidence=0.9,
            detail={"x_frame_options": h.get("x-frame-options", ""), "csp_frame_ancestors": False},
            proof=f"HTTP {seed_resp.status}; no X-Frame-Options and no CSP frame-ancestors",
            explanation="The page lacks headers that stop other sites embedding it in an iframe.",
            impact="An attacker can overlay invisible UI controls and trick users into clicking actions."))
    srv = h.get("server", "")
    xpb = h.get("x-powered-by", "")
    if re.search(r"\d+\.\d+", srv) or xpb:
        out.append(make_finding(
            seed, "Server software/version disclosed in response headers", "info", "info",
            confidence=0.8,
            detail={"server": srv, "x_powered_by": xpb},
            proof=f"Server: {srv or '-'}; X-Powered-By: {xpb or '-'}",
            explanation="Response headers reveal server software (and sometimes exact versions).",
            impact="Helps an attacker pick known exploits for that version; low risk by itself."))
    return out


def check_cookies(seed_resp: HttpResp, seed: str) -> list[dict]:
    if not seed_resp:
        return []
    out: list[dict] = []
    weak: list[dict] = []
    for raw in seed_resp.set_cookies[:12]:
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "")
                 for p in parts[1:]}
        issues = []
        if seed.startswith("https://") and "secure" not in attrs:
            issues.append("missing Secure")
        if "httponly" not in attrs:
            issues.append("missing HttpOnly")
        samesite = attrs.get("samesite", "").lower()
        if samesite not in ("lax", "strict"):
            issues.append(f"SameSite={samesite or 'unset'}")
        if issues:
            weak.append({"name": name, "issues": issues})
    if weak:
        out.append(make_finding(
            seed, f"Weak cookie attributes on {len(weak)} cookie(s)", "low", "cookie",
            confidence=0.85, detail={"cookies": weak},
            proof="; ".join(f"{w['name']}: {', '.join(w['issues'])}" for w in weak[:6]),
            explanation="Cookies are set without recommended browser protections.",
            impact="Session cookies may leak over HTTP or be read by injected JavaScript."))
    return out


async def check_cors(session: HttpSession, url: str) -> list[dict]:
    probe_origin = "https://evil.example"
    r = await session.request(url, headers={"Origin": probe_origin}, follow=False)
    if not r or not r.status:
        return []
    acao = r.headers.get("access-control-allow-origin", "")
    acac = (r.headers.get("access-control-allow-credentials", "") or "").lower()
    out = []
    if acao == probe_origin:
        sev = "medium" if acac == "true" else "low"
        out.append(make_finding(
            url, "CORS reflects arbitrary Origin" + (" with credentials" if acac == "true" else ""),
            sev, "cors", confidence=0.9,
            detail={"origin_sent": probe_origin, "access_control_allow_origin": acao,
                    "access_control_allow_credentials": acac},
            proof=f"Origin: {probe_origin} -> Access-Control-Allow-Origin: {acao}"
                  + (f"; Access-Control-Allow-Credentials: {acac}" if acac else ""),
            explanation="The server echoes any Origin header back in CORS responses.",
            impact="Any website can read authenticated responses from this origin in a victim's browser."))
    elif acao == "*" and acac == "true":
        out.append(make_finding(
            url, "CORS wildcard with credentials enabled", "medium", "cors", confidence=0.9,
            detail={"access_control_allow_origin": acao, "access_control_allow_credentials": acac},
            proof="Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
            explanation="Wildcard CORS combined with credentials is a dangerous misconfiguration.",
            impact="May allow cross-origin data theft in older/edge browser behaviors."))
    return out


# --- exposed files / robots-disallowed paths / directory listings -------------
_COMMON_EXPOSED = [
    "/.git/HEAD", "/.env", "/.DS_Store", "/backup.zip", "/package.json", "/server-status",
    "/phpinfo.php", "/openapi.json", "/swagger.json", "/api-docs", "/actuator/health",
    "/actuator/env", "/.svn/entries", "/config.json", "/web.config",
]
_LISTING_SIGNS = ("<title>index of", "<title>listing directory", "directory listing for",
                  "[to parent directory]", "<h1>index of", "directory listing for /")
_FILE_EXT = (".md", ".txt", ".json", ".bak", ".yml", ".yaml", ".conf", ".ini", ".log",
             ".xml", ".csv", ".js", ".sql", ".zip", ".tar", ".gz")
_SENSITIVE_FILE_RE = re.compile(r"(?i)(confidential|internal use|password|secret|credential|"
                                r"api[_-]?key|acquisition|private|salary|token)")
_SENSITIVE_NAME_RE = re.compile(r"(?i)(acquisition|confidential|secret|password|backup|\.bak$|"
                                r"\.old$|dump|sql|passwd|\.env)")


def _is_listing(resp: HttpResp) -> bool:
    if resp.status != 200 or "html" not in resp.content_type:
        return False
    head = resp.body[:4000].lower()
    return any(s in head for s in _LISTING_SIGNS)


def _listing_markers(body: str) -> list[str]:
    return [s for s in _LISTING_SIGNS if s in body[:4000].lower()]


async def check_exposed_files(session: HttpSession, crawl: CrawlResult,
                              emit=None) -> tuple[list[dict], list[dict], dict]:
    """Probe a curated set of exposed files + robots-disallowed paths.

    Returns (findings, probes_summary, info_for_llm).
    """
    origin = crawl.origin
    seed_path = (urllib.parse.urlsplit(crawl.seed).path or "/").rstrip("/")
    home_title = (crawl.seed_resp.body[:2000] if crawl.seed_resp else "")
    home_len = len(home_title)
    targets: list[tuple[str, str]] = []  # (url, why)
    seen_paths: set[str] = set()

    def _add(path: str, why: str):
        if not path or "*" in path or len(path) > 120:
            return
        if not path.startswith("/"):
            path = "/" + path
        if path in seen_paths or path == seed_path:
            return
        seen_paths.add(path)
        targets.append((urllib.parse.urljoin(origin, path), why))

    for p in _COMMON_EXPOSED:
        _add(p, "common")
    for kind, val in crawl.robots_paths:
        if kind == "disallow":
            v = val.rstrip("*")
            if v and v != "/" and len(v) > 1:
                _add(v if v.endswith("/") else v + "/", "robots")
    targets = targets[:32]
    if emit:
        emit("passive_probe", f"checking {len(targets)} exposed-file/robots paths")

    async def probe_one(url: str, why: str):
        return url, why, await session.request(url, follow=True)

    results = await asyncio.gather(*(probe_one(u, w) for u, w in targets), return_exceptions=True)
    findings: list[dict] = []
    probe_rows: list[dict] = []
    dir_listing_paths: set[str] = set()

    for item in results:
        if not isinstance(item, tuple):
            continue
        url, why, r = item
        if not isinstance(r, HttpResp) or not r.status:
            continue
        probe_rows.append({"url": url, "why": why, "status": r.status,
                           "len": len(r.body), "type": r.content_type})
        if r.status != 200:
            continue
        body = r.body
        low = body[:5000].lower()
        path = urllib.parse.urlsplit(r.url).path
        # ignore SPA catch-all pages identical to the home page
        looks_home = (home_len > 200 and abs(len(body) - home_len) < max(200, home_len * 0.05)
                      and body[:500] == home_title[:500])
        if looks_home:
            continue

        # --- directory listing ---
        if _is_listing(r):
            dir_listing_paths.add(path)
            markers = _listing_markers(body)
            parsed = parse_html(body, r.url)
            files = []
            for link in parsed["links"]:
                if urllib.parse.urlsplit(link).netloc == urllib.parse.urlsplit(r.url).netloc:
                    pth = urllib.parse.urlsplit(link).path
                    if pth.lower().endswith(_FILE_EXT) or _SENSITIVE_NAME_RE.search(pth):
                        name = pth.rstrip("/").rsplit("/", 1)[-1]
                        if name and name not in [f["name"] for f in files]:
                            files.append({"name": name, "url": link})
            # fetch up to 3 candidate files as proof of exposure
            file_evidence = []
            sensitive_hit = False
            for f in files[:3]:
                fr = await session.request(f["url"], follow=True)
                if fr.status == 200 and fr.body:
                    excerpt = redact(re.sub(r"\s+", " ", fr.body[:400])).strip()
                    hit = bool(_SENSITIVE_FILE_RE.search(fr.body[:4000]) or
                               _SENSITIVE_NAME_RE.search(f["name"]))
                    sensitive_hit = sensitive_hit or hit
                    file_evidence.append({"name": f["name"], "len": len(fr.body),
                                          "excerpt": excerpt[:220], "sensitive": hit})
            names = [f["name"] for f in files[:15]]
            proof = (f"GET {r.url} -> HTTP 200 directory listing (sign: {markers[0]!r})\n"
                     f"files: {', '.join(names) or '(none parsed)'}")
            if file_evidence:
                proof += "\n" + "\n".join(
                    f"- {fe['name']} [{fe['len']} bytes]: {fe['excerpt'][:180]}"
                    for fe in file_evidence)
            sev = "high" if sensitive_hit else "medium"
            findings.append(make_finding(
                r.url, "Directory listing enabled" + (" with sensitive files exposed" if sensitive_hit else ""),
                sev, "dir_listing", confidence=0.95,
                detail={"robots_disallowed": why == "robots",
                        "markers": markers, "files": files[:40], "file_evidence": file_evidence},
                proof=proof[:1200],
                explanation="The web server lists directory contents and serves files that should not be public"
                            + (" — including files with confidential/password-like content." if sensitive_hit else "."),
                impact="Anyone can download internal/backup documents. This is direct data exposure and can lead to credential or business-data theft."))
            continue

        # --- specific exposed file signatures ---
        pathlow = path.lower()
        if pathlow.endswith("/.git/head") and body.lstrip().startswith("ref:"):
            findings.append(make_finding(
                r.url, "Exposed .git repository metadata", "medium", "exposed_files",
                detail={"evidence_head": body[:160]},
                proof=f"GET {r.url} -> 200: {body[:120].strip()}",
                explanation="Git metadata files are served publicly; full source/history may be reconstructable.",
                impact="Source code, secrets in history and internal endpoints can leak."))
        elif pathlow.endswith("/.env") and not body.lstrip().startswith("<") and \
                len(re.findall(r"(?m)^[A-Za-z_][A-Za-z0-9_]*=", body[:5000])) >= 2:
            keys = re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", body[:5000])
            findings.append(make_finding(
                r.url, "Exposed .env configuration file", "high", "exposed_files",
                detail={"keys": keys[:25]},
                proof=f"GET {r.url} -> 200; variable names: {', '.join(keys[:12])}",
                explanation="An environment file is publicly downloadable; it typically holds DB passwords and API keys.",
                impact="Attackers can steal credentials and pivot to databases/third-party services."))
        elif pathlow.endswith("/.ds_store") and ("bud1" in body[:200] or "\x00" in body[:200]):
            findings.append(make_finding(
                r.url, "Exposed .DS_Store file", "low", "exposed_files",
                detail={"size": len(body)}, proof=f"GET {r.url} -> 200, binary .DS_Store signature",
                explanation="macOS Finder metadata leaks filenames in that directory."))
        elif pathlow.endswith("/server-status") and "apache server status" in low:
            findings.append(make_finding(
                r.url, "Apache server-status page is public", "medium", "exposed_files",
                detail={"excerpt": body[:200]},
                proof=f"GET {r.url} -> 200 Apache Server Status page",
                explanation="mod_status is publicly reachable and reveals active requests/client IPs."))
        elif pathlow.endswith("/phpinfo.php") and ("phpinfo()" in low or "php version" in low):
            findings.append(make_finding(
                r.url, "Public phpinfo() page", "medium", "exposed_files",
                detail={"excerpt": body[:200]},
                proof=f"GET {r.url} -> 200 phpinfo output",
                explanation="phpinfo exposes PHP configuration, paths, modules and environment details."))
        elif pathlow.endswith("/actuator/env") and "propertysources" in low:
            findings.append(make_finding(
                r.url, "Spring Boot actuator /env exposed", "high", "exposed_files",
                detail={"excerpt": body[:300]},
                proof=f"GET {r.url} -> 200 JSON with propertySources",
                explanation="Actuator environment endpoint leaks configuration and possibly secrets."))
        elif pathlow.endswith("/package.json") and '"dependencies"' in low:
            findings.append(make_finding(
                r.url, "Public package.json", "low", "exposed_files",
                detail={"excerpt": body[:300]},
                proof=f"GET {r.url} -> 200 JSON with dependencies",
                explanation="Package manifest is public, revealing dependency versions for known-CVE targeting."))
        elif pathlow.endswith(("/openapi.json", "/swagger.json", "/api-docs")) or \
                (pathlow.endswith("/actuator/health") and '"status"' in low):
            # info-only API docs/health endpoints; keep low noise
            continue
        elif why == "robots" and "html" not in r.content_type and len(body) > 0:
            findings.append(make_finding(
                r.url, "Robots-disallowed path is publicly accessible", "low", "exposed_files",
                detail={"robots_path": path, "size": len(body), "content_type": r.content_type},
                proof=f"GET {r.url} (disallowed in robots.txt) -> HTTP 200, {len(body)} bytes",
                explanation="robots.txt asks crawlers to stay out, but the path is still publicly reachable."))
        elif why == "robots" and "html" in r.content_type and not _is_listing(r) and len(body) > 200:
            # robots-disallowed HTML page that is not an index listing: note as info
            findings.append(make_finding(
                r.url, "Robots-disallowed HTML path is publicly accessible", "low", "exposed_files",
                detail={"robots_path": path, "size": len(body)},
                proof=f"GET {r.url} (disallowed in robots.txt) -> HTTP 200 HTML ({len(body)} bytes)",
                explanation="The path hidden from search engines is reachable by anyone."))

    # public directory URLs without listing (e.g. /ftp/) should not duplicate findings
    info = {"probed": len(probe_rows), "dir_listings": sorted(dir_listing_paths),
            "robots_paths": [v for k, v in crawl.robots_paths if k == "disallow"][:20]}
    return findings, probe_rows, info


# --- client-side JS secrets / comments ----------------------------------------
_TOKEN_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]
_GENERIC_SECRET_RE = re.compile(
    r"""(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+]{16,})["']""", re.I)


def _mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "…" + f"({len(secret)} chars)"


def check_js_secrets(crawl: CrawlResult) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    for url, body in list(crawl.script_bodies.items())[:6]:
        for label, pat in _TOKEN_PATTERNS:
            for m in pat.finditer(body[:1_500_000]):
                val = m.group(0)
                key = (label, val[:12])
                if key in seen:
                    continue
                seen.add(key)
                start = max(0, m.start() - 60)
                ctx = re.sub(r"\s+", " ", body[start:m.end() + 40])
                ctx = ctx.replace(val, _mask(val))
                findings.append(make_finding(
                    url, f"Hardcoded {label} in client-side JavaScript", "medium", "secrets",
                    confidence=0.9, detail={"script": url, "pattern": label, "secret_preview": _mask(val)},
                    proof=f"In {url}: …{ctx[:200]}…",
                    explanation=f"A {label} is embedded in JavaScript served to every visitor.",
                    impact="Anyone can extract the credential and abuse the associated service/account."))
                if len(findings) >= 5:
                    return findings
        for m in _GENERIC_SECRET_RE.finditer(body[:1_500_000]):
            val = m.group(1)
            if re.search(r"(?i)example|placeholder|your[_-]|changeme|undefined|null|function|return|"
                         r"password|username|localhost|127\.0\.0\.1", val):
                continue
            # require some character-class variety to avoid template names
            classes = sum(bool(re.search(p, val)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
            if classes < 2:
                continue
            key = ("generic", val[:10])
            if key in seen:
                continue
            seen.add(key)
            start = max(0, m.start() - 50)
            ctx = re.sub(r"\s+", " ", body[start:m.end() + 30]).replace(val, _mask(val))
            findings.append(make_finding(
                url, "Possible hardcoded secret in client-side JavaScript", "low", "secrets",
                confidence=0.6, validation="potential",
                detail={"script": url, "secret_preview": _mask(val)},
                proof=f"In {url}: …{ctx[:200]}…",
                explanation="A hardcoded credential-like value appears in front-end code.",
                impact="If real, anyone can reuse the credential."))
            if len(findings) >= 5:
                return findings
    return findings


_COMMENT_RISK_RE = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token|admin|internal|"
                              r"debug|todo|fixme|backup|sql|stack trace)")


def check_comments(crawl: CrawlResult) -> list[dict]:
    hits = []
    for c in crawl.comments:
        if _COMMENT_RISK_RE.search(c):
            hits.append(redact(c)[:160])
        if len(hits) >= 5:
            break
    if not hits:
        return []
    return [make_finding(
        crawl.seed, "Potentially sensitive information in HTML comments", "info", "info",
        confidence=0.6, validation="potential", detail={"comments": hits},
        proof=" | ".join(hits),
        explanation="Developer comments mention security-relevant or internal details.")]
