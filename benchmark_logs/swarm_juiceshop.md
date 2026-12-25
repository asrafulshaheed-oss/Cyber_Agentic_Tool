# Security Assessment Report — A-ed5a819dd5b8

- **Objective:** (from store)
- **Status:** complete
- **Findings:** 6
- **Breakdown:** 4 high, 1 low, 1 info

## Executive Summary

The scan of the OWASP Juice Shop demo site recorded 6 findings: 4 high severity, 1 low severity, and 1 informational. The most serious issues are that the server exposes a directory listing with sensitive files, a login API is vulnerable to SQL injection so an attacker can log in without a valid password, and two API endpoints expose sensitive user account records after that login bypass. These findings were validated. The site also lacks several recommended browser security headers and has public API endpoints that should be reviewed. This is a deliberately vulnerable demo application, so these results are expected for training, but the same issues would be serious on a real site.

### Recommended next steps

1. Disable directory listing on /ftp/ and remove any sensitive or backup files from publicly served folders.
2. Fix the /rest/user/login SQL injection by using parameterized database queries and add rate limiting or account lockout.
3. Require authentication and proper authorization on /rest/user/authentication-details/ and /api/Users, and return only the fields the caller actually needs.
4. Add recommended security headers such as HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
5. Review the public API endpoints discovered in client JavaScript and decide which should require authentication.
6. After fixes, rerun the scan to confirm the high-severity issues are resolved.

## Findings (6)

### 1. [HIGH] Directory listing enabled with sensitive files exposed

- **Confidence:** 95% (validated)
- **Asset:** `https://demo.owasp-juice.shop/ftp/`
- **Where:** https://demo.owasp-juice.shop/ftp/
- **Classification:** CWE-548 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The web server lists directory contents and serves files that should not be public — including files with confidential/password-like content.
- **Why it matters:** Anyone can download internal/backup documents. This is direct data exposure and can lead to credential or business-data theft.

**Evidence (from the target):**

```text
GET https://demo.owasp-juice.shop/ftp/ -> HTTP 200 directory listing (sign: '<title>listing directory')
files: acquisitions.md, announcement_encrypted.md, coupons_2013.md.bak, legal.md, package-lock.json.bak, package.json.bak, suspicious_errors.yml
- acquisitions.md [909 bytes]: # Planned Acquisitions > This document is confidential! Do not distribute! Our company plans to acquire several competitors within the next year. This will have a significant stock
- announcement_encrypted.md [369237 bytes]: 101090574497118278254226137710017536639773765857153659738605695408072928921910711582659759064103895163344910061580267891538780938737327673897972978699674139013240694666677219690225
```

**How to fix:** Disable auto-indexing (Apache Options -Indexes, Nginx autoindex off) and remove sensitive files from public directories.

### 2. [HIGH] Broken access control: sensitive user records exposed via API after login bypass

- **Confidence:** 90% (validated)
- **Asset:** `https://demo.owasp-juice.shop/rest/user/authentication-details/`
- **Where:** https://demo.owasp-juice.shop/rest/user/authentication-details/
- **Classification:** CWE-306 — OWASP A01:2021 Broken Access Control
- **What it is:** After the SQL-injection login bypass, a bearer token can read account records (including password hashes/tokens/roles) from an API endpoint.
- **Why it matters:** Mass exposure of user accounts and credentials; combined with the login bypass an attacker gains full administrative access.

**Evidence (from the target):**

```text
Exploit chain:
1) POST https://demo.owasp-juice.shop/rest/user/login with email="' OR 1=1--" -> HTTP 200, admin/auth token issued
2) GET https://demo.owasp-juice.shop/rest/user/authentication-details/ with Authorization: Bearer <redacted JWT> -> HTTP 200
3) Response contains 33 record(s) with fields: createdat, deletedat, deluxetoken, email, id, isactive, lastloginip, lastlogintime, password, profileimage, role, totpsecret, updatedat, username
Masked sample: {"email": "ad***@juice-sh.op", "username": "***", "role": "admin", "totpSecret": "***", "deluxeToken": "***"}
```

**How to fix:** Require authentication/authorization on every API route and return only the fields the caller needs.

### 3. [HIGH] Broken access control: sensitive user records exposed via API after login bypass

- **Confidence:** 90% (validated)
- **Asset:** `https://demo.owasp-juice.shop/api/Users`
- **Where:** https://demo.owasp-juice.shop/api/Users
- **Classification:** CWE-306 — OWASP A01:2021 Broken Access Control
- **What it is:** After the SQL-injection login bypass, a bearer token can read account records (including password hashes/tokens/roles) from an API endpoint.
- **Why it matters:** Mass exposure of user accounts and credentials; combined with the login bypass an attacker gains full administrative access.

**Evidence (from the target):**

```text
Exploit chain:
1) POST https://demo.owasp-juice.shop/rest/user/login with email="' OR 1=1--" -> HTTP 200, admin/auth token issued
2) GET https://demo.owasp-juice.shop/api/Users with Authorization: Bearer <redacted JWT> -> HTTP 200
3) Response contains 33 record(s) with fields: createdat, deletedat, deluxetoken, email, id, isactive, lastloginip, profileimage, role, updatedat, username
Masked sample: {"email": "ad***@juice-sh.op", "username": "***", "role": "admin", "deluxeToken": "***"}
```

**How to fix:** Require authentication/authorization on every API route and return only the fields the caller needs.

### 4. [HIGH] SQL injection authentication bypass in JSON login API (/rest/user/login)

- **Confidence:** 90% (validated)
- **Asset:** `https://demo.owasp-juice.shop/rest/user/login`
- **Where:** https://demo.owasp-juice.shop/rest/user/login
- **Classification:** CWE-89 — OWASP A07:2021 Identification and Authentication Failures
- **What it is:** The JSON login endpoint treats the email/username field as SQL, so a payload logs in as an existing account (here with an admin-level token) without a password.
- **Why it matters:** An attacker can take over an account (often administrator) and obtain a valid session token.

**Evidence (from the target):**

```text
Request: POST https://demo.owasp-juice.shop/rest/user/login
Body: {"email": "' OR 1=1--", "username": "' OR 1=1--", "password": "x"}
Baseline invalid credentials: HTTP 401
Payload response: HTTP 200, authentication token issued (717 chars, value withheld); token claims: email=ad***@juice-sh.op, role=admin
```

**Payload used:** `' OR 1=1--`

**How to fix:** Use parameterized queries for authentication lookups, verify hashes with a slow KDF, and add rate limiting/lockout on login.

### 5. [LOW] Missing HTTP security headers (3)

- **Confidence:** 95% (validated)
- **Asset:** `https://demo.owasp-juice.shop/`
- **Where:** https://demo.owasp-juice.shop/
- **Classification:** CWE-693 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The response omits commonly recommended browser hardening headers.
- **Why it matters:** Weakens defense-in-depth: easier XSS exploitation, MIME sniffing, clickjacking and referrer leakage.

**Evidence (from the target):**

```text
HTTP 200; headers present: permissions-policy, x-content-type-options, x-frame-options
```

**How to fix:** Add HSTS (HTTPS), Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy at the web server/app layer.

### 6. [INFO] Public API endpoints discovered from client JavaScript

- **Confidence:** 90% (validated)
- **Asset:** `https://demo.owasp-juice.shop`
- **Where:** https://demo.owasp-juice.shop
- **Classification:** CWE-200 — OWASP A05:2021 Security Misconfiguration
- **What it is:** These API routes are intentionally or unintentionally public; review whether each should require auth.
- **Why it matters:** Public data/API surface informs further testing; not a vulnerability by itself.

**Evidence (from the target):**

```text
Unauthenticated GET requests returned JSON: /rest/user/whoami (1 items), /api/Recycles (1 items), /rest/continue-code (1 items)
```

**How to fix:** Reduce information disclosure (server banners, comments, verbose errors).

## Scan Metrics

- HTTP requests: 46 · pages crawled: 1 · injection points: 0 · API endpoints from JS: 50
- Total web scan time: 47.21s (crawl 4.37s)
- Planner model: token_harbor/deepseek-v4.1-flash:free (9086 ms, 1829 tokens)
- Analyst model: token_harbor/deepseek-v4.1-flash:free (22401 ms, 4560 tokens)
- Sub-agent swarm: 10 specialist sub-agents (10 completed, 0 failed), max concurrent 3, width 8; phase time 41.37s vs serial sum 54.12s
  - `passive-auditor` [completed] Passive auditor — 12.993s · 2 finding(s)
  - `llm-planner` [completed] LLM planner — 10.238s · 0 finding(s)
  - `xss-agent-1` [completed] XSS specialist — 0.0s · 0 finding(s)
  - `sqli-agent` [completed] SQL injection specialist — 0.0s · 0 finding(s)
  - `auth-bypass-agent` [completed] Authentication exploitation specialist — 5.974s · 3 finding(s)
  - `redirect-agent` [completed] Open redirect specialist — 0.0s · 0 finding(s)
  - `traversal-agent` [completed] Path traversal specialist — 0.0s · 0 finding(s)
  - `api-exposure-agent` [completed] API exposure specialist — 2.512s · 1 finding(s)
  - `csrf-agent` [completed] CSRF auditor — 0.0s · 0 finding(s)
  - `llm-analyst` [completed] LLM analyst — 22.402s · 0 finding(s)

## Task Timeline

- `1b1b567745ae445a` [completed] (environment) Detect environment
- `7b82171ec2d64d01` [completed] (tool_discovery) Discover installed tools
- `c0b11f5058b045bb` [completed] (research) Research methodology: find vulnerabilities or bugs for this website
- `335e7f6474d34c67` [completed] (web) web assessment of https://demo.owasp-juice.shop/
- `610975a8086c4994` [completed] (validation) Validate findings against evidence
- `502c346d79cf491a` [completed] (reporting) Generate evidence-backed report

Evidence records: 9

_Findings are backed by stored evidence. Always confirm authorization before testing._
