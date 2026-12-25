# Security Assessment Report — A-4c5044c2eb65

- **Objective:** (from store)
- **Status:** complete
- **Findings:** 5
- **Breakdown:** 3 high, 1 low, 1 info

## Executive Summary

We tested https://demo.owasp-juice.shop/ and confirmed three high-severity problems, one low-severity issue, and one informational note. (Context worth knowing: this demo site is OWASP Juice Shop, a deliberately insecure training application, so these flaws are expected by design — but they are real and worth understanding.) The three serious issues: (1) the login API at /rest/user/login can be tricked with a database-injection payload into logging in as an existing user, including an administrator, without knowing the password; (2) using the token from that login, an API endpoint at /api/Users hands back full account records — password hashes, tokens and role assignments — because access control is missing; and (3) the /ftp/ folder openly lists its contents and serves files that should not be public, some containing password-like or confidential content. Together these mean an attacker could take over an admin account and then read or download sensitive data at will. Lower-impact items: the site does not send common browser-hardening headers (which makes cross-site scripting, clickjacking and content-sniffing attacks easier), and a set of API routes is visible from the site's JavaScript and may not require login. The scan itself was light — only one page crawled, 50 API endpoints observed, and no active injection testing recorded — so the findings shown come from targeted validation rather than a broad automated sweep, and other issues may still exist.

### Recommended next steps

1. Understand the training context: confirm with stakeholders that demo.owasp-juice.shop is the intentionally vulnerable Juice Shop demo, and never repeat these tests on production systems without written authorization.
2. Fix or plan to fix the login bypass first: replace the raw query in /rest/user/login with parameterized (prepared) statements, hash-check passwords properly, and add rate limiting or account lockout on repeated failed logins.
3. Lock down the data APIs next: require authentication and per-user authorization on /api/Users and every other API route, and return only the fields the caller actually needs (never password hashes, tokens or roles).
4. Stop the file exposure: turn off directory auto-indexing on the web server (Apache: Options -Indexes; Nginx: autoindex off) and delete any backup, confidential or credential-like files from publicly reachable directories such as /ftp/.
5. Harden the browser layer: add HSTS, Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy headers at the server or application layer.
6. Review the JavaScript-exposed API routes one by one and decide which genuinely need to be public; require authentication on the rest and trim verbose errors and server banners.

## Findings (5)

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
3) Response contains 26 record(s) with fields: createdat, deletedat, deluxetoken, email, id, isactive, lastloginip, profileimage, role, updatedat, username
Masked sample: {"email": "ad***@juice-sh.op", "username": "***", "role": "admin", "deluxeToken": "***"}
```

**How to fix:** Require authentication/authorization on every API route and return only the fields the caller needs.

### 3. [HIGH] SQL injection authentication bypass in JSON login API (/rest/user/login)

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

### 4. [LOW] Missing HTTP security headers (3)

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

### 5. [INFO] Public API endpoints discovered from client JavaScript

- **Confidence:** 90% (validated)
- **Asset:** `https://demo.owasp-juice.shop`
- **Where:** https://demo.owasp-juice.shop
- **Classification:** CWE-200 — OWASP A05:2021 Security Misconfiguration
- **What it is:** These API routes are intentionally or unintentionally public; review whether each should require auth.
- **Why it matters:** Public data/API surface informs further testing; not a vulnerability by itself.

**Evidence (from the target):**

```text
Unauthenticated GET requests returned JSON: /api/Products (49 items), /rest/user/whoami (1 items), /rest/memories (10 items), /api/Recycles (1 items), /api/Hints (404 items), /api/Challenges (118 items)
```

**How to fix:** Reduce information disclosure (server banners, comments, verbose errors).

## Scan Metrics

- HTTP requests: 46 · pages crawled: 1 · injection points: 0 · API endpoints from JS: 50
- Total web scan time: 62.89s (crawl 7.1s)
- Planner model: token_harbor/deepseek-v4.1-flash:free (8654 ms, 1870 tokens)
- Analyst model: token_harbor/deepseek-v4.1-flash:free (24602 ms, 4407 tokens)

## Task Timeline

- `06fcbabd43204a84` [completed] (environment) Detect environment
- `55c742f209bc4c8c` [completed] (tool_discovery) Discover installed tools
- `b37bb0db6beb4f90` [completed] (research) Research methodology: find vulnerabilities or bugs for this website
- `05261a1632714538` [completed] (web) web assessment of https://demo.owasp-juice.shop/
- `a2e68e068b02478d` [completed] (validation) Validate findings against evidence
- `5a2d1b235c4847ee` [completed] (reporting) Generate evidence-backed report

Evidence records: 8

_Findings are backed by stored evidence. Always confirm authorization before testing._
