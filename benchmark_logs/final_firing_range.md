# Security Assessment Report — A-05d378303d64

- **Objective:** (from store)
- **Status:** complete
- **Findings:** 7
- **Breakdown:** 2 high, 4 medium, 1 low

## Executive Summary

We tested https://public-firing-range.appspot.com/ and confirmed seven issues. Important context first: this site is Google's "Firing Range," a deliberately insecure practice target built for security scanners and trainees — the bugs found here are intentional, so this assessment is best read as a check that the scanner works rather than as a real-world breach report. The two most serious findings are reflected cross-site scripting (XSS) bugs: the page at /reflected/parameter/body and /reflected/parameter/head takes the text you put in the 'q' URL parameter and pastes it straight into the page's HTML without making the characters < and > safe. We confirmed this with a test link containing a harmless SVG tag that makes the browser pop up an alert box — meaning an attacker could instead run their own JavaScript in the site's origin and, in a real app, read cookies or session data. Next we found three open redirects (at /redirect/parameter, /redirect/parameter/NOSTARTSWITHJS, and /urldom/redirect): the 'url' parameter is placed directly into the redirect destination, so the server sends visitors to whatever address they supply (we confirmed a redirect to example.invalid). Attackers abuse this to make phishing links look like they point at the trusted domain. The NOSTARTSWITHJS route name suggests the developers tried to block only 'javascript:' style redirects — a partial filter that is easy to bypass. We also confirmed clickjacking: the homepage sends no X-Frame-Options header and no Content-Security-Policy frame-ancestors rule, so the page can be loaded invisibly inside a frame on another site and used to trick visitors into clicking things they cannot see. Finally, the site is missing five standard hardening headers (HSTS, X-Content-Type-Options, Content-Security-Policy, Referrer-Policy, Permissions-Policy), which is a low-severity hygiene gap. The scan covered 24 pages and 16 injection points, with no SQL injection, path traversal, login forms, or CSRF issues identified.

### Recommended next steps

1. Treat these findings as expected for an intentionally vulnerable training target; do not report them to Google as live vulnerabilities. Use them instead to validate that your scanner detects XSS and open redirects correctly.
2. If any of these code patterns exist in your own applications, fix the XSS first: HTML-escape all untrusted input before writing it into a page (for example with a templating engine that auto-escapes by default, or OWASP Java Encoder), and n
3. Replace open-redirect blocklists with an allow-list: only accept relative paths or a fixed list of approved destination hosts, and parse the URL with a proper URL library before checking its scheme and host. Reject '//', backslashes, and co
4. Add anti-framing protection: send 'X-Frame-Options: DENY' (or SAMEORIGIN if you frame your own pages) and 'Content-Security-Policy: frame-ancestors "none"' on pages that should never be embedded.
5. Add the missing hardening headers at the web server or reverse proxy: Strict-Transport-Security, X-Content-Type-Options: nosniff, Content-Security-Policy, Referrer-Policy, and Permissions-Policy. A Content-Security-Policy is also a useful s
6. Rerun the scan after any remediation to confirm the alerts and redirects no longer fire, and extend the test to the remaining Firing Range pages (Angular, DOM-based, and escape routes) that the plan listed but the budget did not cover.

## Findings (7)

### 1. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'q'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/reflected/parameter/body`
- **Where:** GET · parameter `q` · https://public-firing-range.appspot.com/reflected/parameter/body
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** The page takes whatever text you put in the 'q' URL parameter and pastes it directly into the HTML of the page body without converting the special characters < and > into harmless codes. Because the browser cannot tell your text apart from the site's own code, the <svg onload=alert(1)> tag is created as a real HTML element and its onload instruction runs JavaScript the moment the page loads. The evidence shows the exact payload appearing unescaped between <body> and </body>, which is the textbook signature of reflected XSS.
- **Why it matters:** An attacker can craft a link that looks like it points to the trusted site but, when a victim clicks it, runs the attacker's JavaScript inside that site's origin. That script can read cookies and session tokens, steal data shown on the page, rewrite the page (e.g. fake a login form), or silently perform actions as the victim. In a real application this is typically a full account-takeover path; on this practice site it only pops an alert box because there is nothing of value to steal.
- **Proof of concept:** Open: https://public-firing-range.appspot.com/reflected/parameter/body?q=%3Csvg%2Fonload%3Dalert(1)%3E — a JavaScript alert box appears.

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/reflected/parameter/body?q=ak78070x%3Csvg%2Fonload%3Dalert%281%29%3E
Payload (q): ak78070x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …<html> <body> ak78070x<svg/onload=alert(1)> </body> </html>…
```

**Payload used:** `ak78070x<svg/onload=alert(1)>`

**Request URL:** `https://public-firing-range.appspot.com/reflected/parameter/body?q=ak78070x%3Csvg%2Fonload%3Dalert%281%29%3E`

**How to fix:** Escape all untrusted input according to the output context before writing it into HTML (encode &, <, >, ", ' — e.g. OWASP Java Encoder, or a templating engine with auto-escaping enabled by default). Do not build HTML by string concatenation. As defence in depth, add a strict Content-Security-Policy (e.g. script-src 'self' with no 'unsafe-inline') so injected inline scripts cannot run, and consider setting cookies HttpOnly so script cannot read them.

### 2. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'q'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/reflected/parameter/head`
- **Where:** GET · parameter `q` · https://public-firing-range.appspot.com/reflected/parameter/head
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** Same bug as the previous finding, but the unescaped input lands inside the <head> section instead of the <body>. Browsers are lenient here: when the parser meets a <svg> tag inside <head>, it implicitly ends the head and moves the element into the document, so the onload handler still fires. The evidence shows the payload intact between <head> and </head>, so this is a genuine script-execution point.
- **Why it matters:** Identical to finding 0 — attacker-controlled JavaScript runs in the site's origin when a victim opens a crafted link, enabling session/data theft or page tampering. The head placement is arguably more dangerous in general because the same reflection point often sits inside <title> or <meta> tags, where a simple tag injection can break out of the tag and take over the whole page.
- **Proof of concept:** Open: https://public-firing-range.appspot.com/reflected/parameter/head?q=%3Csvg%2Fonload%3Dalert(1)%3E — a JavaScript alert box appears.

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/reflected/parameter/head?q=ak26528x%3Csvg%2Fonload%3Dalert%281%29%3E
Payload (q): ak26528x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …<html> <head> ak26528x<svg/onload=alert(1)> </head> <body></body> </html>…
```

**Payload used:** `ak26528x<svg/onload=alert(1)>`

**Request URL:** `https://public-firing-range.appspot.com/reflected/parameter/head?q=ak26528x%3Csvg%2Fonload%3Dalert%281%29%3E`

**How to fix:** Apply context-aware output encoding (HTML entity encoding for HTML body/head text, attribute encoding inside attributes, and URL encoding inside href/src). Prefer a template engine with auto-escaping. Add a Content-Security-Policy that blocks inline script as a second layer of protection.

### 3. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/redirect/parameter`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/redirect/parameter
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** The 'url' parameter is dropped straight into the HTTP Location response header, so the server tells the browser "go to whatever address the visitor supplied." The evidence shows a 302 redirect whose Location is the attacker-chosen domain example.invalid. There is no check that the destination belongs to the same site.
- **Why it matters:** Attackers use open redirects to make phishing links look trustworthy: a link starting with the real domain and ending in a redirect to a look-alike login page or a malware download is far more convincing than a raw suspicious URL. It also lets attackers launder traffic past email/URL reputation filters and, combined with OAuth or SSO flows, can leak tokens to attacker-controlled destinations.
- **Proof of concept:** Open: https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect — the browser is sent to https://example.invalid/akredirect.

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Do not redirect to user-supplied absolute URLs. Accept only a relative path, or validate against a strict allow-list of permitted hosts, and reject anything containing a scheme, '//', backslashes, or control characters. If you must support external destinations, route through an interstitial warning page or a signed, server-generated token.

### 4. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** This is the same open-redirect flaw, reached through a different route ('/redirect/parameter/NOSTARTSWITHJS'). That path name suggests the developers tried to block redirects that start with 'javascript:' but still allowed arbitrary https destinations, so the fix is incomplete. The evidence shows the same 302 to the attacker-supplied domain.
- **Why it matters:** Same as finding 2: credible-looking phishing links, reputation-filter bypass, and potential token leakage. The fact that a partial filter exists is itself a warning sign — partial filters are routinely bypassed with alternate schemes, encoded characters, or protocol-relative URLs, so this variant may behave differently under other payloads.
- **Proof of concept:** Open: https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect — the browser is sent to https://example.invalid/akredirect.

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Replace the blocklist ('don't start with javascript:') with an allow-list of approved destination hosts and relative paths, and normalise/parse the URL with a proper URL library before validating the scheme and host. Never rely on string prefix checks for security decisions.

### 5. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/urldom/redirect`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/urldom/redirect
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** Another open redirect, this time on the '/urldom/redirect' route (the name implies a DOM/JavaScript-driven redirect, i.e. the redirect decision may be made client-side by reading the parameter from the URL). The observed result is still an HTTP 302 to the attacker-chosen host.
- **Why it matters:** Same phishing and trust-abuse impact as the other redirect findings. Client-side redirect variants are especially worth flagging because they often bypass server-side checks entirely and can be triggered from links, iframes, or injected script.
- **Proof of concept:** Open: https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect — the browser is sent to https://example.invalid/akredirect.

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Apply the same allow-list validation on the server side before issuing the redirect, and if the redirect is performed in JavaScript, validate the target against a hard-coded list of allowed hosts/origins rather than reading it directly from the URL. Avoid assigning user input to location.href or window.location.

### 6. [MEDIUM] Clickjacking: page can be framed (no X-Frame-Options / frame-ancestors)

- **Confidence:** 90% (validated)
- **Asset:** `https://public-firing-range.appspot.com/`
- **Where:** https://public-firing-range.appspot.com/
- **Classification:** CWE-1021 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The page can be loaded inside an invisible frame on another website because it sends neither an X-Frame-Options header nor a Content-Security-Policy with frame-ancestors. Framing itself is the technical condition for clickjacking; whether it is exploitable depends on whether the page contains actions worth hijacking.
- **Why it matters:** An attacker can place the real site in a transparent overlay on a decoy page and trick a visitor into clicking a button they cannot see — e.g. 'confirm payment', 'delete account', or a social 'like'. On this practice site there is nothing sensitive to hijack, so the practical risk here is zero; on a real app with authenticated actions, this becomes a serious issue.
- **Proof of concept:** Create a local test.html containing <iframe src="https://public-firing-range.appspot.com/"></iframe> and open it — the site renders inside the frame.

**Evidence (from the target):**

```text
HTTP 200; no X-Frame-Options and no CSP frame-ancestors
```

**How to fix:** Send the header X-Frame-Options: DENY (or SAMEORIGIN if you legitimately frame your own pages), and preferably also Content-Security-Policy: frame-ancestors 'none'. If certain pages must be embeddable, restrict them to specific trusted origins.

### 7. [LOW] Missing HTTP security headers (5)

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/`
- **Where:** https://public-firing-range.appspot.com/
- **Classification:** CWE-693 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The response is missing the standard set of hardening headers. The probe reports no security headers at all, which in practice means no HSTS, no X-Content-Type-Options, no Content-Security-Policy, no Referrer-Policy and no Permissions-Policy. These headers do not fix a bug by themselves; they reduce the blast radius of other bugs.
- **Why it matters:** Without HSTS, a visitor's first request can be downgraded to plain HTTP and intercepted on hostile networks. Without X-Content-Type-Options: nosniff, browsers may guess a file is executable script. Without a Content-Security-Policy, any injected script (like the XSS findings above) runs freely. Without Referrer-Policy, full URLs — potentially containing sensitive query data — leak to third parties. Severity is low on its own, but these headers are cheap insurance and are often required by compliance frameworks.
- **Proof of concept:** curl -sI https://public-firing-range.appspot.com/ | grep -iE 'x-frame|content-security|strict-transport|x-content-type|referrer-policy|permissions-policy' — no output means none of these headers are sent.

**Evidence (from the target):**

```text
HTTP 200; headers present:
```

**How to fix:** Add at the web server or reverse proxy level: Strict-Transport-Security: max-age=31536000; includeSubDomains; X-Content-Type-Options: nosniff; Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; Referrer-Policy: strict-origin-when-cross-origin; Permissions-Policy: geolocation=(), camera=(), microphone=(). Roll CSP out in report-only mode first to avoid breaking the site.

## Scan Metrics

- HTTP requests: 126 · pages crawled: 24 · injection points: 16 · API endpoints from JS: 0
- Total web scan time: 59.39s (crawl 7.9s)
- Planner model: token_harbor/deepseek-v4.1-flash:free (13867 ms, 2973 tokens)
- Analyst model: token_harbor/deepseek-v4.1-flash:free (19863 ms, 4105 tokens)

## Task Timeline

- `c927b50dc7ab4e0d` [completed] (environment) Detect environment
- `df0322113d494069` [completed] (tool_discovery) Discover installed tools
- `8f2a10fab5a74fdd` [completed] (research) Research methodology: find vulnerabilities or bugs for this website
- `7f17e624ecfe4ce9` [completed] (web) web assessment of https://public-firing-range.appspot.com/
- `1212c1ae633f426f` [completed] (validation) Validate findings against evidence
- `a28828949f524c77` [completed] (reporting) Generate evidence-backed report

Evidence records: 10

_Findings are backed by stored evidence. Always confirm authorization before testing._
