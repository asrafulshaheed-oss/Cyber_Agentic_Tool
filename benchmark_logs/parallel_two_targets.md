# Security Assessment Report — A-f9a1b7ff82fc

- **Objective:** (from store)
- **Status:** complete
- **Findings:** 16
- **Breakdown:** 5 high, 5 medium, 4 low, 2 info

## Executive Summary

We tested two deliberately vulnerable training/demo websites (Google's public-firing-range and IBM's demo.testfire.net) and recorded 16 findings, of which the 14 most important are detailed here: 5 high, 5 medium and 4 low severity. The two most serious classes of problem are (1) reflected cross-site scripting (XSS) on four pages, where text typed into a URL parameter or form field is pasted back into the page without being cleaned, so a malicious link can run attacker-controlled JavaScript in a victim's browser; and (2) a SQL injection flaw in the demo site's login form that let us log in without a valid password, which on a real system would mean full account takeover. Medium findings are three open-redirect endpoints (the server will forward visitors to any web address it is given, useful for phishing) and clickjacking on both sites (the pages can be loaded invisibly inside another site's page). Low findings are missing standard protective HTTP headers, one cookie set without its protective flags, and three forms that appear to lack anti-CSRF tokens — that last one is flagged as 'potential' only and still needs confirmation. Because both targets are intentionally insecure practice applications, none of this represents risk to real users or real data; the value is in the lessons and the fix guidance.

### Recommended next steps

1. Treat these results as training material: the two targets are intentionally vulnerable practice sites, so no emergency remediation is needed, but the same bug patterns should be checked for on any real site you own.
2. Fix the XSS pattern everywhere by encoding user input for the exact place it is printed (HTML text, HTML attribute, JavaScript or URL), rather than pasting it into the page raw; the parameter 'q' on public-firing-range and 'name'/'query' on
3. Replace string-built database queries with parameterized queries, especially in the login check on /doLogin, and add login rate limiting and account lockout.
4. Replace open-redirect logic with an allowlist of permitted destinations or server-side ID-to-page mappings; blocking only 'javascript:' (as the NOSTARTSWITHJS endpoint hints) is not sufficient.
5. Add the standard response headers to every page: Content-Security-Policy (including frame-ancestors 'self'), X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy and HSTS on HTTPS sites.
6. Set session cookies with Secure, HttpOnly and SameSite=Lax or Strict.

## Findings (16)

### 1. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'name'

- **Confidence:** 95% (validated)
- **Asset:** `http://demo.testfire.net/sendFeedback`
- **Where:** POST · parameter `name` · http://demo.testfire.net/sendFeedback
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** The parameter value is echoed into the page without context-aware encoding, so browser-executable HTML/JavaScript can be injected.
- **Why it matters:** An attacker can run JavaScript in a victim's session (steal cookies, act as the user, modify the page) by sending a crafted link.

**Evidence (from the target):**

```text
Request: POST http://demo.testfire.net/sendFeedback
Payload (name): ak28089x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …colspan="3" class="bb"> <div class="fl" style="width: 99%;"> <h1>Thank You</h1> <p>Thank you for your comments, ak28089x<svg/onload=alert(1)>. They will be reviewed by our Customer Service staff and given the full attention that they deserve. However, the email you gave i…
```

**Payload used:** `ak28089x<svg/onload=alert(1)>`

**Request URL:** `http://demo.testfire.net/sendFeedback`

**How to fix:** Contextually encode output (HTML/attribute/JS/URL), use a strict Content-Security-Policy, and avoid inserting user input into innerHTML or inline scripts.

### 2. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'q'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/reflected/parameter/body`
- **Where:** GET · parameter `q` · https://public-firing-range.appspot.com/reflected/parameter/body
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** The page takes whatever text you put in the 'q' URL parameter and pastes it straight into the HTML body without cleaning it. We sent the value ak9028x<svg/onload=alert(1)> and the response contained that exact text, including the <svg onload=...> tag. In plain terms: the browser sees the attacker's text as part of the page's own code, so the JavaScript inside the tag runs as if the website itself wrote it. This is called reflected XSS because the malicious input is 'reflected' back in the response. Note this host (public-firing-range.appspot.com) is a deliberately vulnerable test target maintained for security tooling, so this behavior is intentional by design.
- **Why it matters:** On a real site, an attacker could craft a link to the site with a malicious 'q' value and send it to a victim. When the victim clicks it, the script runs in the site's origin — it can steal session cookies, read the page contents, submit forms as the user, overwrite the page (e.g. a fake login box), or redirect to malware. Here the only impact is on whoever chose to visit the intentional test page, so real-world harm is essentially zero.
- **Proof of concept:** curl -s 'https://public-firing-range.appspot.com/reflected/parameter/body?q=%3Csvg%2Fonload%3Dalert(1)%3E' | grep -o '<svg/onload=alert(1)>'  → payload echoed unescaped, triggering alert(1) in a browser

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/reflected/parameter/body?q=ak9028x%3Csvg%2Fonload%3Dalert%281%29%3E
Payload (q): ak9028x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …<html> <body> ak9028x<svg/onload=alert(1)> </body> </html>…
```

**Payload used:** `ak9028x<svg/onload=alert(1)>`

**Request URL:** `https://public-firing-range.appspot.com/reflected/parameter/body?q=ak9028x%3Csvg%2Fonload%3Dalert%281%29%3E`

**How to fix:** Never insert request data directly into the HTML response. Apply context-aware output encoding (HTML-entity encoding for text nodes, attribute encoding for attributes, JS encoding inside scripts) using your templating framework's auto-escaping feature. Also set a strict Content-Security-Policy (e.g. a script-src that disallows inline scripts and only allows trusted origins) as defense in depth, and consider validating that 'q' matches an expected whitelist/format.

### 3. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'q'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/reflected/parameter/head`
- **Where:** GET · parameter `q` · https://public-firing-range.appspot.com/reflected/parameter/head
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** Same root cause as index 0, but this endpoint reflects 'q' into the <head> area of the HTML instead of the <body>. The response contained ak5350x<svg/onload=alert(1)> inside <head>. Because the browser's parser still encounters the injected tag, the onload handler executes. Reflection inside <head> is slightly more restrictive for some payloads, but this svg-based payload worked, so the vulnerability is confirmed. Again, this endpoint is intentionally vulnerable for testing purposes.
- **Why it matters:** Identical to index 0 — script execution in the victim's browser session when they open a crafted URL. Practical exploitability depends on the target's cookies/auth model; on the demo host there is no sensitive state, so impact is demonstrating the technique rather than causing harm.
- **Proof of concept:** curl -s 'https://public-firing-range.appspot.com/reflected/parameter/head?q=%3Csvg%2Fonload%3Dalert(1)%3E' | grep -o '<svg/onload=alert(1)>'

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/reflected/parameter/head?q=ak5350x%3Csvg%2Fonload%3Dalert%281%29%3E
Payload (q): ak5350x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …<html> <head> ak5350x<svg/onload=alert(1)> </head> <body></body> </html>…
```

**Payload used:** `ak5350x<svg/onload=alert(1)>`

**Request URL:** `https://public-firing-range.appspot.com/reflected/parameter/head?q=ak5350x%3Csvg%2Fonload%3Dalert%281%29%3E`

**How to fix:** Same as index 0: HTML-entity encode all reflected output, avoid echoing user input inside <head>/<title>/<meta> content, and add a CSP that blocks inline script execution.

### 4. [HIGH] Reflected Cross-Site Scripting (XSS) in parameter 'query'

- **Confidence:** 95% (validated)
- **Asset:** `http://demo.testfire.net/search.jsp`
- **Where:** GET · parameter `query` · http://demo.testfire.net/search.jsp
- **Classification:** CWE-79 — OWASP A03:2021 Injection
- **What it is:** The parameter value is echoed into the page without context-aware encoding, so browser-executable HTML/JavaScript can be injected.
- **Why it matters:** An attacker can run JavaScript in a victim's session (steal cookies, act as the user, modify the page) by sending a crafted link.

**Evidence (from the target):**

```text
Request: GET http://demo.testfire.net/search.jsp?query=ak60837x%3Csvg%2Fonload%3Dalert%281%29%3E
Payload (query): ak60837x<svg/onload=alert(1)>
Response HTTP 200 contains payload unescaped: …<div class="fl" style="width: 99%;"> <h1>Search Results</h1> <p>No results were found for the query:<br /><br /> ak60837x<svg/onload=alert(1)> </div> </td> </div> <!-- BEGIN FOOTER --> </tr> </table> <div id="footer" style="width: 99%;"> <a id="HyperLink5" h…
```

**Payload used:** `ak60837x<svg/onload=alert(1)>`

**Request URL:** `http://demo.testfire.net/search.jsp?query=ak60837x%3Csvg%2Fonload%3Dalert%281%29%3E`

**How to fix:** Contextually encode output (HTML/attribute/JS/URL), use a strict Content-Security-Policy, and avoid inserting user input into innerHTML or inline scripts.

### 5. [HIGH] SQL injection authentication bypass in login form (uid)

- **Confidence:** 85% (validated)
- **Asset:** `http://demo.testfire.net/doLogin`
- **Where:** http://demo.testfire.net/doLogin
- **Classification:** CWE-89 — OWASP A07:2021 Identification and Authentication Failures
- **What it is:** Logging in with a SQL injection payload in the username field succeeded where normal invalid credentials fail.
- **Why it matters:** An attacker can log in as another user (often admin) without knowing any password.

**Evidence (from the target):**

```text
Baseline invalid login -> HTTP 302 login.jsp cookies=['JSESSIONID']
Payload (uid="' OR '1'='1' -- ", passw='x') -> HTTP 302 /bank/main.jsp new_cookies=['AltoroAccounts']
Response excerpt:
```

**Payload used:** `' OR '1'='1' -- `

**How to fix:** Use parameterized queries for authentication lookups, verify hashes with a slow KDF, and add rate limiting/lockout on login.

### 6. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/redirect/parameter`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/redirect/parameter
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** The endpoint takes the 'url' parameter and immediately answers with HTTP 302 and a Location header pointing to that exact value. The server is therefore acting as an 'unvalidated forwarder': anyone can hand out a link that looks like it lives on the trusted domain but silently drops the visitor on an entirely different site. This particular test host is designed to behave this way.
- **Why it matters:** Attackers use open redirects for phishing: the victim sees a trustworthy-looking link (e.g. the company domain), clicks it, and lands on an attacker-controlled or credential-harvesting page. They also help bypass URL allowlists and OAuth redirect_uri checks, and can launder malicious links past email filters. Severity is medium because it requires user interaction and does not itself leak data.
- **Proof of concept:** curl -sI 'https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect' | grep -i '^location:' → Location: https://example.invalid/akredirect

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/redirect/parameter?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Do not redirect to arbitrary user-supplied URLs. Best practice is to accept a short identifier (e.g. ?next=settings) mapped server-side to a known path, or validate the parameter against a strict allowlist of destinations. If a URL must be accepted, parse it, require an absolute path on your own host, and reject anything with a different scheme, host, or with '//' at the start. Show an interstitial warning for off-site redirects.

### 7. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** This is a second open-redirect endpoint with the same behavior, sitting at a path segment named 'NOSTARTSWITHJS'. The name suggests it exists to test a common (and ineffective) mitigation: developers sometimes try to block redirects whose target starts with 'javascript:'. That check says nothing about http(s) redirects to another host, so the redirect still succeeds and returns 302 with the attacker's Location.
- **Why it matters:** Same phishing and allowlist-bypass risk as index 2. The extra lesson here is that partial blacklist filtering (blocking 'javascript:') leaves the core problem of redirecting to arbitrary third-party hosts unfixed. On the demo host, this is intentionally vulnerable.
- **Proof of concept:** curl -sI 'https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect' | grep -i '^location:' → Location: https://example.invalid/akredirect

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/redirect/parameter/NOSTARTSWITHJS?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Replace blacklist checks (like blocking 'javascript:') with an allowlist of permitted destinations or an ID-to-path mapping, and validate the parsed host against your own domain. Redirect only to relative paths on the same origin where possible.

### 8. [MEDIUM] Open redirect in parameter 'url'

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/urldom/redirect`
- **Where:** parameter `url` · https://public-firing-range.appspot.com/urldom/redirect
- **Classification:** CWE-601 — OWASP A01:2021 Broken Access Control
- **What it is:** A third open redirect, this time under a 'urldom' path — presumably intended to demonstrate redirect handling done in the DOM/URL layer of the page. Even so, the observed response is a server-side HTTP 302 carrying the attacker's Location, so from a user's point of view it is the same flaw: arbitrary off-site forwarding.
- **Why it matters:** Same as the other open-redirect findings: convincing phishing links that appear to originate from a trusted domain, plus potential bypass of redirect-based security controls. Demo-host context makes real-world impact negligible.
- **Proof of concept:** curl -sI 'https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect' | grep -i '^location:' → Location: https://example.invalid/akredirect

**Evidence (from the target):**

```text
Request: GET https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect
Response: HTTP 302
Location: https://example.invalid/akredirect
```

**Payload used:** `https://example.invalid/akredirect`

**Request URL:** `https://public-firing-range.appspot.com/urldom/redirect?url=https%3A%2F%2Fexample.invalid%2Fakredirect`

**How to fix:** Validate the redirect target server-side (and client-side, if a DOM redirect is used) with an allowlist of paths or hosts. Never derive the Location header or window.location assignment directly from an unvalidated parameter.

### 9. [MEDIUM] Clickjacking: page can be framed (no X-Frame-Options / frame-ancestors)

- **Confidence:** 90% (validated)
- **Asset:** `https://public-firing-range.appspot.com/`
- **Where:** https://public-firing-range.appspot.com/
- **Classification:** CWE-1021 — OWASP A05:2021 Security Misconfiguration
- **What it is:** 'Clickjacking' means loading someone else's page invisibly inside your own page and tricking the visitor into clicking things they can't see. Browsers let a site block that with the X-Frame-Options header or a Content-Security-Policy frame-ancestors rule. This page returns neither, so any other site can put it in an iframe. Since the goal of the firing range is to be frameable for testing, this is expected here.
- **Why it matters:** On a real application, clickjacking lets an attacker overlay an invisible login form, 'delete account' button, or payment button and harvest clicks from visitors. Severity is medium because the victim must be lured to the attacker's page and the attack only performs actions the victim could already perform.
- **Proof of concept:** curl -sI 'https://public-firing-range.appspot.com/' | grep -iE 'x-frame-options|frame-ancestors' → no output (page is frameable); a local HTML file with <iframe src="https://public-firing-range.appspot.com/"> loads successfully

**Evidence (from the target):**

```text
HTTP 200; no X-Frame-Options and no CSP frame-ancestors
```

**How to fix:** Send 'Content-Security-Policy: frame-ancestors \'self\'' (plus any other trusted origins) on all pages, and add 'X-Frame-Options: DENY' or 'SAMEORIGIN' for older browsers. For sensitive actions, also require a per-request token and/or re-authentication so that a blindly triggered click cannot complete the action.

### 10. [MEDIUM] Clickjacking: page can be framed (no X-Frame-Options / frame-ancestors)

- **Confidence:** 90% (validated)
- **Asset:** `http://demo.testfire.net/`
- **Where:** http://demo.testfire.net/
- **Classification:** CWE-1021 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The page lacks headers that stop other sites embedding it in an iframe.
- **Why it matters:** An attacker can overlay invisible UI controls and trick users into clicking actions.

**Evidence (from the target):**

```text
HTTP 200; no X-Frame-Options and no CSP frame-ancestors
```

**How to fix:** Send X-Frame-Options: DENY or SAMEORIGIN and a CSP frame-ancestors directive.

### 11. [LOW] Missing HTTP security headers (4)

- **Confidence:** 95% (validated)
- **Asset:** `http://demo.testfire.net/`
- **Where:** http://demo.testfire.net/
- **Classification:** CWE-693 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The response omits commonly recommended browser hardening headers.
- **Why it matters:** Weakens defense-in-depth: easier XSS exploitation, MIME sniffing, clickjacking and referrer leakage.

**Evidence (from the target):**

```text
HTTP 200; headers present:
```

**How to fix:** Add HSTS (HTTPS), Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy at the web server/app layer.

### 12. [LOW] Missing HTTP security headers (5)

- **Confidence:** 95% (validated)
- **Asset:** `https://public-firing-range.appspot.com/`
- **Where:** https://public-firing-range.appspot.com/
- **Classification:** CWE-693 — OWASP A05:2021 Security Misconfiguration
- **What it is:** The response is missing several standard protective response headers (the probe counted 5, and none of the common ones such as Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, HSTS, or Permissions-Policy are present). These headers are not bugs by themselves — they are cheap defense-in-depth layers that make other problems harder to exploit. Their total absence is expected on this intentionally vulnerable test host.
- **Why it matters:** Missing headers typically do not cause direct compromise, but they remove safety nets: without CSP a single XSS is easier to exploit; without X-Content-Type-Options browsers may 'sniff' a text file as script; without Strict-Transport-Security a user can be downgraded to plain HTTP; without Referrer-Policy URL details can leak to third parties. Low severity on its own.
- **Proof of concept:** curl -sI 'https://public-firing-range.appspot.com/' → note the absence of content-security-policy, x-content-type-options, strict-transport-security, and referrer-policy

**Evidence (from the target):**

```text
HTTP 200; headers present:
```

**How to fix:** Add baseline headers at the reverse proxy or application layer: Content-Security-Policy (start in report-only mode then tighten), X-Content-Type-Options: nosniff, Referrer-Policy: strict-origin-when-cross-origin, Strict-Transport-Security: max-age=31536000; includeSubDomains (only for HTTPS-only sites), Permissions-Policy to disable unused browser features, and X-Frame-Options or CSP frame-ancestors (see index 5).

### 13. [LOW] Weak cookie attributes on 1 cookie(s)

- **Confidence:** 85% (validated)
- **Asset:** `http://demo.testfire.net/`
- **Where:** http://demo.testfire.net/
- **Classification:** CWE-614 — OWASP A05:2021 Security Misconfiguration
- **What it is:** Cookies are set without recommended browser protections.
- **Why it matters:** Session cookies may leak over HTTP or be read by injected JavaScript.

**Evidence (from the target):**

```text
JSESSIONID: SameSite=unset
```

**How to fix:** Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.

### 14. [LOW] POST form(s) without visible anti-CSRF token (3)

- **Confidence:** 50% (potential)
- **Classification:** CWE-352 — OWASP A01:2021 Broken Access Control
- **What it is:** Forms that change state do not include an anti-CSRF token field (heuristic: token may still be checked via header/cookie).
- **Why it matters:** If unverified server-side, another site could submit these forms as a logged-in victim.

**Evidence (from the target):**

```text
POST forms without csrf/xsrf/token field: /doLogin, /sendFeedback, /doSubscribe
```

**How to fix:** Require a per-session anti-CSRF token (or SameSite cookies + custom header) on state-changing forms.

### 15. [INFO] Server software/version disclosed in response headers

- **Confidence:** 80% (validated)
- **Asset:** `http://demo.testfire.net/`
- **Where:** http://demo.testfire.net/
- **Classification:** CWE-200 — OWASP A05:2021 Security Misconfiguration
- **What it is:** Response headers reveal server software (and sometimes exact versions).
- **Why it matters:** Helps an attacker pick known exploits for that version; low risk by itself.

**Evidence (from the target):**

```text
Server: Apache-Coyote/1.1; X-Powered-By: -
```

**How to fix:** Reduce information disclosure (server banners, comments, verbose errors).

### 16. [INFO] Potentially sensitive information in HTML comments

- **Confidence:** 60% (potential)
- **Asset:** `http://demo.testfire.net/`
- **Where:** http://demo.testfire.net/
- **Classification:** CWE-200 — OWASP A05:2021 Security Misconfiguration
- **What it is:** Developer comments mention security-relevant or internal details.

**Evidence (from the target):**

```text
To get the latest admin login, please contact SiteOps at 415-555-6159 | - Dave- Hard code this into the final script - Possible security problem.
		  Re-generated every Tuesday and old files are saved to .bak format at L:\backup\web
```

**How to fix:** Reduce information disclosure (server banners, comments, verbose errors).

## Scan Metrics

- HTTP requests: 124 · pages crawled: 24 · injection points: 16 · API endpoints from JS: 0
- Total web scan time: 51.91s (crawl 7.58s)
- Planner model: token_harbor/deepseek-v4.1-flash:free (7304 ms, 2377 tokens)
- Analyst model: token_harbor/deepseek-v4.1-flash:free (19076 ms, 3867 tokens)
- HTTP requests: 90 · pages crawled: 16 · injection points: 8 · API endpoints from JS: 2
- Total web scan time: 62.44s (crawl 8.38s)
- Planner model: token_harbor/deepseek-v4.1-flash:free (6938 ms, 2225 tokens)
- Analyst model: token_harbor/deepseek-v4.1-flash:free (23221 ms, 4716 tokens)

## Task Timeline

- `1a3423c1e22246d6` [completed] (environment) Detect environment
- `db31f142b1cf4225` [completed] (tool_discovery) Discover installed tools
- `2dcec794b2574fdb` [completed] (research) Research methodology: find vulnerabilities or bugs for this website
- `a6bad21d197543ad` [completed] (web) web assessment of https://public-firing-range.appspot.com/
- `f833965874b14164` [completed] (web) web assessment of http://demo.testfire.net/
- `d844747ecd414231` [completed] (validation) Validate findings against evidence
- `23d479921cfd4802` [completed] (reporting) Generate evidence-backed report

Evidence records: 20

_Findings are backed by stored evidence. Always confirm authorization before testing._
