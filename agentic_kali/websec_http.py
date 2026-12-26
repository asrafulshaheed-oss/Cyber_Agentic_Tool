"""Scope-aware HTTP client + bounded crawler for web security assessments.

Stdlib only. Every request passes the authorized ScopeManager, a same-site
host check, a token-bucket rate limiter and a concurrency semaphore. Bodies
are capped in memory (O(cap)); crawler work is O(P + L + E) with bounded P/L/E.

Fetched HTML/JS is untrusted data: it is parsed, never executed or obeyed.
"""
from __future__ import annotations

import asyncio
import html as _html
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser

_STATIC_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|css|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|"
    r"pdf|zip|gz|tgz|tar|rar|7z|exe|dmg|apk|jar|docx?|xlsx?|pptx?|map)$", re.I)
_SKIP_PATH_WORDS = re.compile(
    r"(?:^|[/?&_=-])(?:logout|signout|sign-out|delete|remove|destroy|unsubscribe|"
    r"checkout|purchase)(?:[/?&=_-]|$)", re.I)
_JS_ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api|rest|v\d+|graphql|auth|admin|ftp)[A-Za-z0-9_\-./{}$:]*)["'`]""")
_QUOTED_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}$]*/[A-Za-z0-9_\-./{}$]*)["'`]""")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_ROBOTS_RE = re.compile(r"^\s*(Disallow|Allow|Sitemap)\s*:\s*(\S+)", re.I)


@dataclass
class HttpResp:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    error: str = ""
    set_cookies: list[str] = field(default_factory=list)

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").lower()

    @property
    def location(self) -> str:
        return self.headers.get("location") or ""


@dataclass
class Page:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)


@dataclass
class CrawlResult:
    seed: str
    origin: str
    pages: list[Page] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    script_bodies: dict[str, str] = field(default_factory=dict)
    api_endpoints: list[str] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)
    robots_paths: list[tuple[str, str]] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)
    seed_resp: HttpResp | None = None
    total_requests: int = 0
    elapsed_s: float = 0.0


def same_site(url: str, seed_host: str) -> bool:
    """Allow the seed host plus its bare/www twin and subdomains of seed."""
    try:
        h = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    s = (seed_host or "").lower()
    if not h or not s:
        return False
    hs, ss = h.removeprefix("www."), s.removeprefix("www.")
    return hs == ss or hs.endswith("." + ss) or ss.endswith("." + hs)


def normalize_url(url: str, base: str = "") -> str:
    url = urllib.parse.urljoin(base, (url or "").strip()) if base else (url or "").strip()
    try:
        p = urllib.parse.urlsplit(url)
    except Exception:
        return ""
    if p.scheme not in ("http", "https"):
        return ""
    # keep query parameter order but drop fragments
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def _norm_text(s: str, limit: int = 6000) -> str:
    s = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", s or "", flags=re.I | re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    s = _html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()[:limit]


class RateLimiter:
    """O(1) space/time arrival-time limiter (serialized by one asyncio.Lock)."""

    def __init__(self, rate_per_sec: float = 8.0):
        self.interval = 1.0 / max(0.2, float(rate_per_sec or 8.0))
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = max(0.0, self._next - now)
            self._next = max(now, self._next) + self.interval
        if wait > 0:
            await asyncio.sleep(wait)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpSession:
    """Bounded async HTTP session for one assessment target."""

    def __init__(self, scope_manager, seed_url: str, *, timeout: float = 12.0,
                 rate: float = 8.0, concurrency: int = 6, max_body: int = 600_000,
                 user_agent: str = "AgenticKali-WebSec/1.0 (authorized assessment)",
                 capture=None, assessment_id: str = "", task_id: str = "",
                 egress=None, governor=None, source: str = "http",
                 capture_kind: str = "http", extra_headers: dict | None = None):
        self.scope = scope_manager
        self.seed_url = seed_url
        self.seed_host = (urllib.parse.urlparse(seed_url).hostname or "").lower()
        self.timeout = timeout
        self.max_body = max_body
        self.user_agent = user_agent
        self.extra_headers = {str(k): str(v) for k, v in (extra_headers or {}).items()}
        self.limiter = RateLimiter(rate)
        self._sem = asyncio.Semaphore(max(1, concurrency))
        self._opener = urllib.request.build_opener(_NoRedirect())
        self.requests = 0
        self.errors = 0
        # Optional traffic capture / egress control (Phase 4). When egress is
        # present every hop is checked (fail closed) before any packet leaves.
        self.capture = capture
        self.assessment_id = assessment_id or ""
        self.task_id = task_id or ""
        self.egress = egress
        self.governor = governor
        self.source = source
        self.capture_kind = capture_kind
        self.capture_errors = 0
        self.egress_denials = 0
        self.exchanges: list[str] = []

    def _merged_headers(self, method: str, data: bytes | None, headers: dict | None) -> dict[str, str]:
        h = {"User-Agent": self.user_agent, "Accept": "*/*",
             "Accept-Language": "en-US,en;q=0.8", "Connection": "close"}
        # Stored authenticated-session headers (e.g. Cookie) are applied first
        # so an explicit per-request header can still override them.
        h.update(self.extra_headers)
        h.update(headers or {})
        if data is not None and "Content-Type" not in h and "content-type" not in h:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        return h

    def _record_egress_denial(self, host: str, port: int, reason: str) -> None:
        self.egress_denials += 1
        if self.capture is None:
            return
        try:
            self.capture.store.record_egress_denial(self.assessment_id, host, port, reason)
            self.capture.store.audit("egress", "denied",
                                     f"{host}:{port or 0} {reason}"[:500])
        except Exception:
            pass

    def _capture(self, *, url: str, method: str, req_headers: dict, req_body: bytes | None,
                 resp: "HttpResp") -> None:
        if self.capture is None:
            return
        try:
            eid = self.capture.record(
                assessment_id=self.assessment_id, task_id=self.task_id, method=method, url=url,
                req_headers=req_headers, req_body=req_body or b"", status=resp.status,
                resp_headers=resp.headers, resp_body=resp.body.encode("utf-8", errors="replace"),
                duration_ms=resp.elapsed_ms, error=resp.error, source=self.source,
                kind=self.capture_kind)
            if eid and eid not in self.exchanges:
                self.exchanges.append(eid)
        except Exception:
            self.capture_errors += 1

    def allowed(self, url: str) -> bool:
        if not url or not same_site(url, self.seed_host):
            return False
        if self.scope is not None:
            ok, _ = self.scope.is_allowed(url)
            return ok
        return True

    def _do(self, url: str, method: str, data: bytes | None, headers: dict,
            timeout: float, max_body: int) -> HttpResp:
        t0 = time.monotonic()
        h = dict(headers or {})
        body = data
        req = urllib.request.Request(url, data=body if method != "GET" else None,
                                     method=method, headers=h)
        status, hdrs, raw, err = 0, {}, b"", ""
        try:
            r = self._opener.open(req, timeout=timeout)
            try:
                status = r.status
                hdrs = r.headers
                raw = r.read(max_body + 1)
            finally:
                r.close()
        except urllib.error.HTTPError as e:
            status = e.code
            hdrs = e.headers
            try:
                raw = e.read(max_body + 1)
            except Exception:
                raw = b""
        except Exception as e:
            err = f"{type(e).__name__}: {e}"[:200]
        hlow = {str(k).lower(): str(v) for k, v in (hdrs.items() if hdrs else [])}
        cookies: list[str] = []
        if hdrs is not None and hasattr(hdrs, "get_all"):
            cookies = [str(x) for x in (hdrs.get_all("Set-Cookie") or [])]
        if len(raw) > max_body:
            raw = raw[:max_body]
        charset = "utf-8"
        m = re.search(r"charset=([\w\-]+)", hlow.get("content-type", ""), re.I)
        if m:
            charset = m.group(1)
        try:
            text = raw.decode(charset, errors="replace")
        except Exception:
            text = raw.decode("utf-8", errors="replace")
        return HttpResp(url=url, status=status, headers=hlow, body=text,
                        elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                        error=err, set_cookies=cookies)

    async def request(self, url: str, *, method: str = "GET", data: str | None = None,
                      headers: dict | None = None, follow: bool = False,
                      timeout: float | None = None, max_body: int | None = None) -> HttpResp:
        cur = url
        cur_method = method.upper()
        cur_data = data.encode("utf-8") if isinstance(data, str) else data
        tmo = timeout or self.timeout
        cap = max_body or self.max_body
        for hop in range(6):
            if not self.allowed(cur):
                return HttpResp(url=cur, error="blocked: out of scope or off-site")
            if self.egress is not None:
                d = self.egress.check_url(cur, resolve=True)
                if not d.allowed:
                    self._record_egress_denial(d.host, d.port, d.reason)
                    return HttpResp(url=cur, error=f"blocked by egress: {d.reason}")
            hdrs = self._merged_headers(cur_method, cur_data, headers)
            await self.limiter.acquire()
            host_key = (urllib.parse.urlparse(cur).hostname or "").lower()
            if self.governor is not None:
                await self.governor.wait_turn(host_key)
                async with self.governor.host_slot(host_key):
                    async with self._sem:
                        self.requests += 1
                        resp = await asyncio.to_thread(self._do, cur, cur_method, cur_data,
                                                       hdrs, tmo, cap)
            else:
                async with self._sem:
                    self.requests += 1
                    resp = await asyncio.to_thread(self._do, cur, cur_method, cur_data,
                                                   hdrs, tmo, cap)
            if self.governor is not None and resp.status:
                self.governor.on_response(host_key, resp.status)
            if resp.error:
                self.errors += 1
            self._capture(url=cur, method=cur_method, req_headers=hdrs,
                          req_body=cur_data, resp=resp)
            if not follow or resp.status not in (301, 302, 303, 307, 308) or not resp.location:
                return resp
            nxt = normalize_url(resp.location, cur)
            if not nxt or not self.allowed(nxt):
                return resp
            cur = nxt
            if resp.status in (301, 302, 303):
                cur_method, cur_data = "GET", None
        return resp


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts: list[str] = []
        self.comments: list[str] = []
        self.meta: dict[str, str] = {}
        self.inline_scripts: list[str] = []
        self._form: dict | None = None
        self._in_title = False
        self._in_script = False
        self._script_buf: list[str] = []
        self._header_row: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
        elif tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "inputs": [], "html": ""}
            self._form["_attrs"] = a
        elif self._form is not None:
            if tag == "input":
                it = (a.get("type") or "text").lower()
                if a.get("name") and it not in ("submit", "button", "image", "reset"):
                    self._form["inputs"].append({"name": a["name"], "type": it,
                                                 "value": a.get("value", "")})
            elif tag == "textarea" and a.get("name"):
                self._form["inputs"].append({"name": a["name"], "type": "textarea", "value": ""})
            elif tag == "select" and a.get("name"):
                self._form["inputs"].append({"name": a["name"], "type": "select", "value": ""})
            elif tag in ("button", "input") and (a.get("type") or "").lower() == "submit":
                self._form["_has_submit"] = True
        if tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
                self._script_buf = []
        if tag == "meta":
            key = (a.get("name") or a.get("property") or "").lower()
            if key:
                self.meta[key] = a.get("content", "")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._form is not None:
            f = self._form
            f.pop("_attrs", None); f.pop("_has_submit", None)
            if f["inputs"]:
                self.forms.append(f)
            self._form = None
        elif tag == "script" and self._in_script:
            self._in_script = False
            txt = "".join(self._script_buf).strip()
            if txt:
                self.inline_scripts.append(txt[:20000])
            self._script_buf = []

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_script:
            self._script_buf.append(data)

    def handle_comment(self, data):
        t = (data or "").strip()
        if t:
            self.comments.append(t[:500])


def parse_html(html_text: str, base_url: str) -> dict:
    p = _PageParser()
    try:
        p.feed((html_text or "")[:500_000])
    except Exception:
        pass
    u = urllib.parse.urlsplit(base_url)
    origin = f"{u.scheme}://{u.netloc}"
    links: list[str] = []
    seen = set()
    for href in p.links:
        full = normalize_url(href, base_url)
        if not full or full in seen:
            continue
        seen.add(full)
        if full.startswith(origin):
            links.append(full)
            continue
        # some sites link root-relative without scheme handled by urljoin; skip offsite
    forms = []
    for f in p.forms:
        action = normalize_url(f.get("action") or base_url, base_url) or base_url
        forms.append({"action": action, "method": f.get("method", "GET"),
                      "inputs": f["inputs"]})
    scripts = []
    for src in p.scripts:
        full = normalize_url(src, base_url)
        if full:
            scripts.append(full)
    # inline scripts can also contain API endpoints; return raw inline text separately
    return {"title": re.sub(r"\s+", " ", _html.unescape(p.title)).strip()[:200],
            "links": links, "forms": forms, "scripts": scripts,
            "comments": p.comments, "meta": p.meta,
            "inline_scripts": p.inline_scripts}


def _extract_endpoints(text: str, host: str, limit: int = 120) -> set[str]:
    out: set[str] = set()
    for m in _JS_ENDPOINT_RE.finditer(text or ""):
        out.add(m.group(1))
        if len(out) >= limit:
            return out
    # broader fallback: quoted paths with at least two segments (e.g. /rest/user/login)
    for m in _QUOTED_PATH_RE.finditer(text or ""):
        p = m.group(1)
        if len(p) <= 120 and not _STATIC_EXT.search(p) and " " not in p:
            out.add(p)
        if len(out) >= limit:
            break
    return out


async def crawl(session: HttpSession, seed: str, *, max_pages: int = 24,
                max_scripts: int = 6, emit=None) -> CrawlResult:
    """Bounded breadth-first crawl. Returns pages, forms, links, JS-derived APIs."""
    t0 = time.monotonic()
    u = urllib.parse.urlsplit(seed)
    origin = f"{u.scheme}://{u.netloc}"
    result = CrawlResult(seed=seed, origin=origin)
    q_primary: deque[str] = deque([normalize_url(seed) or seed])
    q_secondary: deque[str] = deque()
    seen: set[str] = {normalize_url(seed) or seed}
    seen_sigs: set[tuple] = set()
    path_count: dict[str, int] = {}
    path_enqueued: dict[str, int] = {}
    links_all: list[str] = []
    links_seen: set[str] = set()
    robots_disallow: list[str] = []

    def _blocked_by_robots(url: str) -> bool:
        p = urllib.parse.urlsplit(url)
        path = p.path or "/"
        return any(path.startswith(d) for d in robots_disallow if d and d != "/")

    # robots.txt + sitemap.xml (single request each, same-site, bounded)
    try:
        rr = await session.request(urllib.parse.urljoin(origin, "/robots.txt"), follow=True)
        if rr.status == 200 and "html" not in rr.content_type:
            for line in rr.body.splitlines()[:400]:
                m = _ROBOTS_RE.match(line)
                if not m:
                    continue
                kind, val = m.group(1).lower(), m.group(2).strip()
                if kind == "disallow" and val:
                    robots_disallow.append(val)
                    result.robots_paths.append(("disallow", val))
                elif kind == "allow" and val:
                    result.robots_paths.append(("allow", val))
                elif kind == "sitemap" and val:
                    sm = normalize_url(val)
                    if sm and session.allowed(sm):
                        result.sitemap_urls.append(sm)
        if not result.sitemap_urls:
            result.sitemap_urls.append(urllib.parse.urljoin(origin, "/sitemap.xml"))
        for sm in result.sitemap_urls[:2]:
            sr = await session.request(sm, follow=True)
            if sr.status == 200 and ("xml" in sr.content_type or sr.body.lstrip().startswith("<")):
                locs = _LOC_RE.findall(sr.body[:200_000])
                for loc in locs[:30]:
                    nu = normalize_url(loc)
                    if nu and session.allowed(nu) and nu not in seen and not _blocked_by_robots(nu):
                        seen.add(nu); q_primary.append(nu); links_all.append(nu)
    except Exception:
        pass

    def _enqueue(raw_link: str, base: str):
        full = normalize_url(raw_link, base)
        if not full or not session.allowed(full):
            return
        if _STATIC_EXT.search(urllib.parse.urlsplit(full).path):
            return
        if _SKIP_PATH_WORDS.search(urllib.parse.urlsplit(full).path):
            return
        if _blocked_by_robots(full):
            return
        if full not in links_seen and len(links_all) < 600:
            links_seen.add(full); links_all.append(full)
        if full in seen:
            return
        ps = urllib.parse.urlsplit(full)
        path = ps.path or "/"
        sig = (ps.scheme, ps.netloc, path, tuple(sorted(urllib.parse.parse_qsl(ps.query))))
        if sig in seen_sigs:
            return
        if path_count.get(path, 0) + path_enqueued.get(path, 0) >= 2:
            # still keep as a discovered endpoint, but don't spend page budget on it
            seen_sigs.add(sig)
            return
        seen_sigs.add(sig)
        seen.add(full)
        path_enqueued[path] = path_enqueued.get(path, 0) + 1
        if path_count.get(path, 0) == 0 and path_enqueued.get(path, 0) == 1:
            q_primary.append(full)
        else:
            q_secondary.append(full)

    seed_norm = normalize_url(seed) or seed
    run_scripts: set[str] = set()
    inline_scripts: list[str] = []
    while (q_primary or q_secondary) and len(result.pages) < max_pages:
        batch: list[str] = []
        size = min(4, max_pages - len(result.pages))
        while len(batch) < size and (q_primary or q_secondary):
            batch.append(q_primary.popleft() if q_primary else q_secondary.popleft())
        if not batch:
            break
        resps = await asyncio.gather(*(session.request(x, follow=True) for x in batch),
                                     return_exceptions=True)
        for req_url, r in zip(batch, resps):
            if not isinstance(r, HttpResp) or r.error or r.status == 0:
                continue
            if req_url == seed_norm and result.seed_resp is None:
                result.seed_resp = r
            ps = urllib.parse.urlsplit(r.url)
            path_count[ps.path or "/"] = path_count.get(ps.path or "/", 0) + 1
            if "html" not in r.content_type and "text" not in r.content_type and \
                    "xml" not in r.content_type and "json" not in r.content_type:
                # non-HTML endpoint (API etc.): record as discovered link only
                continue
            parsed = parse_html(r.body, r.url)
            page = Page(url=r.url, status=r.status, headers=r.headers, title=parsed["title"],
                        links=parsed["links"], forms=parsed["forms"],
                        scripts=parsed["scripts"], comments=parsed["comments"],
                        meta=parsed["meta"])
            result.pages.append(page)
            result.forms.extend(parsed["forms"])
            for c in parsed["comments"]:
                if len(result.comments) < 80 and c not in result.comments:
                    result.comments.append(c)
            for s in parsed["scripts"]:
                if session.allowed(s) and len(run_scripts) < 12:
                    run_scripts.add(s) if s not in run_scripts else None
                if session.allowed(s):
                    result.scripts.append(s)
            inline_scripts.extend(parsed["inline_scripts"])
            for link in parsed["links"]:
                _enqueue(link, r.url)
            for f in parsed["forms"]:
                _enqueue(f["action"], r.url) if f["action"] else None
            # inline script endpoints discovered on this page
            for txt in parsed["inline_scripts"]:
                for ep in _extract_endpoints(txt, session.seed_host, limit=30):
                    result.api_endpoints.append(ep)

    # fetch a bounded number of JS bundles -> API endpoint discovery
    script_list = [s for s in sorted(run_scripts) if not s.split("?")[0].endswith((".map",))][:max_scripts]
    if script_list:
        sres = await asyncio.gather(
            *(session.request(s, follow=True, max_body=1_600_000) for s in script_list),
            return_exceptions=True)
        for s_url, sr in zip(script_list, sres):
            if isinstance(sr, HttpResp) and sr.status == 200 and not sr.error:
                result.script_bodies[s_url] = sr.body
                for ep in _extract_endpoints(sr.body, session.seed_host, limit=80):
                    result.api_endpoints.append(ep)

    # dedup endpoints preserving order; normalize template placeholders for probing
    # (raw list is kept too via detail in summaries)
    clean_eps: list[str] = []
    seen_ep = set()
    for ep in result.api_endpoints:
        ep = (ep or "").strip()
        if not ep.startswith("/"):
            ep = "/" + ep
        if ep in seen_ep or len(ep) > 160:
            continue
        if _STATIC_EXT.search(ep):
            continue
        seen_ep.add(ep); clean_eps.append(ep)
    result.api_endpoints = clean_eps[:150]
    result.links = links_all[:600]
    # dedup forms
    seen_f, forms_u = set(), []
    for f in result.forms:
        key = (f["action"], f["method"], tuple(i["name"] for i in f["inputs"]))
        if key not in seen_f:
            seen_f.add(key); forms_u.append(f)
    result.forms = forms_u[:80]
    result.comments = result.comments[:80]
    if result.seed_resp is None:
        result.seed_resp = await session.request(seed_norm, follow=True)
    result.total_requests = session.requests
    result.elapsed_s = round(time.monotonic() - t0, 2)
    if emit:
        emit("crawl_done", f"{len(result.pages)} pages, {len(result.links)} links, "
                           f"{len(result.api_endpoints)} API endpoints in {result.elapsed_s}s")
    return result
