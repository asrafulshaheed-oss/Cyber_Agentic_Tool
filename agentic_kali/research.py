"""Web research — OpenCode-style interface, implemented independently.

Integration design (docs/OPENCODE_WEB_INTEGRATION.md):
- Normalized async interface: websearch(query) / webfetch(url), like OpenCode's
  built-in tools and the Colab-OpenCode provider contract.
- Backends: (1) MockWeb (offline tests), (2) HTTP providers selected by env
  (Exa / Parallel / DuckDuckGo-Lite) with keys from env only,
  (3) `opencode` binary sidecar seam (OPENCODE_BIN) if a build exposing a
  search/fetch command is configured.
- NEVER uses Crash Club / crush-colab websearch or webfetch code (performance.md).
Bounded concurrency, TTL caching, dedup (cache.get_or_set), size caps,
Retry-After-aware backoff. Retrieved content is untrusted data.
Complexity: dedup/rank O(n log n) (sort), fetch O(page cap).
"""
from __future__ import annotations

import asyncio
import html as _html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser

from .cache import TTLCache, cache_key
from .security import wrap_untrusted

_OFFICIAL_HINTS = ("docs.", "developer.", ".org", "github.com", "kali.org", "man7.org", "nmap.org")


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str = ""
    source_domain: str = ""
    published: str = ""
    retrieved_at: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)


@dataclass
class FetchResult:
    url: str
    title: str = ""
    text: str = ""
    status: int = 0
    error: str = ""

    def to_dict(self):
        d = asdict(self)
        d["text"] = d["text"][:8000]
        return d


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self.title = ""
        self._in_title = False
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        if tag in ("script", "style", "noscript"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            t = data.strip()
            if t:
                self.parts.append(t)


def html_to_text(raw: str, max_chars: int = 40000) -> tuple[str, str]:
    p = _TextExtractor()
    try:
        p.feed(raw[:200_000])
    except Exception:
        pass
    text = re.sub(r"\s+", " ", " ".join(p.parts))
    return p.title.strip(), _html.unescape(text)[:max_chars]


def _http_get(url: str, headers: dict, timeout: float, cap: int) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "agentic-kali-research/0.1", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 operator/research URLs
            return r.status, r.read(cap + 1), dict(r.headers or {})
    except urllib.error.HTTPError as e:
        return e.code, b"", dict(e.headers or {})


def _retry_after(headers: dict) -> float:
    try:
        return min(float(headers.get("Retry-After", 0)), 30.0)
    except Exception:
        return 0.0


async def _get_with_backoff(url: str, headers: dict, timeout: float, cap: int, retries: int = 2):
    status, body, hdrs = 0, b"", {}
    for attempt in range(retries + 1):
        status, body, hdrs = await asyncio.to_thread(_http_get, url, headers, timeout, cap)
        if status != 429 and status < 500:
            break
        wait = _retry_after(hdrs) or (0.5 * (2 ** attempt))
        await asyncio.sleep(wait)
    return status, body, hdrs


class WebClient:
    """Normalized research interface (OpenCode-style)."""

    async def websearch(self, query: str, max_results: int = 10, timeout: float = 30.0) -> list[SearchResult]:
        raise NotImplementedError

    async def webfetch(self, url: str, timeout: float = 30.0, format: str = "markdown") -> FetchResult:
        raise NotImplementedError


class MockWeb(WebClient):
    """Deterministic offline web. Used in tests and when no provider configured."""
    def __init__(self):
        self.search_calls = 0
        self.fetch_calls = 0

    async def websearch(self, query, max_results=10, timeout=30.0):
        self.search_calls += 1
        return [SearchResult(title=f"Official docs for {query}", url="https://example.invalid/docs",
                             snippet=f"mock snippet about {query}", source_domain="example.invalid"),
                SearchResult(title=f"{query} — reference", url="https://example.invalid/ref",
                             snippet="mock reference", source_domain="example.invalid")][:max_results]

    async def webfetch(self, url, timeout=30.0, format="markdown"):
        self.fetch_calls += 1
        return FetchResult(url=url, title="Mock page", status=200,
                           text=f"Mock fetched content for {url}. Use nmap -sV <target> within scope.")


class SearchProviderError(RuntimeError):
    def __init__(self, message: str, status: int = 0, retry_after: float = 0.0):
        super().__init__(message)
        self.status, self.retry_after = status, retry_after


def _post_json(url: str, body: dict, headers: dict, timeout: float, cap: int = 2_000_000):
    """Blocking JSON POST (thread). Returns (status, parsed, headers)."""
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return r.status, json.loads(r.read(cap).decode(errors="replace") or "{}"), dict(r.headers or {})
    except urllib.error.HTTPError as e:
        try:
            parsed = json.loads(e.read(cap).decode(errors="replace") or "{}")
        except Exception:
            parsed = {}
        return e.code, parsed, dict(e.headers or {})


def _sr(r: dict, snippet_key: str = "snippet") -> SearchResult:
    return SearchResult(title=r.get("title", "") or "", url=r.get("url", "") or "",
                        snippet=(r.get(snippet_key) or r.get("text") or r.get("summary") or "")[:500],
                        source_domain=urllib.parse.urlparse(r.get("url", "")).hostname or "",
                        published=str(r.get("publishedDate") or r.get("publish_date") or r.get("date") or ""))


class SearchProvider:
    """One OpenCode websearch provider. execute() is async (HTTP in threads)."""
    def __init__(self, pid: str, name: str, env_key: str = "", key_optional: bool = False):
        self.id, self.name, self.env_key, self.key_optional = pid, name, env_key, key_optional

    def connected(self) -> bool:
        if self.id == "claude-agent":
            return False  # needs a connected Claude Agent account; not present here
        if self.id == "duckduckgo":
            return True  # keyless extra (explicit selection / last-resort fallback)
        return bool(os.environ.get(self.env_key)) if self.env_key else self.key_optional

    async def execute(self, query: str, n: int, timeout: float) -> list[SearchResult]:
        raise SearchProviderError(f"{self.id}: provider not connected")

    async def _call(self, url, body, headers, timeout):
        status, parsed, hdrs = await asyncio.to_thread(_post_json, url, body, headers, timeout)
        if status >= 400:
            raise SearchProviderError(f"{self.id}: HTTP {status}", status=status,
                                      retry_after=_retry_after(hdrs))
        return parsed


class _ExaProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raw = await self._call("https://api.exa.ai/search",
                               {"query": query, "numResults": n, "type": "auto"},
                               {"x-api-key": os.environ.get("EXA_API_KEY", "")}, timeout)
        return [_sr(r) for r in (raw.get("results") or [])[:n]]


class _ParallelProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raw = await self._call("https://api.parallel.ai/v1beta/search",
                               {"objective": query, "search_queries": [query], "processor": "base",
                                "max_results": n},
                               {"Authorization": f"Bearer {os.environ.get('PARALLEL_API_KEY','')}"}, timeout)
        out = []
        for r in (raw.get("results") or [])[:n]:
            out.append(_sr(r, "snippet") if r.get("snippet") else
                       SearchResult(title=r.get("title", ""), url=r.get("url", ""),
                                    snippet=((r.get("excerpts") or [""])[0][:500] if r.get("excerpts") else ""),
                                    source_domain=urllib.parse.urlparse(r.get("url", "")).hostname or "",
                                    published=str(r.get("publish_date") or "")))
        return out


class _TavilyProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raw = await self._call("https://api.tavily.com/search",
                               {"api_key": os.environ.get("TAVILY_API_KEY", ""), "query": query,
                                "max_results": n, "include_answer": False},
                               {}, timeout)
        return [_sr(r, "content") for r in (raw.get("results") or [])[:n]]


class _FirecrawlProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raw = await self._call("https://api.firecrawl.com/v1/search",
                               {"query": query, "limit": n},
                               {"Authorization": f"Bearer {os.environ.get('FIRECRAWL_API_KEY','')}"}, timeout)
        data = raw.get("data") or {}
        items = data.get("web") if isinstance(data, dict) else data
        return [_sr(r, "markdown") for r in (items or [])[:n]]


class _PerplexityProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raw = await self._call("https://api.perplexity.ai/search",
                               {"query": query, "max_results": n},
                               {"Authorization": f"Bearer {os.environ.get('PERPLEXITY_API_KEY','')}"}, timeout)
        return [_sr(r) for r in (raw.get("results") or [])[:n]]


class _TinyFishProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        raise SearchProviderError("tinyfish: API integration unavailable in this build (key optional) "
                                  "— select exa/tavily/parallel/firecrawl/perplexity")


class _DuckDuckGoProvider(SearchProvider):
    async def execute(self, query, n, timeout):
        qs = urllib.parse.urlencode({"q": query})
        status, body, _ = await _get_with_backoff(
            f"https://lite.duckduckgo.com/lite/?{qs}", {}, timeout, 2_000_000)
        if status != 200:
            raise SearchProviderError(f"duckduckgo: HTTP {status}", status=status)
        text = body.decode(errors="replace")
        out = []
        for m in re.finditer(r'href="([^"]+)"[^>]*class=[\'"]result-link[\'"][^>]*>(.*?)</a>', text, re.S):
            href = m.group(1)
            if href.startswith("//"):
                href = "https:" + href
            # DuckDuckGo wraps results in /l/?uddg=<urlencoded target>; decode it.
            try:
                ps = urllib.parse.urlsplit(href)
                if "duckduckgo.com" in (ps.netloc or "") and ps.path.startswith("/l/"):
                    uddg = urllib.parse.parse_qs(ps.query).get("uddg")
                    if uddg:
                        href = urllib.parse.unquote(uddg[0])
            except Exception:
                pass
            out.append(SearchResult(title=_html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip(),
                                    url=href, source_domain=urllib.parse.urlparse(href).hostname or ""))
            if len(out) >= n:
                break
        return out


def default_search_providers() -> list[SearchProvider]:
    """OpenCode's provider registry (docs/websearch): exa, firecrawl, parallel,
    tavily, tinyfish (+ perplexity when its key is connected, claude-agent when
    a Claude Agent is connected) — plus keyless duckduckgo as explicit extra."""
    return [
        _ExaProvider("exa", "Exa", "EXA_API_KEY"),
        _FirecrawlProvider("firecrawl", "Firecrawl", "FIRECRAWL_API_KEY"),
        _ParallelProvider("parallel", "Parallel", "PARALLEL_API_KEY"),
        _TavilyProvider("tavily", "Tavily", "TAVILY_API_KEY"),
        _TinyFishProvider("tinyfish", "TinyFish", "TINYFISH_API_KEY", key_optional=True),
        _PerplexityProvider("perplexity", "Perplexity", "PERPLEXITY_API_KEY"),
        SearchProvider("claude-agent", "Claude Agent"),
        _DuckDuckGoProvider("duckduckgo", "DuckDuckGo (keyless)"),
    ]


class WebSearchService:
    """Selection + sticky sessions + cooldown failover, mirroring OpenCode V2:
    - selection "random"/unset: session-sticky provider, failover on 429
      (cooldown = Retry-After or 60s), quota/errors (402/432/provider error = 15 min);
    - a directly chosen provider never fails over;
    - selection false/off disables websearch entirely.
    Complexity: O(#providers) per query (tiny constant)."""

    def __init__(self, data_dir=None, providers=None):
        self.providers = providers if providers is not None else default_search_providers()
        self.data_dir = data_dir
        self._sticky: dict[str, str] = {}
        self._cooldown: dict[str, float] = {}
        self.selection = self._load_selection()

    def _selection_file(self):
        return (self.data_dir / "websearch.json") if self.data_dir else None

    def _load_selection(self):
        env_sel = os.environ.get("SEARCH_PROVIDER")
        if env_sel:
            return False if env_sel.lower() in ("false", "off", "none") else env_sel.lower()
        f = self._selection_file()
        if f and f.is_file():
            try:
                v = json.loads(f.read_text()).get("provider", "")
                return False if v is False else str(v).lower()
            except Exception:
                pass
        return ""  # unset -> random among connected (OpenCode prompts; we auto-pick connected)

    def set_selection(self, value) -> None:
        self.selection = False if value in (False, "false", "off") else str(value).lower()
        f = self._selection_file()
        if f:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps({"provider": self.selection}))

    def by_id(self, pid: str):
        return next((p for p in self.providers if p.id == pid), None)

    def available(self) -> list:
        return [p for p in self.providers
                if p.connected() and p.id not in ("duckduckgo", "claude-agent")
                and self._cooldown.get(p.id, 0) <= time.time()]

    def status(self) -> list[dict]:
        return [{"id": p.id, "name": p.name, "connected": p.connected(),
                 "env": p.env_key or "-",
                 "cooldown_s": max(0, int(self._cooldown.get(p.id, 0) - time.time()))}
                for p in self.providers]

    def _cooldown_for(self, err: Exception) -> float:
        status = getattr(err, "status", 0) or 0
        if status == 429:
            return getattr(err, "retry_after", 0) or 60.0
        return 900.0  # 402/432 quota and other provider errors: 15 minutes (OpenCode rule)

    async def query(self, query: str, n: int = 10, timeout: float = 30.0,
                    session: str = "default") -> tuple[str, list[SearchResult]]:
        sel = self.selection
        if sel is False:
            raise SearchProviderError("websearch disabled (selection=false)")
        if sel and sel not in ("random", ""):
            p = self.by_id(sel)
            if p is None:
                raise SearchProviderError(f"unknown websearch provider: {sel}")
            if not p.connected():
                raise SearchProviderError(
                    f"{sel} not connected — set {p.env_key or 'its API key'} in the environment")
            try:
                return p.id, await p.execute(query, n, timeout)
            except Exception as e:
                self._cooldown[p.id] = time.time() + self._cooldown_for(e)
                raise
        candidates = self.available()
        if not candidates:
            duck = self.by_id("duckduckgo")
            if duck:  # keyless last resort (labelled; not an OpenCode provider)
                return duck.id, await duck.execute(query, n, timeout)
            raise SearchProviderError(
                "no websearch provider connected — set EXA_API_KEY / TAVILY_API_KEY / "
                "PARALLEL_API_KEY / FIRECRAWL_API_KEY / PERPLEXITY_API_KEY, or /searchprovider duckduckgo")
        sticky = self._sticky.get(session)
        ordered = sorted(candidates, key=lambda p: 0 if p.id == sticky else 1)
        last: Exception | None = None
        tried: set[str] = set()
        while True:
            remaining = [p for p in ordered if p.id not in tried
                         and self._cooldown.get(p.id, 0) <= time.time()]
            if not remaining:
                raise last or SearchProviderError("all websearch providers are cooling down")
            p = remaining[0]  # sticky-first ordering applied above
            tried.add(p.id)
            try:
                results = await p.execute(query, n, timeout)
                self._sticky[session] = p.id
                return p.id, results
            except Exception as e:
                last = e
                self._cooldown[p.id] = time.time() + self._cooldown_for(e)
                continue


class HttpWeb(WebClient):
    """Env-selected search provider + direct fetching. No Crash Club code."""

    def __init__(self, cache: TTLCache | None = None, max_bytes: int = 2_000_000,
                 timeout: float = 30.0, data_dir=None):
        self.cache = cache or TTLCache()
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.service = WebSearchService(data_dir=data_dir)
        self.provider = str(self.service.selection or "random")
        self.last_provider = ""

    async def websearch(self, query, max_results=10, timeout=None):
        timeout = timeout or self.timeout
        sel = str(self.service.selection or "random")
        key = cache_key("search", sel, query.lower())
        async def _do():
            pid, results = await self.service.query(query, max_results, timeout)
            self.last_provider = pid
            return results
        return await self.cache.get_or_set(key, _do)  # type: ignore[return-value]

    async def _exa(self, query, n, timeout):
        body = json.dumps({"query": query, "numResults": n, "type": "auto"}).encode()
        req = urllib.request.Request("https://api.exa.ai/search", data=body, method="POST",
            headers={"Content-Type": "application/json", "x-api-key": os.environ["EXA_API_KEY"]})
        raw = await asyncio.to_thread(self._read_json, req, timeout)
        out = []
        for r in (raw.get("results") or [])[:n]:
            out.append(SearchResult(title=r.get("title", ""), url=r.get("url", ""),
                                    snippet=(r.get("text") or r.get("summary") or "")[:500],
                                    source_domain=urllib.parse.urlparse(r.get("url", "")).hostname or "",
                                    published=r.get("publishedDate", "")))
        return out

    async def _parallel(self, query, n, timeout):
        body = json.dumps({"objective": query, "search_queries": [query],
                           "processor": "base", "max_results": n}).encode()
        req = urllib.request.Request("https://api.parallel.ai/v1beta/search", data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {os.environ['PARALLEL_API_KEY']}"})
        raw = await asyncio.to_thread(self._read_json, req, timeout)
        out = []
        for r in (raw.get("results") or [])[:n]:
            out.append(SearchResult(title=r.get("title", ""), url=r.get("url", ""),
                                    snippet=(r.get("excerpts") or [""])[0][:500] if r.get("excerpts") else "",
                                    source_domain=urllib.parse.urlparse(r.get("url", "")).hostname or "",
                                    published=r.get("publish_date", "")))
        return out

    def _read_json(self, req, timeout):
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return json.loads(r.read(self.max_bytes).decode(errors="replace") or "{}")

    async def _ddg(self, query, n, timeout):
        qs = urllib.parse.urlencode({"q": query})
        status, body, _ = await _get_with_backoff(f"https://lite.duckduckgo.com/lite/?{qs}", {}, timeout, self.max_bytes)
        if status != 200:
            raise RuntimeError(f"duckduckgo-lite HTTP {status}")
        text = body.decode(errors="replace")
        out = []
        for m in re.finditer(r'href="([^"]+)"[^>]*class=[\'"]result-link[\'"][^>]*>(.*?)</a>', text, re.S):
            href, title = m.group(1), re.sub(r"<[^>]+>", "", m.group(2))
            if href.startswith("//"):
                href = "https:" + href
            out.append(SearchResult(title=_html.unescape(title).strip(), url=href,
                                    source_domain=urllib.parse.urlparse(href).hostname or ""))
            if len(out) >= n:
                break
        return out

    async def webfetch(self, url, timeout=None, format: str = "markdown"):
        """OpenCode webfetch: format markdown (default) | text | html. Timeout <=120s."""
        timeout = min(timeout or self.timeout, 120.0)
        key = cache_key("fetch", format, url)
        async def _do():
            status, body, _ = await _get_with_backoff(url, {}, timeout, self.max_bytes)
            if status != 200:
                return FetchResult(url=url, status=status, error=f"HTTP {status}")
            raw = body.decode(errors="replace")
            if format == "html":
                return FetchResult(url=url, text=raw[:self.max_bytes], status=status)
            if format == "markdown":
                raw = (re.sub(r"<h1[^>]*>", "\n# ", raw, flags=re.I)
                       .replace("</h1>", "\n")
                       .replace("</h2>", "\n").replace("</h3>", "\n")
                       .replace("</p>", "\n"))
                raw = re.sub(r"<h2[^>]*>", "\n## ", raw, flags=re.I)
                raw = re.sub(r"<h3[^>]*>", "\n### ", raw, flags=re.I)
                raw = re.sub(r"<li[^>]*>", "\n- ", raw, flags=re.I)
            title, text = html_to_text(raw)
            return FetchResult(url=url, title=title, text=text, status=status)
        return await self.cache.get_or_set(key, _do)  # type: ignore[return-value]


def build_web_client(settings=None) -> WebClient:
    if os.environ.get("AGENTIC_KALI_OFFLINE", "").lower() in {"1", "true", "yes"}:
        return MockWeb()
    if os.environ.get("OPENCODE_BIN"):
        return OpencodeSidecarWeb(os.environ["OPENCODE_BIN"])
    return HttpWeb(data_dir=getattr(settings, "data_dir", None))


class OpencodeSidecarWeb(WebClient):
    """Seam for an OpenCode binary exposing search/fetch commands.

    No standalone search/fetch command is assumed from any external binary:
    this adapter is explicit about its contract and raises a clear blocker
    instead of silently substituting another implementation.
    """
    def __init__(self, binary: str):
        self.binary = binary

    async def websearch(self, query, max_results=10, timeout=30.0):
        raise RuntimeError("OPENCODE_BIN configured but this OpenCode build exposes no standalone "
                           "websearch command; unset OPENCODE_BIN to use env search providers.")

    async def webfetch(self, url, timeout=30.0):
        raise RuntimeError("OPENCODE_BIN configured but this OpenCode build exposes no standalone "
                           "webfetch command; unset OPENCODE_BIN to use direct fetching.")


def rank_results(results: list[SearchResult]) -> list[SearchResult]:
    """Official-doc bonus, then stable order. O(n log n) sort."""
    def score(r: SearchResult) -> int:
        d = (r.source_domain or "").lower()
        return 0 if any(h in d for h in _OFFICIAL_HINTS) else 1
    return sorted(results, key=score)


@dataclass
class ResearchNote:
    query: str
    url: str
    title: str
    summary: str
    source: str
    confidence: float

    def to_dict(self):
        return asdict(self)


class ResearchManager:
    def __init__(self, web: WebClient, cache: TTLCache | None = None, max_parallel: int = 4):
        self.web = web
        self.cache = cache or TTLCache()
        self.sem = asyncio.Semaphore(max_parallel)

    async def research(self, query: str, max_results: int = 5, fetch_top: int = 2) -> list[ResearchNote]:
        results = rank_results(await self.web.websearch(query, max_results=max_results))
        seen: set[str] = set()
        uniq = []
        for r in results:  # dedup O(n)
            if r.url not in seen:
                seen.add(r.url); uniq.append(r)

        async def one(r: SearchResult) -> ResearchNote:
            async with self.sem:
                try:
                    f = await self.web.webfetch(r.url)
                    summary = (f.text or r.snippet)[:1500]
                    conf = 0.85 if any(h in (r.source_domain or "") for h in _OFFICIAL_HINTS) else 0.5
                except Exception:
                    summary, conf = r.snippet[:1500], 0.4
            return ResearchNote(query=query, url=r.url, title=r.title, summary=summary,
                                source=r.source_domain or "web", confidence=conf)

        notes = await asyncio.gather(*(one(r) for r in uniq[:fetch_top]), return_exceptions=True)
        out = [n for n in notes if isinstance(n, ResearchNote)]
        for r in uniq[fetch_top:]:
            out.append(ResearchNote(query=query, url=r.url, title=r.title,
                                    summary=r.snippet[:1500], source=r.source_domain or "web", confidence=0.4))
        return out

    def context_for_model(self, notes: list[ResearchNote], max_chars: int = 6000) -> str:
        parts = []
        for n in notes:
            parts.append(f"Source: {n.url} (confidence {n.confidence})\n{n.summary}")
        return wrap_untrusted("research", "\n\n".join(parts), max_chars=max_chars)
