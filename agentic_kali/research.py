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

    async def webfetch(self, url: str, timeout: float = 30.0) -> FetchResult:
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

    async def webfetch(self, url, timeout=30.0):
        self.fetch_calls += 1
        return FetchResult(url=url, title="Mock page", status=200,
                           text=f"Mock fetched content for {url}. Use nmap -sV <target> within scope.")


class HttpWeb(WebClient):
    """Env-selected search provider + direct fetching. No Crash Club code."""

    def __init__(self, cache: TTLCache | None = None, max_bytes: int = 2_000_000, timeout: float = 30.0):
        self.cache = cache or TTLCache()
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.provider = (os.environ.get("SEARCH_PROVIDER") or
                         ("exa" if os.environ.get("EXA_API_KEY") else
                          "parallel" if os.environ.get("PARALLEL_API_KEY") else "duckduckgo")).lower()

    async def websearch(self, query, max_results=10, timeout=None):
        timeout = timeout or self.timeout
        key = cache_key("search", self.provider, query.lower())
        async def _do():
            if self.provider == "exa" and os.environ.get("EXA_API_KEY"):
                return await self._exa(query, max_results, timeout)
            if self.provider == "parallel" and os.environ.get("PARALLEL_API_KEY"):
                return await self._parallel(query, max_results, timeout)
            return await self._ddg(query, max_results, timeout)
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

    async def webfetch(self, url, timeout=None):
        timeout = timeout or self.timeout
        key = cache_key("fetch", url)
        async def _do():
            status, body, _ = await _get_with_backoff(url, {}, timeout, self.max_bytes)
            if status != 200:
                return FetchResult(url=url, status=status, error=f"HTTP {status}")
            title, text = html_to_text(body.decode(errors="replace"))
            return FetchResult(url=url, title=title, text=text, status=status)
        return await self.cache.get_or_set(key, _do)  # type: ignore[return-value]


def build_web_client(settings=None) -> WebClient:
    if os.environ.get("AGENTIC_KALI_OFFLINE", "").lower() in {"1", "true", "yes"}:
        return MockWeb()
    if os.environ.get("OPENCODE_BIN"):
        return OpencodeSidecarWeb(os.environ["OPENCODE_BIN"])
    return HttpWeb()


class OpencodeSidecarWeb(WebClient):
    """Seam for an OpenCode binary exposing search/fetch commands.

    The Colab-OpenCode bundle in Imp_Folder ships no binary/source in this
    copy, so this adapter is intentionally explicit about its contract:
    it invokes `<bin> run` only if configured; otherwise raises a clear
    blocker instead of silently substituting another implementation.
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
