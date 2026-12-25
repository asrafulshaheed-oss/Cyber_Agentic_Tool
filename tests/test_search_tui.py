"""OpenCode-style search system + TUI layout tests. No network (fakes/monkeypatch)."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agentic_kali.research import (SearchProviderError, WebSearchService,
                                   default_search_providers)


class FakeProvider:
    def __init__(self, pid, *, fail=None, results=None):
        self.id, self.name, self.env_key = pid, pid, ""
        self._fail, self._results = fail, results or []
        self.calls = 0
    def connected(self):
        return True
    async def execute(self, query, n, timeout):
        self.calls += 1
        if self._fail:
            raise self._fail
        return self._results


def test_provider_registry_matches_opencode():
    ids = [p.id for p in default_search_providers()]
    for want in ("exa", "firecrawl", "parallel", "tavily", "tinyfish", "perplexity", "claude-agent"):
        assert want in ids


def test_search_random_failover_and_cooldown():
    async def main():
        bad = FakeProvider("exa", fail=SearchProviderError("rate limited", status=429, retry_after=120))
        good = FakeProvider("tavily", results=[])
        svc = WebSearchService(providers=[bad, good])
        svc.selection = "random"
        pid, _ = await svc.query("q", session="s1")
        assert pid == "tavily"
        assert svc.status()[0]["cooldown_s"] > 60  # 429 honours Retry-After
        # sticky: second query in same session reuses tavily, exa not retried while cooling
        pid2, _ = await svc.query("q2", session="s1")
        assert pid2 == "tavily" and bad.calls == 1
    asyncio.run(main())


def test_search_specific_never_fails_over_and_disabled():
    async def main():
        bad = FakeProvider("exa", fail=SearchProviderError("quota", status=402))
        good = FakeProvider("tavily", results=[])
        svc = WebSearchService(providers=[bad, good])
        svc.selection = "exa"
        with pytest.raises(SearchProviderError):
            await svc.query("q")
        assert good.calls == 0
        assert svc.status()[0]["cooldown_s"] >= 899  # quota -> 15 min
        svc.set_selection(False)
        with pytest.raises(SearchProviderError):
            await svc.query("q")
    asyncio.run(main())


def test_search_tools_workspace(tmp_path):
    from agentic_kali.search_tools import WorkspaceError, glob_search, grep_search, read_file
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("TIMEOUT = 30\n# request timed out here\n")
    (tmp_path / "src" / "b.py").write_text("x = 1\n")
    hits = grep_search(tmp_path, "TIMEOUT")
    assert hits and hits[0]["path"] == "src/a.py" and hits[0]["line"] == 1
    assert grep_search(tmp_path, "request timed out", literal=True)[0]["line"] == 2
    assert glob_search(tmp_path, "**/*.py") == ["src/a.py", "src/b.py"]
    doc = read_file(tmp_path, "src/a.py", offset=2, limit=1)
    assert doc["lines"][0]["line"] == 2 and "timed out" in doc["lines"][0]["text"]
    with pytest.raises(WorkspaceError):
        read_file(tmp_path, "../outside.txt")
    with pytest.raises(FileNotFoundError):
        read_file(tmp_path, "nope.py")


def test_webfetch_formats(monkeypatch):
    import agentic_kali.research as R
    html = b"<html><head><title>T</title></head><body><h1>Head</h1><p>Body text</p></body></html>"
    async def fake_backoff(url, headers, timeout, cap, retries=2):
        return 200, html, {}
    monkeypatch.setattr(R, "_get_with_backoff", fake_backoff)
    async def main():
        w = R.HttpWeb(data_dir=None)
        w.cache.clear()
        md = await w.webfetch("https://example.invalid/x", format="markdown")
        assert "# Head" in md.text and "Body text" in md.text
        raw = await w.webfetch("https://example.invalid/x", format="html")
        assert "<h1>Head</h1>" in raw.text
    asyncio.run(main())


def test_provider_payload_normalization(monkeypatch):
    import agentic_kali.research as R
    seen = {}
    def fake_post(url, body, headers, timeout, cap=2_000_000):
        seen["url"] = url; seen["body"] = body
        return 200, {"results": [{"title": "T1", "url": "https://a.example/1", "content": "snip"}]}, {}
    monkeypatch.setattr(R, "_post_json", fake_post)
    monkeypatch.setenv("TAVILY_API_KEY", "test-key")
    async def main():
        p = next(x for x in default_search_providers() if x.id == "tavily")
        out = await p.execute("hello", 5, 10)
        assert out[0].title == "T1" and out[0].snippet == "snip"
        assert seen["url"] == "https://api.tavily.com/search"
    asyncio.run(main())


def test_tui_layout_primitives():
    from agentic_kali.tui import input_box_lines, logo_lines
    logo = logo_lines()
    assert len(logo) == 3 and all(ln.strip() for ln in logo)
    box = input_box_lines(40, "", "Build auto · m · auto", "Ask anything…")
    assert box[0].startswith("┃") and box[1].startswith("┃  Ask anything")
    assert box[3].startswith("┃  Build auto")
    assert box[4].startswith("╹▀▀")


def test_tui_turn_search_and_slash(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    from agentic_kali.cli import build_runtime
    from agentic_kali.config import Settings
    from agentic_kali.security import Scope
    from agentic_kali.tui import TUI
    (tmp_path / "note.txt").write_text("needle in haystack\n")
    async def main():
        ctx = build_runtime(Settings(project_root=tmp_path), Scope())
        tui = TUI(ctx)
        await tui.turn("/grep needle")
        joined = "\n".join(tui.messages)
        assert "● grep" in joined and "needle" in joined
        await tui.turn("/searchproviders")
        assert "exa" in "\n".join(tui.messages)
        await tui.turn("grep for needle")
        assert "\n".join(tui.messages).count("● grep") >= 2
        ctx.store.close()
    asyncio.run(main())
