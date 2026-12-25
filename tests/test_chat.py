"""Chat front-end: target extraction, scope confirmation gate, help/report turns. No real scans."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.chat import ChatSession, extract_targets
from agentic_kali.cli import build_runtime
from agentic_kali.config import Settings
from agentic_kali.security import Scope

import os
os.environ.setdefault("AGENTIC_KALI_OFFLINE", "1")


def _ctx(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_DB", str(tmp_path / "chat.db"))
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    return build_runtime(Settings(project_root=tmp_path), Scope(allow_localhost=True))


class FakeOrchestrator:
    def __init__(self, ctx):
        self.ctx = ctx
    async def run_assessment(self, objective, targets):
        aid = self.ctx.store.create_assessment(objective, {"targets": targets})
        self.ctx.store.add_finding(aid, {"asset": targets[0], "title": "Open port 80",
                                         "severity": "info", "confidence": 0.7,
                                         "validation_status": "validated",
                                         "evidence_reference": "EV-fake", "source_tool": "nmap"})
        return {"assessment_id": aid, "tasks": [], "findings": [], "report": {}}


def test_extract_targets():
    assert extract_targets("hey find bugs in https://example.lab/path please") == ["https://example.lab/path"]
    assert extract_targets("scan 127.0.0.1 and 10.0.0.0/24") == ["127.0.0.1", "10.0.0.0/24"]
    assert extract_targets("check example.com") == ["example.com"]
    assert extract_targets("hello there") == []


def test_chat_flow(tmp_path, monkeypatch):
    async def main():
        ctx = _ctx(tmp_path, monkeypatch)
        s = ChatSession(ctx, orchestrator_factory=lambda: FakeOrchestrator(ctx), emit=lambda *a: None)
        assert "find bugs" in await s.handle("/help")
        r = await s.handle("find vulnerabilities in my website")
        assert "which target" in r.lower()
        # unauthorized target: must ask confirmation, must NOT scan
        r = await s.handle("hey find bugs and vulnerability of 8.8.8.8")
        assert "confirm" in r.lower() and "authorization to test" in r.lower()
        assert s.last_assessment_id == ""
        # confirm -> runs (fake orchestrator)
        r = await s.handle("yes scan 8.8.8.8")
        assert "Done. Assessment" in r and "Open port 80" in r
        # follow-up report turn
        r = await s.handle("what did you find?")
        assert "finding(s)" in r
        ctx.store.close()
    asyncio.run(main())
