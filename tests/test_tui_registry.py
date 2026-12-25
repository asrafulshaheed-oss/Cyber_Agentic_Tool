"""Independent TUI/registry tests: local mock Colab-style server (own test code),
registry persistence, slash parsing, routing pin. No Imp_Folder code is used."""
import asyncio
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class _MockColab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/v1/models":
            self._json({"object": "list", "data": [{"id": "Test-Qwen-35B",
                     "architecture": {"input_modalities": ["text", "image"]},
                     "meta": {"n_ctx": 131072}}]})
        elif self.path == "/props":
            self._json({"model_alias": "Test-Qwen-35B",
                        "default_generation_settings": {"n_ctx": 131072},
                        "ui_settings": {"max_tokens": 8192},
                        "modalities": {"vision": True},
                        "chat_template_caps": {"reasoning_effort_levels": ["low", "high", "xhigh"]}})
        else:
            self.send_response(404); self.end_headers()
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); self.rfile.read(n)
        chunk = {"choices": [{"delta": {"content": "hello "}}]}
        done = {"choices": [{"delta": {"content": "from mock colab"}}]}
        self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
        self.wfile.write(f"data: {json.dumps(done)}\n\ndata: [DONE]\n\n".encode())


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockColab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_registry_save_load_and_colab_env(tmp_path):
    from agentic_kali.model_registry import ModelRegistry, ModelServer, _parse_colab_env
    reg = ModelRegistry(tmp_path)
    reg.add(ModelServer(name="colab-1", base_url="https://x.trycloudflare.com/v1",
                        api_key="secret-test-key"))
    loaded = reg.load()
    assert loaded[0].name == "colab-1" and loaded[0].model == ""
    assert "secret-test-key" not in repr(loaded[0])
    assert stat.S_IMODE(os.stat(reg.path).st_mode) == 0o600
    parsed = _parse_colab_env("COLAB_AGENT_URL=https://a.example/v1\nCOLAB_AGENT_MODEL=M1\n\n"
                              "COLAB_AGENT_URL=\nCOLAB_AGENT_URL=https://b.example/v1\n")
    assert [s.base_url for s in parsed] == ["https://a.example/v1", "https://b.example/v1"]
    reg.remove("colab-1")
    assert reg.load() == []


def test_connect_probe_and_stream(tmp_path, monkeypatch):
    from agentic_kali.model_registry import ModelRegistry, ModelServer
    from agentic_kali.models_gateway import OpenAICompatProvider
    srv, port = _serve()
    try:
        async def main():
            url = f"http://127.0.0.1:{port}/v1"
            reg = ModelRegistry(tmp_path)
            reg.add(ModelServer(name="mycolab", base_url=url))
            p = OpenAICompatProvider("mycolab", url)
            caps = await p.health()
            assert caps.reachable and caps.model == "Test-Qwen-35B"
            assert caps.context_window == 131072 and caps.vision
            assert caps.efforts == ["low", "high", "xhigh"]
            out = [c async for c in p.chat_stream([{"role": "user", "content": "hi"}])]
            assert "".join(out) == "hello from mock colab"
        asyncio.run(main())
    finally:
        srv.shutdown()


def test_router_includes_registry_and_pin(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_KALI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTIC_KALI_OFFLINE", "1")
    from agentic_kali.config import Settings
    from agentic_kali.model_registry import ModelRegistry, ModelServer
    from agentic_kali.models_gateway import build_router
    srv, port = _serve()
    try:
        ModelRegistry(tmp_path).add(ModelServer(name="mycolab", base_url=f"http://127.0.0.1:{port}/v1"))
        router = build_router(Settings(project_root=tmp_path))
        assert "mycolab" in [p.name for p in router.providers]
        router.preferred = "mycolab"
    finally:
        srv.shutdown()


def test_tui_slash_helpers():
    from agentic_kali.tui import _normalize_url, parse_slash
    assert _normalize_url("x.trycloudflare.com") == "http://x.trycloudflare.com/v1"
    assert _normalize_url("https://x/v1/chat/completions") == "https://x/v1"
    cmd, args, opts = parse_slash("/connect https://a.example colab --api-key sekret")
    assert cmd == "/connect" and args == ["https://a.example", "colab"] and opts == {"api_key": "sekret"}
    assert parse_slash("hello") is None


def test_independence_no_imp_folder_imports():
    root = Path(__file__).resolve().parent.parent / "agentic_kali"
    for f in root.glob("*.py"):
        src = f.read_text()
        assert "Imp_Folder" not in src, f"{f.name} must stay independent of Imp_Folder"
        assert "import crush" not in src and "from crush" not in src
