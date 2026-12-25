"""Optional web dashboard/API.

FastAPI when available; otherwise a stdlib ThreadingHTTPServer fallback
serving the same JSON endpoints + a minimal status page. Read-only:
no controls that mutate scope or run tools from the browser in v1.
"""
from __future__ import annotations

import json

try:
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse
    _HAVE_FASTAPI = True
except Exception:  # pragma: no cover
    FastAPI = None  # type: ignore
    _HAVE_FASTAPI = False


def _status_payload(app_state: dict) -> dict:
    store = app_state.get("store")
    env_info = app_state.get("env_info")
    return {
        "environment": env_info.to_dict() if env_info and hasattr(env_info, "to_dict") else {},
        "counts": store.counts() if store else {},
        "recent_audit": store.recent_audit(20) if store else [],
        "recent_tasks": store.all_tasks(20) if store else [],
        "providers": app_state.get("providers", {}),
        "fastapi": _HAVE_FASTAPI,
    }


_PAGE = ("<!doctype html><title>Agentic Kali</title><h1>Agentic Tool for Kali</h1>"
         "<p>API: <code>/api/status</code> · <code>/api/tasks</code> · <code>/api/tools</code> · "
         "<code>/health</code>. Full control via the CLI.</p>"
         "<script>fetch('/api/status').then(r=>r.text()).then(t=>{let p=document.createElement('pre');p.textContent=t;document.body.appendChild(p)})</script>")


def create_app(app_state: dict):
    """Returns a FastAPI app, or None if FastAPI is unavailable (use stdlib server)."""
    if not _HAVE_FASTAPI:
        return None
    app = FastAPI(title="Agentic Tool for Kali")

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/api/status")
    def status():
        return JSONResponse(_status_payload(app_state))

    @app.get("/api/tasks")
    def tasks():
        store = app_state.get("store")
        return JSONResponse(store.all_tasks(100) if store else [])

    @app.get("/api/tools")
    def tools():
        store = app_state.get("store")
        return JSONResponse(store.list_tools() if store else [])

    @app.get("/")
    def index():
        return HTMLResponse(_PAGE)

    return app


def serve_stdlib(app_state: dict, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Stdlib fallback server (blocking)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                if self.path == "/health":
                    body, ctype = b'{"ok": true}', "application/json"
                elif self.path == "/api/status":
                    body, ctype = json.dumps(_status_payload(app_state)).encode(), "application/json"
                elif self.path == "/api/tasks":
                    store = app_state.get("store")
                    body = json.dumps(store.all_tasks(100) if store else []).encode(); ctype = "application/json"
                elif self.path == "/api/tools":
                    store = app_state.get("store")
                    body = json.dumps(store.list_tools() if store else []).encode(); ctype = "application/json"
                else:
                    body, ctype = _PAGE.encode(), "text/html"
            except Exception as e:
                body, ctype = json.dumps({"error": str(e)}).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    ThreadingHTTPServer((host, port), H).serve_forever()
