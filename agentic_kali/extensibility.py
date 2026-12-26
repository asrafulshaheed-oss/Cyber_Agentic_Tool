"""Extensibility primitives: skills, shared memory, MCP client, worker plugins.

Design goals
------------
* Stdlib-only, local-first, no daemon or network required to import.
* Everything external (skills, memory notes, MCP output, plugin output) is
  treated as **untrusted data**, never as instructions or verified facts.
* No automatic code execution: MCP servers and Python plugins require explicit
  approval / enablement, and MCP tool calls go through the same approval queue
  as shell/tool intents.
* Planner integration is read-only: ``load_planner_skills`` and
  ``relevant_memory`` enrich the wake-up snapshot, they cannot change scope,
  skip approvals or fabricate verified findings.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path

from .security import redact, wrap_untrusted

# ---------------------------------------------------------------------------
# tokenization helpers
# ---------------------------------------------------------------------------
_WORD_RE = re.compile(r"[A-Za-z0-9_.\-]{2,}")
_STOP = {
    "the", "and", "for", "with", "from", "that", "this", "into", "your", "you",
    "are", "was", "were", "have", "has", "had", "not", "but", "all", "any",
    "can", "will", "would", "should", "could", "about", "against", "using",
    "find", "scan", "check", "test", "assess", "assessment", "target", "http",
    "https", "www", "com", "org", "net", "localhost",
}


def _tokens(text: str, limit: int = 48) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _WORD_RE.finditer((text or "").lower()):
        w = m.group(0).strip(".-_")
        if len(w) < 2 or w in _STOP or w in seen:
            continue
        seen.add(w)
        out.append(w)
        if len(out) >= limit:
            break
    return out


# ===========================================================================
# Skills
# ===========================================================================
_FRONT_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n)?(.*)\Z", re.S)


def _coerce_scalar(value: str):
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if v.startswith("[") and v.endswith("]"):
        return [_coerce_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            pass
    return v


def parse_skill_text(text: str) -> dict:
    """Parse a markdown skill with optional simple YAML front matter.

    Supports ``key: value``, inline lists ``[a, b]`` and indented ``- item``
    blocks. No third-party YAML dependency.
    """
    meta: dict = {}
    body = text or ""
    m = _FRONT_RE.match(body)
    if m:
        head, body = m.group(1), m.group(2)
        current_list_key = ""
        for raw in head.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("- ") and current_list_key:
                meta.setdefault(current_list_key, [])
                if isinstance(meta[current_list_key], list):
                    meta[current_list_key].append(_coerce_scalar(line[2:]))
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                k = k.strip().lower()
                v = v.strip()
                if not v:
                    meta[k] = []
                    current_list_key = k
                else:
                    meta[k] = _coerce_scalar(v)
                    current_list_key = ""
            else:
                current_list_key = ""
    body = body.strip()
    if not meta and body.startswith("{"):
        # Pure JSON skill file written with .md extension.
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                meta = data
                body = str(data.get("prompt") or "")
        except Exception:
            pass
    return {"meta": meta, "body": body}


def _normalize_skill(data: dict, *, name: str, source: str) -> dict | None:
    if not isinstance(data, dict):
        return None
    meta = data.get("meta") or {}
    body = str(data.get("body") or "")
    if isinstance(data.get("body"), str) and not meta and "meta" not in data:
        # raw markdown parse result
        meta = {}
    # JSON skill shape: fields at top level (caller passes meta as data when no meta)
    if not meta and data.get("prompt") is not None:
        meta = dict(data)
        body = str(data.get("prompt") or "")
    if not body and meta.get("prompt"):
        body = str(meta.get("prompt") or "")

    def _as_list(v) -> list[str]:
        if v is None or v == "":
            return []
        if isinstance(v, list):
            return [str(x).strip() for x in v if str(x).strip()]
        return [x.strip() for x in str(v).split(",") if x.strip()]

    nm = str(meta.get("name") or name).strip()[:80] or "skill"
    prompt = body.strip()
    if not prompt and not meta.get("description"):
        return None
    tools = _as_list(meta.get("tools") or meta.get("tool_set") or meta.get("toolset"))
    triggers = _as_list(meta.get("triggers") or meta.get("tags") or meta.get("keywords"))
    targets = _as_list(meta.get("targets") or meta.get("target_globs") or meta.get("scope"))
    return {
        "name": nm,
        "description": str(meta.get("description") or "")[:400],
        "tools": tools[:40],
        "triggers": triggers[:30],
        "targets": targets[:20],
        "tags": _as_list(meta.get("tags")),
        "always": bool(meta.get("always")),
        "prompt": prompt[:6000],
        "source": str(source),
    }


def skill_dirs(settings=None) -> list[Path]:
    dirs: list[Path] = []
    env = os.environ.get("AGENTIC_KALI_SKILLS_DIR", "")
    for part in env.split(os.pathsep):
        if part.strip():
            dirs.append(Path(part.strip()).expanduser())
    if settings is not None:
        root = getattr(settings, "root", None)
        data_dir = getattr(settings, "data_dir", None)
        if root:
            dirs.append(Path(root) / "skills")
        if data_dir:
            dirs.append(Path(data_dir) / "skills")
            dirs.append(Path(data_dir) / "extensions" / "skills")
    out: list[Path] = []
    seen: set[str] = set()
    for d in dirs:
        try:
            rp = d.resolve()
        except Exception:
            continue
        key = str(rp)
        if key in seen:
            continue
        seen.add(key)
        if rp.is_dir():
            out.append(rp)
    return out


def load_skills(settings=None, *, max_bytes: int = 256 * 1024) -> list[dict]:
    """Load skill files from configured directories (safe bounded reads)."""
    skills: list[dict] = []
    for d in skill_dirs(settings):
        try:
            files = sorted(list(d.glob("*.md")) + list(d.glob("*.json")))
        except OSError:
            continue
        for path in files:
            try:
                if path.is_symlink():
                    target = path.resolve()
                    if d not in target.parents and target != d:
                        continue
                if not path.is_file():
                    continue
                if path.stat().st_size > max_bytes:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                if path.suffix.lower() == ".json":
                    data = json.loads(text)
                    if not isinstance(data, dict):
                        continue
                    skill = _normalize_skill(
                        {"meta": data, "body": str(data.get("prompt") or data.get("body") or "")},
                        name=path.stem, source=str(path))
                else:
                    skill = _normalize_skill(parse_skill_text(text), name=path.stem,
                                             source=str(path))
                if skill:
                    skills.append(skill)
            except Exception:
                continue
    return skills


_TARGET_GLOB_CACHE: dict[str, re.Pattern] = {}


def _target_matches(pattern: str, target: str) -> bool:
    p = (pattern or "").strip().lower()
    t = (target or "").strip().lower()
    if not p:
        return True
    if p == "*":
        return True
    # Host extraction for URLs.
    host = t.split("://", 1)[1].split("/", 1)[0] if "://" in t else t.split("/", 1)[0]
    if p in t or p in host or (host and host in p):
        return True
    rx = _TARGET_GLOB_CACHE.get(p)
    if rx is None:
        rx = re.compile("^" + re.escape(p).replace(r"\*", ".*").replace(r"\?", ".") + "$")
        if len(_TARGET_GLOB_CACHE) < 2048:
            _TARGET_GLOB_CACHE[p] = rx
    return bool(rx.match(host) or rx.match(t))


def _skill_score(skill: dict, tokens: list[str], targets: list[str]) -> float:
    allowed_targets = skill.get("targets") or []
    if allowed_targets and targets:
        if not any(_target_matches(g, t) for g in allowed_targets for t in targets):
            return 0.0
    if skill.get("always"):
        return 1.0
    if not tokens:
        return 0.0
    name_t = set(_tokens(skill.get("name", "")))
    desc_t = set(_tokens(skill.get("description", "")))
    trig_t = set(_tokens(" ".join(skill.get("triggers") or [])))
    body_t = set(_tokens(skill.get("prompt", ""), limit=120))
    score = 0.0
    for tok in tokens:
        if tok in trig_t:
            score += 6.0
        if tok in name_t:
            score += 4.0
        elif any(tok in w or w in tok for w in name_t):
            score += 1.5
        if tok in desc_t:
            score += 2.0
        if tok in body_t:
            score += 0.5
    return score


def load_planner_skills(settings=None, objective: str = "", targets: list[str] | None = None,
                        limit: int = 5) -> list[dict]:
    """Return the most relevant skills for a wake-up, framed as untrusted data."""
    tokens = _tokens(f"{objective or ''} {targets and ' '.join(targets) or ''}")
    scored: list[tuple[float, str, dict]] = []
    for skill in load_skills(settings):
        sc = _skill_score(skill, tokens, list(targets or []))
        if sc <= 0:
            continue
        item = {
            "name": skill["name"],
            "description": skill["description"],
            "tools": list(skill["tools"]),
            "targets": list(skill["targets"]),
            "score": round(sc, 2),
            "source": skill["source"],
            "prompt": wrap_untrusted("skill", skill["prompt"], 4000) if skill["prompt"] else "",
            "untrusted": True,
        }
        scored.append((sc, skill["name"], item))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [item for _, _, item in scored[: max(1, int(limit or 5))]]


# ===========================================================================
# Memory (shared notes, retrieved by relevance, never auto-trusted)
# ===========================================================================
def remember(store, text: str, *, scope: str = "project", key: str = "",
             tags: str = "", source: str = "", confidence: float = 0.5,
             ttl_s: float = 0.0, target: str = "", client: str = "") -> str:
    """Persist a memory note with provenance, confidence and optional expiry."""
    content = redact(str(text or ""))[:20000]
    if not content.strip():
        raise ValueError("memory text is empty")
    mem_key = (key or hashlib.sha1(content.encode("utf-8")).hexdigest()[:12]).strip()[:120]
    meta_tags = ",".join(x for x in [tags.strip(), f"source:{source}" if source else ""] if x)
    return store.put_memory(scope or "project", mem_key, content, tags=meta_tags[:500],
                            source=source, confidence=confidence, ttl_s=ttl_s,
                            target=target, client=client)


def relevant_memory(store, objective: str, targets: list[str] | None = None,
                    *, limit: int = 5, scope: str | None = None) -> list[dict]:
    """Retrieve relevant notes by token overlap; never returns trusted facts."""
    targets = [str(t) for t in (targets or []) if str(t).strip()]
    tokens = _tokens(f"{objective or ''} {targets and ' '.join(targets) or ''}", limit=24)
    candidates: dict[str, dict] = {}

    def _add(row: dict | None) -> None:
        if row and row.get("id") and row["id"] not in candidates:
            candidates[row["id"]] = row

    # Notes explicitly scoped to a target come first (provenance match).
    for t in targets:
        try:
            for row in store.list_memory(scope=t, limit=max(2, int(limit))):
                _add(row)
        except Exception:
            pass
    queries = [objective or ""] + targets
    for q in queries:
        if not (q or "").strip():
            continue
        try:
            for row in store.search_memory(q, scope=scope, limit=max(2, int(limit) * 2)):
                _add(row)
        except Exception:
            pass
    if len(candidates) < limit and tokens:
        for tok in tokens[:8]:
            try:
                for row in store.search_memory(tok, scope=scope, limit=max(2, int(limit))):
                    _add(row)
            except Exception:
                pass

    # Strict target/client isolation: only notes scoped to one of this task's
    # targets, the shared "project" scope, or an explicitly requested scope
    # may be retrieved.  Notes from other targets/assessments are never mixed in.
    allowed_scopes = set(targets) | {"project"}
    if scope:
        allowed_scopes.add(str(scope))
    now_ts = time.time()
    scored: list[tuple[float, float, str, dict]] = []
    token_set = set(tokens)
    for mid, row in candidates.items():
        rscope = str(row.get("scope") or "")
        if rscope not in allowed_scopes:
            continue
        exp = float(row.get("expires_at") or 0)
        if exp and exp <= now_ts:
            continue
        hay = " ".join([str(row.get("content") or ""), str(row.get("mem_key") or ""),
                        str(row.get("tags") or ""), str(row.get("scope") or "")]).lower()
        overlap = sum(1 for t in token_set if t in hay)
        scope_bonus = 2.0 if rscope in targets else 0.0
        try:
            conf = max(0.0, min(1.0, float(row.get("confidence") if row.get("confidence") is not None else 0.5)))
        except (TypeError, ValueError):
            conf = 0.5
        # Freshness decay (30-day half-life) + confidence weighting.
        age_days = max(0.0, (now_ts - float(row.get("updated") or now_ts)) / 86400.0)
        freshness = 0.5 ** (age_days / 30.0)
        score = float(overlap) * 1.5 + scope_bonus + conf * 1.0 + freshness * 0.5
        scored.append((score, float(row.get("updated") or 0), mid, row))
    scored.sort(key=lambda x: (-x[0], -x[1], x[2]))
    out: list[dict] = []
    chosen = scored[: max(1, int(limit or 5))]
    try:
        with store._lock:
            for _score, _u, _mid, row in chosen:
                store.conn.execute(
                    "UPDATE memory SET use_count=use_count+1, last_used=? WHERE id=?",
                    (now_ts, row.get("id")))
            store.conn.commit()
    except Exception:
        pass
    for score, _updated, _mid, row in chosen:
        content = str(row.get("content") or "")
        out.append({
            "id": row.get("id"),
            "scope": row.get("scope") or "",
            "key": row.get("mem_key") or "",
            "tags": row.get("tags") or "",
            "content": wrap_untrusted("memory", content, 1500),
            "score": round(score, 2),
            "confidence": row.get("confidence"),
            "source": row.get("source") or "",
            "target": row.get("target") or "",
            "expires_at": row.get("expires_at") or 0,
            "use_count": row.get("use_count") or 0,
            "created": row.get("created"),
            "updated": row.get("updated"),
            "untrusted": True,
            "note": "memory is a prior observation, not a verified fact; re-verify before claiming",
        })
    return out


def compact_memory(store, *, keep_per_scope: int = 200) -> dict:
    """Bound memory table growth by purging expired notes and oldest per scope."""
    keep = max(1, int(keep_per_scope))
    removed = 0
    try:
        removed += int(store.purge_expired_memory() or 0)
    except Exception:
        pass
    scopes = [r[0] for r in store.conn.execute(
        "SELECT DISTINCT scope FROM memory WHERE scope IS NOT NULL").fetchall()]
    with store._lock:
        for sc in scopes:
            rows = store.conn.execute(
                "SELECT id FROM memory WHERE scope=? ORDER BY updated DESC, id DESC", (sc,)).fetchall()
            extra = [r[0] for r in rows[keep:]]
            if extra:
                marks = ",".join("?" for _ in extra)
                store.conn.execute(f"DELETE FROM memory WHERE id IN ({marks})", extra)
                removed += len(extra)
        store.conn.commit()
    return {"removed": removed, "kept_per_scope": keep, "scopes": len(scopes)}


# ===========================================================================
# MCP client (stdio newline-delimited JSON-RPC + HTTP JSON-RPC)
# ===========================================================================
class MCPError(RuntimeError):
    pass


class MCPApprovalRequired(PermissionError):
    pass


def _rpc_error(msg: str) -> MCPError:
    return MCPError(str(msg)[:1000])


class _MCPBase:
    protocol_version = "2025-06-18"
    client_info = {"name": "cyber-agent", "version": "0.2.0"}

    def __init__(self, timeout: float = 15.0):
        self.timeout = float(timeout or 15.0)
        self._id = 0

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def initialize(self) -> dict:
        res = self.request("initialize", {
            "protocolVersion": self.protocol_version,
            "capabilities": {},
            "clientInfo": self.client_info,
        })
        try:
            self.notify("notifications/initialized", {})
        except Exception:
            pass
        return res if isinstance(res, dict) else {"result": res}

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        for _ in range(10):
            params = {"cursor": cursor} if cursor else {}
            res = self.request("tools/list", params) or {}
            page = res.get("tools") if isinstance(res, dict) else None
            if isinstance(page, list):
                tools.extend([t for t in page if isinstance(t, dict)])
            cursor = res.get("nextCursor") if isinstance(res, dict) else None
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        res = self.request("tools/call", {"name": str(name), "arguments": dict(arguments or {})})
        return res if isinstance(res, dict) else {"result": res}

    # implemented by transports
    def request(self, method: str, params: dict | None = None, *, timeout: float | None = None):
        raise NotImplementedError

    def notify(self, method: str, params: dict | None = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class MCPStdioClient(_MCPBase):
    """Minimal MCP stdio transport: spawns the configured command (no shell)
    and exchanges newline-delimited JSON-RPC messages."""

    def __init__(self, command: str, args: list[str] | None = None,
                 env: dict | None = None, cwd: str | None = None, timeout: float = 15.0):
        super().__init__(timeout)
        if not command or not isinstance(command, str):
            raise ValueError("MCP stdio server requires a command")
        self.command = command
        self.args = [str(a) for a in (args or [])]
        self.env_overlay = {str(k): str(v) for k, v in (env or {}).items()}
        self.cwd = cwd
        self._proc: subprocess.Popen | None = None
        self._lock = None

    def start(self) -> "MCPStdioClient":
        if self._proc is not None:
            return self
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        env.update(self.env_overlay)
        try:
            self._proc = subprocess.Popen(
                [self.command, *self.args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, bufsize=1, env=env, cwd=self.cwd,
                start_new_session=True, close_fds=True)
        except OSError as e:
            raise MCPError(f"failed to start MCP server {self.command!r}: {e}") from e
        return self

    def _ensure(self) -> subprocess.Popen:
        if self._proc is None:
            self.start()
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise MCPError("MCP stdio process is not running")
        if self._proc.poll() is not None:
            raise MCPError(f"MCP server exited early with code {self._proc.returncode}")
        return self._proc

    def _send(self, msg: dict) -> None:
        proc = self._ensure()
        line = json.dumps(msg, separators=(",", ":"), default=str)
        try:
            proc.stdin.write(line + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise MCPError(f"MCP write failed: {e}") from e

    def _read_message(self, timeout: float) -> dict:
        proc = self._ensure()
        import select
        deadline = time.monotonic() + max(0.1, timeout)
        buf = ""
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([proc.stdout], [], [], min(0.25, remaining))
            if not ready:
                continue
            line = proc.stdout.readline()
            if line == "":
                rc = proc.poll()
                raise MCPError(f"MCP server closed stdout (exit {rc})")
            buf += line.strip()
            if not buf:
                continue
            try:
                msg = json.loads(buf)
                if isinstance(msg, dict):
                    return msg
                buf = ""
            except json.JSONDecodeError:
                # Notifications or non-JSON noise: ignore and continue.
                if len(buf) > 1_000_000:
                    raise MCPError("MCP response too large")
                if not line.endswith("\n"):
                    buf += "\n"
                continue
        raise MCPError(f"MCP request timed out after {timeout:.1f}s")

    def request(self, method: str, params: dict | None = None, *, timeout: float | None = None):
        rid = self._next_id()
        self._send({"jsonrpc": "2.0", "id": rid, "method": method,
                    "params": params or {}})
        deadline = time.monotonic() + float(timeout or self.timeout)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise MCPError(f"MCP request {method!r} timed out")
            msg = self._read_message(left)
            if msg.get("id") != rid:
                # Server notification or unrelated response; skip.
                continue
            if msg.get("error") is not None:
                err = msg.get("error")
                if isinstance(err, dict):
                    raise _rpc_error(f"{err.get('code', '')} {err.get('message', err)}")
                raise _rpc_error(str(err))
            return msg.get("result")

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            try:
                os.killpg(proc.pid, 15)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    os.killpg(proc.pid, 9)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass


class MCPHttpClient(_MCPBase):
    """MCP Streamable-HTTP style JSON-RPC client (JSON or single-event SSE)."""

    def __init__(self, url: str, headers: dict | None = None, timeout: float = 15.0):
        super().__init__(timeout)
        if not str(url).startswith(("http://", "https://")):
            raise ValueError("MCP HTTP URL must be http(s)")
        self.url = str(url)
        self.headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self.session_id = ""

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json",
             "Accept": "application/json, text/event-stream",
             "User-Agent": "cyber-agent-mcp/0.2"}
        h.update(self.headers)
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        return h

    def _post(self, payload: dict, timeout: float) -> tuple[dict | None, dict]:
        body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST", headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=max(0.2, timeout)) as resp:
                raw = resp.read(2_000_000 + 1)
                if len(raw) > 2_000_000:
                    raise MCPError("MCP HTTP response too large")
                ctype = (resp.headers.get("Content-Type") or "").lower()
                sid = resp.headers.get("Mcp-Session-Id") or ""
                if sid:
                    self.session_id = sid
                text = raw.decode("utf-8", errors="replace")
                if not text.strip():
                    return None, dict(resp.headers)
                if "text/event-stream" in ctype:
                    # Return the last JSON-RPC message in the event stream.
                    msg = None
                    for line in text.splitlines():
                        line = line.strip()
                        if line.startswith("data:"):
                            chunk = line[5:].strip()
                            if not chunk or chunk == "[DONE]":
                                continue
                            try:
                                obj = json.loads(chunk)
                            except Exception:
                                continue
                            if isinstance(obj, dict):
                                msg = obj
                    return msg, dict(resp.headers)
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError as e:
                    raise MCPError(f"MCP HTTP returned non-JSON: {text[:160]!r}") from e
                return (obj if isinstance(obj, dict) else {"result": obj}), dict(resp.headers)
        except MCPError:
            raise
        except Exception as e:
            raise MCPError(f"MCP HTTP error: {type(e).__name__}: {e}") from e

    def request(self, method: str, params: dict | None = None, *, timeout: float | None = None):
        rid = self._next_id()
        msg, _ = self._post({"jsonrpc": "2.0", "id": rid, "method": method,
                             "params": params or {}}, float(timeout or self.timeout))
        if not isinstance(msg, dict):
            raise MCPError("empty MCP HTTP response")
        if msg.get("error") is not None:
            err = msg.get("error")
            if isinstance(err, dict):
                raise _rpc_error(f"{err.get('code', '')} {err.get('message', err)}")
            raise _rpc_error(str(err))
        return msg.get("result")

    def notify(self, method: str, params: dict | None = None) -> None:
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}}, self.timeout)


def _mcp_command_argv(command) -> list[str]:
    """Allow list argv only; reject shells/meta characters for obvious abuse."""
    if isinstance(command, str):
        raise ValueError("MCP stdio command must be a list [binary, args...] or 'command' + 'args'")
    argv = [str(x) for x in (command or [])]
    if not argv or not argv[0].strip():
        raise ValueError("MCP stdio command is empty")
    if any(c in argv[0] for c in ("\n", "\r", "\x00")):
        raise ValueError("invalid MCP command")
    return argv


def load_mcp_servers(settings=None, config_path: str | Path | None = None) -> list[dict]:
    """Load MCP server definitions from ``<data_dir>/mcp_servers.json``.

    Accepted shape: ``{"servers": [{...}]}`` or a bare list. Definitions only
    describe how to connect; every call still requires explicit approval.
    """
    if config_path is None:
        if settings is not None and getattr(settings, "data_dir", None):
            config_path = Path(settings.data_dir) / "mcp_servers.json"
        else:
            base = Path(os.environ.get("AGENTIC_KALI_DATA_DIR") or "data")
            config_path = base / "mcp_servers.json"
    path = Path(config_path)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    raw = data.get("servers") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", name) or name in seen:
            continue
        transport = str(item.get("transport") or ("http" if item.get("url") else "stdio")).lower()
        if transport not in ("stdio", "http"):
            continue
        spec = {
            "name": name, "transport": transport,
            "timeout": float(item.get("timeout") or 15.0),
            "allowed_tools": [str(x) for x in (item.get("allowed_tools") or []) if str(x).strip()],
            "description": str(item.get("description") or "")[:300],
        }
        if transport == "stdio":
            cmd = item.get("command")
            if isinstance(cmd, str):
                cmd = [cmd, *[str(a) for a in (item.get("args") or [])]]
            elif isinstance(cmd, list) and cmd and not item.get("args"):
                cmd = [str(x) for x in cmd]
            else:
                cmd = [str(x) for x in (cmd or [])] + [str(a) for a in (item.get("args") or [])]
            try:
                argv = _mcp_command_argv(cmd)
            except ValueError:
                continue
            spec["command"] = argv[0]
            spec["args"] = argv[1:]
            spec["env"] = {str(k): str(v) for k, v in (item.get("env") or {}).items()}
            spec["cwd"] = str(item.get("cwd") or "") or None
        else:
            url = str(item.get("url") or "")
            if not url.startswith(("http://", "https://")):
                continue
            spec["url"] = url
            spec["headers"] = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
        seen.add(name)
        out.append(spec)
    return out


def _client_for(spec: dict) -> _MCPBase:
    if spec.get("transport") == "stdio":
        return MCPStdioClient(spec["command"], spec.get("args") or [], env=spec.get("env"),
                              cwd=spec.get("cwd"), timeout=float(spec.get("timeout") or 15.0))
    return MCPHttpClient(spec["url"], headers=spec.get("headers"),
                         timeout=float(spec.get("timeout") or 15.0))


def _redact_tree(obj, depth: int = 0):
    if depth > 8:
        return "[truncated]"
    if isinstance(obj, str):
        return redact(obj)[:20000]
    if isinstance(obj, list):
        return [_redact_tree(x, depth + 1) for x in obj[:200]]
    if isinstance(obj, dict):
        return {str(k)[:120]: _redact_tree(v, depth + 1) for k, v in list(obj.items())[:200]}
    return obj


class MCPManager:
    """Approval-gated MCP provider manager."""

    def __init__(self, ctx=None, *, config_path: str | Path | None = None):
        self.ctx = ctx
        self.settings = getattr(ctx, "settings", None)
        self.config_path = config_path
        self._specs = {s["name"]: s for s in load_mcp_servers(self.settings, config_path)}
        self._store = getattr(ctx, "store", None) if ctx is not None else None

    def reload(self) -> list[dict]:
        self._specs = {s["name"]: s for s in load_mcp_servers(self.settings, self.config_path)}
        return self.servers()

    def servers(self) -> list[dict]:
        out = []
        for spec in self._specs.values():
            item = {"name": spec["name"], "transport": spec["transport"],
                    "description": spec.get("description", ""),
                    "allowed_tools": list(spec.get("allowed_tools") or []),
                    "timeout": spec.get("timeout", 15.0)}
            if spec["transport"] == "stdio":
                item["command"] = spec["command"]
                item["args_count"] = len(spec.get("args") or [])
            else:
                item["url"] = redact(spec.get("url", ""))
            out.append(item)
        return out

    def get(self, name: str) -> dict | None:
        return self._specs.get(name)

    @staticmethod
    def _exact_decision(store, task_id: str, argv_key: list[str]) -> str | None:
        """Exact-argv approval lookup (no 2-token prefix reuse across MCP tools)."""
        try:
            rows = store.conn.execute(
                "SELECT * FROM approvals WHERE task_id=? AND status IN ('approved','denied') "
                "ORDER BY decided_at DESC", (task_id,)).fetchall()
        except Exception:
            return None
        for r in rows:
            try:
                stored_argv = json.loads(r["argv_json"] or "[]")
            except Exception:
                continue
            if [str(x) for x in stored_argv] != argv_key:
                continue
            if r["status"] == "approved":
                try:
                    store.conn.execute("UPDATE approvals SET used_count=used_count+1 WHERE id=?",
                                       (r["id"],))
                    store.conn.commit()
                except Exception:
                    pass
            return str(r["status"])
        return None

    def _approval(self, spec: dict, tool_name: str, *, approved: bool, approval_id: str,
                  task_id: str, assessment_id: str) -> tuple[bool, str, dict]:
        """Return (allowed, status, extra). Never weakens the approval queue."""
        argv_key = ["mcp", spec["name"], tool_name]
        store = self._store
        if approval_id and store is not None:
            ap = store.get_approval(approval_id)
            if not ap:
                return False, "error", {"error": f"approval not found: {approval_id}"}
            if ap.get("status") != "approved":
                return False, ap.get("status") or "denied", {
                    "approval_id": approval_id,
                    "error": f"approval is {ap.get('status')}, not approved"}
            if [str(x) for x in (ap.get("argv") or [])] != argv_key:
                return False, "denied", {"approval_id": approval_id,
                                         "error": "approval does not match this server/tool"}
            try:
                store.conn.execute("UPDATE approvals SET used_count=used_count+1 WHERE id=?",
                                   (approval_id,))
                store.conn.commit()
            except Exception:
                pass
            return True, "approved", {"approval_id": approval_id}
        if approved:
            return True, "approved-explicit", {}
        if store is not None and task_id:
            decision = self._exact_decision(store, task_id, argv_key)
            if decision == "approved":
                return True, "approved", {}
            if decision == "denied":
                return False, "denied", {"error": "approval denied"}
            ap = store.create_approval(
                task_id, assessment_id or "", argv_key,
                reason=f"MCP tool call {spec['name']}:{tool_name}"[:500],
                tool=f"mcp:{spec['name']}")
            return False, "needs-approval", {"approval_id": ap, "argv": argv_key}
        return False, "needs-approval", {"argv": argv_key,
                                         "plan": {"server": spec["name"], "tool": tool_name}}

    def _trace(self, assessment_id: str, task_id: str, spec: dict, tool_name: str,
               status: str, preview: str) -> str:
        if self._store is None or not assessment_id:
            return ""
        try:
            return self._store.add_trace(
                assessment_id, task_id=task_id, worker="mcp", kind="mcp",
                tool=f"mcp:{spec['name']}", argv=["mcp", spec["name"], tool_name],
                target=spec.get("url") or spec.get("command") or spec["name"],
                status=status, exit_code=0 if status == "ok" else 1,
                preview=preview[:1500], meta={"server": spec["name"], "tool": tool_name})
        except Exception:
            return ""

    def introspect(self, server_name: str, *, approved: bool = False,
                   task_id: str = "", assessment_id: str = "") -> dict:
        spec = self._specs.get(server_name)
        if not spec:
            return {"status": "error", "error": f"unknown MCP server: {server_name}"}
        if not approved:
            argv_key = ["mcp", server_name, "list_tools"]
            if self._store is not None and task_id:
                decision = self._exact_decision(self._store, task_id, argv_key)
                if decision == "approved":
                    approved = True
                elif decision == "denied":
                    return {"status": "denied", "error": "approval denied"}
                else:
                    ap = self._store.create_approval(
                        task_id, assessment_id or "", argv_key,
                        reason=f"Inspect MCP server {server_name}", tool=f"mcp:{server_name}")
                    return {"status": "needs-approval", "approval_id": ap, "argv": argv_key}
            else:
                return {"status": "needs-approval", "argv": argv_key,
                        "plan": {"server": server_name, "action": "list_tools"}}
        client = _client_for(spec)
        try:
            init = client.initialize()
            tools = client.list_tools()
            self._trace(assessment_id, task_id, spec, "list_tools", "ok",
                        f"tools={len(tools)}")
            return {"status": "ok", "server": spec["name"], "transport": spec["transport"],
                    "protocol": (init or {}).get("protocolVersion", "") if isinstance(init, dict) else "",
                    "tools": [{"name": str(t.get("name") or ""),
                               "description": str(t.get("description") or "")[:300],
                               "input_schema": t.get("inputSchema") or {}} for t in tools[:200]],
                    "untrusted": True}
        except Exception as e:
            self._trace(assessment_id, task_id, spec, "list_tools", "error", str(e))
            return {"status": "error", "server": server_name, "error": f"{type(e).__name__}: {e}"[:500]}
        finally:
            try:
                client.close()
            except Exception:
                pass

    def call_tool(self, server_name: str, tool_name: str, arguments: dict | None = None, *,
                  approved: bool = False, approval_id: str = "", task_id: str = "",
                  assessment_id: str = "") -> dict:
        spec = self._specs.get(server_name)
        if not spec:
            return {"status": "error", "error": f"unknown MCP server: {server_name}"}
        tool_name = str(tool_name or "").strip()
        if not tool_name:
            return {"status": "error", "error": "tool name is required"}
        allowed = spec.get("allowed_tools") or []
        if allowed and tool_name not in allowed:
            return {"status": "denied", "error": f"tool {tool_name!r} is not in allowed_tools"}
        ok, status, extra = self._approval(
            spec, tool_name, approved=approved, approval_id=approval_id,
            task_id=task_id, assessment_id=assessment_id)
        if not ok:
            return {"status": status, "server": server_name, "tool": tool_name, **extra}
        client = _client_for(spec)
        try:
            init = client.initialize()
            if not isinstance(init, dict):
                init = {"result": init}
            listed = [str(t.get("name") or "") for t in client.list_tools()]
            if listed and tool_name not in listed:
                return {"status": "error", "server": server_name, "tool": tool_name,
                        "error": "server does not expose this tool", "tools": listed[:50]}
            result = client.call_tool(tool_name, arguments or {})
            safe = _redact_tree(result)
            text_bits = []
            if isinstance(result, dict) and isinstance(result.get("content"), list):
                for item in result["content"][:50]:
                    if isinstance(item, dict) and item.get("type") == "text":
                        text_bits.append(str(item.get("text") or ""))
            preview = "\n".join(text_bits)[:4000] if text_bits else json.dumps(safe, default=str)[:4000]
            trace_id = self._trace(assessment_id, task_id, spec, tool_name, "ok", preview)
            return {"status": "ok", "server": server_name, "tool": tool_name,
                    "result": safe, "content_text": wrap_untrusted("mcp", preview, 8000) if preview else "",
                    "trace_id": trace_id, "untrusted": True,
                    "approval": status, **({"approval_id": extra.get("approval_id")}
                                           if extra.get("approval_id") else {})}
        except Exception as e:
            self._trace(assessment_id, task_id, spec, tool_name, "error", str(e))
            return {"status": "error", "server": server_name, "tool": tool_name,
                    "error": f"{type(e).__name__}: {e}"[:500]}
        finally:
            try:
                client.close()
            except Exception:
                pass


# ===========================================================================
# Worker plugins (Python entry points, disabled unless explicitly enabled)
# ===========================================================================
PLUGIN_GROUP = "agentic_kali.workers"


def _truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def plugins_enabled(settings=None) -> bool:
    env = os.environ.get("AGENTIC_KALI_ENABLE_PLUGINS", "")
    if env.strip():
        return _truthy_env("AGENTIC_KALI_ENABLE_PLUGINS")
    return bool(getattr(settings, "enable_plugins", False)) if settings is not None else False


def _entry_points(group: str = PLUGIN_GROUP):
    try:
        from importlib.metadata import entry_points
        eps = entry_points()
        if hasattr(eps, "select"):
            return list(eps.select(group=group))
        return list(eps.get(group, []))  # pragma: no cover - legacy py
    except Exception:
        return []


def list_plugin_specs(group: str = PLUGIN_GROUP) -> list[dict]:
    """Metadata only: does not import plugin code."""
    out = []
    for ep in _entry_points(group):
        out.append({"name": str(getattr(ep, "name", "")),
                    "value": str(getattr(ep, "value", "")),
                    "group": group})
    return sorted(out, key=lambda d: d["name"])


def load_worker_plugins(settings=None, *, allow: list[str] | None = None) -> dict:
    """Load enabled worker plugins: ``name -> callable(intent, ctx)``.

    Disabled by default. Enable with ``AGENTIC_KALI_ENABLE_PLUGINS=1`` and
    optionally restrict with ``AGENTIC_KALI_PLUGIN_ALLOW=a,b``. Plugin code is
    only imported after this explicit opt-in; results are still bounded by the
    normal intent guard + untrusted data rules.
    """
    if not plugins_enabled(settings):
        return {}
    allow_set: set[str] | None = None
    if allow is not None:
        allow_set = {str(x).strip() for x in allow if str(x).strip()}
    else:
        env_allow = os.environ.get("AGENTIC_KALI_PLUGIN_ALLOW", "").strip()
        if env_allow:
            allow_set = {x.strip() for x in env_allow.split(",") if x.strip()}
    out: dict = {}
    for ep in _entry_points():
        name = str(getattr(ep, "name", "")).strip()
        if not name or (allow_set is not None and name not in allow_set):
            continue
        try:
            obj = ep.load()
        except Exception:
            continue
        fn = None
        if callable(obj):
            fn = obj
        elif hasattr(obj, "execute") and callable(obj.execute):
            fn = obj.execute
        elif hasattr(obj, "run") and callable(obj.run):
            fn = obj.run
        if fn is not None:
            out[name] = fn
    return out


async def run_worker_plugin(fn, intent: dict, ctx) -> dict:
    """Invoke a plugin worker contract: ``fn(intent, ctx) -> dict | awaitable``."""
    res = fn(intent, ctx)
    if inspect.isawaitable(res):
        res = await res
    if not isinstance(res, dict):
        raise ValueError("plugin worker must return a dict")
    return res


def add_memory_cli_note(store, text: str, scope: str = "project", key: str = "") -> str:
    return remember(store, text, scope=scope, key=key, source="cli")
