"""OpenCode-style codebase search tools: grep / glob / read.

Semantics mirror OpenCode's Tools docs:
- grep: regex pattern (or literal), optional path/include/caseSensitive/limit (default 100), 30s timeout.
- glob: ** patterns, relative path, hidden flag, limit default 100.
- read: file or directory listing, offset/limit paging (2000 lines / 50KiB per page),
  numbered lines, lines shortened, binary rejected.
Safety: paths are confined to the workspace root (settings.root). Outside => denied.
Complexity: grep O(total bytes scanned) single pass; glob O(matches); both capped.
"""
from __future__ import annotations

import fnmatch
import re
import time
from pathlib import Path

_SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache", "data", "data-smoke"}
_MAX_READ_BYTES = 50 * 1024
_BINARY_SAMPLE = 8192


class WorkspaceError(PermissionError):
    pass


def _resolve(root: Path, path: str = "") -> Path:
    root = Path(root).resolve()
    target = (root / path).resolve() if path else root
    if target != root and root not in target.parents:
        raise WorkspaceError(f"path outside workspace denied: {path}")
    return target


def _is_binary(p: Path) -> bool:
    try:
        return b"\x00" in p.read_bytes()[:_BINARY_SAMPLE]
    except Exception:
        return True


def grep_search(root: Path, pattern: str, *, path: str = "", include: str = "",
                literal: bool = False, case_sensitive: bool = True, limit: int = 100,
                timeout: float = 30.0) -> list[dict]:
    """Returns [{path, line, preview}] capped at limit. Uses ripgrep if present else stdlib walk."""
    base = _resolve(root, path)
    flags = 0 if case_sensitive else re.IGNORECASE
    rx = re.compile(re.escape(pattern) if literal else pattern, flags)
    start = time.monotonic()
    out: list[dict] = []
    files: list[Path] = ([base] if base.is_file() else
                         sorted(p for p in base.rglob("*") if p.is_file()))
    for f in files:
        if time.monotonic() - start > timeout or len(out) >= limit:
            break
        try:
            rel = f.resolve().relative_to(Path(root).resolve())
        except Exception:
            continue
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if include and not fnmatch.fnmatch(f.name, include):
            continue
        if _is_binary(f):
            continue
        try:
            lines = f.read_text(errors="replace").splitlines()
        except Exception:
            continue
        for i, line in enumerate(lines, 1):
            if rx.search(line):
                out.append({"path": str(rel), "line": i, "preview": line.strip()[:200]})
                if len(out) >= limit:
                    break
    return out


def glob_search(root: Path, pattern: str, *, path: str = "", hidden: bool = False,
                limit: int = 100, timeout: float = 30.0) -> list[str]:
    base = _resolve(root, path)
    start = time.monotonic()
    out: list[str] = []
    root_r = Path(root).resolve()
    for f in sorted(base.rglob(pattern.lstrip("/"))):
        if time.monotonic() - start > timeout or len(out) >= limit:
            break
        if not f.is_file():
            continue
        try:
            rel = f.resolve().relative_to(root_r)
        except Exception:
            continue
        if not hidden and any(p.startswith(".") for p in rel.parts):
            continue
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        out.append(str(rel))
    return out


def read_file(root: Path, path: str, *, offset: int = 1, limit: int = 2000) -> dict:
    target = _resolve(root, path)
    if target.is_dir():
        entries = sorted(e.name + ("/" if e.is_dir() else "") for e in target.iterdir())
        return {"path": path or ".", "type": "directory", "entries": entries[:1000]}
    if not target.is_file():
        raise FileNotFoundError(path)
    if _is_binary(target):
        raise ValueError(f"binary file not readable as text: {path}")
    lines = target.read_text(errors="replace").splitlines()
    page, chars = [], 0
    for i in range(max(offset - 1, 0), min(len(lines), max(offset - 1, 0) + limit)):
        text = lines[i][:2000]
        if chars + len(text) > _MAX_READ_BYTES and page:
            break
        chars += len(text) + 1
        page.append({"line": i + 1, "text": text})
    return {"path": path, "type": "file", "total_lines": len(lines),
            "offset": offset, "lines": page}


_MAX_WRITE_BYTES = 500 * 1024


def write_file(root: Path, path: str, content: str, *, append: bool = False) -> dict:
    """Create/overwrite a workspace file (never outside the workspace, never a directory).

    Time O(len(content)), space O(len(content)); capped at 500 KiB per call.
    """
    if not (path or "").strip():
        raise ValueError("path is required")
    target = _resolve(root, path)
    if target == Path(root).resolve():
        raise WorkspaceError("cannot overwrite the workspace root")
    if target.is_dir():
        raise WorkspaceError(f"path is a directory: {path}")
    data = (content or "").encode("utf-8", errors="replace")
    if len(data) > _MAX_WRITE_BYTES:
        raise ValueError(f"content too large ({len(data)} bytes > {_MAX_WRITE_BYTES})")
    existed = target.exists()
    target.parent.mkdir(parents=True, exist_ok=True)
    if append and existed:
        with target.open("ab") as fh:
            fh.write(data)
    else:
        target.write_bytes(data)
    return {"path": str(target.relative_to(Path(root).resolve())), "bytes": len(data),
            "created": not existed, "appended": bool(append and existed)}


def edit_file(root: Path, path: str, old: str, new: str, *, replace_all: bool = False) -> dict:
    """Exact-text replacement inside a workspace file. O(len(file))."""
    if not old:
        raise ValueError("old text must not be empty")
    target = _resolve(root, path)
    if not target.is_file():
        raise FileNotFoundError(path)
    if _is_binary(target):
        raise ValueError(f"binary file not editable as text: {path}")
    text = target.read_text(errors="replace")
    count = text.count(old)
    if count == 0:
        raise ValueError("old text not found in file")
    if count > 1 and not replace_all:
        raise ValueError(f"old text occurs {count} times; pass replace_all or provide more context")
    updated = text.replace(old, new) if replace_all else text.replace(old, new, 1)
    data = updated.encode("utf-8", errors="replace")
    if len(data) > _MAX_WRITE_BYTES:
        raise ValueError(f"resulting file too large ({len(data)} bytes)")
    target.write_bytes(data)
    return {"path": str(target.relative_to(Path(root).resolve())),
            "replacements": count if replace_all else 1, "bytes": len(data)}
