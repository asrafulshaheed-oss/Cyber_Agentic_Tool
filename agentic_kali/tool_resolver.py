"""Deterministic tool-resolution ladder (T0-T4) + capability map.

Resolution order for every capability/tool request (each rung is logged):

1. Already on PATH, runnable by the current user without elevated privileges
   -> use directly through the sandbox.
2. Not available (or needs root) -> pinned portable release in
   ``tools/manifest.json`` (or local override).  Download over HTTPS from the
   pinned URL only, re-verify sha256 before extraction, run through sandbox.
   Unpinned entries are refused and the missing pin is reported.
3. Installed locally but requires root -> hard-coded risk classifier
   (``privilege_gate``) reviews the fully-rendered argv; risky commands are
   refused, safe ones are run as ``sudo <argv>`` through the sandbox's
   interactive TTY containment so sudo itself prompts the user.  No TTY ->
   skip this rung (never fake a prompt).
4. Still not runnable -> search the local package manager without installing
   (apt-cache / dnf / pacman / zypper / apk).  Candidates are shown to the user;
   installation only happens when the caller explicitly confirms, and then
   goes through the same risk classifier + native sudo gate.
5. Nothing found -> report clearly to user/task log and return the
   capability map's alternative tool/technique so the planner can substitute
   instead of stalling.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from .privilege_gate import SudoSafetyGate, classify_command

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CAPABILITIES = PROJECT_ROOT / "tools" / "capabilities.json"
_SBIN_DIRS = ("/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/libexec", "/opt")

_MANAGERS = {
    "apt": {"search": ["apt-cache", "search", "{q}"],
            "install": ["apt-get", "install", "-y", "{pkg}"],
            "probe": "apt-cache"},
    "dnf": {"search": ["dnf", "search", "--quiet", "{q}"],
            "install": ["dnf", "install", "-y", "{pkg}"],
            "probe": "dnf"},
    "pacman": {"search": ["pacman", "-Ss", "{q}"],
               "install": ["pacman", "-S", "--noconfirm", "{pkg}"],
               "probe": "pacman"},
    "zypper": {"search": ["zypper", "--non-interactive", "search", "{q}"],
               "install": ["zypper", "--non-interactive", "install", "{pkg}"],
               "probe": "zypper"},
    "apk": {"search": ["apk", "search", "-v", "{q}"],
            "install": ["apk", "add", "{pkg}"],
            "probe": "apk"},
}


def load_capability_map(path: str | Path | None = None) -> dict:
    p = Path(path) if path else DEFAULT_CAPABILITIES
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        caps = raw.get("capabilities") if isinstance(raw, dict) else raw
        return caps if isinstance(caps, dict) else {}
    except Exception:
        return {}


def capability_for_tool(name: str, capabilities: dict | None = None) -> str:
    caps = capabilities if capabilities is not None else load_capability_map()
    n = str(name or "").lower()
    for cap, spec in caps.items():
        if not isinstance(spec, dict):
            continue
        if n in {str(spec.get(k) or "").lower() for k in
                 ("primary", "portable_fallback", "package_fallback", "alternative_tool")}:
            return cap
    return ""


def alternatives_for(capability: str, capabilities: dict | None = None) -> dict:
    caps = capabilities if capabilities is not None else load_capability_map()
    spec = caps.get(capability) or {}
    if not isinstance(spec, dict):
        return {}
    return {
        "capability": capability,
        "primary": spec.get("primary", ""),
        "portable_fallback": spec.get("portable_fallback", ""),
        "package_fallback": spec.get("package_fallback", ""),
        "alternative_tool": spec.get("alternative_tool", ""),
        "alternative_technique": spec.get("alternative_technique", ""),
        "techniques": list(spec.get("techniques") or []),
    }


def parse_package_search(manager: str, output: str) -> list[dict]:
    """Parse package-manager search output into candidates (name/description)."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(name: str, desc: str = "") -> None:
        name = (name or "").strip()
        if not name or name in seen:
            return
        seen.add(name)
        out.append({"name": name, "description": (desc or "").strip()[:240], "manager": manager})

    if manager == "apt":
        for line in (output or "").splitlines():
            m = re.match(r"^(\S+)\s+-\s+(.*)$", line.strip())
            if m:
                add(m.group(1), m.group(2))
    elif manager == "dnf":
        for line in (output or "").splitlines():
            s = line.strip()
            if not s or s.startswith(("=", "Last metadata", "Available")):
                continue
            m = re.match(r"^([A-Za-z0-9_.+-]+?)(?:\.[A-Za-z0-9_]+)?\s*:\s*(.*)$", s)
            if m:
                add(m.group(1), m.group(2))
            elif re.match(r"^([A-Za-z0-9_.+-]+?)\.(?:x86_64|noarch|aarch64)\s+", s):
                add(s.split()[0].split(".")[0], "")
    elif manager == "pacman":
        for line in (output or "").splitlines():
            m = re.match(r"^\S+/(\S+)\s+(\S+)\s*(.*)$", line.strip())
            if m:
                add(m.group(1), m.group(3))
    elif manager == "zypper":
        for line in (output or "").splitlines():
            if "|" not in line:
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3 and parts[1] and parts[1].lower() != "name" and not set(parts[1]) <= {"-", " "}:
                add(parts[1], parts[2])
    elif manager == "apk":
        for line in (output or "").splitlines():
            s = line.strip()
            if not s or s.startswith(("WARNING", "ERROR", "OK:")):
                continue
            token, desc = (s.split(" - ", 1) + [""])[:2] if " - " in s else (s.split()[0], "")
            # "name-1.2.3-r0" -> "name"
            m = re.match(r"^(.+?)-\d[^\s]*$", token)
            add(m.group(1) if m else token, desc)
    return out


class ToolResolver:
    """Ladder-driven resolver; all execution is delegated to sandbox/gate."""

    def __init__(self, *, tool_manager=None, sudo_gate: SudoSafetyGate | None = None,
                 runner=None, store=None, capabilities_path: str | Path | None = None,
                 package_searcher=None, which=None, sbin_dirs=None):
        self.tool_manager = tool_manager
        self.runner = runner
        self.store = store
        self.capabilities = load_capability_map(capabilities_path)
        self.sudo_gate = sudo_gate or SudoSafetyGate(runner=runner)
        self.package_searcher = package_searcher
        self._which = which or shutil.which
        self._sbin_dirs = tuple(sbin_dirs) if sbin_dirs is not None else _SBIN_DIRS

    # -- discovery ---------------------------------------------------------
    def find_installed(self, name: str) -> str:
        """Return an installed executable path (PATH first, then sbin dirs)."""
        exe = self._which(name) or ""
        if exe:
            return exe
        for d in self._sbin_dirs:
            cand = Path(d) / name
            try:
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
            except OSError:
                continue
        return ""

    @staticmethod
    def _user_runnable(path: str) -> bool:
        try:
            return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)
        except OSError:
            return False

    def detect_manager(self) -> str:
        for name, spec in _MANAGERS.items():
            if self._which(spec["probe"]):
                return name
        return ""

    # -- rung 4: package search (never installs) ---------------------------
    async def search_packages(self, query: str, manager: str | None = None,
                              timeout: float = 20.0) -> dict:
        mgr = manager or self.detect_manager()
        if not mgr and self.package_searcher is not None:
            mgr = "apt"
        q = str(query or "").strip()
        if not mgr or not q:
            return {"manager": mgr, "query": q, "candidates": [], "error": "no supported package manager"}
        if self.package_searcher is not None:
            try:
                cands = await self.package_searcher(mgr, q)
            except Exception as e:
                return {"manager": mgr, "query": q, "candidates": [],
                        "error": f"{type(e).__name__}: {e}"}
            return {"manager": mgr, "query": q, "candidates": list(cands or [])}
        argv = [a.format(q=q) for a in _MANAGERS[mgr]["search"]]
        if self.runner is None:
            return {"manager": mgr, "query": q, "candidates": [],
                    "error": "no sandbox runner configured for package search"}
        try:
            res = await self.runner.run(argv, timeout=timeout, network=False)
        except Exception as e:
            return {"manager": mgr, "query": q, "candidates": [],
                    "error": f"{type(e).__name__}: {e}"}
        text = str(getattr(res, "stdout", "") or "")
        rc = int(getattr(res, "exit_code", -1))
        if rc != 0 and not text:
            return {"manager": mgr, "query": q, "candidates": [],
                    "error": str(getattr(res, "error", "") or getattr(res, "stderr", "") or f"exit {rc}")[:300]}
        cands = parse_package_search(mgr, text)
        ql = q.lower()
        # Prefer exact/prefix name matches, keep relevance deterministic.
        cands.sort(key=lambda c: (0 if c["name"].lower() == ql else
                                  1 if c["name"].lower().startswith(ql) else
                                  2 if ql in c["name"].lower() else 3, c["name"]))
        return {"manager": mgr, "query": q, "candidates": cands[:25], "raw_exit": rc}

    @staticmethod
    def install_argv(manager: str, package: str) -> list[str]:
        spec = _MANAGERS.get(manager)
        if not spec:
            return []
        return [a.format(pkg=package) for a in spec["install"]]

    # -- logging -----------------------------------------------------------
    def _log(self, res: dict, *, aid: str = "", task_id: str = "") -> None:
        store = self.store
        if store is None:
            return
        try:
            rung = res.get("rung", 0)
            status = res.get("status", "")
            summary = f"rung {rung} {res.get('name', '')} -> {status}"
            if res.get("reason"):
                summary += f" ({str(res['reason'])[:180]})"
            try:
                store.audit("tool_resolver", f"rung{rung}", summary[:500])
            except Exception:
                pass
            try:
                store.add_trace(
                    aid, task_id=task_id, worker="tool_resolver", kind="tool_resolution",
                    tool=str(res.get("name") or ""), argv=[str(a) for a in (res.get("argv") or [])],
                    target=str(res.get("capability") or ""), status=status,
                    exit_code=0 if res.get("ok") else 1, start_ts=0.0, end_ts=0.0,
                    preview=summary[:2000],
                    meta={"rung": rung, "status": status, "attempts": res.get("attempts") or [],
                          "alternatives": res.get("alternatives") or {}})
            except Exception:
                pass
        except Exception:
            pass

    # -- main ladder -------------------------------------------------------
    async def resolve(self, name: str, *, capability: str = "", argv: list[str] | None = None,
                      approved_install: bool = False, approved_sudo: bool = False,
                      scratch_dir: str = "", scope_check=None, timeout: float = 60.0,
                      needs_root: bool = False, network: bool = True,
                      aid: str = "", task_id: str = "", env: dict | None = None,
                      package_query: str = "") -> dict:
        name = str(name or "").strip()
        cap = capability or capability_for_tool(name, self.capabilities)
        attempts: list[dict] = []
        base = {"name": name, "capability": cap, "ok": False, "attempts": attempts}

        def _attempt(rung: int, status: str, reason: str = "", **extra) -> None:
            attempts.append({"rung": rung, "status": status, "reason": reason, **extra})

        def _done(rung: int, status: str, **extra) -> dict:
            res = {**base, "rung": rung, "status": status, "ok": status in ("resolved",),
                   **extra}
            self._log(res, aid=aid, task_id=task_id)
            return res

        # ---- Rung 1: PATH, runnable by current user without root ----------
        exe = self._which(name) or ""
        if exe and self._user_runnable(exe) and not needs_root:
            _attempt(1, "resolved", f"on PATH: {exe}", executable=exe)
            return _done(1, "resolved", executable=exe, path=exe, argv=list(argv or [exe]),
                         reason=f"system tool on PATH: {exe}", sandbox=True)

        # ---- Rung 2: pinned portable release ------------------------------
        tm = self.tool_manager
        if tm is not None:
            meta = None
            try:
                meta = tm.installed_for(name)
            except Exception:
                meta = None
            if meta and meta.get("present"):
                pexe = str(meta.get("executable") or "")
                _attempt(2, "resolved", f"installed portable {meta.get('version')}: {pexe}",
                         executable=pexe)
                return _done(2, "resolved", executable=pexe, path=pexe,
                             argv=list(argv or [pexe]), version=meta.get("version"),
                             reason="verified portable installation", sandbox=True)
            t = None
            try:
                t = tm.get(name)
            except Exception:
                t = None
            if t is not None:
                sha = (t.sha256 or "").strip().lower()
                missing = []
                if not re.fullmatch(r"[0-9a-f]{64}", sha):
                    missing.append("sha256")
                if not t.source_url:
                    missing.append("source_url")
                if not t.version:
                    missing.append("version")
                if missing:
                    msg = ("portable entry is unpinned; refusing download — missing pin: "
                           + ", ".join(missing) + ". Pin a direct release URL + sha256 in "
                           "data/tool_manifest_override.json to enable installation.")
                    _attempt(2, "unpinned", msg, missing_pin=missing)
                elif not approved_install:
                    plan = {"tool": name, "version": t.version, "source_url": t.source_url,
                            "sha256": sha, "size": t.size, "license": t.license,
                            "trust_tier": t.trust_tier}
                    _attempt(2, "needs-approval", "pinned portable release needs approval", plan=plan)
                else:
                    try:
                        ins = tm.install(name, approved=True)
                    except Exception as e:
                        ins = {"status": "error", "error": f"{type(e).__name__}: {e}"}
                    if ins.get("status") in ("installed", "exists"):
                        pexe = str(ins.get("executable") or "")
                        _attempt(2, "resolved", f"portable {ins.get('status')}: {pexe}", executable=pexe)
                        return _done(2, "resolved", executable=pexe, path=pexe,
                                     argv=list(argv or [pexe]), reason=f"portable {ins.get('status')}",
                                     install=ins, sandbox=True)
                    _attempt(2, "rejected", str(ins.get("error") or ins.get("status") or "install failed"),
                             install=ins)

        # ---- Rung 3: installed locally but requires root ------------------
        installed = self.find_installed(name)
        only_sbin = bool(installed and not exe)
        not_user_exec = bool(installed and not self._user_runnable(installed))
        root_reason = ""
        if installed and needs_root:
            root_reason = "requested operation needs elevated privileges (e.g. raw sockets)"
        elif installed and only_sbin:
            root_reason = "installed only in a root-only sbin directory"
        elif installed and not_user_exec:
            root_reason = "installed binary is not executable by the current user"
        if installed and root_reason:
            inner = [installed]
            if argv:
                inner = [installed, *[str(a) for a in argv[1:]]] if \
                    str(argv[0]).rsplit("/", 1)[-1] == name else [installed, *[str(a) for a in argv]]
            gate = self.sudo_gate
            if gate is None:
                gate = SudoSafetyGate(runner=self.runner)
                self.sudo_gate = gate
            gres = await gate.execute(inner, scratch_dir=scratch_dir, scope_check=scope_check,
                                      approved=approved_sudo, timeout=timeout, env=env,
                                      network=network)
            status = gres.get("status")
            _attempt(3, status, gres.get("error") or gres.get("risk_reason") or "",
                     risk=gres.get("risk"), argv=gres.get("argv"))
            if status == "ok":
                return _done(3, "resolved", executable=installed, path=installed,
                             argv=gres.get("argv"), risk=gres.get("risk"),
                             reason=f"sudo-approved: {gres.get('risk_reason', '')}",
                             sudo=gres, sandbox=True)
            if status in ("refused", "failed", "timeout"):
                # Risky or failed privileged execution is not silently retried
                # as a root install; record and continue to alternatives.
                pass

        # ---- Rung 4: package manager search (never auto-install) ----------
        q = package_query or name
        search = await self.search_packages(q)
        cands = search.get("candidates") or []
        mgr = search.get("manager") or ""
        _attempt(4, "candidates" if cands else "not-found",
                 (f"{len(cands)} candidate(s) from {mgr}" if cands else
                  (search.get("error") or "no package candidate found")),
                 manager=mgr, candidates=[c["name"] for c in cands[:10]])
        if cands:
            chosen = next((c["name"] for c in cands if c["name"].lower() == name.lower()),
                          cands[0]["name"])
            if not approved_install:
                res = _done(4, "candidates", executable="", manager=mgr,
                            candidates=cands, chosen=chosen, argv=[],
                            reason=f"{len(cands)} package candidate(s) found via {mgr}; "
                                   f"user confirmation required to install {chosen!r}")
                return res
            iargv = self.install_argv(mgr, chosen)
            gate = self.sudo_gate or SudoSafetyGate(runner=self.runner)
            gres = await gate.execute(iargv, scratch_dir=scratch_dir, scope_check=scope_check,
                                      approved=approved_sudo or approved_install,
                                      timeout=max(timeout, 300.0), env=env, network=True)
            _attempt(4, f"install-{gres.get('status')}", gres.get("error") or gres.get("risk_reason") or "",
                     install_argv=iargv, risk=gres.get("risk"))
            if gres.get("status") == "ok":
                new_exe = self.find_installed(name) or self._which(chosen) or ""
                if new_exe:
                    return _done(4, "resolved", executable=new_exe, path=new_exe,
                                 argv=list(argv or [new_exe]), manager=mgr,
                                 installed_package=chosen, reason=f"installed package {chosen} via {mgr}",
                                 sudo=gres, sandbox=True)
                _attempt(4, "installed-not-found", f"package {chosen} installed but binary {name!r} not found")

        # ---- Rung 5: unavailable -> report + alternative ------------------
        alt = alternatives_for(cap, self.capabilities) if cap else {}
        reason = ("tool unavailable: not on PATH, no pinned portable release, "
                  "and no package candidate could be installed")
        if attempts and attempts[-1].get("status") == "unpinned":
            reason = "tool unavailable: portable entry unpinned and no package candidate installed"
        res = _done(5, "unavailable", executable="", argv=[], manager=mgr,
                    candidates=cands, alternatives=alt,
                    alternative_tool=alt.get("alternative_tool", ""),
                    alternative_technique=alt.get("alternative_technique", ""),
                    reason=reason)
        return res
