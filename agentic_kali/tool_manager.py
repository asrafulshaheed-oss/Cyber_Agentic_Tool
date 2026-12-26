"""Portable, verified tool manager (no root, no Docker, stdlib only).

Design
------
* ``tools/manifest.json`` is the source of truth: every entry carries name,
  version, source_url, sha256, size, extract_mode, bin_path, verify_cmd,
  license and trust_tier.  Entries with an empty/placeholder sha256 are
  explicitly **unpinned** and installation refuses to download them (we never
  fabricate checksums).  Pin a real release URL + sha256 in a local manifest
  override to enable an entry.
* Installed layout: ``<root>/<name>/<version>/...`` (default root
  ``~/.cyber_agentic_tools``), with ``.installed.json`` provenance metadata.
* Downloads are HTTPS-only from trusted hosts (GitHub release hosts + named
  vendor hosts), size-bounded, redirected-host checked, streamed to a temp
  file and hashed.  The SHA-256 is verified **before** any extraction; a
  mismatch or missing pin is a hard reject.
* Archive extraction (zip / tar.gz / tar.xz / binary) rejects path traversal,
  absolute paths, symlinks/hardlinks and device nodes and enforces extracted
  size bounds.
* Existing system tools (``which``) are preferred over downloads.
* Per-task PATH is assembled from the task's declared tool set and mapped to
  the sandbox view (bwrap: ``/tmp/tools``, unshare: ``/opt``).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = PROJECT_ROOT / "tools" / "manifest.json"
DEFAULT_ROOT = Path.home() / ".cyber_agentic_tools"
TRUSTED_HOSTS = {
    "github.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com",
    "release-assets.githubusercontent.com", "raw.githubusercontent.com",
    "nmap.org", "www.nmap.org", "sqlmap.org", "www.sqlmap.org",
}
DIRECT_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tbz2", ".gz", ".xz",
                   ".bz2", ".bin", ".exe")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,80}$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_DOWNLOAD_DEFAULT = 256 * 1024 * 1024
MAX_EXTRACT_DEFAULT = 512 * 1024 * 1024


class ToolError(RuntimeError):
    pass


class IntegrityError(ToolError):
    pass


class TrustError(ToolError):
    pass


@dataclass
class PortableTool:
    name: str
    binary: str = ""
    version: str = ""
    description: str = ""
    capabilities: list[str] = field(default_factory=list)
    source_url: str = ""
    sha256: str = ""
    size: int = 0
    extract_mode: str = "binary"
    bin_path: str = ""
    verify_cmd: list[str] = field(default_factory=list)
    license: str = ""
    trust_tier: str = "official"
    repo: str = ""
    pinned: bool = False
    signature_url: str = ""
    gpg_key_url: str = ""
    gpg_key_fingerprint: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "PortableTool":
        known = {f for f in cls.__dataclass_fields__}
        clean = {k: v for k, v in (d or {}).items() if k in known}
        if isinstance(clean.get("capabilities"), str):
            clean["capabilities"] = [x.strip() for x in clean["capabilities"].split(",") if x.strip()]
        if isinstance(clean.get("verify_cmd"), str):
            clean["verify_cmd"] = clean["verify_cmd"].split() if clean["verify_cmd"] else []
        for k in ("version", "binary", "description", "source_url", "sha256", "extract_mode",
                  "bin_path", "license", "trust_tier", "repo", "signature_url",
                  "gpg_key_url", "gpg_key_fingerprint"):
            if clean.get(k) is None:
                clean[k] = ""
        clean["size"] = int(clean.get("size") or 0)
        clean["capabilities"] = list(clean.get("capabilities") or [])
        clean["verify_cmd"] = [str(x) for x in (clean.get("verify_cmd") or [])]
        clean["pinned"] = bool(clean.get("pinned"))
        clean["name"] = str(clean.get("name") or "")
        clean["binary"] = clean.get("binary") or clean["name"]
        clean["extract_mode"] = (clean.get("extract_mode") or "binary").lower()
        return cls(**clean)


def load_manifest(path: str | Path | None = None,
                  local_override: str | Path | None = None) -> list[PortableTool]:
    """Load and validate the tool manifest. Local override merges by name."""
    p = Path(path) if path else DEFAULT_MANIFEST
    raw = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"tools": []}
    entries = raw.get("tools") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ToolError("manifest must contain a 'tools' list")
    by_name: dict[str, PortableTool] = {}
    for item in entries:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        t = PortableTool.from_dict(item)
        by_name[t.name] = t
    if local_override:
        lp = Path(local_override)
        if lp.is_file():
            lraw = json.loads(lp.read_text(encoding="utf-8"))
            lentries = lraw.get("tools") if isinstance(lraw, dict) else lraw
            if isinstance(lentries, list):
                for item in lentries:
                    if isinstance(item, dict) and item.get("name"):
                        lt = PortableTool.from_dict(item)
                        if lt.name in by_name:
                            base = by_name[lt.name].to_dict()
                            base.update({k: v for k, v in lt.to_dict().items()
                                         if v not in ("", 0, [], False, None)})
                            # explicit false/empty override from local manifest still applies
                            for k in ("pinned", "sha256", "source_url", "version", "size"):
                                if k in item:
                                    base[k] = lt.to_dict()[k]
                            lt = PortableTool.from_dict(base)
                        by_name[lt.name] = lt
    for t in by_name.values():
        if not _NAME_RE.match(t.name):
            raise ToolError(f"invalid tool name in manifest: {t.name!r}")
    return [by_name[k] for k in sorted(by_name)]


def manifest_hash(tools: list[PortableTool] | None = None, path: str | Path | None = None) -> str:
    tools = tools if tools is not None else load_manifest(path)
    payload = json.dumps([t.to_dict() for t in sorted(tools, key=lambda x: x.name)],
                         sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _safe_relpath(name: str) -> Path:
    """Validate an archive member / manifest-relative path (no traversal)."""
    s = str(name or "").replace("\\", "/")
    if not s or s.startswith("/") or re.match(r"^[A-Za-z]:", s):
        raise IntegrityError(f"unsafe absolute path in archive: {name!r}")
    parts = [p for p in s.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise IntegrityError(f"path traversal in archive: {name!r}")
    if not parts:
        raise IntegrityError("empty archive path")
    return Path(*parts)


def _check_url(url: str, trusted_hosts: set[str], *, require_direct: bool = False,
               extract_mode: str = "binary") -> str:
    try:
        p = urllib.parse.urlsplit(url or "")
    except Exception as e:
        raise TrustError(f"invalid source URL: {e}") from e
    if p.scheme.lower() != "https":
        raise TrustError("only https:// download sources are allowed")
    if p.username or p.password:
        raise TrustError("credentials in source URL are not allowed")
    host = (p.hostname or "").lower().rstrip(".")
    if host not in trusted_hosts:
        raise TrustError(f"untrusted download host: {host or '(empty)'}")
    if p.port not in (None, 443):
        raise TrustError("non-standard port in download URL")
    if require_direct:
        path = p.path.lower()
        if not (path.endswith(DIRECT_SUFFIXES) or extract_mode == "binary"):
            raise TrustError("source_url is not a pinned direct-release archive URL "
                             "(update the manifest with a specific release asset + sha256)")
    return url


def _safe_hosts(extra: tuple[str, ...] | list[str] = ()) -> set[str]:
    hosts = set(TRUSTED_HOSTS)
    for h in extra or ():
        h = str(h or "").strip().lower().rstrip(".")
        if h and "." in h and not re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
            hosts.add(h)
    return hosts


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, trusted: set[str]):
        super().__init__()
        self.trusted = trusted

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl, self.trusted)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_download(url: str, dest: str | Path, *, max_bytes: int = MAX_DOWNLOAD_DEFAULT,
                     trusted_hosts: set[str] | None = None, timeout: float = 30.0) -> tuple[str, int, str]:
    """Stream an HTTPS download to ``dest``. Returns (sha256, size, final_url)."""
    trusted = trusted_hosts or TRUSTED_HOSTS
    _check_url(url, trusted)
    opener = urllib.request.build_opener(_CheckedRedirect(trusted))
    req = urllib.request.Request(url, headers={"User-Agent": "CyberAgentic-ToolManager/1.0"})
    h = hashlib.sha256()
    size = 0
    final_url = url
    with opener.open(req, timeout=timeout) as r:
        final_url = r.geturl()
        _check_url(final_url, trusted)
        with open(dest, "wb") as fh:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise IntegrityError(f"download exceeds max size ({max_bytes} bytes)")
                h.update(chunk)
                fh.write(chunk)
    return h.hexdigest(), size, final_url


def _verify_gpg_signature(archive_path: str, sig_bytes: bytes, key_bytes: bytes,
                          expected_fingerprint: str = "") -> dict:
    """Verify a detached GPG signature in an isolated keyring (fail closed).

    Uses the system ``gpg`` binary if present; never touches the user's real
    keyring (temporary GNUPGHOME, 0700).  Returns ``{ok, fingerprint, error}``.
    """
    gpg = shutil.which("gpg") or shutil.which("gpg2")
    if not gpg:
        return {"ok": False, "fingerprint": "", "error": "gpg binary not installed"}
    home = tempfile.mkdtemp(prefix="agentic-gpg-")
    try:
        os.chmod(home, 0o700)
        key_path = Path(home) / "pubkey.asc"
        sig_path = Path(home) / "release.sig"
        key_path.write_bytes(key_bytes)
        sig_path.write_bytes(sig_bytes)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home,
               "GNUPGHOME": home, "LANG": "C.UTF-8"}
        imp = subprocess.run(
            [gpg, "--batch", "--no-tty", "--homedir", home, "--import", str(key_path)],
            capture_output=True, text=True, timeout=20, env=env)
        if imp.returncode != 0:
            return {"ok": False, "fingerprint": "", "error": f"gpg key import failed: {imp.stderr[:200]}"}
        ver = subprocess.run(
            [gpg, "--batch", "--no-tty", "--homedir", home, "--status-fd", "1",
             "--verify", str(sig_path), str(archive_path)],
            capture_output=True, text=True, timeout=30, env=env)
        status = ver.stdout or ""
        fingerprint = ""
        valid = False
        for line in status.splitlines():
            if line.startswith("[GNUPG:] VALIDSIG "):
                parts = line.split()
                if len(parts) >= 3:
                    fingerprint = parts[2].upper()
                    valid = True
            elif line.startswith("[GNUPG:] BADSIG ") or line.startswith("[GNUPG:] ERRSIG "):
                valid = False
        if not valid or ver.returncode != 0:
            return {"ok": False, "fingerprint": fingerprint,
                    "error": f"gpg signature invalid: {(ver.stderr or status)[:200]}"}
        exp = (expected_fingerprint or "").replace(" ", "").upper()
        if exp and not fingerprint.endswith(exp):
            return {"ok": False, "fingerprint": fingerprint,
                    "error": f"gpg signer fingerprint mismatch: expected {exp}, got {fingerprint}"}
        return {"ok": True, "fingerprint": fingerprint, "error": ""}
    except Exception as e:
        return {"ok": False, "fingerprint": "", "error": f"{type(e).__name__}: {e}"[:200]}
    finally:
        shutil.rmtree(home, ignore_errors=True)


class ToolManager:
    """Manifest-driven portable tool lifecycle manager (rootless)."""

    def __init__(self, root: str | Path | None = None, manifest_path: str | Path | None = None,
                 *, local_override: str | Path | None = None, downloader=None,
                 max_download_bytes: int = MAX_DOWNLOAD_DEFAULT,
                 max_extract_bytes: int = MAX_EXTRACT_DEFAULT,
                 extra_trusted_hosts: tuple[str, ...] | list[str] = (),
                 env: dict | None = None):
        env = env if env is not None else os.environ
        default_root = env.get("AGENTIC_KALI_TOOL_ROOT") or DEFAULT_ROOT
        self.root = Path(root or default_root).expanduser()
        self.manifest_path = Path(manifest_path) if manifest_path else DEFAULT_MANIFEST
        self.local_override = (Path(local_override) if local_override else
                               Path(env.get("AGENTIC_KALI_TOOL_MANIFEST_OVERRIDE") or
                                    (Path(env.get("AGENTIC_KALI_DATA_DIR") or PROJECT_ROOT / "data")
                                     / "tool_manifest_override.json")))
        self.trusted_hosts = _safe_hosts(extra_trusted_hosts)
        self.downloader = downloader or default_download
        self.max_download_bytes = int(max_download_bytes)
        self.max_extract_bytes = int(max_extract_bytes)
        self._tools: list[PortableTool] | None = None

    # -- manifest / discovery ---------------------------------------------
    def tools(self, refresh: bool = False) -> list[PortableTool]:
        if self._tools is None or refresh:
            self._tools = load_manifest(self.manifest_path, self.local_override)
        return self._tools

    def get(self, name: str) -> PortableTool | None:
        for t in self.tools():
            if t.name == name:
                return t
        return None

    def manifest_hash(self) -> str:
        return manifest_hash(self.tools())

    def search(self, query: str = "") -> list[dict]:
        q = (query or "").strip().lower()
        installed = {r["name"]: r for r in self.list_installed()}
        out = []
        for t in self.tools():
            hay = " ".join([t.name, t.binary, t.description, " ".join(t.capabilities)]).lower()
            if q and q not in hay:
                continue
            d = t.to_dict()
            installed_meta = installed.get(t.name)
            system = shutil.which(t.binary or t.name)
            d.update({
                "installed": bool(installed_meta or system),
                "installed_portable": bool(installed_meta),
                "installed_version": (installed_meta or {}).get("version", ""),
                "executable": (installed_meta or {}).get("executable", "") or (system or ""),
                "installable": bool(t.sha256 and _SHA_RE.match(t.sha256) and t.version and
                                    t.source_url),
            })
            out.append(d)
        return out

    # -- installed state ---------------------------------------------------
    def _tool_dir(self, name: str) -> Path:
        if not _NAME_RE.match(name or ""):
            raise ValueError(f"invalid tool name: {name!r}")
        return self.root / name

    def _version_dir(self, name: str, version: str) -> Path:
        if not _NAME_RE.match(version or ""):
            raise ValueError(f"invalid tool version: {version!r}")
        return self._tool_dir(name) / version

    def _read_meta(self, vdir: Path) -> dict | None:
        p = vdir / ".installed.json"
        if not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def list_installed(self) -> list[dict]:
        if not self.root.is_dir():
            return []
        out = []
        for tdir in sorted(self.root.iterdir()):
            if not tdir.is_dir() or not _NAME_RE.match(tdir.name):
                continue
            for vdir in sorted(tdir.iterdir()):
                if not vdir.is_dir() or vdir.name.startswith("."):
                    continue
                meta = self._read_meta(vdir)
                if meta:
                    meta["path"] = str(vdir)
                    exe = Path(meta.get("executable") or "")
                    meta["present"] = bool(exe.is_file())
                    out.append(meta)
        return out

    def installed_for(self, name: str, version: str | None = None) -> dict | None:
        rows = [r for r in self.list_installed() if r.get("name") == name]
        if version:
            rows = [r for r in rows if r.get("version") == version]
        rows.sort(key=lambda r: (r.get("installed_at") or 0), reverse=True)
        return rows[0] if rows else None

    def executable(self, name: str, version: str | None = None) -> str:
        meta = self.installed_for(name, version)
        if meta and meta.get("present"):
            return meta.get("executable", "")
        return shutil.which((self.get(name).binary if self.get(name) else name) or name) or ""

    # -- PATH assembly / sandbox mapping ----------------------------------
    @staticmethod
    def _mapped_dir(path: str, root: str, backend: str) -> str:
        root_s = root.rstrip("/")
        p = str(path)
        if p.startswith(root_s):
            rel = p[len(root_s):]
            if backend == "bwrap":
                return "/tmp/tools" + rel
            if backend == "unshare":
                return "/opt" + rel
        return p

    def bin_dirs(self, names: list[str] | None = None) -> list[str]:
        dirs: list[str] = []
        rows = self.list_installed()
        if names is not None:
            allowed = {str(n) for n in names}
            rows = [r for r in rows if r.get("name") in allowed]
        for r in rows:
            exe = Path(r.get("executable") or "")
            if exe.is_file() and str(exe.parent) not in dirs:
                dirs.append(str(exe.parent))
        return dirs

    def path_env(self, names: list[str] | None = None, *, backend: str = "rlimit",
                 base_path: str | None = None) -> str:
        base = base_path or "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        dirs = [self._mapped_dir(d, str(self.root), backend) for d in self.bin_dirs(names)]
        key = lambda d: self._mapped_dir(d, str(self.root), backend)
        seen, ordered = set(), []
        for d in dirs + base.split(":"):
            if d and d not in seen:
                seen.add(d)
                ordered.append(d)
        return ":".join(ordered)

    def sandbox_env(self, names: list[str] | None = None, *, backend: str = "rlimit",
                    extra: dict | None = None) -> dict:
        env = dict(extra or {})
        env["PATH"] = self.path_env(names, backend=backend,
                                    base_path=env.get("PATH") or None)
        return env

    # -- search / list helpers --------------------------------------------
    def manifest_snapshot(self, names: list[str] | None = None) -> dict:
        """Reproducibility record for a task: manifest hash + pinned entries."""
        selected = self.tools()
        if names:
            wanted = set(names)
            selected = [t for t in selected if t.name in wanted]
        return {
            "manifest_sha256": self.manifest_hash(),
            "generated_at": time.time(),
            "tools": [{"name": t.name, "version": t.version, "sha256": t.sha256,
                       "source_url": t.source_url, "trust_tier": t.trust_tier,
                       "license": t.license, "pinned": bool(t.sha256 and _SHA_RE.match(t.sha256))}
                      for t in selected],
        }

    # -- verify ------------------------------------------------------------
    def verify(self, name: str, version: str | None = None, *,
               runner=None) -> dict:
        """Verify installation metadata, binary hash and manifest pin/verify_cmd."""
        t = self.get(name)
        meta = self.installed_for(name, version)
        out = {"name": name, "ok": False, "checks": {}, "errors": []}
        if not meta:
            out["errors"].append("not installed (portable)")
            system = shutil.which((t.binary if t else name) or name) or ""
            if system:
                out["checks"]["system_binary"] = system
                out["ok"] = True
                out["scope"] = "system"
                out["errors"] = []
                return out
            return out
        out["version"] = meta.get("version")
        out["path"] = meta.get("path")
        exe = Path(meta.get("executable") or "")
        out["checks"]["exists"] = exe.is_file()
        if not exe.is_file():
            out["errors"].append("binary missing")
            return out
        out["executable"] = str(exe)
        # Binary digest recorded at install time.
        try:
            h = hashlib.sha256()
            with exe.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            ok_bin = h.hexdigest() == (meta.get("binary_sha256") or "")
            out["checks"]["binary_sha256"] = ok_bin
            if not ok_bin:
                out["errors"].append("binary sha256 changed since installation")
        except OSError as e:
            out["errors"].append(f"binary unreadable: {e}")
        # Manifest pin consistency.
        if t and t.sha256:
            out["checks"]["manifest_pin"] = meta.get("archive_sha256") == t.sha256
            if not out["checks"]["manifest_pin"]:
                out["errors"].append("installed archive sha256 differs from manifest pin")
        if t and meta.get("manifest_entry_sha256"):
            out["checks"]["manifest_entry"] = (
                meta.get("manifest_entry_sha256") == _entry_hash(t))
            if not out["checks"]["manifest_entry"]:
                out["errors"].append("manifest entry changed since installation")
        if t and (t.signature_url or t.gpg_key_url):
            ok_sig = bool(meta.get("gpg_verified"))
            fp = str(meta.get("gpg_fingerprint") or "").upper()
            exp_fp = (t.gpg_key_fingerprint or "").replace(" ", "").upper()
            if ok_sig and exp_fp and not fp.endswith(exp_fp):
                ok_sig = False
            out["checks"]["gpg_signature"] = ok_sig
            if not ok_sig:
                out["errors"].append("manifest requires GPG verification but install has no valid signature record")
        # verify_cmd (version probe) — routed through sandbox when runner provided.
        verify_cmd = list((t.verify_cmd if t else []) or meta.get("verify_cmd") or [])
        if verify_cmd:
            argv = [str(exe), *[str(x) for x in verify_cmd]]
            try:
                if runner is not None:
                    res = runner(argv)
                    rc = int(getattr(res, "exit_code", res[0] if isinstance(res, tuple) else res))
                    text = getattr(res, "stdout", getattr(res, "stderr", "")) if not isinstance(res, tuple) else (res[1] if len(res) > 1 else "")
                    if not text:
                        text = getattr(res, "stderr", "") or ""
                    out["checks"]["verify_cmd"] = rc == 0
                    out["verify_output"] = str(text)[:300]
                else:
                    r = subprocess.run(argv, capture_output=True, text=True, timeout=10,
                                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                            "HOME": str(self.root)})
                    out["checks"]["verify_cmd"] = r.returncode == 0
                    out["verify_output"] = ((r.stdout or "") + (r.stderr or ""))[:300]
                if not out["checks"]["verify_cmd"]:
                    out["errors"].append("verify_cmd failed")
            except Exception as e:
                out["checks"]["verify_cmd"] = False
                out["errors"].append(f"verify_cmd error: {type(e).__name__}: {e}")
        out["ok"] = bool(out["checks"].get("exists") and not out["errors"])
        return out

    # -- install -----------------------------------------------------------
    def install(self, name: str, version: str | None = None, *, approved: bool = False,
                expected_sha256: str = "", force: bool = False) -> dict:
        """Download, verify, and extract a pinned portable tool. Fails closed."""
        t = self.get(name)
        if t is None:
            return {"status": "error", "name": name, "error": "tool not in manifest"}
        version = version or t.version
        base = {"name": name, "version": version, "manifest_sha256": self.manifest_hash()}
        # 1. Prefer an already-installed system tool (Kali/distro) or portable copy.
        installed = self.installed_for(name, version)
        if installed and not force:
            ex = Path(installed.get("executable") or "")
            if ex.is_file():
                return {**base, "status": "exists", "scope": "portable",
                        "executable": str(ex), "version": installed.get("version")}
        if installed and not force:
            installed = None
        if version != (t.version or "") or force:
            # pinned version mismatch means manifest must be updated; no silent drift
            if t.version and version != t.version:
                return {**base, "status": "error",
                        "error": f"requested version {version!r} is not pinned in manifest "
                                 f"(pinned: {t.version!r})"}
        if not installed and not force:
            sys_exe = shutil.which(t.binary or name)
            if sys_exe:
                return {**base, "status": "exists", "scope": "system", "executable": sys_exe}
        # 2. Validate pin and trust before any network or filesystem write.
        sha = (t.sha256 or "").strip().lower()
        if not sha or not _SHA_RE.match(sha):
            return {**base, "status": "unpinned",
                    "error": "tool entry has no pinned sha256; refusing to download. "
                             "Pin a direct release URL + sha256 in the manifest override "
                             "(data/tool_manifest_override.json) to enable installation.",
                    "pinned": False}
        if expected_sha256 and expected_sha256.strip().lower() != sha:
            return {**base, "status": "error", "error": "expected_sha256 does not match manifest pin"}
        if not t.version or not _NAME_RE.match(t.version):
            return {**base, "status": "error", "error": "manifest version is missing/invalid"}
        if not _NAME_RE.match(name):
            return {**base, "status": "error", "error": "invalid tool name"}
        try:
            _check_url(t.source_url, self.trusted_hosts, require_direct=True,
                       extract_mode=t.extract_mode)
        except TrustError as e:
            return {**base, "status": "error", "error": str(e)}
        if t.extract_mode not in ("zip", "tar.gz", "tgz", "tar.xz", "tar.bz2", "binary"):
            return {**base, "status": "error", "error": f"unsupported extract_mode: {t.extract_mode}"}
        if not approved:
            return {**base, "status": "needs-approval",
                    "plan": {"tool": name, "version": t.version, "source_url": t.source_url,
                             "sha256": sha, "size": t.size, "extract_mode": t.extract_mode,
                             "license": t.license, "trust_tier": t.trust_tier}}
        # 3. Download to temp file and verify BEFORE extraction.
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        tool_dir = self._tool_dir(name)
        tool_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_download = tempfile.mkstemp(prefix=".download-", dir=str(tool_dir))
        os.close(fd)
        tmp_dir = tool_dir / f".extract-{uuid.uuid4().hex[:10]}"
        try:
            max_bytes = int(t.size) if t.size and t.size > 0 else self.max_download_bytes
            max_bytes = min(max_bytes, self.max_download_bytes)
            try:
                got_sha, got_size, final_url = self._download(t.source_url, tmp_download, max_bytes)
            except IntegrityError as e:
                return {**base, "status": "rejected", "error": str(e)}
            except Exception as e:
                return {**base, "status": "download-failed",
                        "error": f"{type(e).__name__}: {e}"[:300]}
            # Never trust the downloader's reported digest/size: re-hash the
            # bytes that actually landed on disk before extracting anything.
            try:
                actual_sha = _file_sha256(Path(tmp_download))
                actual_size = os.path.getsize(tmp_download)
            except OSError as e:
                return {**base, "status": "rejected", "error": f"download unreadable: {e}"}
            if actual_sha.lower() != sha:
                return {**base, "status": "rejected",
                        "error": f"sha256 mismatch: expected {sha}, got {actual_sha}",
                        "expected_sha256": sha, "actual_sha256": actual_sha}
            if actual_size > max_bytes:
                return {**base, "status": "rejected",
                        "error": f"download size {actual_size} exceeds limit {max_bytes}"}
            if t.size and actual_size != int(t.size):
                return {**base, "status": "rejected",
                        "error": f"size mismatch: expected {t.size}, got {actual_size}"}
            if got_sha.lower() != actual_sha or got_size != actual_size:
                return {**base, "status": "rejected",
                        "error": "downloader result disagrees with on-disk bytes"}
            got_sha, got_size = actual_sha, actual_size
            # 3b. Optional publisher GPG signature verification (fail closed when
            # configured in the manifest; independent of the sha256 pin).
            gpg_info = {"ok": False, "fingerprint": ""}
            if t.signature_url or t.gpg_key_url:
                if not (t.signature_url and t.gpg_key_url):
                    return {**base, "status": "rejected",
                            "error": "GPG verification is incomplete: both signature_url and "
                                     "gpg_key_url are required in the manifest"}
                try:
                    _check_url(t.signature_url, self.trusted_hosts)
                    _check_url(t.gpg_key_url, self.trusted_hosts)
                    sig_bytes = self._fetch_bytes(t.signature_url, 1 << 20)
                    key_bytes = self._fetch_bytes(t.gpg_key_url, 1 << 20)
                    gpg_info = _verify_gpg_signature(tmp_download, sig_bytes, key_bytes,
                                                     t.gpg_key_fingerprint)
                except Exception as e:
                    gpg_info = {"ok": False, "fingerprint": "",
                                "error": f"{type(e).__name__}: {e}"[:200]}
                if not gpg_info.get("ok"):
                    return {**base, "status": "rejected",
                            "error": f"gpg signature verification failed: {gpg_info.get('error')}"}
            # 4. Extract into a temp dir, then atomically move into place.
            tmp_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
            try:
                rel_bin = self._extract(tmp_download, t, tmp_dir)
            except IntegrityError as e:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {**base, "status": "rejected", "error": str(e)}
            except Exception as e:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return {**base, "status": "extract-failed",
                        "error": f"{type(e).__name__}: {e}"[:300]}
            vdir = self._version_dir(name, t.version)
            old_backup = None
            if vdir.exists():
                backup = tool_dir / f".old-{uuid.uuid4().hex[:8]}"
                os.replace(vdir, backup)
                old_backup = backup
            os.replace(tmp_dir, vdir)
            if old_backup is not None:
                shutil.rmtree(old_backup, ignore_errors=True)
            exe = vdir / rel_bin
            try:
                exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
            binary_sha = _file_sha256(exe)
            meta = {
                "name": name, "version": t.version, "source_url": t.source_url,
                "final_url": final_url, "archive_sha256": got_sha, "size": got_size,
                "extract_mode": t.extract_mode, "rel_bin": str(rel_bin),
                "executable": str(exe.resolve()), "binary_sha256": binary_sha,
                "verify_cmd": list(t.verify_cmd or []), "license": t.license,
                "trust_tier": t.trust_tier, "repo": t.repo,
                "manifest_entry_sha256": _entry_hash(t),
                "manifest_sha256": self.manifest_hash(), "installed_at": time.time(),
                "gpg_verified": bool(gpg_info.get("ok")),
                "gpg_fingerprint": gpg_info.get("fingerprint", ""),
            }
            (vdir / ".installed.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            return {**base, "status": "installed", "executable": str(exe.resolve()),
                    "bin_dir": str(exe.parent.resolve()), "archive_sha256": got_sha,
                    "binary_sha256": binary_sha, "size": got_size, "path": str(vdir),
                    "trust_tier": t.trust_tier, "license": t.license,
                    "manifest_entry_sha256": meta["manifest_entry_sha256"]}
        finally:
            try:
                if os.path.exists(tmp_download):
                    os.unlink(tmp_download)
            except OSError:
                pass
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _fetch_bytes(self, url: str, max_bytes: int) -> bytes:
        fd, tmp = tempfile.mkstemp(prefix=".meta-", dir=str(self.root))
        os.close(fd)
        try:
            self._download(url, tmp, max_bytes)
            return Path(tmp).read_bytes()
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _download(self, url: str, dest: str, max_bytes: int) -> tuple[str, int, str]:
        """Invoke injected or default downloader and normalize its return."""
        if self.downloader is default_download:
            return default_download(url, dest, max_bytes=max_bytes,
                                    trusted_hosts=self.trusted_hosts)
        try:
            res = self.downloader(url, dest, max_bytes, self.trusted_hosts)
        except TypeError:
            res = self.downloader(url, dest, max_bytes)
        if isinstance(res, tuple) and len(res) >= 2:
            sha, size = str(res[0]), int(res[1])
            final_url = str(res[2]) if len(res) > 2 else url
            if not os.path.exists(dest):
                raise IntegrityError("downloader did not write destination file")
            if size > max_bytes:
                raise IntegrityError(f"download exceeds max size ({max_bytes} bytes)")
            return sha.lower(), size, final_url
        raise IntegrityError("downloader returned an unexpected result")

    def _extract(self, archive_path: str, t: PortableTool, dest: Path) -> Path:
        """Safely extract archive and locate the declared binary. Returns rel path."""
        mode = t.extract_mode
        if mode == "binary":
            rel = _safe_relpath(t.bin_path or t.binary or t.name)
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive_path, target)
            return target.relative_to(dest)
        extracted_bytes = 0
        if mode == "zip":
            with zipfile.ZipFile(archive_path) as zf:
                infos = zf.infolist()
                if len(infos) > 20_000:
                    raise IntegrityError("archive contains too many entries")
                for info in infos:
                    rel = _safe_relpath(info.filename)
                    if info.is_dir():
                        (dest / rel).mkdir(parents=True, exist_ok=True)
                        continue
                    umode = (info.external_attr >> 16) & 0o170000
                    if umode == stat.S_IFLNK:
                        raise IntegrityError(f"symlink entry rejected: {info.filename}")
                    if info.file_size > self.max_extract_bytes:
                        raise IntegrityError("archive member too large")
                    extracted_bytes += info.file_size
                    if extracted_bytes > self.max_extract_bytes:
                        raise IntegrityError("extracted size limit exceeded")
                    target = dest / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out, 65536)
        elif mode in ("tar.gz", "tgz", "tar.xz", "tar.bz2"):
            tar_mode = {"tar.gz": "r:gz", "tgz": "r:gz", "tar.xz": "r:xz",
                        "tar.bz2": "r:bz2"}[mode]
            with tarfile.open(archive_path, tar_mode) as tf:
                members = tf.getmembers()
                if len(members) > 20_000:
                    raise IntegrityError("archive contains too many entries")
                for m in members:
                    rel = _safe_relpath(m.name)
                    if m.isdir():
                        (dest / rel).mkdir(parents=True, exist_ok=True)
                        continue
                    if not m.isfile():
                        raise IntegrityError(f"non-regular tar entry rejected: {m.name}")
                    if m.size > self.max_extract_bytes:
                        raise IntegrityError("archive member too large")
                    extracted_bytes += m.size
                    if extracted_bytes > self.max_extract_bytes:
                        raise IntegrityError("extracted size limit exceeded")
                    target = dest / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(m)
                    if src is None:
                        raise IntegrityError(f"cannot read archive member: {m.name}")
                    with src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out, 65536)
        else:
            raise IntegrityError(f"unsupported extract_mode: {mode}")
        # Locate declared binary inside extracted tree.
        declared = str(t.bin_path or t.binary or t.name).replace("\\", "/").lstrip("./")
        cand = (dest / _safe_relpath(declared)) if declared else None
        if cand is not None and cand.is_file():
            return cand.relative_to(dest)
        base = Path(declared).name if declared else (t.binary or t.name)
        matches = sorted(p for p in dest.rglob(base) if p.is_file())
        if len(matches) == 1:
            return matches[0].relative_to(dest)
        if not matches:
            raise IntegrityError(f"declared binary not found in archive: {declared!r}")
        # Prefer shallowest path if multiple (e.g. docs + binary).
        matches.sort(key=lambda p: (len(p.relative_to(dest).parts), str(p)))
        return matches[0].relative_to(dest)

    # -- remove ------------------------------------------------------------
    def remove(self, name: str, version: str | None = None) -> dict:
        try:
            tdir = self._tool_dir(name)
        except ValueError as e:
            return {"status": "error", "error": str(e)}
        root_res = self.root.resolve()
        removed: list[str] = []
        if version:
            try:
                vdir = self._version_dir(name, version)
            except ValueError as e:
                return {"status": "error", "error": str(e)}
            targets = [vdir] if vdir.is_dir() else []
        else:
            targets = [vdir for vdir in tdir.iterdir()
                       if vdir.is_dir() and not vdir.name.startswith(".")] if tdir.is_dir() else []
        for vdir in targets:
            rp = vdir.resolve()
            if root_res not in rp.parents or rp == root_res:
                return {"status": "error", "error": "refusing to delete outside tool root"}
            shutil.rmtree(rp)
            removed.append(str(rp))
        try:
            if tdir.is_dir() and not any(tdir.iterdir()):
                tdir.rmdir()
        except OSError:
            pass
        return {"status": "removed" if removed else "not-installed", "name": name,
                "version": version or "", "removed": removed}


def _entry_hash(t: PortableTool) -> str:
    return hashlib.sha256(json.dumps(t.to_dict(), sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
