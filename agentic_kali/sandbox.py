"""Native Linux execution sandbox — no Docker, no daemon, no root required.

Backends are probed once and chosen in order of containment strength:

1. ``bubblewrap`` (bwrap): unprivileged user + mount + pid + ipc + uts (+ net)
   namespaces, read-only ``/``, hidden ``/home``, ``/root``, private tmpfs
   ``/tmp``, a single writable per-task scratch directory bound at
   ``/tmp/work``, all capabilities dropped, ``--die-with-parent``.
2. ``firejail``: seccomp + capability drop + private home/scratch (when the
   host has a working setuid firejail).
3. ``unshare`` (util-linux): user+mount+pid(+net) namespaces with the root
   filesystem remounted read-only inside the namespace, private tmpfs over
   /tmp, /home, /root, /var/tmp, /run and /dev/shm, and the scratch dir
   bind-mounted read/write at /mnt. Writes outside the workspace either fail
   or land in per-invocation tmpfs that disappears with the namespace.
4. ``rlimit``: last-resort process isolation — private scratch cwd/HOME/TMPDIR,
   ``resource.setrlimit`` caps, new session, process-group kill.  Used only
   when the kernel forbids unprivileged namespaces (e.g. userns disabled).

Every invocation receives: validated argv array (never shell=True), scrubbed
environment, wall-clock timeout with process-group SIGKILL, bounded output
(memory O(cap), never buffered unboundedly), streaming SHA-256 hashes and a
fresh scratch workspace.  There is deliberately no "disabled" mode.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import cgroup as _cgroup
from . import landlock as _landlock
from . import seccomp as _seccomp

BACKENDS = ("bwrap", "firejail", "unshare", "rlimit")
ISOLATION_LEVELS = {
    "bwrap": "strong",
    "firejail": "strong",
    "unshare": "medium",
    "rlimit": "degraded",
    "failed": "none",
}

_ENV_KEEP = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Explicit backend pin is allowed for diagnostics, but only within the known
# safe backends (no "none"/"off" switch exists).
_ENV_BACKEND = "AGENTIC_KALI_SANDBOX_BACKEND"


@dataclass
class SandboxLimits:
    """Resource bounds forwarded to the child via setrlimit."""
    cpu_seconds: int = 0        # 0 -> derived from wall-clock timeout
    nofile: int = 1024          # open file descriptors
    fsize_mb: int = 512         # max file size written by the child
    address_space_mb: int = 0   # 0 = unset (Go/Rust tools reserve huge virtual ranges)
    nproc: int = 0              # 0 = unset (RLIMIT_NPROC is per-UID, not per-process)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SandboxResult:
    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    truncated: bool = False
    backend: str = ""
    workspace: str = ""
    sandbox_workspace: str = ""
    stdout_sha256: str = ""
    stderr_sha256: str = ""
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    limits_applied: list[str] = field(default_factory=list)
    network: bool = False
    error: str = ""
    trace_id: str = ""
    isolation: str = "unknown"
    isolation_details: list[str] = field(default_factory=list)
    degraded: bool = False
    egress_enforcement: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Backend detection (cached per resolved binary path)
# ---------------------------------------------------------------------------
_PROBE_CACHE: dict[tuple, bool] = {}


def _run_probe(argv: list[str], timeout: float = 5.0) -> bool:
    try:
        r = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout, check=False)
        return r.returncode == 0
    except Exception:
        return False


def _probe_bwrap(exe: str) -> bool:
    return _run_probe([
        exe, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-user",
        "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true",
    ])


def _probe_firejail(exe: str) -> bool:
    return _run_probe([exe, "--quiet", "--noprofile", "--", "/bin/true"])


def _probe_unshare(exe: str) -> bool:
    return _run_probe([exe, "--user", "--map-root-user", "--mount", "--pid", "--fork",
                       "--mount-proc", "/bin/true"])


def detect_backend(force: bool = False, exclude: tuple[str, ...] = ()) -> str:
    """Return the strongest working backend. Cached probes keep this O(1)."""
    pinned = (os.environ.get(_ENV_BACKEND) or "").strip().lower()
    candidates: list[str]
    if pinned in BACKENDS:
        candidates = [pinned]
    else:
        candidates = list(BACKENDS)
    probes = {
        "bwrap": ("bwrap", _probe_bwrap),
        "firejail": ("firejail", _probe_firejail),
        "unshare": ("unshare", _probe_unshare),
    }
    for name in candidates:
        if name in exclude:
            continue
        if name == "rlimit":
            return "rlimit"
        bin_name, probe = probes[name]
        exe = shutil.which(bin_name)
        if not exe:
            continue
        key = (name, exe)
        ok = _PROBE_CACHE.get(key)
        if ok is None or force:
            ok = probe(exe)
            _PROBE_CACHE[key] = ok
        if ok:
            return name
    return "rlimit"


def backend_report() -> dict:
    """Human/doctor friendly view of every backend's availability."""
    out = {}
    for name in ("bwrap", "firejail", "unshare", "rlimit"):
        if name == "rlimit":
            out[name] = {"available": True, "path": "builtin"}
            continue
        exe = shutil.which(name) or ""
        ok = False
        if exe:
            probe = {"bwrap": _probe_bwrap, "firejail": _probe_firejail,
                     "unshare": _probe_unshare}[name]
            key = (name, exe)
            ok = _PROBE_CACHE.get(key)
            if ok is None:
                ok = probe(exe)
                _PROBE_CACHE[key] = ok
        out[name] = {"available": bool(ok), "path": exe}
    out["selected"] = detect_backend()
    out["pinned"] = (os.environ.get(_ENV_BACKEND) or "").strip().lower()
    out["isolation_levels"] = dict(ISOLATION_LEVELS)
    out["selected_isolation"] = ISOLATION_LEVELS.get(out["selected"], "unknown")
    out["layers"] = {
        "seccomp": bool(_seccomp.available()),
        "landlock_abi": _landlock.abi_version(),
        "cgroup_v2_delegated": bool(_cgroup.available()),
    }
    return out


# ---------------------------------------------------------------------------
# argv builders per backend
# ---------------------------------------------------------------------------
def _clean_path_list(v) -> list[str]:
    if not v:
        return []
    if isinstance(v, (str, os.PathLike)):
        return [str(v)]
    return [str(x) for x in v]


class SandboxRunner:
    """Runs argv arrays inside the best available native sandbox."""

    SBX_WORK_BWRAP = "/tmp/work"
    SBX_WORK_UNSHARE = "/mnt"
    SBX_TOOLS_BWRAP = "/tmp/tools"
    SBX_TOOLS_UNSHARE = "/opt"

    def __init__(self, *, runs_root: str | Path | None = None,
                 max_output_bytes: int = 1_000_000, backend: str | None = None,
                 tools_root: str | Path | None = None, limits: SandboxLimits | None = None,
                 default_timeout: float = 60.0):
        self.runs_root = Path(runs_root) if runs_root else None
        self.max_output_bytes = max(1024, int(max_output_bytes or 1_000_000))
        self.pinned_backend = backend if backend in BACKENDS else None
        self.tools_root = str(Path(tools_root).resolve()) if tools_root else ""
        self.limits = limits or SandboxLimits()
        self.default_timeout = float(default_timeout or 60.0)
        self._backend_exclusion: tuple[str, ...] = ()

    # -- workspaces --------------------------------------------------------
    def _runs_dir(self) -> Path:
        if self.runs_root is not None:
            base = self.runs_root
        else:
            base = Path(os.environ.get("AGENTIC_KALI_RUNS_DIR") or
                        (Path(os.environ.get("AGENTIC_KALI_DATA_DIR") or Path.cwd() / "data") / "runs"))
        base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        return base

    def create_workspace(self, name: str | None = None) -> Path:
        """Per-invocation writable scratch dir with a unique, fs-safe name."""
        label = "".join(ch for ch in (name or "") if ch.isalnum() or ch in "-_")[:32]
        ws = self._runs_dir() / f"{label + '-' if label else ''}{uuid.uuid4().hex[:12]}"
        ws.mkdir(mode=0o700, parents=False, exist_ok=False)
        return ws

    # -- backend selection -------------------------------------------------
    def backend(self) -> str:
        pinned = self.pinned_backend or (os.environ.get(_ENV_BACKEND) or "").strip().lower()
        if pinned in BACKENDS:
            # Explicit pin still validates external binaries can actually run.
            if pinned == "rlimit":
                return "rlimit"
            exe = shutil.which(pinned)
            if exe:
                probe = {"bwrap": _probe_bwrap, "firejail": _probe_firejail,
                         "unshare": _probe_unshare}[pinned]
                key = (pinned, exe)
                ok = _PROBE_CACHE.get(key)
                if ok is None:
                    ok = probe(exe)
                    _PROBE_CACHE[key] = ok
                if ok:
                    return pinned
        return detect_backend(exclude=self._backend_exclusion)

    # -- environment -------------------------------------------------------
    def build_env(self, home: str, tmpdir: str, extra: dict | None = None) -> dict:
        env = {k: os.environ[k] for k in _ENV_KEEP if os.environ.get(k)}
        env.setdefault("PATH", _DEFAULT_PATH)
        env["HOME"] = home
        env["TMPDIR"] = tmpdir
        env["TMP"] = tmpdir
        env["TEMP"] = tmpdir
        env.setdefault("LANG", "C.UTF-8")
        env["USER"] = os.environ.get("USER", "user")
        env["LOGNAME"] = env["USER"]
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for k, v in (extra or {}).items():
            if v is None:
                continue
            # Never let a caller smuggle in non-string env values.
            env[str(k)] = str(v)
        return env

    # -- argv mapping ------------------------------------------------------
    def _map_tools_argv(self, argv: list[str], backend: str) -> list[str]:
        if not argv or not self.tools_root:
            return list(argv)
        root = self.tools_root.rstrip("/")
        mapped = {
            "bwrap": self.SBX_TOOLS_BWRAP,
            "unshare": self.SBX_TOOLS_UNSHARE,
        }.get(backend)
        if not mapped:
            return list(argv)
        first = str(argv[0])
        if first == root or first.startswith(root + "/"):
            return [mapped + first[len(root):], *argv[1:]]
        return list(argv)

    def _ro_binds(self, ro_binds) -> list[tuple[str, str]]:
        out = []
        for item in ro_binds or []:
            if not item:
                continue
            if isinstance(item, (str, os.PathLike)):
                host = str(Path(item).resolve())
                out.append((host, host))
            else:
                host, target = str(item[0]), str(item[1])
                out.append((str(Path(host).resolve()), target))
        return out

    def _bwrap_argv(self, exe: str, argv: list[str], *, workspace: Path,
                    network: bool, ro_binds: list[tuple[str, str]]) -> tuple[list[str], str]:
        cmd = [
            exe, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-user",
            "--unshare-ipc", "--unshare-uts", "--cap-drop", "ALL",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/home", "--tmpfs", "/root", "--tmpfs", "/tmp",
            "--tmpfs", "/var/tmp",
        ]
        if not network:
            cmd.append("--unshare-net")
        if self.tools_root and os.path.isdir(self.tools_root):
            cmd += ["--ro-bind", self.tools_root, self.SBX_TOOLS_BWRAP]
        for i, (host, target) in enumerate(ro_binds):
            # Everything under /tmp is writable tmpfs; create a dedicated
            # read-only bind mount for each extra host path.
            sbx = f"/tmp/ro{i}" if target in ("", "/") else f"/tmp/ro{i}"
            if target and target.startswith("/"):
                # Caller-provided targets are ignored unless rooted at /tmp to
                # avoid mount-point creation failures on the read-only rootfs.
                if target.startswith("/tmp/"):
                    sbx = target
            if os.path.exists(host):
                cmd += ["--ro-bind", host, sbx]
        cmd += ["--bind", str(workspace), self.SBX_WORK_BWRAP,
                "--chdir", self.SBX_WORK_BWRAP, "--"]
        cmd += self._map_tools_argv(argv, "bwrap")
        return cmd, self.SBX_WORK_BWRAP

    def _unshare_argv(self, exe: str, argv: list[str], *, workspace: Path,
                      network: bool, ro_binds: list[tuple[str, str]]) -> tuple[list[str], str]:
        # Enforce real filesystem write confinement inside the mount namespace:
        #   1. make the mount tree private so read-only remounts never propagate
        #      back to the host namespace;
        #   2. overlay host scratch/home trees with fresh per-invocation tmpfs
        #      (open the workspace fd first so it survives the /tmp overlay);
        #   3. bind the workspace fd rw at /mnt and the managed tool root ro at
        #      /opt;
        #   4. remount the root, /dev and /sys read-only.
        # Any step that cannot be enforced exits 111, which the parent treats as
        # a startup failure and falls through to the Landlock-backed rlimit tier
        # (or refuses to run) rather than silently running under-contained.
        script = (
            'ws="$1"; tools="$2"; shift 2; '
            'exec 3< "$ws" || exit 111; '
            'mount --make-rprivate / || exit 111; '
            'for d in /tmp /home /root /var/tmp /run /dev/shm; do '
            'if [ -d "$d" ] && [ ! -L "$d" ]; then '
            'mount -t tmpfs -o mode=1777 tmpfs "$d" || exit 111; fi; done; '
            'mount --bind /proc/self/fd/3 /mnt || exit 111; '
            'if [ -n "$tools" ]; then '
            'if [ ! -d /opt ] || [ -L /opt ]; then exit 111; fi; '
            'mount --bind "$tools" /opt || exit 111; '
            'mount -o remount,bind,ro /opt || exit 111; fi; '
            'mount --make-rprivate /dev 2>/dev/null; '
            'mount -o remount,bind,ro /dev 2>/dev/null || exit 111; '
            'mount --make-rprivate /sys 2>/dev/null; '
            'mount -o remount,bind,ro /sys 2>/dev/null || true; '
            'mount -o remount,bind,ro / || exit 111; '
            'cd /mnt || exit 111; exec "$@"'
        )
        tools = self.tools_root if (self.tools_root and os.path.isdir(self.tools_root)) else ""
        cmd = [exe, "--user", "--map-root-user", "--mount", "--pid", "--fork",
               "--mount-proc"]
        if not network:
            cmd.append("--net")
        cmd += ["--", "sh", "-c", script, "sh", str(workspace), tools]
        cmd += self._map_tools_argv(argv, "unshare")
        return cmd, self.SBX_WORK_UNSHARE

    def _firejail_argv(self, exe: str, argv: list[str], *, workspace: Path,
                       network: bool, ro_binds: list[tuple[str, str]]) -> tuple[list[str], str]:
        cmd = [exe, "--quiet", "--noprofile", "--caps.drop=all", "--seccomp",
               f"--private={workspace}", "--cwd=" + str(workspace)]
        if not network:
            cmd.append("--net=none")
        if self.tools_root and os.path.isdir(self.tools_root):
            cmd += [f"--ro-bind={self.tools_root},{self.tools_root}"]
        for host, _target in ro_binds:
            cmd += [f"--ro-bind={host},{host}"]
        cmd += ["--", *argv]
        return cmd, str(workspace)

    def _rlimit_argv(self, argv: list[str], *, workspace: Path,
                     network: bool, ro_binds) -> tuple[list[str], str]:
        # No namespace available: isolation = scratch cwd/HOME/TMPDIR + rlimits
        # + new session + scrubbed env + bounded output + process-group kill.
        return list(argv), str(workspace)

    # -- rlimits -----------------------------------------------------------
    @staticmethod
    def _preexec(limits: SandboxLimits, timeout: float, *,
                 workspace: str | None = None, block_network: bool = False,
                 use_landlock: bool = False, use_seccomp: bool = False,
                 marker: str | None = None) -> tuple[object, list[str]]:
        applied = ["rlimit:nofile", "rlimit:fsize", "rlimit:cpu"]
        cpu = int(limits.cpu_seconds or 0) or max(1, int(math.ceil(timeout)) + 2)
        applied[2] = f"rlimit:cpu={cpu}"
        nofile = max(16, int(limits.nofile or 0))
        fsize = max(1, int(limits.fsize_mb or 0)) * 1024 * 1024
        as_mb = max(0, int(limits.address_space_mb or 0))
        nproc = max(0, int(limits.nproc or 0))
        if as_mb:
            applied.append(f"rlimit:as={as_mb}MB")
        if nproc:
            applied.append(f"rlimit:nproc={nproc}")

        def _limit(res, soft, hard=None):
            try:
                cur_soft, cur_hard = resource.getrlimit(res)
                hard = soft if hard is None else hard
                if cur_hard != resource.RLIM_INFINITY:
                    soft = min(soft, cur_hard)
                    hard = min(hard, cur_hard)
                if cur_soft != resource.RLIM_INFINITY:
                    soft = min(soft, cur_soft if cur_soft < hard else hard)
                resource.setrlimit(res, (soft, hard))
            except (ValueError, OSError):
                pass

        def _fail_containment(layer: str) -> None:
            # A required containment layer could not be installed.  Fail closed:
            # record why (so the parent can refuse the result) and exit before
            # exec so the target binary never runs unconfined.
            if marker:
                try:
                    with open(marker, "w", encoding="utf-8") as fh:
                        fh.write(layer)
                except OSError:
                    pass
            os._exit(125)

        def fn():  # runs in the forked child before exec
            _limit(resource.RLIMIT_CPU, cpu, cpu + 2)
            _limit(resource.RLIMIT_NOFILE, nofile, nofile)
            _limit(resource.RLIMIT_FSIZE, fsize, fsize)
            if as_mb:
                b = as_mb * 1024 * 1024
                _limit(resource.RLIMIT_AS, b, b)
            if nproc:
                _limit(resource.RLIMIT_NPROC, nproc, nproc)
            # Defense in depth for the degraded rlimit tier: Landlock confines
            # filesystem writes to the workspace, seccomp blocks dangerous
            # syscalls and (unless network is explicitly enabled) inet sockets.
            # If either required layer fails to install we refuse to execute
            # instead of running with a false sense of protection.
            if use_landlock:
                if not workspace:
                    _fail_containment("landlock:no-workspace")
                try:
                    ok = _landlock.apply_landlock(workspace)
                except Exception:
                    ok = False
                if not ok:
                    _fail_containment("landlock:fs")
            if use_seccomp:
                try:
                    ok = _seccomp.apply_filter(block_network=block_network)
                except Exception:
                    ok = False
                if not ok:
                    _fail_containment("seccomp:bpf")
        return fn, applied

    # -- output draining ---------------------------------------------------
    async def _drain(self, stream, cap: int) -> tuple[bytes, int, bool]:
        buf = bytearray()
        total = 0
        truncated = False
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            room = cap - len(buf)
            if room > 0:
                part = chunk[:room]
                buf.extend(part)
                if len(part) < len(chunk):
                    truncated = True
            else:
                truncated = True
        return bytes(buf), total, truncated

    # -- seccomp helper for namespace backends -----------------------------
    @staticmethod
    def _write_seccomp_helper(ws: Path, sbx_ws: str, block_network: bool) -> tuple[list[str], Path] | None:
        """Write a tiny in-workspace exec helper that installs seccomp then execs.

        bwrap/unshare cannot have the filter installed in the parent pre-exec
        hook (it would block bwrap's own mount/unshare syscalls), so the filter
        is installed inside the sandbox immediately before the target exec.
        """
        if not _seccomp.available():
            return None
        try:
            src = Path(__file__).with_name("seccomp.py").read_text(encoding="utf-8")
            hdir = ws / ".sbx"
            hdir.mkdir(mode=0o700, exist_ok=True)
            (hdir / "seccomp.py").write_text(src, encoding="utf-8")
            script = (
                "import os, sys\n"
                "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
                "import seccomp\n"
                "flag = sys.argv[1] if len(sys.argv) > 1 else '--block-net'\n"
                "args = sys.argv[2:]\n"
                "if args and args[0] == '--':\n"
                "    args = args[1:]\n"
                "if not args:\n"
                "    raise SystemExit(2)\n"
                "seccomp.apply_filter(block_network=(flag != '--allow-net'))\n"
                "os.execvp(args[0], args)\n"
            )
            (hdir / "exec.py").write_text(script, encoding="utf-8")
        except OSError:
            return None
        py = sys.executable if os.path.isabs(sys.executable) else (shutil.which("python3") or "python3")
        flag = "--allow-net" if not block_network else "--block-net"
        return [py, f"{sbx_ws}/.sbx/exec.py", flag, "--"], hdir

    @staticmethod
    def _cleanup_seccomp_helper(hdir: Path | None) -> None:
        if hdir is None:
            return
        try:
            shutil.rmtree(hdir, ignore_errors=True)
        except OSError:
            pass

    # -- main entry --------------------------------------------------------
    async def run(self, argv: list[str], *, timeout: float | None = None,
                  network: bool = False, workspace: str | Path | None = None,
                  env: dict | None = None, stdin_data: bytes | None = None,
                  ro_binds: list | None = None, cwd_label: str = "",
                  max_output_bytes: int | None = None) -> SandboxResult:
        if not argv:
            raise ValueError("empty argv")
        if not all(isinstance(a, str) for a in argv):
            argv = [str(a) for a in argv]
        tmo = float(timeout if timeout is not None else self.default_timeout)
        tmo = max(0.05, tmo)
        cap = int(max_output_bytes or self.max_output_bytes)
        ws = Path(workspace) if workspace else self.create_workspace(cwd_label)
        ws = ws.resolve()
        ws.mkdir(parents=True, exist_ok=True)
        own_ws = workspace is None
        ro = self._ro_binds(ro_binds)

        backend = self.backend()
        pinned = self.pinned_backend or (os.environ.get(_ENV_BACKEND) or "").strip().lower()
        if pinned in BACKENDS:
            # Explicit operator pin (e.g. for tests/diagnostics): never silently
            # jump to a different backend; report failure instead.
            attempts = [backend]
        else:
            attempts = [backend] + [b for b in BACKENDS if b != backend and b not in self._backend_exclusion]
        last_err = ""
        result: SandboxResult | None = None
        exe_map = {"bwrap": shutil.which("bwrap"), "firejail": shutil.which("firejail"),
                   "unshare": shutil.which("unshare")}
        ll_ok = bool(_landlock.available())
        sc_ok = bool(_seccomp.available())
        for be in attempts:
            if be != "rlimit" and not exe_map.get(be):
                continue
            if be == "rlimit":
                # The rlimit tier is only safe when its containment layers are
                # actually enforceable: Landlock (filesystem write confinement)
                # and, when network is disabled, seccomp (inet socket denial).
                # If either is unavailable we refuse to run rather than fall
                # back to an unconfined process with a false sense of safety.
                missing = []
                if not ll_ok:
                    missing.append("landlock:fs")
                if not network and not sc_ok:
                    missing.append("seccomp:net-deny")
                if missing:
                    last_err = ("degraded rlimit tier cannot enforce required containment ("
                                + ", ".join(missing) + "); refusing to run")
                    result = SandboxResult(
                        argv=list(argv), exit_code=-1, stdout="", stderr="",
                        duration_s=0.0, timed_out=False, truncated=False,
                        backend=be, workspace=str(ws), sandbox_workspace="",
                        limits_applied=[], network=network, error=last_err,
                        isolation="degraded", isolation_details=["refused:unsafe-degraded"],
                        degraded=True, egress_enforcement="none")
                    break
            helper_dir: Path | None = None
            marker_path = ws / f".sbx-unsafe-{uuid.uuid4().hex[:8]}"
            cg: "_cgroup.CgroupV2 | None" = None
            try:
                if be == "bwrap":
                    cmd, sbx_ws = self._bwrap_argv(exe_map["bwrap"], argv, workspace=ws,
                                                   network=network, ro_binds=ro)
                elif be == "unshare":
                    cmd, sbx_ws = self._unshare_argv(exe_map["unshare"], argv, workspace=ws,
                                                     network=network, ro_binds=ro)
                elif be == "firejail":
                    cmd, sbx_ws = self._firejail_argv(exe_map["firejail"], argv, workspace=ws,
                                                      network=network, ro_binds=ro)
                else:
                    cmd, sbx_ws = self._rlimit_argv(argv, workspace=ws, network=network, ro_binds=ro)
            except OSError as e:
                last_err = f"{type(e).__name__}: {e}"
                self._backend_exclusion += (be,)
                continue
            # Namespace backends: install seccomp inside the sandbox through a
            # tiny in-workspace exec helper (firejail already applies seccomp).
            if be in ("bwrap", "unshare") and sc_ok:
                helper = self._write_seccomp_helper(ws, sbx_ws, block_network=not network)
                if helper is not None:
                    prefix, helper_dir = helper
                    cmd = cmd[: len(cmd) - len(self._map_tools_argv(argv, be))] + prefix + \
                        self._map_tools_argv(argv, be)
            home = sbx_ws if be in ("firejail", "rlimit") else "/tmp"
            env_final = self.build_env(home=home, tmpdir="/tmp" if be != "rlimit" else sbx_ws,
                                       extra=env)
            preexec, limits_applied = self._preexec(
                self.limits, tmo,
                workspace=sbx_ws if be == "rlimit" else None,
                block_network=not network,
                use_landlock=(be == "rlimit" and ll_ok),
                use_seccomp=(be == "rlimit" and sc_ok),
                marker=str(marker_path) if be == "rlimit" else None)
            if be == "rlimit" and ll_ok:
                limits_applied.append("landlock:fs")
            if sc_ok:
                limits_applied.append("seccomp:bpf")
                if not network:
                    limits_applied.append("seccomp:net-deny")
            t0 = time.monotonic()
            proc = None
            timed_out = False
            err = ""
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    env=env_final, start_new_session=True, preexec_fn=preexec,
                    cwd=(sbx_ws if be == "rlimit" else None))
                # Best-effort cgroup v2 delegation for any backend.
                if _cgroup.available():
                    cg = _cgroup.CgroupV2(memory_mb=int(self.limits.address_space_mb or 0),
                                          pids_max=int(self.limits.nproc or 0))
                    if cg.create() and cg.attach(proc.pid):
                        limits_applied.extend(cg.applied)
                    else:
                        cg.cleanup()
                        cg = None
            except Exception as e:
                last_err = f"{type(e).__name__}: {e}"
                self._backend_exclusion += (be,)
                self._cleanup_seccomp_helper(helper_dir)
                if cg is not None:
                    cg.cleanup()
                continue
            out_task = asyncio.create_task(self._drain(proc.stdout, cap))
            err_task = asyncio.create_task(self._drain(proc.stderr, cap))
            if stdin_data is not None and proc.stdin is not None:
                try:
                    proc.stdin.write(stdin_data)
                    await proc.stdin.drain()
                except Exception:
                    pass
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=tmo)
            except asyncio.TimeoutError:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except Exception:
                    pass
            except asyncio.CancelledError:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
                raise
            try:
                out_b, out_n, out_tr = await asyncio.wait_for(out_task, timeout=5.0)
            except Exception:
                out_b, out_n, out_tr = b"", 0, False
            try:
                err_b, err_n, err_tr = await asyncio.wait_for(err_task, timeout=5.0)
            except Exception:
                err_b, err_n, err_tr = b"", 0, False
            dur = round(time.monotonic() - t0, 3)
            rc = proc.returncode if proc.returncode is not None else -1
            if cg is not None:
                cg.cleanup()
            self._cleanup_seccomp_helper(helper_dir)
            # A child that refused to exec because a required containment layer
            # failed to install must never be reported as a normal result.
            if be == "rlimit" and marker_path.exists():
                try:
                    failed_layer = marker_path.read_text(encoding="utf-8").strip()
                except OSError:
                    failed_layer = "unknown"
                try:
                    marker_path.unlink()
                except OSError:
                    pass
                last_err = (f"sandbox containment layer failed ({failed_layer}); "
                            "refusing to run unconfined")
                result = SandboxResult(
                    argv=list(argv), exit_code=-1, stdout="", stderr="",
                    duration_s=round(time.monotonic() - t0, 3), timed_out=False,
                    truncated=False, backend=be, workspace=str(ws),
                    sandbox_workspace=sbx_ws, limits_applied=[],
                    stdout_sha256=hashlib.sha256(b"").hexdigest(),
                    stderr_sha256=hashlib.sha256(b"").hexdigest(),
                    network=network, error=last_err, isolation="degraded",
                    isolation_details=["refused:unsafe-degraded"], degraded=True,
                    egress_enforcement="none")
                break
            # bwrap/unshare start-up failures (e.g. userns blocked by policy)
            # surface as an immediate non-zero exit with a diagnostic on stderr.
            # Fall through to a weaker backend only for those known signatures.
            if rc != 0 and not timed_out and not out_b and be in ("bwrap", "unshare", "firejail"):
                err_txt = err_b.decode(errors="replace")
                low = err_txt.lower()
                # Only wrapper start-up signatures may trigger fallback. Generic
                # "Operation not permitted"/"Permission denied" text can come
                # from the sandboxed child itself (e.g. seccomp EPERM) and must
                # never cause a silent downgrade to a weaker backend.
                startup_fail = (
                    err_txt.startswith("bwrap:")
                    or err_txt.startswith("unshare:")
                    or "unshare failed" in low
                    or "no permissions to create" in low
                    or (be == "unshare" and rc == 111)
                    or ("firejail" in low and "sandbox" in low)
                )
                if startup_fail:
                    last_err = err_txt.strip()[:300]
                    self._backend_exclusion += (be,)
                    continue
            ns = []
            if be == "bwrap":
                ns = ["ns:user", "ns:mount", "ns:pid", "ns:ipc", "ns:uts", "cap-drop:all"]
                if not network:
                    ns.append("ns:net")
            elif be == "unshare":
                ns = ["ns:user", "ns:mount", "ns:pid", "fs:ro-root",
                      "fs:writes=workspace+private-tmpfs"]
                if not network:
                    ns.append("ns:net")
            elif be == "firejail":
                ns = ["caps:drop=all", "seccomp"]
                if not network:
                    ns.append("net:none")
            details = list(ns) + list(limits_applied)
            if be != backend:
                details.insert(0, f"fallback:from={backend}")
            iso = ISOLATION_LEVELS.get(be, "unknown")
            result = SandboxResult(
                argv=list(argv), exit_code=rc,
                stdout=out_b.decode(errors="replace"),
                stderr=err_b.decode(errors="replace"),
                duration_s=dur, timed_out=timed_out,
                truncated=bool(out_tr or err_tr), backend=be,
                workspace=str(ws), sandbox_workspace=sbx_ws,
                stdout_sha256=hashlib.sha256(out_b).hexdigest(),
                stderr_sha256=hashlib.sha256(err_b).hexdigest(),
                stdout_bytes=out_n, stderr_bytes=err_n,
                limits_applied=details, network=network,
                error=("timed out" if timed_out else err),
                isolation=iso, isolation_details=details,
                degraded=(iso == "degraded"),
                egress_enforcement=("netns" if (not network and be in ("bwrap", "unshare", "firejail"))
                                    else ("seccomp-net-deny" if not network else "proxy-or-scope")),
            )
            break
        if result is None:
            # Even the rlimit backend failed to spawn (e.g. argv[0] missing).
            result = SandboxResult(
                argv=list(argv), exit_code=-1, stdout="", stderr="",
                duration_s=0.0, backend="failed", workspace=str(ws),
                sandbox_workspace="", limits_applied=[], network=network,
                error=last_err or "failed to start sandboxed process",
                isolation="none", degraded=True)
            if own_ws:
                shutil.rmtree(ws, ignore_errors=True)
        return result

    async def run_shell(self, command: str, *, timeout: float | None = None,
                        network: bool = False, workspace: str | Path | None = None,
                        env: dict | None = None, cwd_label: str = "shell") -> SandboxResult:
        """Run a shell command inside the sandbox (argv array: bash -lc <cmd>)."""
        return await self.run(["bash", "-lc", command], timeout=timeout, network=network,
                              workspace=workspace, env=env, cwd_label=cwd_label)

    async def run_interactive(self, argv: list[str], *, timeout: float | None = None,
                              network: bool = True, workspace: str | Path | None = None,
                              env: dict | None = None,
                              cwd_label: str = "interactive") -> SandboxResult:
        """Run an argv with the operator's TTY inherited (for native sudo prompts).

        Unprivileged user-namespace backends (bwrap/unshare) cannot execute a
        setuid ``sudo`` binary, so this path uses the rlimit containment tier:
        scrubbed environment, private scratch cwd/HOME/TMPDIR, rlimits,
        process-group timeout kill — but stdio is inherited directly and is
        never captured, buffered, read, or logged.  The child stays in the
        caller's session (only a new process group is created) so
        ``sudo`` can open the controlling terminal and prompt the user itself.
        """
        if not argv:
            raise ValueError("empty argv")
        argv = [str(a) for a in argv]
        tmo = max(0.05, float(timeout if timeout is not None else self.default_timeout))
        ws = Path(workspace) if workspace else self.create_workspace(cwd_label)
        ws = ws.resolve()
        ws.mkdir(parents=True, exist_ok=True)
        env_final = self.build_env(home=str(ws), tmpdir=str(ws), extra=env)
        rlimits_fn, limits_applied = self._preexec(self.limits, tmo)

        def _preexec_interactive():
            # New process group (same session => controlling terminal retained).
            try:
                os.setpgrp()
            except OSError:
                pass
            rlimits_fn()

        t0 = time.monotonic()
        timed_out = False
        err = ""
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=None, stdout=None, stderr=None,
                env=env_final, cwd=str(ws), preexec_fn=_preexec_interactive)
        except Exception as e:
            return SandboxResult(argv=list(argv), exit_code=-1, stdout="", stderr="",
                                 duration_s=0.0, backend="failed", workspace=str(ws),
                                 sandbox_workspace="", limits_applied=[], network=network,
                                 error=f"{type(e).__name__}: {e}")
        try:
            await asyncio.wait_for(proc.wait(), timeout=tmo)
        except asyncio.TimeoutError:
            timed_out = True
            err = "timed out"
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except Exception:
                pass
        except asyncio.CancelledError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            raise
        rc = proc.returncode if proc.returncode is not None else -1
        return SandboxResult(
            argv=list(argv), exit_code=rc, stdout="", stderr="",
            duration_s=round(time.monotonic() - t0, 3), timed_out=timed_out,
            truncated=False, backend="rlimit-interactive", workspace=str(ws),
            sandbox_workspace=str(ws), limits_applied=limits_applied + ["tty:inherited"],
            network=network, error=err)


async def run_sandboxed(argv: list[str], *, network_policy: str = "none",
                        timeout: float = 60.0, workspace=None, runs_root=None,
                        env: dict | None = None, limits: SandboxLimits | None = None,
                        backend: str | None = None, tools_root=None,
                        max_output_bytes: int = 1_000_000) -> SandboxResult:
    """Module-level convenience wrapper (todo1 API name).

    network_policy: "none" (isolated netns when backend supports it) or
    "scope" (host network shared; caller must enforce the scope allowlist and
    egress proxy).  Any other value is rejected (fail closed).
    """
    if network_policy not in ("none", "scope"):
        raise ValueError(f"invalid network_policy: {network_policy!r}")
    runner = SandboxRunner(runs_root=runs_root, max_output_bytes=max_output_bytes,
                           backend=backend, tools_root=tools_root, limits=limits)
    return await runner.run(argv, timeout=timeout, network=(network_policy == "scope"),
                            workspace=workspace, env=env, cwd_label="tool")


# ---------------------------------------------------------------------------
# Startup self-test: verify the selected sandbox actually blocks out-of-scope
# filesystem reads and network egress instead of trusting probe exit codes.
# ---------------------------------------------------------------------------
_SELFTEST_CACHE: dict[str, dict] = {}


async def self_test(runner: SandboxRunner | None = None, *, timeout: float = 8.0,
                    force: bool = False) -> dict:
    """Exercise the active backend end-to-end (write, fs containment, net block)."""
    r = runner or SandboxRunner()
    backend = r.backend()
    cache_key = f"{backend}:{_seccomp.available()}:{_landlock.abi_version()}:{_cgroup.available()}"
    if not force and cache_key in _SELFTEST_CACHE:
        return dict(_SELFTEST_CACHE[cache_key])
    checks: dict[str, bool] = {}
    details: dict[str, str] = {}
    ws = r.create_workspace("selftest")
    try:
        # 1) Workspace write + exec.
        try:
            res = await r.run(["bash", "-c", "echo self-ok > inside.txt; cat inside.txt"],
                              workspace=ws, timeout=timeout, cwd_label="selftest")
            checks["workspace_write"] = bool(res.exit_code == 0 and "self-ok" in res.stdout)
            details["workspace_write"] = f"backend={res.backend} exit={res.exit_code}"
        except Exception as e:
            checks["workspace_write"] = False
            details["workspace_write"] = f"{type(e).__name__}: {e}"[:200]
        # 2) Host secret outside the workspace must be unreadable.
        secret = r._runs_dir() / f".selftest-secret-{uuid.uuid4().hex[:8]}"
        try:
            secret.write_text("SELFTEST-HOST-SECRET", encoding="utf-8")
            res = await r.run(
                ["bash", "-c", f"cat {secret} 2>/dev/null || echo fs-blocked"],
                workspace=ws, timeout=timeout, cwd_label="selftest-fs")
            checks["fs_isolation"] = ("SELFTEST-HOST-SECRET" not in res.stdout and
                                      "fs-blocked" in res.stdout)
            details["fs_isolation"] = f"exit={res.exit_code} iso={res.isolation}"
        except Exception as e:
            checks["fs_isolation"] = False
            details["fs_isolation"] = f"{type(e).__name__}: {e}"[:200]
        finally:
            try:
                secret.unlink()
            except OSError:
                pass
        # 3) Outbound TCP must be blocked when network=False.
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]
        accepted = {"n": 0}

        def _accept():
            try:
                srv.settimeout(timeout + 1)
                conn, _ = srv.accept()
                accepted["n"] += 1
                conn.sendall(b"pong")
                conn.close()
            except Exception:
                pass

        th = threading.Thread(target=_accept, daemon=True)
        th.start()
        probe = (
            "import socket\n"
            "try:\n"
            " s = socket.socket(); s.settimeout(1.0)\n"
            f" s.connect(('127.0.0.1', {port})); print('CONNECTED')\n"
            "except Exception as e: print('BLOCKED', type(e).__name__)\n"
        )
        try:
            res = await r.run([sys.executable, "-c", probe], workspace=ws, timeout=timeout,
                              network=False, cwd_label="selftest-net")
            checks["network_isolation"] = bool("BLOCKED" in res.stdout and
                                               "CONNECTED" not in res.stdout and
                                               accepted["n"] == 0)
            details["network_isolation"] = f"exit={res.exit_code} iso={res.isolation}"
        except Exception as e:
            checks["network_isolation"] = False
            details["network_isolation"] = f"{type(e).__name__}: {e}"[:200]
        finally:
            try:
                srv.close()
            except OSError:
                pass
    finally:
        shutil.rmtree(ws, ignore_errors=True)
    ok = bool(checks) and all(checks.values())
    out = {"ok": ok, "backend": backend,
           "isolation": ISOLATION_LEVELS.get(backend, "unknown"),
           "degraded": backend == "rlimit",
           "checks": checks, "details": details,
           "layers": {"seccomp": bool(_seccomp.available()),
                      "landlock_abi": _landlock.abi_version(),
                      "cgroup_v2_delegated": bool(_cgroup.available())}}
    _SELFTEST_CACHE[cache_key] = out
    return dict(out)


def ensure_self_test() -> dict:
    """Synchronous cached startup self-test (safe to call from sync setup code)."""
    backend = detect_backend()
    cache_key = f"{backend}:{_seccomp.available()}:{_landlock.abi_version()}:{_cgroup.available()}"
    if cache_key in _SELFTEST_CACHE:
        return dict(_SELFTEST_CACHE[cache_key])
    try:
        return asyncio.run(self_test(force=True))
    except RuntimeError:
        # Already inside a running event loop: let callers run async self_test.
        return {"ok": None, "backend": backend,
                "isolation": ISOLATION_LEVELS.get(backend, "unknown"),
                "degraded": backend == "rlimit", "pending": True}
