"""Native Linux execution sandbox — no Docker, no daemon, no root required.

Backends are probed once and chosen in order of containment strength:

1. ``bubblewrap`` (bwrap): unprivileged user + mount + pid + ipc + uts (+ net)
   namespaces, read-only ``/``, hidden ``/home``, ``/root``, private tmpfs
   ``/tmp``, a single writable per-task scratch directory bound at
   ``/tmp/work``, all capabilities dropped, ``--die-with-parent``.
2. ``firejail``: seccomp + capability drop + private home/scratch (when the
   host has a working setuid firejail).
3. ``unshare`` (util-linux): user+mount+pid(+net) namespaces with tmpfs
   over /tmp, /home, /root and the scratch dir bind-mounted at /mnt.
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
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

BACKENDS = ("bwrap", "firejail", "unshare", "rlimit")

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
        # Bind the scratch dir to a stable mountpoint (/mnt); hide /home & /tmp;
        # optionally expose the managed tool root read-only at /opt.
        script = (
            'ws="$1"; tools="$2"; shift 2; '
            'exec 3< "$ws" || exit 111; '
            'mount -t tmpfs tmpfs /tmp || exit 111; '
            'mount -t tmpfs tmpfs /home || exit 111; '
            'mount -t tmpfs tmpfs /root || exit 111; '
            'mount --bind /proc/self/fd/3 /mnt || exit 111; '
            'if [ -n "$tools" ]; then mount --bind "$tools" /opt && '
            'mount -o remount,ro,bind /opt; fi; '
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
    def _preexec(limits: SandboxLimits, timeout: float) -> tuple[object, list[str]]:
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

        def fn():  # runs in the forked child before exec
            _limit(resource.RLIMIT_CPU, cpu, cpu + 2)
            _limit(resource.RLIMIT_NOFILE, nofile, nofile)
            _limit(resource.RLIMIT_FSIZE, fsize, fsize)
            if as_mb:
                b = as_mb * 1024 * 1024
                _limit(resource.RLIMIT_AS, b, b)
            if nproc:
                _limit(resource.RLIMIT_NPROC, nproc, nproc)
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
        for be in attempts:
            if be != "rlimit" and not exe_map.get(be):
                continue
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
            home = sbx_ws if be in ("firejail", "rlimit") else "/tmp"
            env_final = self.build_env(home=home, tmpdir="/tmp" if be != "rlimit" else sbx_ws,
                                       extra=env)
            preexec, limits_applied = self._preexec(self.limits, tmo)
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
            except Exception as e:
                last_err = f"{type(e).__name__}: {e}"
                self._backend_exclusion += (be,)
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
            # bwrap/unshare start-up failures (e.g. userns blocked by policy)
            # surface as an immediate non-zero exit with a diagnostic on stderr.
            # Fall through to a weaker backend only for those known signatures.
            if rc != 0 and not timed_out and not out_b and be in ("bwrap", "unshare", "firejail"):
                err_txt = err_b.decode(errors="replace")
                startup_fail = (err_txt.startswith("bwrap:") or "Operation not permitted" in err_txt
                                or "unshare failed" in err_txt or "Permission denied" in err_txt
                                or "No permissions to create" in err_txt
                                or "sandbox" in err_txt.lower() and "firejail" in err_txt.lower())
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
                ns = ["ns:user", "ns:mount", "ns:pid"]
                if not network:
                    ns.append("ns:net")
            elif be == "firejail":
                ns = ["caps:drop=all", "seccomp"]
                if not network:
                    ns.append("net:none")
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
                limits_applied=ns + limits_applied, network=network,
                error=("timed out" if timed_out else err),
            )
            break
        if result is None:
            # Even the rlimit backend failed to spawn (e.g. argv[0] missing).
            result = SandboxResult(
                argv=list(argv), exit_code=-1, stdout="", stderr="",
                duration_s=0.0, backend="failed", workspace=str(ws),
                sandbox_workspace="", limits_applied=[], network=network,
                error=last_err or "failed to start sandboxed process")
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
