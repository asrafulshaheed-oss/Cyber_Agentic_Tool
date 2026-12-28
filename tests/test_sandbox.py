"""Safety-critical tests for the native sandbox (no Docker, no root needed)."""
import asyncio
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentic_kali.execution import Supervisor
from agentic_kali.sandbox import (BACKENDS, SandboxLimits, SandboxRunner,
                                  backend_report, detect_backend, run_sandboxed)


@pytest.fixture()
def runs(tmp_path):
    return tmp_path / "runs"


def _run(coro):
    return asyncio.run(coro)


def test_backend_detection_and_no_disable_switch(monkeypatch):
    rep = backend_report()
    assert rep["selected"] in BACKENDS
    assert rep["rlimit"]["available"] is True
    # A bogus/disable-like override is ignored: the sandbox can never be turned off.
    monkeypatch.setenv("AGENTIC_KALI_SANDBOX_BACKEND", "off")
    assert detect_backend(force=True) in BACKENDS[:3]
    r = SandboxRunner(backend="none")
    assert r.backend() in BACKENDS[:3]


def test_invalid_network_policy_rejected():
    with pytest.raises(ValueError):
        _run(run_sandboxed(["true"], network_policy="all"))


def test_filesystem_containment_bwrap_or_unshare(tmp_path, runs):
    if detect_backend() == "rlimit":
        pytest.skip("kernel blocks user namespaces on this host")
    secret = runs / "host-secret.txt"
    runs.mkdir(parents=True, exist_ok=True)
    secret.write_text("TOP-SECRET")
    other = tmp_path / "outside.txt"
    other.write_text("OUTSIDE")

    async def main():
        r = SandboxRunner(runs_root=runs)
        ws = r.create_workspace("fs")
        res = await r.run(["bash", "-c",
                           "pwd; echo hi > local.txt; cat local.txt; "
                           "echo nope > /etc/agentic-should-fail 2>/dev/null; echo etc_rc=$?; "
                           f"cat {secret} 2>/dev/null || echo secret-hidden; "
                           f"cat {other} 2>/dev/null || echo outside-hidden; "
                           "ls /home 2>/dev/null | wc -l; id -u"],
                          workspace=ws, timeout=15, cwd_label="fs")
        assert res.exit_code == 0, res.stderr
        out = res.stdout
        assert "hi" in out
        assert "etc_rc=1" in out, "system dirs must be read-only"
        assert "secret-hidden" in out, "host run dir must not leak into sandbox"
        assert "outside-hidden" in out, "host files outside scratch must not leak"
        assert "TOP-SECRET" not in out and "OUTSIDE" not in out
        assert out.strip().splitlines()[-1] != "0", "sandbox uid should not be host root"
        assert (ws / "local.txt").read_text().strip() == "hi"
        assert not Path("/etc/agentic-should-fail").exists()
    _run(main())


def test_network_isolation_and_opt_in(tmp_path, runs):
    if detect_backend() == "rlimit":
        pytest.skip("namespaces unavailable for network isolation")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def accept_loop():
        try:
            for _ in range(3):
                c, _a = srv.accept()
                c.sendall(b"pong")
                c.close()
        except OSError:
            pass

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    probe = (
        "import socket,sys\n"
        "try:\n"
        " s=socket.socket(); s.settimeout(1.5)\n"
        f" s.connect(('127.0.0.1',{port})); print('CONNECTED'); print(s.recv(8).decode())\n"
        "except Exception as e: print('BLOCKED', type(e).__name__)\n"
    )

    async def main():
        r = SandboxRunner(runs_root=runs)
        res = await r.run([sys.executable, "-c", probe], timeout=10, network=False, cwd_label="net")
        assert "BLOCKED" in res.stdout and "CONNECTED" not in res.stdout, res.stdout + res.stderr
        res2 = await r.run([sys.executable, "-c", probe], timeout=10, network=True, cwd_label="net")
        # network=True shares host networking; loopback server must be reachable.
        assert "CONNECTED" in res2.stdout and "pong" in res2.stdout, res2.stdout + res2.stderr
    try:
        _run(main())
    finally:
        srv.close()


def test_timeout_kills_process_group_and_children(tmp_path, runs):
    async def main():
        r = SandboxRunner(runs_root=runs)
        ws = r.create_workspace("to")
        res = await r.run(["bash", "-c", "sleep 30 & echo $! > child.pid; wait"],
                          workspace=ws, timeout=0.6)
        assert res.timed_out is True
        assert res.exit_code != 0
        assert res.duration_s < 5
        pid_file = ws / "child.pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text().strip())
                deadline = time.time() + 2
                alive = True
                while time.time() < deadline:
                    try:
                        os.kill(pid, 0)
                    except OSError:
                        alive = False
                        break
                    time.sleep(0.05)
                assert not alive, "child process survived timeout"
            except ValueError:
                pass
    _run(main())


def test_output_cap_hashes_and_argv_without_shell(tmp_path, runs):
    async def main():
        r = SandboxRunner(runs_root=runs, max_output_bytes=2048)
        res = await r.run([sys.executable, "-c", "print('A' * 20000)"], timeout=10)
        assert res.truncated is True
        assert len(res.stdout) == 2048
        assert res.stdout_bytes >= 20000
        assert len(res.stdout_sha256) == 64
        # shell metacharacters are literal argv elements, never interpreted
        marker = runs / "pwned"
        res2 = await r.run([sys.executable, "-c", "import sys; print(repr(sys.argv[1:]))",
                            f"; touch {marker}", "$(touch x)"], timeout=10)
        assert "; touch" in res2.stdout and "$(touch" in res2.stdout
        assert not marker.exists() and not (runs / "x").exists()
    _run(main())


def test_unshare_tier_enforces_write_confinement(tmp_path, runs):
    """Regression (imm.md §0): the unshare tier must not leave host / rw.

    Every write outside the bound workspace has to either fail (read-only
    root) or land in private per-invocation tmpfs that disappears with the
    mount namespace; nothing may reach host-writable paths.
    """
    import shutil
    import uuid

    if not shutil.which("unshare"):
        pytest.skip("unshare not installed")
    runs.mkdir(parents=True, exist_ok=True)
    tag = uuid.uuid4().hex[:10]
    host_tmp = Path("/tmp") / f"agentic-unshare-hosttmp-{tag}"
    host_vartmp = Path("/var/tmp") / f"agentic-unshare-vartmp-{tag}"
    host_devshm = Path("/dev/shm") / f"agentic-unshare-shm-{tag}"
    etc_target = Path("/etc") / f"agentic-unshare-etc-{tag}"
    outside_ws = runs / f"host-run-file-{tag}"

    async def main():
        r = SandboxRunner(runs_root=runs, backend="unshare")
        ws = r.create_workspace("unshare-fs")
        probe = await r.run(["true"], workspace=ws, timeout=10)
        if probe.backend != "unshare" or probe.exit_code != 0:
            pytest.skip(f"unshare tier unavailable here: {probe.error or probe.stderr[:120]}")
        script = (
            "echo inside > inside.txt && cat inside.txt; "
            f"echo bad > {outside_ws} 2>/dev/null; echo run_rc=$?; "
            f"echo bad > {host_tmp} 2>/dev/null; echo tmp_rc=$?; "
            f"echo bad > {host_vartmp} 2>/dev/null; echo vartmp_rc=$?; "
            f"echo bad > {etc_target} 2>/dev/null; echo etc_rc=$?; "
            f"echo bad > {host_devshm} 2>/dev/null; echo shm_rc=$?; "
            "touch /root/unshare-root-probe 2>/dev/null; echo root_rc=$?"
        )
        res = await r.run(["bash", "-c", script], workspace=ws, timeout=15)
        assert res.backend == "unshare", res.error
        assert res.exit_code == 0, res.stderr
        assert res.degraded is False
        assert "fs:ro-root" in res.isolation_details
        assert "inside" in res.stdout
        # read-only root: system paths can never be written by the task
        assert "etc_rc=1" in res.stdout, res.stdout
        # workspace write is visible to the host; everything else is not
        assert (ws / "inside.txt").read_text().strip() == "inside"
        assert not outside_ws.exists()
        assert not host_tmp.exists()
        assert not host_vartmp.exists()
        assert not host_devshm.exists()
        assert not etc_target.exists()
        # /root is a private tmpfs (writable scratch, host untouched)
        assert "root_rc=0" in res.stdout
        assert not Path("/root/unshare-root-probe").exists()

    try:
        _run(main())
    finally:
        for p in (host_tmp, host_vartmp, host_devshm, etc_target):
            try:
                p.unlink()
            except OSError:
                pass


def test_rlimit_backend_fallback_still_contains(tmp_path, runs):
    async def main():
        secret = runs / "s.txt"
        runs.mkdir(parents=True, exist_ok=True)
        secret.write_text("SECRET")
        r = SandboxRunner(runs_root=runs, backend="rlimit")
        ws = r.create_workspace("rl")
        res = await r.run(["bash", "-c", "pwd; echo x > rel.txt; cat rel.txt; echo $HOME; "
                                        "ulimit -n; ulimit -t"],
                          workspace=ws, timeout=15)
        assert res.backend == "rlimit"
        assert res.exit_code == 0, res.stderr
        assert str(ws.resolve()) == res.stdout.splitlines()[0]
        assert (ws / "rel.txt").read_text().strip() == "x"
        assert str(ws.resolve()) == res.stdout.splitlines()[2]
        assert "rlimit:nofile" in res.limits_applied
        assert any(x.startswith("rlimit:cpu=") for x in res.limits_applied)
        assert res.network is False
        # cwd + HOME confinement: relative writes stay inside scratch
        assert not (tmp_path / "rel.txt").exists()

        # Missing binary must fail cleanly (no host fallback leftover)
        res2 = await r.run(["/nonexistent/binary-xyz"], timeout=5)
        assert res2.backend == "failed" and res2.error
    _run(main())


def test_tools_root_is_mapped_into_sandbox(tmp_path, runs):
    tools = tmp_path / "tools"
    tools.mkdir()
    exe = tools / "hello-tool"
    exe.write_text("#!/bin/sh\necho tool-ok-$1\n")
    exe.chmod(0o755)

    async def main():
        r = SandboxRunner(runs_root=runs, tools_root=tools)
        res = await r.run([str(exe), "arg"], timeout=10, cwd_label="tools")
        assert res.exit_code == 0, f"{res.backend}: {res.stderr}"
        assert "tool-ok-arg" in res.stdout
        if res.backend in ("bwrap", "unshare"):
            # host path is not visible; the mapped path is used instead
            assert str(tools) not in res.stdout
    _run(main())


def test_supervisor_routes_through_sandbox_and_audits(tmp_path):
    events = []

    async def main():
        sup = Supervisor(max_output_bytes=4096, runs_root=tmp_path / "runs",
                         audit=lambda a, d: events.append((a, d)))
        r = await sup.run([sys.executable, "-c", "print('ok')"], timeout=10)
        assert r.exit_code == 0 and "ok" in r.stdout
        assert r.backend in BACKENDS
        assert sup.runs == 1 and events and "backend=" in events[0][1]
        stop = threading.Event(); stop.set()
        sup2 = Supervisor(stop_event=stop, runs_root=tmp_path / "runs")
        with pytest.raises(RuntimeError):
            await sup2.run([sys.executable, "-c", "print(1)"], timeout=5)
    _run(main())


def test_shell_mode_via_supervisor_scratch(tmp_path):
    async def main():
        sup = Supervisor(runs_root=tmp_path / "runs")
        ws = sup.sandbox.create_workspace("shell")
        res = await sup.sandbox.run_shell("echo shell-ok; pwd; echo z > f; cat f",
                                          timeout=10, workspace=ws)
        assert res.exit_code == 0, res.stderr
        assert "shell-ok" in res.stdout and str(ws.resolve()) in res.stdout or res.backend != "rlimit"
        assert (ws / "f").read_text().strip() == "z"
    _run(main())
