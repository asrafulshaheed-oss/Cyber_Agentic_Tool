"""Best-effort cgroup v2 resource delegation (no root, no daemon).

If the current user has a writable delegated cgroup v2 subtree (e.g. under a
user session scope), a sandboxed child is placed in a dedicated leaf cgroup
with memory.max / pids.max / cpu.max bounds and the cgroup is removed after the
process exits.  When delegation is not available the caller keeps relying on
rlimits and records that cgroup limits were not applied (never silently claims
they were).
"""
from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path


def _cgroup2_mount() -> str:
    try:
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            parts = line.split()
            # ... mount_point ... - fstype source ...
            if "-" in parts:
                sep = parts.index("-")
                if sep + 1 < len(parts) and parts[sep + 1] == "cgroup2":
                    return parts[4]
    except OSError:
        pass
    return ""


def _self_cgroup_rel() -> str:
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return line.split("::", 1)[1]
    except OSError:
        pass
    return ""


def available() -> bool:
    """True when a writable cgroup v2 directory for this process exists."""
    mount = _cgroup2_mount()
    rel = _self_cgroup_rel()
    if not mount:
        return False
    base = Path(mount) / rel.lstrip("/")
    try:
        return base.is_dir() and os.access(base, os.W_OK)
    except OSError:
        return False


class CgroupV2:
    """A leaf cgroup created for one sandboxed invocation."""

    def __init__(self, *, memory_mb: int = 0, pids_max: int = 0, cpu_percent: int = 0):
        self.memory_mb = int(memory_mb or 0)
        self.pids_max = int(pids_max or 0)
        self.cpu_percent = int(cpu_percent or 0)
        self.path: Path | None = None
        self.applied: list[str] = []

    @staticmethod
    def _base() -> Path | None:
        mount = _cgroup2_mount()
        rel = _self_cgroup_rel()
        if not mount:
            return None
        base = Path(mount) / rel.lstrip("/")
        return base if base.is_dir() else None

    def create(self) -> bool:
        base = self._base()
        if base is None or not os.access(base, os.W_OK):
            return False
        leaf = base / f"agentic-kali-{uuid.uuid4().hex[:10]}"
        try:
            leaf.mkdir(mode=0o700, exist_ok=False)
        except OSError:
            return False
        self.path = leaf
        # Enable controllers in the parent subtree when permitted (best effort).
        try:
            ctrl = (base / "cgroup.controllers").read_text().split()
            want = [c for c in ("memory", "pids", "cpu") if c in ctrl]
            if want:
                subtree = base / "cgroup.subtree_control"
                if subtree.exists():
                    with subtree.open("a") as fh:
                        fh.write("".join(f"+{c} " for c in want))
        except OSError:
            pass
        self._write("memory.max", f"{self.memory_mb}M") if self.memory_mb else None
        self._write("pids.max", str(self.pids_max)) if self.pids_max else None
        if self.cpu_percent:
            quota = max(1000, int(self.cpu_percent * 1000))
            self._write("cpu.max", f"{quota} 100000")
        return True

    def _write(self, name: str, value: str) -> None:
        if self.path is None:
            return
        try:
            (self.path / name).write_text(value)
            self.applied.append(f"cgroup:{name}={value}")
        except OSError:
            pass

    def attach(self, pid: int) -> bool:
        if self.path is None:
            return False
        try:
            (self.path / "cgroup.procs").write_text(str(int(pid)))
            self.applied.append("cgroup:v2")
            return True
        except OSError:
            return False

    def cleanup(self) -> None:
        if self.path is not None:
            shutil.rmtree(self.path, ignore_errors=True)
            self.path = None

    def __enter__(self) -> "CgroupV2":
        self.create()
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()
