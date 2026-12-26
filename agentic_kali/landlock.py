"""Best-effort Linux Landlock filesystem confinement (no root, no deps).

Used by the degraded ``rlimit`` sandbox backend so that even when user
namespaces are unavailable the child can only write inside its per-task
workspace while retaining read/execute access to the system root.

If the running kernel lacks Landlock (ABI < 1) the helpers report ``False`` and
callers continue with the remaining containment layers — never failing open
silently: the sandbox result records which layers were actually applied.
"""
from __future__ import annotations

import ctypes
import os
import struct
from pathlib import Path

_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

# Landlock filesystem access rights (uapi/linux/landlock.h)
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13       # ABI >= 2
FS_TRUNCATE = 1 << 14    # ABI >= 3

_READ_ONLY = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
_libc.prctl.restype = ctypes.c_int


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


def abi_version() -> int:
    """Landlock ABI version (0 when unsupported/disabled)."""
    try:
        r = _libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, None, 0,
                          _LANDLOCK_CREATE_RULESET_VERSION)
        return int(r) if r > 0 else 0
    except Exception:
        return 0


def available() -> bool:
    return abi_version() >= 1


def _handled_mask(abi: int) -> int:
    mask = 0
    for bit in range(0, 13):
        mask |= 1 << bit
    if abi >= 2:
        mask |= FS_REFER
    if abi >= 3:
        mask |= FS_TRUNCATE
    return mask


def _add_path_rule(ruleset_fd: int, path: str, allowed: int) -> bool:
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        # struct landlock_path_beneath_attr is packed: u64 allowed_access + s32 parent_fd.
        buf = ctypes.create_string_buffer(struct.pack("<Qi", int(allowed), int(fd)), 12)
        r = _libc.syscall(_SYS_LANDLOCK_ADD_RULE, ruleset_fd,
                          _LANDLOCK_RULE_PATH_BENEATH,
                          ctypes.cast(buf, ctypes.c_void_p), 0)
        return r == 0
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def apply_landlock(workspace: str | os.PathLike,
                   extra_ro: tuple[str, ...] | list[str] = (),
                   extra_rw: tuple[str, ...] | list[str] = ()) -> bool:
    """Restrict the calling process to read-only root + writable workspace.

    Must be called in the child after fork and before exec (or inside a
    single-purpose helper).  Returns True only if the ruleset was successfully
    installed.
    """
    abi = abi_version()
    if abi < 1:
        return False
    ws = str(Path(workspace).resolve())
    handled = _handled_mask(abi)
    attr = _RulesetAttr(handled_access_fs=handled)
    try:
        ruleset_fd = _libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr),
                                   ctypes.sizeof(attr), 0)
    except Exception:
        return False
    if ruleset_fd < 0:
        return False
    ok = True
    try:
        # Read + execute everywhere, write nowhere except the workspace.
        ok = _add_path_rule(ruleset_fd, "/", _READ_ONLY) and ok
        ok = _add_path_rule(ruleset_fd, ws, handled) and ok
        # Standard devices that processes legitimately write to.
        for dev in ("/dev/null", "/dev/zero", "/dev/full", "/dev/tty"):
            if os.path.exists(dev):
                _add_path_rule(ruleset_fd, dev,
                               FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE)
        for p in extra_ro or ():
            if os.path.exists(str(p)):
                _add_path_rule(ruleset_fd, str(p), _READ_ONLY)
        for p in extra_rw or ():
            if os.path.exists(str(p)):
                _add_path_rule(ruleset_fd, str(p), handled)
        try:
            _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        except Exception:
            ok = False
        r = _libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0)
        if r != 0:
            ok = False
    finally:
        try:
            os.close(ruleset_fd)
        except OSError:
            pass
    return bool(ok)
