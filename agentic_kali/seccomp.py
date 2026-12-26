"""Minimal seccomp-bpf filter installation via ctypes (no libseccomp).

Applied to sandboxed children (directly in the ``rlimit`` pre-exec hook and via
a tiny in-workspace helper for namespace backends) so dangerous syscalls are
denied even if a tool ignores application-level controls:

* always denied: ptrace, mount/umount, reboot, kernel module loading, kexec,
  bpf, userfaultfd, keyrings, unshare/setns, pivot_root/chroot, io_uring,
  swapon/swapoff, sethostname/setdomainname, perf_event_open, process_vm_*,
  name_to_handle_at/open_by_handle_at;
* when ``block_network=True`` (the default for sandboxed tools): the ``socket``
  syscall is only allowed for ``AF_UNIX``; IPv4/IPv6/netlink sockets fail with
  EPERM at the syscall boundary, closing the network gap of the rlimit tier.

Supports x86_64 and aarch64; on other architectures ``available()`` is False
and callers fall back to the remaining containment layers.
"""
from __future__ import annotations

import ctypes
import platform

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_EPERM = 1

_AUDIT_ARCH = {
    "x86_64": 0xC000003E,
    "aarch64": 0xC00000B7,
}

_SYSCALLS = {
    "x86_64": {
        "socket": 41,
        "ptrace": 101,
        "pivot_root": 155,
        "chroot": 161,
        "mount": 165,
        "umount2": 166,
        "swapon": 167,
        "swapoff": 168,
        "reboot": 169,
        "sethostname": 170,
        "setdomainname": 171,
        "iopl": 172,
        "ioperm": 173,
        "init_module": 175,
        "delete_module": 176,
        "kexec_load": 246,
        "add_key": 248,
        "request_key": 249,
        "keyctl": 250,
        "unshare": 272,
        "perf_event_open": 298,
        "name_to_handle_at": 303,
        "open_by_handle_at": 304,
        "setns": 308,
        "process_vm_readv": 310,
        "process_vm_writev": 311,
        "finit_module": 313,
        "kexec_file_load": 320,
        "bpf": 321,
        "userfaultfd": 323,
        "io_uring_setup": 425,
        "io_uring_enter": 426,
        "io_uring_register": 427,
    },
    "aarch64": {
        "socket": 198,
        "umount2": 39,
        "mount": 40,
        "pivot_root": 41,
        "chroot": 51,
        "unshare": 97,
        "kexec_load": 104,
        "init_module": 105,
        "delete_module": 106,
        "ptrace": 117,
        "reboot": 142,
        "sethostname": 161,
        "setdomainname": 162,
        "add_key": 217,
        "request_key": 218,
        "keyctl": 219,
        "swapon": 224,
        "swapoff": 225,
        "perf_event_open": 241,
        "name_to_handle_at": 264,
        "open_by_handle_at": 265,
        "setns": 268,
        "process_vm_readv": 270,
        "process_vm_writev": 271,
        "finit_module": 273,
        "bpf": 280,
        "userfaultfd": 282,
        "kexec_file_load": 294,
        "io_uring_setup": 425,
        "io_uring_enter": 426,
        "io_uring_register": 427,
    },
}

_ALWAYS_BLOCKED = (
    "ptrace", "mount", "umount2", "reboot", "sethostname", "setdomainname",
    "init_module", "delete_module", "kexec_load", "kexec_file_load", "add_key",
    "request_key", "keyctl", "unshare", "setns", "process_vm_readv",
    "process_vm_writev", "pivot_root", "chroot", "swapon", "swapoff", "bpf",
    "userfaultfd", "perf_event_open", "open_by_handle_at", "name_to_handle_at",
    "io_uring_setup", "io_uring_enter", "io_uring_register", "iopl", "ioperm",
)

# BPF instruction classes / modes
_BPF_LD_W_ABS = 0x20
_BPF_JMP_JEQ_K = 0x15
_BPF_RET_K = 0x06

# seccomp_data offsets
_OFF_NR = 0
_OFF_ARCH = 4
_OFF_ARGS0 = 16

_libc = ctypes.CDLL(None, use_errno=True)
_libc.prctl.restype = ctypes.c_int


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def _arch() -> str:
    m = platform.machine().lower()
    if m in ("amd64", "x86_64"):
        return "x86_64"
    if m in ("arm64", "aarch64"):
        return "aarch64"
    return m


def available() -> bool:
    return _arch() in _SYSCALLS


def build_filter(block_network: bool = True):
    """Return (list[(code, jt, jf, k)], arch_expected) for the host arch."""
    arch_name = _arch()
    table = _SYSCALLS.get(arch_name)
    if not table:
        return None, 0
    audit_arch = _AUDIT_ARCH[arch_name]
    blocked = [table[name] for name in _ALWAYS_BLOCKED if name in table]
    # Layout:
    #  0 LD arch
    #  1 JEQ arch_expected -> 2 else deny
    #  2 RET EPERM
    #  3 LD nr
    #  4.. blocked JEQs -> deny
    #  (optional) socket domain check
    #  allow: RET ALLOW
    #  deny:  RET ERRNO
    ins: list[list[int]] = []
    ins.append([_BPF_LD_W_ABS, 0, 0, _OFF_ARCH])
    ins.append([_BPF_JMP_JEQ_K, 1, 0, audit_arch])  # jt=1 skips deny
    ins.append([_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | _EPERM])
    ins.append([_BPF_LD_W_ABS, 0, 0, _OFF_NR])
    blocked_idx = len(ins)
    for _ in blocked:
        ins.append([_BPF_JMP_JEQ_K, 0, 0, 0])  # patched below
    socket_idx = len(ins)
    if block_network and "socket" in table:
        # If nr != socket -> jump to allow.
        ins.append([_BPF_JMP_JEQ_K, 0, 0, table["socket"]])  # jt patched to next, jf -> allow
        ins.append([_BPF_LD_W_ABS, 0, 0, _OFF_ARGS0])
        ins.append([_BPF_JMP_JEQ_K, 0, 0, 1])  # AF_UNIX=1 -> allow else deny
    allow_idx = len(ins)
    ins.append([_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW])
    deny_idx = len(ins)
    ins.append([_BPF_RET_K, 0, 0, _SECCOMP_RET_ERRNO | _EPERM])
    # Patch jumps.
    for i, nr in enumerate(blocked):
        idx = blocked_idx + i
        ins[idx][3] = nr
        ins[idx][1] = deny_idx - idx - 1
        ins[idx][2] = 0
    if block_network and "socket" in table:
        i = socket_idx
        ins[i][1] = 0
        ins[i][2] = allow_idx - i - 1
        i2 = i + 1
        # if AF_UNIX -> allow else deny
        ins[i + 2][1] = allow_idx - (i + 2) - 1
        ins[i + 2][2] = deny_idx - (i + 2) - 1
    return [tuple(x) for x in ins], audit_arch


def apply_filter(block_network: bool = True) -> bool:
    """Install the seccomp-bpf filter on the current process (irreversible)."""
    prog, _ = build_filter(block_network=block_network)
    if not prog:
        return False
    arr = (_SockFilter * len(prog))(*[_SockFilter(*p) for p in prog])
    fprog = _SockFprog(len=len(prog), filter=arr)
    try:
        if _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False
        r = _libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER,
                        ctypes.byref(fprog), 0, 0)
        return r == 0
    except Exception:
        return False
