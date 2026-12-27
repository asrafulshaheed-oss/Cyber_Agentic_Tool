"""Hard-coded privilege risk classifier + native sudo safety gate.

This module is deliberately independent of any LLM: the planner/model may
*request* an elevated action, but this deterministic classifier holds the veto.

Risk levels
-----------
SAFE         read-only inspection or in-scope raw-socket network assessment
             (e.g. ``nmap -O``, ``masscan``, ``tcpdump -i eth0``).
CAUTION      privileged but non-destructive system change (package install,
             service restart).  Requires explicit approval and is only ever
             run after the operator approves it.
DESTRUCTIVE  hard deny-list: recursive deletes/chmod/chown on system dirs,
             block-device writes, disk partitioning/formatting, shutdown,
             firewall flush, editing auth databases, removing core packages,
             root shells, downloading piped into a shell, writes outside the
             task scratch dir or confirmed engagement scope.

The sudo gate NEVER reads, captures, logs, stores or transmits a password.
It renders the exact command, requires a real TTY, and lets the operating
system's own ``sudo`` prompt the user directly on that terminal.  Only the
rendered command and its exit status are logged.
"""
from __future__ import annotations

import os
import posixpath
import re
import shlex
import sys
from dataclasses import dataclass, field
from typing import Callable

SAFE = "SAFE"
CAUTION = "CAUTION"
DESTRUCTIVE = "DESTRUCTIVE"

_BLOCK_DEV_RE = re.compile(
    r"^/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|loop\d|"
    r"dm-\d|mapper/|disk/|md\d|sr\d|nbd\d|rbd\d|zram\d|mem|kmem|port)")
_AUTH_FILES = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d",
               "/etc/group", "/etc/gshadow", "/etc/pam.conf", "/etc/pam.d",
               "/etc/ssh/sshd_config")
_SYSTEM_WRITE_ROOTS = ("/", "/etc", "/boot", "/usr", "/bin", "/sbin", "/lib",
                       "/lib64", "/var", "/home", "/root", "/dev", "/proc", "/sys", "/opt")
_READ_ONLY_PROGS = {
    "ls", "cat", "stat", "id", "whoami", "uname", "find", "grep", "egrep", "fgrep",
    "head", "tail", "wc", "file", "readlink", "realpath", "ps", "pwd", "df", "du",
    "which", "whereis", "type", "command", "printenv", "getent", "lsblk", "lscpu",
    "free", "uptime", "hostname", "date", "echo", "printf", "sort", "uniq", "cut",
    "awk", "sed", "tr", "xxd", "hexdump", "strings", "diff", "cmp", "basename",
    "dirname", "test", "true", "false", "sleep",
}
_WRITE_PROGS = {
    "rm", "rmdir", "unlink", "shred", "chmod", "chown", "chgrp", "cp", "mv",
    "install", "ln", "tee", "truncate", "touch", "mkdir", "rsync", "dd", "mkfs",
    "fdisk", "parted", "wipefs", "sfdisk", "gdisk", "cfdisk", "blkdiscard",
}
_DISK_TOOLS = {"dd", "fdisk", "parted", "wipefs", "sfdisk", "gdisk", "cfdisk",
               "blkdiscard", "partprobe", "losetup"}
_NETWORK_TOOLS = {
    "nmap", "masscan", "zmap", "tcpdump", "tshark", "dumpcap", "hping3", "arp-scan",
    "netdiscover", "ettercap", "wireshark", "aircrack-ng", "reaver", "hydra",
    "medusa", "john", "hashcat", "sqlmap", "nikto", "nuclei", "ffuf", "gobuster",
    "feroxbuster", "dalfox", "wpscan", "whatweb", "httpx", "katana", "subfinder",
    "amass", "dig", "nslookup", "host", "ping", "traceroute", "curl", "wget",
    "openssl", "nc", "ncat", "netcat", "socat", "ssh", "scp", "whois", "testssl.sh",
    "tlsx", "gau", "waybackurls", "assetfinder", "dirsearch", "unfurl", "gospider",
}
_RAW_SOCKET_TOOLS = {"nmap", "masscan", "zmap", "tcpdump", "tshark", "dumpcap",
                     "hping3", "arp-scan", "netdiscover", "wireshark", "ettercap",
                     "aircrack-ng", "reaver"}
_PM = {"apt", "apt-get", "aptitude", "apt-cache", "dpkg", "dnf", "yum", "pacman",
       "zypper", "rpm", "apk"}
_CORE_PACKAGES = {
    "libc6", "libc-bin", "libc-dev-bin", "systemd", "systemd-sysv", "udev", "init",
    "initramfs-tools", "linux-image", "linux-headers", "linux-generic", "grub",
    "grub-pc", "grub-efi", "grub-common", "sudo", "bash", "coreutils", "dash",
    "dbus", "dbus-daemon", "openssh-server", "openssh-client", "network-manager",
    "ufw", "iptables", "nftables", "apparmor", "dpkg", "apt", "python3", "perl",
    "login", "passwd", "util-linux", "mount", "kmod", "polkitd", "policykit-1",
    "ca-certificates", "binutils", "gcc", "libc", "glibc",
    # Alpine / musl core packages
    "alpine-base", "alpine-baselayout", "alpine-conf", "apk-tools", "busybox",
    "musl", "musl-utils", "openrc", "linux-lts", "linux-virt", "initramfs-tools",
}
_CORE_SERVICES = {"ssh", "sshd", "networking", "networkmanager", "systemd-networkd",
                  "ufw", "nftables", "iptables", "apparmor", "auditd", "cron",
                  "dbus", "systemd-journald", "systemd-logind", "firewalld"}
_AUTH_TOOLS = {"vipw", "vigr", "visudo", "chpasswd", "chage", "gpasswd"}
_ACCOUNT_MUTATORS = {"userdel", "groupdel", "deluser", "delgroup", "useradd",
                     "usermod", "groupadd", "groupmod", "adduser", "addgroup"}


@dataclass
class RiskDecision:
    level: str
    allowed: bool
    needs_approval: bool
    reason: str
    matches: list[str] = field(default_factory=list)
    reversible: bool = True

    def to_dict(self) -> dict:
        return {"level": self.level, "allowed": self.allowed,
                "needs_approval": self.needs_approval, "reason": self.reason,
                "matches": list(self.matches), "reversible": self.reversible}


def _norm(path: str) -> str:
    p = str(path or "").strip().strip("'\"")
    if not p:
        return ""
    if p.startswith("~"):
        p = os.path.expanduser(p)
    if not p.startswith("/"):
        return p
    return posixpath.normpath(p)


def _in_scratch(path: str, scratch_dir: str) -> bool:
    if not scratch_dir:
        return False
    p = _norm(path)
    s = posixpath.normpath(os.path.realpath(scratch_dir))
    if not p.startswith("/"):
        return True  # relative paths run with cwd = task scratch dir
    return p == s or p.startswith(s.rstrip("/") + "/")


def _is_system_target(path: str) -> bool:
    p = _norm(path)
    if not p:
        return False
    if p == "/" or p == "/*":
        return True
    if p.startswith("/*"):
        return True
    for root in _SYSTEM_WRITE_ROOTS:
        if root == "/":
            continue
        if p == root or p.startswith(root.rstrip("/") + "/"):
            return True
    return False


def _is_auth_file(path: str) -> bool:
    p = _norm(path)
    if not p:
        return False
    for a in _AUTH_FILES:
        if p == a or p.startswith(a.rstrip("/") + "/"):
            return True
    return False


def _is_block_device(tok: str) -> bool:
    t = str(tok or "")
    if t.startswith("of="):
        t = t[3:]
    return bool(_BLOCK_DEV_RE.match(t))


def _is_core_pkg(pkg: str) -> bool:
    p = str(pkg or "").strip().lower()
    if not p:
        return False
    p = p.split("=", 1)[0].split(":", 1)[0]
    if p in _CORE_PACKAGES:
        return True
    return any(p == c or p.startswith(c + "-") or p.startswith(c + "_")
               for c in ("linux-image", "linux-headers", "grub", "libc6", "systemd",
                         "openssh", "python3", "perl", "network-manager", "apparmor"))


def _is_domain_like(tok: str) -> bool:
    t = str(tok or "").strip().strip("'\"")
    if not t or t.startswith("-") or "/" in t or "@" in t:
        return False
    if t.lower() in ("localhost",):
        return True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", t):
        return True
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+"
                    r"(?::\d+)?", t):
        ext = t.rsplit(".", 1)[-1].split(":", 1)[0].lower()
        if ext in ("txt", "xml", "json", "html", "htm", "csv", "md", "log", "png",
                   "jpg", "js", "css", "php", "py", "sh", "conf", "cfg", "out", "list",
                   "db", "sqlite", "yaml", "yml", "zip", "gz", "tar"):
            return False
        return True
    return False


def _extract_targets(argv: list[str]) -> list[str]:
    out: list[str] = []
    skip_next = False
    out_flags = {"-o", "-oN", "-oX", "-oG", "-oA", "-w", "-f", "--output", "-i",
                 "-p", "--input-file", "--output-file", "--wordlist"}
    for i, tok in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        if tok in out_flags:
            skip_next = True
            continue
        if tok.startswith(("http://", "https://")):
            from urllib.parse import urlsplit
            host = urlsplit(tok).hostname or ""
            if host:
                out.append(host)
            continue
        if _is_domain_like(tok):
            out.append(tok.split(":", 1)[0])
    return out


def _strip_root_wrapper(argv: list[str]) -> tuple[list[str], list[str]]:
    """Strip a leading sudo/doas wrapper; return (inner_argv, wrapper_flags)."""
    args = [str(a) for a in (argv or [])]
    if not args:
        return [], []
    prog = args[0].rsplit("/", 1)[-1]
    if prog not in ("sudo", "doas"):
        return args, []
    inner = args[1:]
    flags: list[str] = []
    i = 0
    while i < len(inner):
        tok = inner[i]
        if tok == "--":
            i += 1
            break
        if tok in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-T"):
            flags.append(tok)
            if i + 1 < len(inner):
                flags.append(inner[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            flags.append(tok)
            i += 1
            continue
        break
    return inner[i:], flags


def _shell_script_arg(args: list[str]) -> str | None:
    """Return the script string for ``sh/bash -c`` (including combined flags
    such as ``-lc``, ``-ec``, ``-xc``); ``None`` if not a command-string shell."""
    for i, tok in enumerate(args):
        if tok == "--":
            return None
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", tok or ""):
            return args[i + 1] if i + 1 < len(args) else ""
        if not tok.startswith("-"):
            return None
    return None


def _unwrap_command_wrapper(prog: str, args: list[str]) -> tuple[list[str], str, str]:
    """Unwrap benign command wrappers so chained payloads are classified.

    Returns ``(inner_argv, extra_level, extra_reason)``.  A wrapper that can
    supply arguments from outside the argv (e.g. ``xargs``) raises the floor to
    CAUTION even when the inner command itself looks benign.
    """
    a = [str(x) for x in args]
    i = 0
    extra_level, extra_reason = SAFE, ""
    if prog == "env":
        while i < len(a):
            tok = a[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-u", "-C", "-S", "--unset", "--chdir", "--split-string"):
                if tok in ("-S", "--split-string") and i + 1 < len(a):
                    try:
                        split = shlex.split(a[i + 1], posix=True)
                    except Exception:
                        split = a[i + 1].split()
                    a = split + a[i + 2:]
                    i = 0
                    continue
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                i += 1
                continue
            break
        return a[i:], extra_level, extra_reason
    if prog == "command":
        if any(t in ("-v", "-V") for t in a):
            return [], SAFE, ""
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            i += 1
        return a[i:], extra_level, extra_reason
    if prog == "exec":
        while i < len(a):
            tok = a[i]
            if tok == "--":
                i += 1
                break
            if tok == "-a":
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return a[i:], extra_level, extra_reason
    if prog in ("nohup", "setsid", "stdbuf"):
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if prog == "stdbuf" and a[i] in ("-i", "-o", "-e") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        return a[i:], extra_level, extra_reason
    if prog == "nice":
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if a[i] in ("-n", "--adjustment") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        return a[i:], extra_level, extra_reason
    if prog == "ionice":
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if a[i] in ("-c", "-n", "-p") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        return a[i:], extra_level, extra_reason
    if prog == "timeout":
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if a[i] in ("-s", "-k", "--signal", "--kill-after") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        if i < len(a):
            i += 1  # duration token
        return a[i:], extra_level, extra_reason
    if prog == "taskset":
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if a[i] in ("-c", "--cpu-list") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        if i < len(a) and not a[i].startswith("-"):
            i += 1  # mask/list token
        return a[i:], extra_level, extra_reason
    if prog == "busybox":
        return a[i:], extra_level, extra_reason
    if prog == "xargs":
        while i < len(a) and a[i].startswith("-"):
            if a[i] == "--":
                i += 1
                break
            if a[i] in ("-I", "-L", "-n", "-P", "-d", "-E", "-s", "-a") and i + 1 < len(a):
                i += 2
                continue
            i += 1
        extra_level, extra_reason = CAUTION, "xargs supplies arguments from stdin"
        return a[i:], extra_level, extra_reason
    return a, extra_level, extra_reason


def _classify_single(argv: list[str], *, scratch_dir: str,
                     scope_check: Callable[[str], bool] | None,
                     matches: list[str]) -> tuple[str, str, bool]:
    """Classify one already-tokenized command. Returns (level, reason, reversible)."""
    if not argv:
        return DESTRUCTIVE, "empty command", False
    prog = argv[0].rsplit("/", 1)[-1].lower()
    args = [str(a) for a in argv[1:]]

    # --- root shell / privilege wrappers ---------------------------------
    if prog in ("su", "sudoedit"):
        return DESTRUCTIVE, f"{prog} can open an interactive root shell", False
    if prog in ("pkexec", "runuser"):
        return DESTRUCTIVE, f"{prog} escalation wrapper is not allowed", False
    if prog in ("sudo", "doas"):
        inner, flags = _strip_root_wrapper(argv)
        if not inner:
            return DESTRUCTIVE, f"{prog} without a concrete command (root shell)", False
        if any(f in ("-i", "-s", "--login", "--shell") for f in flags):
            return DESTRUCTIVE, f"{prog} interactive/root shell flag", False
        return _classify_single(inner, scratch_dir=scratch_dir,
                                scope_check=scope_check, matches=matches)

    # --- wrapper commands: unwrap to the real command --------------------
    if prog in ("env", "command", "exec", "nohup", "setsid", "nice", "ionice",
                "timeout", "stdbuf", "taskset", "busybox", "xargs", "sudo", "doas"):
        inner, extra_level, extra_reason = _unwrap_command_wrapper(prog, args)
        if inner:
            lvl, reason, rev = _classify_single(inner, scratch_dir=scratch_dir,
                                                scope_check=scope_check, matches=matches)
            if lvl == DESTRUCTIVE:
                return lvl, reason, False
            if extra_level == CAUTION:
                return CAUTION, f"{prog} wrapper: {extra_reason}; {reason}"[:400], rev
            return lvl, reason, rev
        if extra_level == CAUTION:
            return CAUTION, extra_reason, True
        if prog in ("command", "env", "nice", "ionice", "nohup", "setsid", "stdbuf",
                    "taskset", "timeout", "busybox"):
            return SAFE, f"{prog} without a command", True

    # --- shell strings ----------------------------------------------------
    script = _shell_script_arg(args) if prog in ("sh", "bash", "zsh", "dash", "ksh", "ash") else None
    if script is not None:
        return _classify_shell(script, scratch_dir=scratch_dir,
                               scope_check=scope_check, matches=matches)

    # --- recursive delete / chmod / chown ---------------------------------
    recursive = any(a in ("-r", "-R", "--recursive") or
                    (a.startswith("-") and not a.startswith("--") and "r" in a[1:].lower() and
                     a not in ("-p", "-v", "-f", "-n"))
                    for a in args) if prog in ("rm", "chmod", "chown", "chgrp") else False
    if prog == "rm":
        targets = [a for a in args if not a.startswith("-")]
        if not targets:
            return DESTRUCTIVE, "rm without an explicit target", False
        for t in targets:
            if t in ("/", "/*") or _is_system_target(t):
                matches.append(f"rm:{t}")
                return DESTRUCTIVE, f"recursive/forced delete of system path {t!r} is denied", False
            if recursive and not _in_scratch(t, scratch_dir):
                matches.append(f"rm:{t}")
                return DESTRUCTIVE, (f"recursive delete outside the task scratch dir is denied: {t!r}"),
        return (CAUTION if recursive else SAFE), "delete confined to task scratch dir", True
    if prog in ("chmod", "chown", "chgrp"):
        targets = [a for a in args if not a.startswith("-")]
        if not targets:
            return CAUTION, f"{prog} without target", True
        for t in targets:
            if _is_auth_file(t) or (recursive and (_is_system_target(t) or
                                                  not _in_scratch(t, scratch_dir))):
                matches.append(f"{prog}:{t}")
                return DESTRUCTIVE, f"{prog} on protected/system path {t!r} is denied", False
            if _is_system_target(t) and not _in_scratch(t, scratch_dir):
                matches.append(f"{prog}:{t}")
                return DESTRUCTIVE, f"{prog} on system path {t!r} is denied", False
        return (CAUTION if recursive else SAFE), f"{prog} confined to task scratch dir", True

    # --- disk / partition / filesystem tools ------------------------------
    if prog.startswith("mkfs") or prog in ("mke2fs", "mkdosfs", "mkntfs", "mkexfatfs"):
        matches.append(f"mkfs:{prog}")
        return DESTRUCTIVE, f"filesystem creation tool {prog!r} is denied", False
    if prog in _DISK_TOOLS:
        read_only = False
        if prog == "parted":
            _parted_writes = {"mklabel", "mktable", "mkpart", "mkpartfs", "mkfs", "rm",
                              "resize", "resizepart", "set", "name", "move", "cp",
                              "rescue", "toggle", "disk_set", "disk_toggle"}
            read_only = (any(a in ("-l", "--list", "print") for a in args)
                         and not any(a in _parted_writes for a in args))
        if prog == "fdisk":
            read_only = any(a in ("-l", "--list") for a in args)
        if prog == "losetup":
            read_only = any(a in ("-a", "--all", "-l", "--list") for a in args)
        if read_only:
            return SAFE, f"{prog} read-only listing", True
        if prog == "dd":
            ofs = [a[3:] for a in args if a.startswith("of=")]
            if any(_is_block_device(o) for o in ofs):
                matches.append(f"dd:{ofs}")
                return DESTRUCTIVE, "dd write to a block device is denied", False
            if any(_is_auth_file(o) or (_is_system_target(o) and not _in_scratch(o, scratch_dir))
                   for o in ofs):
                matches.append(f"dd:{ofs}")
                return DESTRUCTIVE, "dd write outside task scratch/system path is denied", False
            return SAFE, "dd to task scratch/file is allowed", True
        if any(_is_block_device(a) or _is_block_device("of=" + a) for a in args) or not args:
            matches.append(f"{prog}:{prog}")
            return DESTRUCTIVE, f"disk/partition tool {prog!r} targeting a block device is denied", False
        return DESTRUCTIVE, f"disk/partition tool {prog!r} is denied", False

    # --- power / services --------------------------------------------------
    if prog in ("shutdown", "reboot", "halt", "poweroff", "telinit"):
        matches.append(f"power:{prog}")
        return DESTRUCTIVE, f"system power control {prog!r} is denied", False
    if prog == "init" and any(a in ("0", "6") for a in args):
        return DESTRUCTIVE, "init runlevel 0/6 (power control) is denied", False
    if prog in ("systemctl", "service"):
        acts = [a for a in args if not a.startswith("-")]
        act = acts[0] if acts else ""
        units = [a.lower().replace(".service", "") for a in acts[1:]]
        if act in ("poweroff", "reboot", "halt", "kexec", "isolate", "rescue", "emergency"):
            matches.append(f"systemctl:{act}")
            return DESTRUCTIVE, f"systemctl {act} is denied", False
        if act in ("stop", "disable", "mask", "kill") and any(u in _CORE_SERVICES for u in units):
            matches.append(f"systemctl:{act}:{units}")
            return DESTRUCTIVE, f"stopping/disabling core service {units} is denied", False
        if act in ("status", "show", "list-units", "list-unit-files", "is-active",
                   "is-enabled", "cat"):
            return SAFE, f"systemctl {act} is read-only", True
        if act in ("start", "restart", "reload", "try-restart", "enable", "disable",
                   "stop", "mask", "unmask", "daemon-reload"):
            return CAUTION, f"systemctl {act} changes system service state", True
        return CAUTION, "systemctl operation requires approval", True

    # --- firewall ----------------------------------------------------------
    if prog in ("iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy"):
        if any(a in ("-F", "--flush", "-X", "--delete-chain") for a in args):
            matches.append(f"firewall:{prog}:flush")
            return DESTRUCTIVE, f"{prog} flush/delete-chain is denied", False
        if any(a in ("-L", "--list", "-S", "--list-rules", "-n") for a in args) and not any(
                a in ("-A", "-I", "-D", "-P", "-F", "-X", "-N") for a in args):
            return SAFE, f"{prog} listing is read-only", True
        if any(a in ("-P", "--policy") for a in args):
            return CAUTION, f"{prog} policy change requires approval", True
        return CAUTION, f"{prog} rule change requires approval", True
    if prog == "nft":
        joined = " ".join(args).lower()
        if re.search(r"\bflush\b", joined):
            matches.append("firewall:nft:flush")
            return DESTRUCTIVE, "nft flush is denied", False
        if re.search(r"\b(list|show)\b", joined) and not re.search(r"\b(add|insert|delete|replace|destroy)\b", joined):
            return SAFE, "nft listing is read-only", True
        return CAUTION, "nft rule change requires approval", True
    if prog == "ufw":
        act = next((a for a in args if not a.startswith("-")), "")
        if act in ("disable", "reset"):
            matches.append(f"firewall:ufw:{act}")
            return DESTRUCTIVE, f"ufw {act} is denied", False
        if act == "status":
            return SAFE, "ufw status is read-only", True
        return CAUTION, f"ufw {act} changes firewall policy", True

    # --- auth databases / accounts -----------------------------------------
    if prog in _AUTH_TOOLS:
        matches.append(f"auth:{prog}")
        return DESTRUCTIVE, f"modifying authentication databases via {prog!r} is denied", False
    if prog == "passwd":
        users = [a for a in args if not a.startswith("-")]
        cur = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
        if users and any(u != cur for u in users):
            matches.append(f"passwd:{users}")
            return DESTRUCTIVE, "passwd on another user is denied", False
        return CAUTION, "passwd changes credentials", True
    if prog in _ACCOUNT_MUTATORS:
        matches.append(f"account:{prog}")
        return DESTRUCTIVE, f"account database mutation {prog!r} is denied", False
    if prog in ("kill", "pkill", "killall"):
        sig_kill = any(a in ("-9", "-KILL", "-SIGKILL", "--signal=KILL", "--signal=9", "-s") for a in args)
        nums = [a for a in args if (not a.startswith("-")) or a == "-1"]
        if sig_kill and any(n in ("1", "-1", "0") for n in nums):
            matches.append(f"kill:{nums}")
            return DESTRUCTIVE, "kill -9 of init/all processes is denied", False
        if any(n.lower() in ("systemd", "init") for n in nums):
            return DESTRUCTIVE, "killing init/systemd is denied", False
        return CAUTION, "process signal requires approval", True

    # --- package managers ---------------------------------------------------
    if prog in _PM:
        return _classify_package_manager(prog, args, matches)

    # --- write-capable tools / auth files / system paths -------------------
    if prog == "find":
        if "-delete" in args:
            targets = [a for a in args if not a.startswith("-") and not a.isdigit()]
            if not targets or any(_is_system_target(t) or not _in_scratch(t, scratch_dir)
                                  for t in targets):
                matches.append("find:-delete")
                return DESTRUCTIVE, "find -delete outside the task scratch dir is denied", False
            return CAUTION, "find -delete confined to task scratch dir", True
        for marker in ("-exec", "-execdir", "-ok", "-okdir"):
            if marker in args:
                starts: list[str] = []
                for a in args:
                    if a.startswith("-"):
                        break
                    starts.append(a)
                if not starts or any(_is_system_target(t) or not _in_scratch(t, scratch_dir)
                                     for t in starts):
                    matches.append(f"find:{marker}")
                    return DESTRUCTIVE, (f"find {marker} rooted outside the task scratch dir "
                                         "is denied"), False
                i = args.index(marker) + 1
                inner: list[str] = []
                while i < len(args) and args[i] not in (";", "+"):
                    inner.append(args[i])
                    i += 1
                if not inner:
                    return DESTRUCTIVE, f"find {marker} without a command is denied", False
                lvl, reason, rev = _classify_single(inner, scratch_dir=scratch_dir,
                                                    scope_check=scope_check, matches=matches)
                if lvl == DESTRUCTIVE:
                    return DESTRUCTIVE, f"find {marker} command denied: {reason}", False
                return lvl, f"find {marker}: {reason}", rev
        return SAFE, "read-only find query", True
    if prog == "awk":
        joined = " ".join(args)
        if re.search(r"\bsystem\s*\(|getline\s*\(|\|\s*[\"']?(?:sh|bash|zsh|dash)\b", joined):
            paths = re.findall(r"(?<![\w.])/(?:[^\s\"'|;)]*)", joined)
            if any(_is_auth_file(p) or (_is_system_target(p) and not _in_scratch(p, scratch_dir))
                   for p in paths):
                matches.append("awk:system")
                return DESTRUCTIVE, "awk command execution targeting a protected path is denied", False
            return CAUTION, "awk program can execute commands", True
        if ">" in joined:
            paths = re.findall(r"(?<![\w.])/(?:[^\s\"'|;)]*)", joined)
            if any(_is_auth_file(p) or (_is_system_target(p) and not _in_scratch(p, scratch_dir))
                   for p in paths):
                matches.append("awk:redirect")
                return DESTRUCTIVE, "awk write to a protected/system path is denied", False
            return CAUTION, "awk program writes files", True
    if prog in ("sed", "perl", "ruby", "awk"):
        in_place = any(a == "-i" or a.startswith("-i") or a == "--in-place" for a in args)
        if in_place:
            targets = [a for a in args if not a.startswith("-")]
            if any(_is_auth_file(t) or (_is_system_target(t) and not _in_scratch(t, scratch_dir))
                   for t in targets):
                matches.append(f"{prog}:{targets}")
                return DESTRUCTIVE, f"in-place edit of protected/system path via {prog!r} is denied", False
            return CAUTION, f"in-place edit via {prog!r}", True
    if prog in ("tee", "truncate", "touch", "mkdir", "ln", "install", "cp", "mv", "rsync"):
        targets = [a for a in args if not a.startswith("-")]
        if prog in ("cp", "mv", "rsync", "install", "ln") and len(targets) >= 2:
            dest = targets[-1]
            if _is_auth_file(dest) or (_is_system_target(dest) and not _in_scratch(dest, scratch_dir)):
                matches.append(f"{prog}:{dest}")
                return DESTRUCTIVE, f"{prog} over system path {dest!r} is denied", False
        elif prog in ("tee", "truncate", "touch", "mkdir"):
            for t in targets:
                if _is_auth_file(t) or (_is_system_target(t) and not _in_scratch(t, scratch_dir)):
                    matches.append(f"{prog}:{t}")
                    return DESTRUCTIVE, f"{prog} on protected/system path {t!r} is denied", False
        if any(_is_auth_file(t) for t in targets):
            return DESTRUCTIVE, f"{prog} touching auth database is denied", False
        return CAUTION, f"{prog} changes files", True

    # --- mounts / kernel modules / sysctl ----------------------------------
    if prog in ("mount", "umount"):
        targets = [a for a in args if not a.startswith("-")]
        if any(_is_system_target(t) and not _in_scratch(t, scratch_dir) for t in targets):
            matches.append(f"{prog}:{targets}")
            return DESTRUCTIVE, f"{prog} on system path is denied", False
        return CAUTION, f"{prog} changes filesystem mounts", True
    if prog in ("modprobe", "insmod", "rmmod", "sysctl"):
        if prog == "sysctl" and not any(a in ("-w", "--write", "-p") for a in args):
            return SAFE, "sysctl read is safe", True
        return CAUTION, f"{prog} changes kernel state", True

    # --- network tools / scope ---------------------------------------------
    if scope_check is not None and (prog in _NETWORK_TOOLS or any(
            str(a).startswith(("http://", "https://")) for a in args)):
        for host in _extract_targets([argv[0], *args]):
            try:
                ok = bool(scope_check(host))
            except Exception:
                ok = False
            if not ok:
                matches.append(f"scope:{host}")
                return DESTRUCTIVE, f"target {host!r} resolves outside the confirmed engagement scope", False
    if prog in ("curl", "wget"):
        for a in args:
            if a.startswith("-"):
                continue
            if a.startswith("/") and _is_system_target(a) and not _in_scratch(a, scratch_dir):
                matches.append(f"{prog}:{a}")
                return DESTRUCTIVE, f"{prog} writing to system path {a!r} is denied", False
        return SAFE, f"{prog} in-scope fetch is safe", True
    if prog in _RAW_SOCKET_TOOLS:
        # check output file arguments for writes outside scratch
        for i, a in enumerate(args):
            if a in ("-w", "-o", "--output", "--write") and i + 1 < len(args):
                out = args[i + 1]
                if _is_system_target(out) and not _in_scratch(out, scratch_dir):
                    matches.append(f"{prog}:{out}")
                    return DESTRUCTIVE, f"{prog} writing to system path {out!r} is denied", False
        return SAFE, f"in-scope raw-socket network assessment ({prog}) is safe", True
    if prog in _NETWORK_TOOLS:
        return SAFE, f"in-scope network tool {prog} is safe", True

    # --- read-only / default ------------------------------------------------
    if prog in _READ_ONLY_PROGS:
        # sed without -i / echo to system path handled below
        if prog in ("echo", "printf"):
            for a in args:
                if _is_auth_file(a) or (_is_system_target(a) and not _in_scratch(a, scratch_dir)):
                    matches.append(f"{prog}:{a}")
                    return DESTRUCTIVE, f"{prog} targeting protected/system path {a!r} is denied", False
        return SAFE, f"read-only command {prog}", True
    if prog == "ip":
        if args and args[0] in ("addr", "a", "link", "l", "route", "r", "neigh", "n"):
            if any(x in ("set", "add", "del", "delete", "change", "replace", "flush") for x in args):
                return CAUTION, "network configuration change requires approval", True
            return SAFE, "ip read-only query is safe", True
        return CAUTION, "ip operation requires approval", True

    return CAUTION, f"unclassified privileged command {prog!r} requires approval", True


def _classify_package_manager(prog: str, args: list[str], matches: list[str]) -> tuple[str, str, bool]:
    if prog == "apt-cache":
        return SAFE, "apt-cache query is read-only", True
    if prog == "rpm":
        if any(a in ("-e", "--erase") for a in args):
            pkgs = [a for a in args if not a.startswith("-")]
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"rpm:remove:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, "package removal requires approval", True
        if any(a in ("-i", "-U", "--install", "--upgrade") for a in args):
            return CAUTION, "package installation requires approval", True
        return SAFE, "rpm query is read-only", True
    # find the subcommand (first non-option token)
    sub = ""
    pkgs: list[str] = []
    for a in args:
        if a.startswith("-"):
            continue
        if not sub:
            sub = a.lower()
        else:
            pkgs.append(a)
    if prog in ("apt", "apt-get", "aptitude"):
        if sub in ("remove", "purge", "autoremove", "reinstall"):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"{prog}:{sub}:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, f"{prog} {sub} requires approval", True
        if sub in ("install", "upgrade", "dist-upgrade", "full-upgrade", "build-dep"):
            return CAUTION, f"{prog} {sub} changes system packages (requires approval)", True
        if sub in ("search", "show", "list", "policy", "depends", "rdepends", "changelog",
                   "showpkg", "showsrc", "source"):
            return SAFE, f"{prog} {sub} is read-only", True
        return CAUTION, f"{prog} {sub or 'operation'} requires approval", True
    if prog == "dpkg":
        if any(a in ("-r", "--remove", "--purge", "-P") for a in args):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"dpkg:remove:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, "dpkg removal requires approval", True
        if any(a in ("-i", "--install", "--unpack", "--configure") for a in args):
            return CAUTION, "dpkg installation requires approval", True
        return SAFE, "dpkg query is read-only", True
    if prog in ("dnf", "yum"):
        if sub in ("remove", "erase", "autoremove"):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"{prog}:{sub}:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, f"{prog} {sub} requires approval", True
        if sub in ("install", "upgrade", "update", "groupinstall"):
            return CAUTION, f"{prog} {sub} requires approval", True
        if sub in ("search", "list", "info", "repolist", "repoquery", "provides", "whatprovides"):
            return SAFE, f"{prog} {sub} is read-only", True
        return CAUTION, f"{prog} {sub or 'operation'} requires approval", True
    if prog == "pacman":
        flags = "".join(a for a in args if a.startswith("-"))
        pkgs = [a for a in args if not a.startswith("-")]
        if re.search(r"-R", flags) or any(a.startswith("-R") for a in args):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"pacman:remove:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, "pacman removal requires approval", True
        if re.search(r"-S", flags) or any(a.startswith("-S") for a in args):
            if re.search(r"-S[sil]", flags) or any(a in ("-Ss", "-Si", "-Sl") for a in args):
                return SAFE, "pacman query is read-only", True
            return CAUTION, "pacman package change requires approval", True
        return SAFE, "pacman query is read-only", True
    if prog == "zypper":
        if sub in ("remove", "rm"):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"zypper:remove:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, "zypper removal requires approval", True
        if sub in ("install", "in", "update", "up", "patch", "dup"):
            return CAUTION, f"zypper {sub} requires approval", True
        if sub in ("search", "se", "info", "if", "repos", "lr", "packages"):
            return SAFE, f"zypper {sub} is read-only", True
        return CAUTION, "zypper operation requires approval", True
    if prog == "apk":
        if sub in ("del", "remove"):
            if any(_is_core_pkg(p) for p in pkgs):
                matches.append(f"apk:remove:{pkgs}")
                return DESTRUCTIVE, f"removing core system package(s) {pkgs} is denied", False
            return CAUTION, "apk removal requires approval", True
        if sub in ("add", "upgrade", "fix", "update"):
            return CAUTION, f"apk {sub} changes system packages (requires approval)", True
        if sub in ("search", "info", "list", "policy", "dot", "audit", "query", "version"):
            return SAFE, f"apk {sub} is read-only", True
        return CAUTION, f"apk {sub or 'operation'} requires approval", True
    return CAUTION, f"{prog} operation requires approval", True


def _classify_shell(script: str, *, scratch_dir: str,
                    scope_check: Callable[[str], bool] | None,
                    matches: list[str]) -> tuple[str, str, bool]:
    if not script.strip():
        return SAFE, "empty shell command", True
    # Detect redirection into protected/system paths.
    for m in re.finditer(r"(?:^|\s)(?:>>?)\s*(/[^\s;&|<>]+)", script):
        target = m.group(1)
        if _is_auth_file(target) or (_is_system_target(target) and not _in_scratch(target, scratch_dir)):
            matches.append(f"redirect:{target}")
            return DESTRUCTIVE, f"shell redirection into protected/system path {target!r} is denied", False
    worst = SAFE
    reasons: list[str] = []
    reversible = True
    # Command substitution and backticks are classified recursively.
    for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", script):
        sub = m.group(1) if m.group(1) is not None else m.group(2)
        if not sub or not sub.strip():
            continue
        lvl, reason, rev = _classify_shell(sub, scratch_dir=scratch_dir,
                                            scope_check=scope_check, matches=matches)
        if lvl == DESTRUCTIVE:
            return DESTRUCTIVE, f"command substitution denied: {reason}", False
        if lvl == CAUTION:
            worst = CAUTION
            reversible = reversible and rev
        reasons.append(reason)
    segments = [s.strip() for s in re.split(r"(?:&&|\|\||\||;|\n)", script) if s.strip()]
    parsed: list[list[str]] = []
    for seg in segments:
        try:
            toks = shlex.split(seg, posix=True)
        except Exception:
            toks = seg.split()
        if toks:
            parsed.append(toks)
    # curl/wget piped into a shell is never allowed.
    for i, toks in enumerate(parsed):
        p = toks[0].rsplit("/", 1)[-1].lower()
        if p in ("curl", "wget") and i + 1 < len(parsed):
            nxt = parsed[i + 1][0].rsplit("/", 1)[-1].lower()
            if nxt in ("sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python3", "perl"):
                matches.append(f"pipe:{p}|{nxt}")
                return DESTRUCTIVE, f"piping {p} output into {nxt} is denied", False
    for toks in parsed:
        lvl, reason, rev = _classify_single(toks, scratch_dir=scratch_dir,
                                            scope_check=scope_check, matches=matches)
        if lvl == DESTRUCTIVE:
            return DESTRUCTIVE, reason, False
        if lvl == CAUTION:
            worst = CAUTION
            reversible = reversible and rev
        reasons.append(reason)
    return worst, "; ".join(dict.fromkeys(reasons))[:400], reversible


def classify_command(argv: list[str], *, scratch_dir: str = "",
                     scope_check: Callable[[str], bool] | None = None) -> RiskDecision:
    """Deterministic risk classification for a fully-rendered argv array."""
    matches: list[str] = []
    level, reason, reversible = _classify_single([str(a) for a in (argv or [])],
                                                 scratch_dir=scratch_dir,
                                                 scope_check=scope_check, matches=matches)
    if level == DESTRUCTIVE and not matches:
        prog = (str(argv[0]).rsplit("/", 1)[-1] if argv else "empty")
        matches.append(f"rule:{prog}")
    return RiskDecision(level=level, allowed=(level != DESTRUCTIVE),
                        needs_approval=(level == CAUTION), reason=reason,
                        matches=matches, reversible=reversible)


class SudoSafetyGate:
    """Review + native-TTY sudo execution for privileged tool commands.

    Password handling: none.  The gate never creates a password prompt, never
    passes ``-S``, never pipes stdin, and never reads/captures/logs terminal
    output.  It only renders the command, checks a real TTY exists, invokes
    the command through the sandbox's interactive containment, and records
    the rendered argv + exit status.
    """

    def __init__(self, runner=None, *, tty_check: Callable[[], bool] | None = None,
                 log: Callable[[str, str], None] | None = None,
                 classifier: Callable[..., RiskDecision] | None = None):
        self.runner = runner
        self.tty_check = tty_check or self._default_tty_check
        self.log = log or (lambda ev, msg: None)
        self.classifier = classifier or classify_command

    @staticmethod
    def _default_tty_check() -> bool:
        try:
            return bool(sys.stdin.isatty() and sys.stdout.isatty())
        except Exception:
            return False

    async def execute(self, argv: list[str], *, scratch_dir: str = "",
                      scope_check: Callable[[str], bool] | None = None,
                      approved: bool = False, reason: str = "",
                      timeout: float = 120.0, env: dict | None = None,
                      network: bool = True) -> dict:
        inner = [str(a) for a in (argv or []) if str(a) != ""]
        if not inner:
            return {"status": "refused", "ok": False, "risk": DESTRUCTIVE,
                    "reason": "empty command", "argv": [], "rung": 3}
        decision = self.classifier(inner, scratch_dir=scratch_dir, scope_check=scope_check)
        rendered = ["sudo", "--", *inner]
        base = {"risk": decision.level, "risk_reason": decision.reason,
                "reversible": decision.reversible, "argv": rendered, "inner_argv": inner}
        if decision.level == DESTRUCTIVE or not decision.allowed:
            self.log("sudo_refused", f"refused ({decision.reason}): {' '.join(rendered)}")
            return {**base, "status": "refused", "ok": False,
                    "error": f"sudo risk classifier refused: {decision.reason}"}
        if decision.needs_approval and not approved:
            self.log("sudo_needs_approval",
                     f"approval required ({decision.reason}): {' '.join(rendered)}")
            return {**base, "status": "needs-approval", "ok": False,
                    "error": "risk classifier requires explicit approval for this privileged action"}
        # Native OS prompt only: if there is no TTY, skip this rung entirely.
        try:
            has_tty = bool(self.tty_check())
        except Exception:
            has_tty = False
        if not has_tty:
            self.log("sudo_skipped", f"no TTY available for native sudo prompt: {' '.join(rendered)}")
            return {**base, "status": "skipped", "ok": False,
                    "error": "no TTY available for sudo's native prompt; skipped"}
        if self.runner is None:
            return {**base, "status": "skipped", "ok": False,
                    "error": "no interactive sandbox runner configured"}
        # Show the exact command (never any credential) before running.
        self.log("sudo_exec", f"running {' '.join(rendered)} (risk={decision.level}: {decision.reason})")
        try:
            res = await self.runner.run_interactive(rendered, timeout=timeout,
                                                    workspace=scratch_dir, env=env,
                                                    network=network)
        except Exception as e:
            self.log("sudo_failed", f"{' '.join(rendered)} -> {type(e).__name__}: {e}")
            return {**base, "status": "failed", "ok": False, "exit_code": -1,
                    "error": f"{type(e).__name__}: {e}"}
        rc = int(getattr(res, "exit_code", -1))
        timed_out = bool(getattr(res, "timed_out", False))
        status = "ok" if (rc == 0 and not timed_out) else ("timeout" if timed_out else "failed")
        # Only rendered command + exit status are logged (no output/password).
        self.log("sudo_result", f"{' '.join(rendered)} -> exit={rc} status={status}")
        return {**base, "status": status, "ok": status == "ok", "exit_code": rc,
                "timed_out": timed_out, "duration_s": float(getattr(res, "duration_s", 0.0) or 0.0),
                "backend": str(getattr(res, "backend", "") or ""),
                "error": "" if status == "ok" else (getattr(res, "error", "") or f"exit {rc}")}
