"""Cross-distribution Linux detection.

Source of truth: /etc/os-release (never infer distro from package manager
alone). Package-manager adapters are selected separately, by ID_LIKE family.
Complexity: parse O(lines); capability probe O(#candidates).
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path


def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


@dataclass
class EnvironmentInfo:
    distro_id: str = "unknown"
    distro_name: str = "Unknown"
    version: str = ""
    id_like: str = ""
    kernel: str = ""
    arch: str = ""
    package_managers: list[str] = field(default_factory=list)
    python: str = ""
    cpu_count: int = 0
    mem_total_kb: int = 0
    is_kali: bool = False
    family: str = "generic"  # debian | arch | fedora | suse | generic

    def to_dict(self) -> dict:
        return asdict(self)


_PACKAGE_MANAGERS = ["apt-get", "dpkg", "pacman", "dnf", "yum", "zypper", "apk", "nix-env"]


class DistroAdapter:
    family = "generic"
    package_manager: str | None = None
    package_names: dict[str, str] = {}  # tool binary -> distro package

    def candidate_packages(self, binary: str) -> list[str]:
        return [self.package_names[binary]] if binary in self.package_names else [binary]


class DebianAdapter(DistroAdapter):
    family, package_manager = "debian", "apt-get"


class ArchAdapter(DistroAdapter):
    family, package_manager = "arch", "pacman"


class FedoraAdapter(DistroAdapter):
    family, package_manager = "fedora", "dnf"


class SuseAdapter(DistroAdapter):
    family, package_manager = "suse", "zypper"


class AlpineAdapter(DistroAdapter):
    family, package_manager = "alpine", "apk"


_ADAPTERS = {"debian": DebianAdapter, "arch": ArchAdapter, "fedora": FedoraAdapter,
             "suse": SuseAdapter, "alpine": AlpineAdapter}


def adapter_for(info: EnvironmentInfo) -> DistroAdapter:
    return _ADAPTERS.get(info.family, DistroAdapter)()


def _family(distro_id: str, id_like: str) -> str:
    ids = f"{distro_id} {id_like}".lower()
    if any(x in ids for x in ("debian", "ubuntu", "kali", "parrot", "mint")):
        return "debian"
    if "arch" in ids:
        return "arch"
    if any(x in ids for x in ("fedora", "rhel", "centos")):
        return "fedora"
    if "suse" in ids:
        return "suse"
    if "alpine" in ids:
        return "alpine"
    return "generic"


def _mem_kb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def detect(os_release_path: str = "/etc/os-release") -> EnvironmentInfo:
    data: dict[str, str] = {}
    try:
        data = parse_os_release(Path(os_release_path).read_text(errors="replace"))
    except Exception:
        pass
    distro_id = (data.get("ID") or "unknown").lower()
    id_like = data.get("ID_LIKE", "")
    info = EnvironmentInfo(
        distro_id=distro_id,
        distro_name=data.get("PRETTY_NAME") or data.get("NAME") or "Unknown",
        version=data.get("VERSION_ID", ""),
        id_like=id_like,
        kernel=platform.release(),
        arch=platform.machine() or "unknown",
        package_managers=[p for p in _PACKAGE_MANAGERS if shutil.which(p)],
        python=platform.python_version(),
        cpu_count=os.cpu_count() or 0,
        mem_total_kb=_mem_kb(),
        is_kali=distro_id == "kali" or "kali" in data.get("PRETTY_NAME", "").lower(),
    )
    info.family = _family(distro_id, id_like)
    return info


def run_version_check(binary: str, args=("--version",), timeout: float = 5.0) -> str:
    """Best-effort single-line version string; empty on any failure. Blocking-guard: call via to_thread."""
    try:
        r = subprocess.run([binary, *args], capture_output=True, text=True, timeout=timeout)
        txt = (r.stdout or r.stderr or "").strip().splitlines()
        return txt[0][:200] if txt else ""
    except Exception:
        return ""
