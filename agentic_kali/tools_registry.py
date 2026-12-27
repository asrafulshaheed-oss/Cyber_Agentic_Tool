"""Tool catalog, discovery and manifest registry.

Discovery: shutil.which (hash-cache aware) + one bounded version probe per
tool. Concurrent probes via asyncio.to_thread; total O(#tools).
A tool is registered only after a successful version probe.
"""
from __future__ import annotations

import asyncio
import shutil
from dataclasses import asdict, dataclass, field

from .envdetect import EnvironmentInfo, adapter_for, run_version_check
from .security import P1

# binary -> (capabilities, version_args, distro packages {family: pkg}, level)
_CATALOG: dict[str, dict] = {
    "nmap":     dict(caps=["network_assessment", "port_scan", "service_inventory"], ver=["--version"],
                     pkgs={"debian": "nmap", "arch": "nmap", "fedora": "nmap", "alpine": "nmap"}),
    "curl":     dict(caps=["http_probe"], ver=["--version"], pkgs={"debian": "curl", "arch": "curl", "fedora": "curl", "alpine": "curl"}),
    "wget":     dict(caps=["http_download"], ver=["--version"], pkgs={"debian": "wget", "arch": "wget", "fedora": "wget", "alpine": "wget"}),
    "dig":      dict(caps=["dns_lookup"], ver=["-v"], pkgs={"debian": "dnsutils", "arch": "bind", "fedora": "bind-utils", "alpine": "bind-tools"}),
    "whois":    dict(caps=["whois_lookup"], ver=["--help"], pkgs={"debian": "whois", "arch": "whois", "fedora": "whois", "alpine": "whois"}),
    "ping":     dict(caps=["host_liveness"], ver=["-V"], pkgs={"debian": "iputils-ping", "arch": "iputils", "fedora": "iputils", "alpine": "iputils"}),
    "openssl":  dict(caps=["tls_info"], ver=["version"], pkgs={"debian": "openssl", "arch": "openssl", "fedora": "openssl", "alpine": "openssl"}),
    "nikto":    dict(caps=["web_scan"], ver=["-Version"], pkgs={"debian": "nikto", "arch": "nikto", "fedora": "nikto", "alpine": "nikto"}),
    "sqlmap":   dict(caps=["web_assessment"], ver=["--version"], pkgs={"debian": "sqlmap", "arch": "sqlmap", "fedora": "sqlmap", "alpine": "sqlmap"}),
    "gobuster": dict(caps=["content_discovery"], ver=["--version"], pkgs={"debian": "gobuster", "arch": "gobuster", "fedora": "gobuster", "alpine": "gobuster"}),
    "ffuf":     dict(caps=["content_discovery", "fuzzing"], ver=["-V"], pkgs={"debian": "ffuf", "arch": "ffuf", "fedora": "ffuf", "alpine": "ffuf"}),
    "nuclei":   dict(caps=["vulnerability_scan"], ver=["-version"], pkgs={"debian": "nuclei", "arch": "nuclei", "fedora": "nuclei", "alpine": "nuclei"}),
    "hydra":    dict(caps=["auth_testing"], ver=["-h"], pkgs={"debian": "hydra", "arch": "hydra", "fedora": "hydra", "alpine": "hydra"}),
    "masscan":  dict(caps=["port_scan"], ver=["--version"], pkgs={"debian": "masscan", "arch": "masscan", "fedora": "masscan", "alpine": "masscan"}),
    "tcpdump":  dict(caps=["packet_capture"], ver=["--version"], pkgs={"debian": "tcpdump", "arch": "tcpdump", "fedora": "tcpdump", "alpine": "tcpdump"}, level="P2"),
}


@dataclass
class ToolManifest:
    name: str
    binary: str
    executable: str = ""
    version: str = ""
    installed: bool = False
    capabilities: list[str] = field(default_factory=list)
    distro_package: str = ""
    privilege_level: str = P1
    validation_status: str = "missing"  # missing | passed | failed
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def catalog() -> dict[str, dict]:
    return _CATALOG


def _probe(name: str, spec: dict, info: EnvironmentInfo) -> ToolManifest:
    exe = shutil.which(name) or ""
    pkg = spec["pkgs"].get(info.family) or spec["pkgs"].get("debian") or name
    m = ToolManifest(name=name, binary=name, executable=exe, capabilities=list(spec["caps"]),
                     distro_package=pkg, privilege_level=spec.get("level", P1),
                     source="path" if exe else f"{info.family}-repo:{pkg}")
    if exe:
        m.version = run_version_check(exe, tuple(spec["ver"]))
        m.installed = True
        m.validation_status = "passed" if m.version else "failed"
    return m


async def discover(info: EnvironmentInfo, names: list[str] | None = None) -> list[ToolManifest]:
    names = names or sorted(_CATALOG)
    return list(await asyncio.gather(
        *(asyncio.to_thread(_probe, n, _CATALOG[n], info) for n in names if n in _CATALOG)))


def missing(manifests: list[ToolManifest]) -> list[ToolManifest]:
    return [m for m in manifests if not m.installed]
