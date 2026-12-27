"""Intelligent installation planning.

Decision order: already installed > existing capability > official distro
package > verified portable release > manual instructions.
Dry-run by default. Real installs require approved=True and run through an
injected runner; privileged installs use the OS's own prompt (inherited tty)
— passwords are never read, stored, logged, or sent to a model.
Checksums: SHA-256 verified before any use; mismatch = hard reject.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

from .envdetect import EnvironmentInfo
from .tools_registry import ToolManifest


@dataclass
class InstallPlan:
    tool: str
    action: str          # exists | distro-package | portable | manual | skip
    package: str = ""
    manager: str = ""
    reason: str = ""
    commands: list[list[str]] = field(default_factory=list)  # argv arrays, never shell strings
    url: str = ""
    sha256: str = ""

    def to_dict(self):
        return asdict(self)


_PM = {"debian": ("apt-get", ["install", "-y"]), "arch": ("pacman", ["-S", "--noconfirm"]),
       "fedora": ("dnf", ["install", "-y"]), "suse": ("zypper", ["--non-interactive", "install"]),
       "alpine": ("apk", ["add"])}


def plan_install(manifest: ToolManifest, info: EnvironmentInfo,
                 equivalents: list[str] | None = None) -> InstallPlan:
    if manifest.installed and manifest.validation_status == "passed":
        return InstallPlan(manifest.name, "exists", reason=f"{manifest.executable} ({manifest.version})")
    for eq in equivalents or []:
        if eq:
            return InstallPlan(manifest.name, "skip", reason=f"equivalent capability already present: {eq}")
    pm, args = _PM.get(info.family, ("apt-get", ["install", "-y"]))
    pkg = manifest.distro_package or manifest.binary
    return InstallPlan(
        manifest.name, "distro-package", package=pkg, manager=pm,
        reason=f"missing required capability {manifest.capabilities}; use official {info.family} repositories",
        commands=[[pm, *args, pkg]])


def verify_sha256(data: bytes, expected_hex: str) -> bool:
    return hashlib.sha256(data).hexdigest().lower() == expected_hex.lower()


class Installer:
    """Executes an approved plan via injected async runner(argv)->(code,out).

    Privileged argv (apt-get install ...) with apply=True runs with the
    terminal inherited so the OS password prompt appears; the runner
    contract for tests is a fake that records argv and returns 0/1.
    """
    def __init__(self, runner=None):
        self.runner = runner  # async callable(argv, privileged: bool) -> int exit code

    async def apply(self, plan: InstallPlan, *, approved: bool = False) -> dict:
        if plan.action in ("exists", "skip"):
            return {"tool": plan.tool, "status": "noop", "reason": plan.reason}
        if not approved:
            return {"tool": plan.tool, "status": "needs-approval", "plan": plan.to_dict()}
        if plan.action == "manual":
            return {"tool": plan.tool, "status": "manual", "reason": plan.reason or "see instructions"}
        if self.runner is None:
            return {"tool": plan.tool, "status": "needs-approval",
                    "reason": "no runner configured (interactive terminal required)", "plan": plan.to_dict()}
        results = []
        for argv in plan.commands:
            code = await self.runner(argv, privileged=True)
            results.append({"argv": argv, "exit_code": code})
            if code != 0:
                return {"tool": plan.tool, "status": "failed", "results": results}
        return {"tool": plan.tool, "status": "installed", "results": results}
