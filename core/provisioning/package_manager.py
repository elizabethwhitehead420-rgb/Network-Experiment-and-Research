"""Native package operations for Windows, Linux distributions, and macOS."""

from __future__ import annotations

import re

from .command_runner import CommandRunner
from .platform_profile import PlatformProfile
from .result import ActionResult

_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$")


class PackageManager:
    def __init__(self, profile: PlatformProfile, runner: CommandRunner | None = None) -> None:
        self.profile = profile
        self.runner = runner or CommandRunner()

    def build_command(self, package: str, action: str) -> list[str]:
        if not _PACKAGE_NAME.fullmatch(package):
            raise ValueError("Package names must use only letters, numbers, '.', '_', '+', ':', or '-'.")
        if action not in {"install", "upgrade", "remove"}:
            raise ValueError("Action must be install, upgrade, or remove.")

        manager = self.profile.package_manager
        if manager == "winget":
            verb = {"install": "install", "upgrade": "upgrade", "remove": "uninstall"}[action]
            return [
                "winget", verb, "--id", package, "--exact", "--silent",
                "--accept-source-agreements", "--accept-package-agreements",
            ]
        if manager == "brew":
            verb = {"install": "install", "upgrade": "upgrade", "remove": "uninstall"}[action]
            return ["brew", verb, package]
        if manager == "apt-get":
            prefix = {
                "install": ["apt-get", "install", "-y"],
                "upgrade": ["apt-get", "install", "--only-upgrade", "-y"],
                "remove": ["apt-get", "remove", "-y"],
            }[action]
            return prefix + [package]
        if manager in {"dnf", "yum"}:
            verb = {"install": "install", "upgrade": "upgrade", "remove": "remove"}[action]
            return [manager, verb, "-y", package]
        if manager == "pacman":
            if action == "upgrade":
                return ["pacman", "-S", "--needed", "--noconfirm", package]
            return ["pacman", "-S" if action == "install" else "-Rns", "--noconfirm", package]
        if manager == "zypper":
            verb = {"install": "install", "upgrade": "update", "remove": "remove"}[action]
            return ["zypper", "--non-interactive", verb, package]
        if manager == "apk":
            verb = {"install": "add", "upgrade": "upgrade", "remove": "del"}[action]
            return ["apk", verb, "--no-cache", package] if action != "remove" else ["apk", verb, package]
        raise RuntimeError(f"No supported package manager is available for {self.profile.system}.")

    def manage(self, package: str, action: str, *, dry_run: bool = False) -> ActionResult:
        try:
            command = self.build_command(package, action)
        except (ValueError, RuntimeError) as exc:
            return ActionResult(False, str(exc))

        if self.profile.is_linux and not self.profile.is_admin:
            return ActionResult(
                False,
                "This Linux package operation requires root privileges; no automatic elevation was attempted.",
                command=command,
            )
        if dry_run:
            return ActionResult(
                True,
                f"Dry run: would {action} '{package}'.",
                command=command,
                metadata={"dry_run": True, "rollback_available": False},
            )

        result = self.runner.run(command)
        result.message = (
            f"Package {action} succeeded for '{package}'."
            if result.success
            else f"Package {action} failed for '{package}'."
        )
        result.metadata["rollback_available"] = False
        return result
