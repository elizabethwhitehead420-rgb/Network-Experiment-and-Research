"""Policy-checked entry points for endpoint provisioning."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Mapping

from .dotfiles import DotfileSynchronizer
from .os_tuner import OSTuner
from .package_manager import PackageManager
from .platform_profile import PlatformProfile
from .policy import (
    DOTFILES_SYNC,
    MAINTENANCE_SCHEDULE,
    OS_TUNE,
    PACKAGE_INSTALL,
    PACKAGE_REMOVE,
    PACKAGE_UPGRADE,
    PolicyEngine,
)
from .result import ActionResult
from .scheduler import MaintenanceScheduler


class ProvisioningController:
    def __init__(
        self,
        *,
        profile: PlatformProfile | None = None,
        policy: PolicyEngine | None = None,
        role_capabilities: Mapping[str, Iterable[str]] | None = None,
        dotfile_source: str | Path | None = None,
        dotfile_home: str | Path | None = None,
    ) -> None:
        self.profile = profile or PlatformProfile.detect()
        self.policy = policy or PolicyEngine(role_capabilities=role_capabilities)
        self.packages = PackageManager(self.profile)
        self.os_tuner = OSTuner(self.profile)
        self.dotfiles = (
            DotfileSynchronizer(dotfile_source, dotfile_home)
            if dotfile_source is not None
            else None
        )

    def install_package(self, package: str, *, role: str, dry_run: bool = False) -> ActionResult:
        return self._package_action(PACKAGE_INSTALL, package, "install", role, dry_run)

    def upgrade_package(self, package: str, *, role: str, dry_run: bool = False) -> ActionResult:
        return self._package_action(PACKAGE_UPGRADE, package, "upgrade", role, dry_run)

    def remove_package(self, package: str, *, role: str, dry_run: bool = False) -> ActionResult:
        return self._package_action(PACKAGE_REMOVE, package, "remove", role, dry_run)

    def tune_network_buffers(self, *, role: str, dry_run: bool = False) -> ActionResult:
        denied = self._authorize(OS_TUNE, role)
        if denied:
            return denied
        if dry_run:
            return ActionResult(
                True,
                "Dry run: would apply the approved Linux network-buffer settings.",
                metadata={"dry_run": True},
            )
        return self.os_tuner.tune_network_buffers()

    def rollback_network_buffers(self, metadata: dict[str, object], *, role: str) -> ActionResult:
        denied = self._authorize(OS_TUNE, role)
        if denied:
            return denied
        return self.os_tuner.rollback(metadata)

    def sync_dotfile(
        self,
        filename: str,
        *,
        role: str,
        overwrite: bool = False,
    ) -> ActionResult:
        denied = self._authorize(DOTFILES_SYNC, role)
        if denied:
            return denied
        if self.dotfiles is None:
            return ActionResult(False, "Configure dotfile_source before synchronizing profiles.")
        return self.dotfiles.sync(filename, overwrite=overwrite)

    def rollback_dotfile(
        self,
        destination: str | Path,
        backup: str | Path,
        *,
        role: str,
    ) -> ActionResult:
        denied = self._authorize(DOTFILES_SYNC, role)
        if denied:
            return denied
        if self.dotfiles is None:
            return ActionResult(False, "Configure dotfile_source before restoring profiles.")
        return self.dotfiles.rollback(destination, backup)

    def schedule_maintenance(
        self,
        script_path: str | Path,
        *,
        role: str,
        interval_hours: int = 24,
    ) -> ActionResult:
        denied = self._authorize(MAINTENANCE_SCHEDULE, role)
        if denied:
            return denied
        return MaintenanceScheduler(self.profile, script_path, interval_hours).schedule()

    def _package_action(
        self,
        capability: str,
        package: str,
        action: str,
        role: str,
        dry_run: bool,
    ) -> ActionResult:
        denied = self._authorize(capability, role)
        if denied:
            return denied
        return self.packages.manage(package, action, dry_run=dry_run)

    def _authorize(self, capability: str, role: str) -> ActionResult | None:
        decision = self.policy.evaluate(capability, role=role)
        if not decision.allowed:
            return ActionResult(False, decision.reason, metadata={"capability": capability, "role": role})
        return None
