"""Host and native package-manager detection."""

from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass
from pathlib import Path


def _is_admin(system: str) -> bool:
    if system == "windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    if system in {"linux", "darwin"}:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    return False


def _read_os_release() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
    except OSError:
        return values

    for line in lines:
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value.strip().strip('"').strip("'")
    return values


@dataclass(frozen=True)
class PlatformProfile:
    system: str
    release: str
    machine: str
    is_admin: bool
    package_manager: str | None
    distribution: str = ""

    @property
    def is_windows(self) -> bool:
        return self.system == "windows"

    @property
    def is_linux(self) -> bool:
        return self.system == "linux"

    @property
    def is_macos(self) -> bool:
        return self.system == "darwin"

    @classmethod
    def detect(cls) -> PlatformProfile:
        system = platform.system().lower()
        release_data = _read_os_release() if system == "linux" else {}
        distribution = release_data.get("ID", "").lower()
        manager = _detect_package_manager(system, distribution, release_data.get("ID_LIKE", ""))
        return cls(
            system=system,
            release=platform.release().lower(),
            machine=platform.machine(),
            is_admin=_is_admin(system),
            package_manager=manager,
            distribution=distribution,
        )


def _detect_package_manager(system: str, distribution: str, id_like: str) -> str | None:
    if system == "windows":
        return "winget" if shutil.which("winget") else None
    if system == "darwin":
        return "brew" if shutil.which("brew") else None
    if system != "linux":
        return None

    preferred: dict[str, tuple[str, ...]] = {
        "debian": ("apt-get",),
        "ubuntu": ("apt-get",),
        "linuxmint": ("apt-get",),
        "fedora": ("dnf",),
        "rhel": ("dnf", "yum"),
        "centos": ("dnf", "yum"),
        "rocky": ("dnf", "yum"),
        "almalinux": ("dnf", "yum"),
        "arch": ("pacman",),
        "manjaro": ("pacman",),
        "alpine": ("apk",),
        "opensuse": ("zypper",),
        "opensuse-leap": ("zypper",),
        "opensuse-tumbleweed": ("zypper",),
    }
    candidates = preferred.get(distribution, ())
    if not candidates:
        for related in id_like.lower().split():
            candidates = preferred.get(related, ())
            if candidates:
                break
    if not candidates:
        candidates = ("apt-get", "dnf", "yum", "pacman", "zypper", "apk")
    return next((name for name in candidates if shutil.which(name)), None)
