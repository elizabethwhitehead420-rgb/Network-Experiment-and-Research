"""Allow-listed Linux sysctl tuning with a saved configuration backup."""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from .command_runner import CommandRunner
from .platform_profile import PlatformProfile
from .result import ActionResult

_ALLOWED_SETTINGS = {
    "net.core.rmem_max": 16 * 1024 * 1024,
    "net.core.wmem_max": 16 * 1024 * 1024,
}


class OSTuner:
    def __init__(
        self,
        profile: PlatformProfile,
        runner: CommandRunner | None = None,
        config_path: str | Path = "/etc/sysctl.d/90-omniswitch.conf",
    ) -> None:
        self.profile = profile
        self.runner = runner or CommandRunner()
        self.config_path = Path(config_path)

    def tune_network_buffers(self, values: dict[str, int] | None = None) -> ActionResult:
        requested = values or dict(_ALLOWED_SETTINGS)
        if not self.profile.is_linux:
            return ActionResult(False, "Network buffer tuning is currently supported only on Linux.")
        if not self.profile.is_admin:
            return ActionResult(False, "Root privileges are required; no automatic elevation was attempted.")
        if not requested or any(
            key not in _ALLOWED_SETTINGS
            or not isinstance(value, int)
            or isinstance(value, bool)
            or not 1 <= value <= _ALLOWED_SETTINGS[key]
            for key, value in requested.items()
        ):
            return ActionResult(False, "The requested sysctl settings are not in the approved range.")

        previous_values: dict[str, str] = {}
        for key in requested:
            current = self.runner.run(["sysctl", "-n", key])
            if not current.success:
                return ActionResult(False, f"Could not read the current value for '{key}'.", command=current.command, stderr=current.stderr)
            previous_values[key] = current.stdout

        backup: Path | None = None
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            if self.config_path.exists():
                backup = self.config_path.with_name(
                    f"{self.config_path.name}.{time.time_ns()}.bak"
                )
                shutil.copy2(self.config_path, backup)
            existing = self.config_path.read_text(encoding="utf-8") if self.config_path.exists() else ""
            managed = {key: value for key, value in _parse_settings(existing).items()}
            managed.update(requested)
            content = _replace_settings(existing, managed)
            temporary = self.config_path.with_name(f".{self.config_path.name}.tmp")
            temporary.write_text(content, encoding="utf-8")
            os.replace(temporary, self.config_path)
        except OSError as exc:
            return ActionResult(False, f"Could not persist sysctl configuration: {exc}")

        applied: list[str] = []
        for key, value in requested.items():
            result = self.runner.run(["sysctl", "-w", f"{key}={value}"])
            if not result.success:
                for applied_key in applied:
                    self.runner.run(["sysctl", "-w", f"{applied_key}={previous_values[applied_key]}"])
                try:
                    self._restore_config(backup)
                except OSError as exc:
                    return ActionResult(
                        False,
                        f"Could not apply '{key}', and configuration rollback failed: {exc}",
                        command=result.command,
                        stderr=result.stderr,
                        metadata={"backup": str(backup) if backup else None},
                    )
                return ActionResult(
                    False,
                    f"Could not apply '{key}'; previous runtime and configuration values were restored where possible.",
                    command=result.command,
                    stderr=result.stderr,
                    metadata={"backup": str(backup) if backup else None},
                )
            applied.append(key)

        return ActionResult(
            True,
            "Approved network buffer settings applied.",
            metadata={
                "previous_values": previous_values,
                "backup": str(backup) if backup else None,
                "config_path": str(self.config_path),
                "rollback_available": True,
            },
        )

    def rollback(self, metadata: dict[str, object]) -> ActionResult:
        if not self.profile.is_linux or not self.profile.is_admin:
            return ActionResult(False, "Rollback requires an administrative Linux process.")
        previous = metadata.get("previous_values")
        if not isinstance(previous, dict) or any(
            key not in _ALLOWED_SETTINGS or not re.fullmatch(r"\d+", str(value))
            for key, value in previous.items()
        ):
            return ActionResult(False, "Rollback metadata is invalid.")

        failures: list[str] = []
        for key, value in previous.items():
            result = self.runner.run(["sysctl", "-w", f"{key}={value}"])
            if not result.success:
                failures.append(key)

        backup_value = metadata.get("backup")
        backup = Path(backup_value) if isinstance(backup_value, str) else None
        try:
            if backup is not None:
                shutil.copy2(backup, self.config_path)
            else:
                self.config_path.unlink(missing_ok=True)
        except OSError as exc:
            return ActionResult(False, f"Runtime rollback completed with errors; config restore failed: {exc}")

        if failures:
            return ActionResult(False, f"Could not restore runtime settings: {', '.join(failures)}")
        return ActionResult(True, "Previous network buffer settings restored.")

    def _restore_config(self, backup: Path | None) -> None:
        if backup is not None:
            shutil.copy2(backup, self.config_path)
        else:
            self.config_path.unlink(missing_ok=True)


def _parse_settings(content: str) -> dict[str, int]:
    parsed: dict[str, int] = {}
    for line in content.splitlines():
        match = re.match(r"^\s*(net\.core\.(?:rmem_max|wmem_max))\s*=\s*(\d+)\s*$", line)
        if match:
            parsed[match.group(1)] = int(match.group(2))
    return parsed


def _replace_settings(content: str, values: dict[str, int]) -> str:
    remaining = dict(values)
    lines: list[str] = []
    for line in content.splitlines():
        match = re.match(r"^\s*(net\.core\.(?:rmem_max|wmem_max))\s*=", line)
        if match and match.group(1) in values:
            key = match.group(1)
            if key in remaining:
                lines.append(f"{key} = {remaining.pop(key)}")
        else:
            lines.append(line)
    lines.extend(f"{key} = {value}" for key, value in remaining.items())
    return "\n".join(lines).rstrip() + "\n"
