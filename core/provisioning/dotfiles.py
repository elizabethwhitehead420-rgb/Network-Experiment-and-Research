"""Managed dotfile synchronization with backups and path containment."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path

from .result import ActionResult


class DotfileSynchronizer:
    def __init__(self, source_dir: str | Path, home_dir: str | Path | None = None) -> None:
        self.source_dir = Path(source_dir).resolve()
        self.home_dir = Path(home_dir or Path.home()).resolve()

    def sync(self, filename: str, *, overwrite: bool = False) -> ActionResult:
        if not filename or Path(filename).name != filename or filename in {".", ".."}:
            return ActionResult(False, "Only a single profile filename may be synchronized.")

        source = self.source_dir / filename
        destination = self.home_dir / filename
        if not source.is_file() or source.is_symlink():
            return ActionResult(False, f"Source profile is missing or is not a regular file: {source}")
        if destination.is_symlink():
            return ActionResult(False, f"Refusing to overwrite a symbolic link: {destination}")
        if destination.exists() and not overwrite:
            return ActionResult(
                False,
                f"Destination already exists: {destination}. Set overwrite=True to replace it.",
                metadata={"source": str(source), "destination": str(destination)},
            )

        backup: Path | None = None
        temporary: str | None = None
        try:
            self.home_dir.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                backup = destination.with_name(
                    f"{destination.name}.omniswitch.{time.time_ns()}.bak"
                )
                shutil.copy2(destination, backup)

            with tempfile.NamedTemporaryFile(dir=self.home_dir, delete=False) as temp_file:
                temporary = temp_file.name
            shutil.copy2(source, temporary)
            os.replace(temporary, destination)
            temporary = None
        except OSError as exc:
            if temporary:
                Path(temporary).unlink(missing_ok=True)
            return ActionResult(
                False,
                f"Could not synchronize profile '{filename}': {exc}",
                metadata={"backup": str(backup) if backup else None},
            )

        return ActionResult(
            True,
            f"Profile '{filename}' synchronized.",
            metadata={
                "source": str(source),
                "destination": str(destination),
                "backup": str(backup) if backup else None,
                "rollback_available": backup is not None,
            },
        )

    def rollback(self, destination: str | Path, backup: str | Path) -> ActionResult:
        destination_path = Path(destination).resolve()
        backup_path = Path(backup).resolve()
        if not destination_path.is_relative_to(self.home_dir) or not backup_path.is_relative_to(self.home_dir):
            return ActionResult(False, "Rollback paths must remain inside the configured home directory.")
        if not backup_path.is_file():
            return ActionResult(False, f"Backup file does not exist: {backup_path}")
        try:
            shutil.copy2(backup_path, destination_path)
        except OSError as exc:
            return ActionResult(False, f"Could not restore dotfile backup: {exc}")
        return ActionResult(True, "Dotfile backup restored.", metadata={"restored_from": str(backup_path)})
