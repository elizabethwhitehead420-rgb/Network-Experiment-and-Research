"""Subprocess execution without shell interpretation."""

from __future__ import annotations

import subprocess

from .result import ActionResult


class CommandRunner:
    def run(self, command: list[str], *, timeout: int = 1200) -> ActionResult:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            return ActionResult(False, f"Executable not found: {command[0]}", command, stderr=str(exc))
        except subprocess.TimeoutExpired as exc:
            return ActionResult(
                False,
                f"Command timed out after {timeout} seconds.",
                command,
                stdout=_to_text(exc.stdout),
                stderr=_to_text(exc.stderr),
            )

        return ActionResult(
            success=completed.returncode == 0,
            message="Command completed." if completed.returncode == 0 else "Command failed.",
            command=command,
            returncode=completed.returncode,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
        )


def _to_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value.decode(errors="replace") if isinstance(value, bytes) else value
