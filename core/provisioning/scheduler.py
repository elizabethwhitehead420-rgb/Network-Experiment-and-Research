"""User-scoped recurring maintenance scheduling."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

from .command_runner import CommandRunner
from .platform_profile import PlatformProfile
from .result import ActionResult


class MaintenanceScheduler:
    def __init__(
        self,
        profile: PlatformProfile,
        script_path: str | Path,
        interval_hours: int = 24,
        runner: CommandRunner | None = None,
    ) -> None:
        self.profile = profile
        self.script_path = Path(script_path).expanduser().resolve()
        self.interval_hours = interval_hours
        self.runner = runner or CommandRunner()

    def schedule(self) -> ActionResult:
        if not 1 <= self.interval_hours <= 24:
            return ActionResult(False, "interval_hours must be between 1 and 24.")
        if not self.script_path.is_file():
            return ActionResult(False, f"Maintenance script does not exist: {self.script_path}")
        if self.profile.is_linux:
            return self._schedule_cron()
        if self.profile.is_windows:
            return self._schedule_windows()
        if self.profile.is_macos:
            return self._schedule_launch_agent()
        return ActionResult(False, f"Scheduling is unsupported on '{self.profile.system}'.")

    def _schedule_cron(self) -> ActionResult:
        if not shutil.which("crontab"):
            return ActionResult(False, "crontab is not installed.")
        current = self.runner.run(["crontab", "-l"])
        if current.returncode not in (0, 1):
            return ActionResult(False, "Could not read the current crontab.", stderr=current.stderr)
        existing = current.stdout if current.returncode == 0 else ""
        marker = f"# omniswitch-maintenance:{self.script_path}"
        if marker in existing:
            return ActionResult(True, "Maintenance job is already scheduled.", metadata={"marker": marker})

        import shlex

        line = (
            f"{marker}\n0 */{self.interval_hours} * * * "
            f"{shlex.quote(sys.executable)} {shlex.quote(str(self.script_path))}\n"
        )
        installed = subprocess.run(
            ["crontab", "-"],
            input=existing.rstrip() + "\n" + line,
            capture_output=True,
            text=True,
            check=False,
        )
        return ActionResult(
            installed.returncode == 0,
            "Maintenance job scheduled." if installed.returncode == 0 else "Could not install the cron job.",
            command=["crontab", "-"],
            returncode=installed.returncode,
            stdout=installed.stdout.strip(),
            stderr=installed.stderr.strip(),
            metadata={"marker": marker},
        )

    def _schedule_windows(self) -> ActionResult:
        if not shutil.which("schtasks"):
            return ActionResult(False, "Windows Task Scheduler command is unavailable.")
        task_run = subprocess.list2cmdline([sys.executable, str(self.script_path)])
        command = [
            "schtasks", "/Create", "/TN", "OmniSwitch_Maintenance",
            "/TR", task_run, "/SC", "HOURLY", "/MO", str(self.interval_hours), "/F",
        ]
        result = self.runner.run(command)
        result.message = "Maintenance task scheduled." if result.success else "Could not schedule the maintenance task."
        return result

    def _schedule_launch_agent(self) -> ActionResult:
        if not hasattr(os, "getuid") or not shutil.which("launchctl"):
            return ActionResult(False, "A user-scoped macOS launch agent is unavailable.")
        label = "com.omniswitch.maintenance"
        agent_dir = Path.home() / "Library" / "LaunchAgents"
        agent_path = agent_dir / f"{label}.plist"
        try:
            agent_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "Label": label,
                "ProgramArguments": [sys.executable, str(self.script_path)],
                "StartInterval": self.interval_hours * 3600,
                "RunAtLoad": False,
            }
            agent_path.write_bytes(plistlib.dumps(payload))
        except OSError as exc:
            return ActionResult(False, f"Could not write launch agent: {exc}")

        result = self.runner.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(agent_path)])
        if not result.success and "already bootstrapped" not in result.stderr.lower():
            return result
        return ActionResult(True, "User-scoped maintenance launch agent installed.", metadata={"plist": str(agent_path)})
