from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.provisioning.dotfiles import DotfileSynchronizer
from core.provisioning.package_manager import PackageManager
from core.provisioning.platform_profile import PlatformProfile
from core.provisioning.policy import ALL_CAPABILITIES, PolicyEngine


class PolicyEngineTests(unittest.TestCase):
    def test_admin_can_use_every_registered_capability_by_default(self) -> None:
        policy = PolicyEngine()
        self.assertTrue(all(policy.evaluate(capability, role="admin").allowed for capability in ALL_CAPABILITIES))

    def test_other_roles_and_unregistered_capabilities_are_denied(self) -> None:
        policy = PolicyEngine()
        self.assertFalse(policy.evaluate("package.install", role="operator").allowed)
        self.assertFalse(policy.evaluate("not.registered", role="admin").allowed)

    def test_rules_can_be_customized(self) -> None:
        policy = PolicyEngine()
        policy.set_role_capabilities("operator", {"package.install"})
        self.assertTrue(policy.evaluate("package.install", role="operator").allowed)
        self.assertFalse(policy.evaluate("package.remove", role="operator").allowed)


class PackageManagerTests(unittest.TestCase):
    def test_builds_argument_vector_and_rejects_option_injection(self) -> None:
        profile = PlatformProfile("linux", "test", "x86_64", True, "apt-get", "ubuntu")
        manager = PackageManager(profile)
        self.assertEqual(
            manager.build_command("curl", "install"),
            ["apt-get", "install", "-y", "curl"],
        )
        with self.assertRaises(ValueError):
            manager.build_command("--no-preserve-root", "install")


class DotfileSynchronizerTests(unittest.TestCase):
    def test_sync_creates_backup_and_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            home = root / "home"
            source.mkdir()
            home.mkdir()
            (source / ".bashrc").write_text("new profile")
            (home / ".bashrc").write_text("old profile")
            sync = DotfileSynchronizer(source, home)

            result = sync.sync(".bashrc", overwrite=True)
            self.assertTrue(result.success)
            self.assertEqual((home / ".bashrc").read_text(), "new profile")
            self.assertTrue(Path(result.metadata["backup"]).is_file())
            self.assertFalse(sync.sync("../outside").success)


if __name__ == "__main__":
    unittest.main()
