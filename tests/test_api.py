from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi import Depends
from fastapi.testclient import TestClient

from core.api.app import create_app
from core.api.store import PlatformStore


class PlatformApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        store = PlatformStore(Path(self.temporary.name) / "platform.sqlite3")
        store.initialize()
        self.admin = store.create_user("admin-user", "correct-horse-battery-42", "admin")
        self.app = create_app(store)
        capability_check = self.app.state.require_capability("package.install")

        def protected_package_operation(user=Depends(capability_check)):
            return {"username": user.username}

        self.app.add_api_route(
            "/api/test/package-install",
            protected_package_operation,
            methods=["GET"],
        )
        self.client_context = TestClient(self.app)
        self.client = self.client_context.__enter__()
        self.store = store

    def tearDown(self) -> None:
        self.client_context.__exit__(None, None, None)
        self.temporary.cleanup()

    def _login(self, username: str, password: str) -> str:
        response = self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def test_authentication_admin_policy_and_audit(self) -> None:
        token = self._login("admin-user", "correct-horse-battery-42")
        headers = {"Authorization": f"Bearer {token}"}

        self.assertEqual(self.client.get("/api/me", headers=headers).json()["role"], "admin")
        capabilities = self.client.get("/api/capabilities", headers=headers)
        self.assertEqual(capabilities.status_code, 200)
        self.assertTrue(all(item["enabled"] and item["admin_allowed"] for item in capabilities.json()))

        disabled = self.client.patch(
            "/api/capabilities/package.remove",
            headers=headers,
            json={"enabled": False},
        )
        self.assertEqual(disabled.status_code, 200)
        self.assertFalse(self.store.can_use_capability("package.remove", "admin"))

        audit = self.client.get("/api/audit", headers=headers)
        self.assertEqual(audit.status_code, 200)
        self.assertTrue(any(event["action"] == "capability.update" for event in audit.json()))

    def test_non_admin_cannot_manage_policy_and_grants_are_enforced(self) -> None:
        admin_token = self._login("admin-user", "correct-horse-battery-42")
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        created = self.client.post(
            "/api/users",
            headers=admin_headers,
            json={
                "username": "ops-user",
                "password": "a-different-strong-password",
                "role": "operator",
            },
        )
        self.assertEqual(created.status_code, 201, created.text)
        ops_token = self._login("ops-user", "a-different-strong-password")
        ops_headers = {"Authorization": f"Bearer {ops_token}"}

        denied = self.client.get("/api/audit", headers=ops_headers)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.client.get("/api/test/package-install", headers=ops_headers).status_code, 403)
        self.assertFalse(self.store.can_use_capability("package.install", "operator"))

        grant = self.client.put(
            "/api/roles/operator/capabilities",
            headers=admin_headers,
            json={"capabilities": ["package.install"]},
        )
        self.assertEqual(grant.status_code, 200, grant.text)
        self.assertEqual(
            self.client.get("/api/test/package-install", headers=ops_headers).status_code,
            200,
        )
        self.assertTrue(self.store.can_use_capability("package.install", "operator"))
        self.assertFalse(self.store.can_use_capability("package.remove", "operator"))

    def test_login_failure_is_audited_and_logout_revokes_token(self) -> None:
        failed = self.client.post(
            "/api/auth/login",
            json={"username": "admin-user", "password": "wrong-password"},
        )
        self.assertEqual(failed.status_code, 401)
        self.assertEqual(self.store.list_audit_events(1)[0]["outcome"], "denied")

        token = self._login("admin-user", "correct-horse-battery-42")
        headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.client.post("/api/auth/logout", headers=headers).status_code, 204)
        self.assertEqual(self.client.get("/api/me", headers=headers).status_code, 401)

    def test_no_bearer_token_cannot_access_private_routes(self) -> None:
        self.assertEqual(self.client.get("/api/capabilities").status_code, 401)


if __name__ == "__main__":
    unittest.main()
