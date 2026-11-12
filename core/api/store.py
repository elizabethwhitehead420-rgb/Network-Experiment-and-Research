"""SQLite persistence for users, sessions, capabilities, roles, and audit events."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from core.provisioning.policy import ALL_CAPABILITIES

from .auth import hash_password, hash_token, new_bearer_token, verify_password


SESSION_LIFETIME = timedelta(hours=12)
_USERNAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")
_ROLE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")

_CAPABILITY_DESCRIPTIONS = {
    "package.install": "Install a package using the host package manager.",
    "package.upgrade": "Upgrade a package using the host package manager.",
    "package.remove": "Remove a package using the host package manager.",
    "os.tune": "Apply the approved Linux network-buffer settings.",
    "dotfiles.sync": "Synchronize a managed profile to the local user.",
    "maintenance.schedule": "Schedule an authorized maintenance script.",
}


@dataclass(frozen=True)
class UserIdentity:
    id: int
    username: str
    role: str


class PlatformStore:
    def __init__(self, path: str | Path | None = None) -> None:
        configured_path = path or os.environ.get(
            "OMNISWITCH_DB_PATH", "data/omniswitch.sqlite3"
        )
        if str(configured_path) == ":memory:":
            raise ValueError("A file-backed database is required for persistent API sessions.")
        self.path = str(Path(configured_path).expanduser().resolve())

    @classmethod
    def from_environment(cls) -> PlatformStore:
        return cls()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL REFERENCES roles(name),
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS roles (
                    name TEXT PRIMARY KEY,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
                CREATE TABLE IF NOT EXISTS capabilities (
                    name TEXT PRIMARY KEY,
                    description TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS role_capabilities (
                    role TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
                    capability TEXT NOT NULL REFERENCES capabilities(name) ON DELETE CASCADE,
                    PRIMARY KEY (role, capability)
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                    actor_username TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_events_created_idx
                    ON audit_events(created_at DESC);
                """
            )
            now = _now()
            connection.executemany(
                "INSERT OR IGNORE INTO roles(name, description, created_at) VALUES (?, ?, ?)",
                [
                    ("admin", "Full access to enabled capabilities and platform policy.", now),
                    ("operator", "Access granted explicitly by administrators.", now),
                    ("viewer", "Read-only access granted explicitly by administrators.", now),
                ],
            )
            connection.executemany(
                """
                INSERT OR IGNORE INTO capabilities(name, description, enabled, created_at, updated_at)
                VALUES (?, ?, 1, ?, ?)
                """,
                [
                    (name, _CAPABILITY_DESCRIPTIONS.get(name, name), now, now)
                    for name in sorted(ALL_CAPABILITIES)
                ],
            )
        if os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError as exc:
                raise RuntimeError(f"Could not restrict permissions on the platform database: {exc}") from exc

    def user_count(self) -> int:
        with self._connection() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def create_user(self, username: str, password: str, role: str) -> UserIdentity:
        if not _USERNAME.fullmatch(username):
            raise ValueError("Username must be 3-64 characters using letters, numbers, '.', '_' or '-'.")
        if not _ROLE.fullmatch(role):
            raise ValueError("Role must start with a lowercase letter and use lowercase letters, numbers, '_' or '-'.")
        password_hash = hash_password(password)
        now = _now()
        with self._connection() as connection:
            valid_role = connection.execute(
                "SELECT 1 FROM roles WHERE name = ?", (role,)
            ).fetchone()
            if valid_role is None:
                raise ValueError(f"Unknown role '{role}'.")
            cursor = connection.execute(
                "INSERT INTO users(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, password_hash, role, now),
            )
            return UserIdentity(int(cursor.lastrowid), username, role)

    def list_users(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY username COLLATE NOCASE"
            ).fetchall()
            return [dict(row) for row in rows]

    def authenticate_credentials(self, username: str, password: str) -> UserIdentity | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT id, username, role, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        password_hash = row["password_hash"] if row is not None else None
        password_valid = verify_password(password, password_hash)
        if row is None or not password_valid:
            return None
        return UserIdentity(int(row["id"]), row["username"], row["role"])

    def create_session(self, user_id: int) -> tuple[str, datetime]:
        token = new_bearer_token()
        now = datetime.now(timezone.utc)
        expires_at = now + SESSION_LIFETIME
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (hash_token(token), user_id, now.isoformat(), expires_at.isoformat()),
            )
        return token, expires_at

    def authenticate_token(self, token: str) -> UserIdentity | None:
        token_digest = hash_token(token)
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT users.id, users.username, users.role, sessions.expires_at
                FROM sessions JOIN users ON users.id = sessions.user_id
                WHERE sessions.token_hash = ?
                """,
                (token_digest,),
            ).fetchone()
            if row is None:
                return None
            if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest,))
                return None
            return UserIdentity(int(row["id"]), row["username"], row["role"])

    def revoke_session(self, token: str) -> None:
        with self._connection() as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))

    def create_role(self, name: str, description: str) -> dict[str, Any]:
        normalized = name.casefold()
        if not _ROLE.fullmatch(normalized):
            raise ValueError("Role must start with a lowercase letter and use lowercase letters, numbers, '_' or '-'.")
        if not description.strip():
            raise ValueError("Role description must not be empty.")
        created_at = _now()
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO roles(name, description, created_at) VALUES (?, ?, ?)",
                (normalized, description.strip(), created_at),
            )
        return {"name": normalized, "description": description.strip(), "created_at": created_at}

    def list_roles(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT name, description, created_at FROM roles ORDER BY name"
            ).fetchall()
            return [dict(row) for row in rows]

    def set_role_capabilities(self, role: str, capabilities: list[str]) -> None:
        normalized = role.casefold()
        if normalized == "admin":
            raise ValueError("The admin role always has access to every enabled capability.")
        with self._connection() as connection:
            if connection.execute("SELECT 1 FROM roles WHERE name = ?", (normalized,)).fetchone() is None:
                raise KeyError(f"Unknown role '{normalized}'.")
            known = {
                row["name"]
                for row in connection.execute("SELECT name FROM capabilities").fetchall()
            }
            unknown = set(capabilities) - known
            if unknown:
                raise ValueError(f"Unknown capabilities: {', '.join(sorted(unknown))}")
            connection.execute("DELETE FROM role_capabilities WHERE role = ?", (normalized,))
            connection.executemany(
                "INSERT INTO role_capabilities(role, capability) VALUES (?, ?)",
                [(normalized, capability) for capability in sorted(set(capabilities))],
            )

    def list_capabilities(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT capabilities.name, capabilities.description, capabilities.enabled,
                       capabilities.created_at, capabilities.updated_at,
                       GROUP_CONCAT(role_capabilities.role) AS granted_roles
                FROM capabilities
                LEFT JOIN role_capabilities ON role_capabilities.capability = capabilities.name
                GROUP BY capabilities.name
                ORDER BY capabilities.name
                """
            ).fetchall()
            return [
                {
                    **{key: row[key] for key in ("name", "description", "created_at", "updated_at")},
                    "enabled": bool(row["enabled"]),
                    "granted_roles": sorted(row["granted_roles"].split(",")) if row["granted_roles"] else [],
                    "admin_allowed": bool(row["enabled"]),
                }
                for row in rows
            ]

    def create_capability(self, name: str, description: str, *, enabled: bool = True) -> None:
        if not _valid_capability_name(name):
            raise ValueError("Capability names must use lowercase letters, numbers, dots, '_' or '-'.")
        if not description.strip():
            raise ValueError("Capability description must not be empty.")
        now = _now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO capabilities(name, description, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, description.strip(), int(enabled), now, now),
            )

    def update_capability(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        description: str | None = None,
    ) -> None:
        if enabled is None and description is None:
            raise ValueError("Provide enabled and/or description to update.")
        if description is not None and not description.strip():
            raise ValueError("Capability description must not be empty.")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT enabled, description FROM capabilities WHERE name = ?", (name,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown capability '{name}'.")
            connection.execute(
                """
                UPDATE capabilities
                SET enabled = ?, description = ?, updated_at = ?
                WHERE name = ?
                """,
                (
                    int(enabled) if enabled is not None else row["enabled"],
                    description.strip() if description is not None else row["description"],
                    _now(),
                    name,
                ),
            )

    def can_use_capability(self, name: str, role: str) -> bool:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT enabled FROM capabilities WHERE name = ?", (name,)
            ).fetchone()
            if row is None or not row["enabled"]:
                return False
            if role == "admin":
                return True
            return connection.execute(
                "SELECT 1 FROM role_capabilities WHERE role = ? AND capability = ?",
                (role, name),
            ).fetchone() is not None

    def append_audit(
        self,
        *,
        actor: UserIdentity | None,
        actor_username: str | None,
        action: str,
        resource_type: str,
        resource_id: str | None,
        outcome: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO audit_events(
                    created_at, actor_id, actor_username, action,
                    resource_type, resource_id, outcome, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _now(),
                    actor.id if actor else None,
                    actor.username if actor else actor_username,
                    action,
                    resource_type,
                    resource_id,
                    outcome,
                    json.dumps(details or {}, sort_keys=True),
                ),
            )

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        bounded_limit = max(1, min(limit, 500))
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT id, created_at, actor_username, action, resource_type,
                       resource_id, outcome, details_json
                FROM audit_events ORDER BY id DESC LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
            return [
                {
                    **{key: row[key] for key in (
                        "id", "created_at", "actor_username", "action",
                        "resource_type", "resource_id", "outcome",
                    )},
                    "details": json.loads(row["details_json"]),
                }
                for row in rows
            ]


def _valid_capability_name(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9_.-]{1,127}", name))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
