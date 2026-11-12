"""Create the first administrator interactively before starting the API."""

from __future__ import annotations

import getpass
import sys

from .store import PlatformStore


def main() -> None:
    store = PlatformStore.from_environment()
    store.initialize()
    if store.user_count():
        raise SystemExit("An account already exists; first-admin bootstrap is disabled.")

    username = input("Administrator username (3-64 characters): ").strip()
    password = getpass.getpass("Administrator password (minimum 12 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords did not match; no account was created.")

    try:
        user = store.create_user(username, password, "admin")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    store.append_audit(
        actor=user,
        actor_username=None,
        action="auth.bootstrap",
        resource_type="user",
        resource_id=user.username,
        outcome="success",
    )
    print(f"Created initial administrator '{user.username}'.")


if __name__ == "__main__":
    main()
