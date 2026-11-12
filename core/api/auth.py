"""Password and bearer-token helpers for the private management API."""

from __future__ import annotations

import hashlib
import hmac
import secrets


_SCRYPT_N = 1 << 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LENGTH = 64


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 256:
        raise ValueError("Passwords must contain 12-256 characters.")
    try:
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Password contains invalid Unicode characters.") from exc
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password_bytes,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_KEY_LENGTH,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, encoded: str | None) -> bool:
    if encoded is None:
        encoded = _DUMMY_PASSWORD_HASH
    try:
        algorithm, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if (
            algorithm != "scrypt"
            or int(n) != _SCRYPT_N
            or int(r) != _SCRYPT_R
            or int(p) != _SCRYPT_P
        ):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        if len(salt) != 16 or len(expected) != _KEY_LENGTH:
            return False
        password_bytes = password.encode("utf-8")
        derived = hashlib.scrypt(
            password_bytes,
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=_KEY_LENGTH,
        )
    except (UnicodeEncodeError, ValueError, TypeError, MemoryError):
        return False
    return hmac.compare_digest(derived, expected)


def new_bearer_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


_DUMMY_PASSWORD_HASH = hash_password("omniswitch-invalid-account-dummy")
