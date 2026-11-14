"""Password hashing for platform identities. bcrypt only; no default token."""

from __future__ import annotations

import bcrypt

MAX_BYTES = 72  # bcrypt ignores (or, in bcrypt 5, rejects) anything longer


def _minimum_length() -> int:
    from govagent_platform.config import get_settings

    try:
        return 12 if get_settings(require_secret=False).is_production else 8
    except Exception:  # noqa: BLE001 - settings are validated at API start-up
        return 8


def hash_password_unchecked(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def hash_password(password: str) -> str:
    minimum = _minimum_length()
    if not password or len(password) < minimum:
        raise ValueError(f"Password must be at least {minimum} characters.")
    if len(password.encode("utf-8")) > MAX_BYTES:
        raise ValueError(f"Password must be at most {MAX_BYTES} bytes.")
    return hash_password_unchecked(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False
