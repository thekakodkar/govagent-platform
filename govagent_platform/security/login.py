"""Sign-in helpers shared by password and OIDC login."""

from __future__ import annotations

import logging

from fastapi import Response

from govagent_platform.config import Settings
from govagent_platform.security.passwords import hash_password_unchecked
from govagent_platform.security.sessions import COOKIE_NAME, sign_session

logger = logging.getLogger("govagent_platform.auth")

# Verified against when the email is unknown so response time does not reveal
# whether an account exists.
_DUMMY_HASH = hash_password_unchecked("govagent-platform-dummy-password")


def dummy_hash() -> str:
    return _DUMMY_HASH


def issue_session(
    response: Response, settings: Settings, *, identity_id: str, scope: str, tenant_id: str | None
) -> None:
    token = sign_session(
        {"identity_id": identity_id, "scope": scope, "tenant_id": tenant_id},
        settings.session_secret,
        settings.session_ttl_seconds,
    )
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    logger.info("sign-in", extra={"event": "auth.login", "scope": scope, "tenant_id": tenant_id})
