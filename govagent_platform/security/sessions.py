"""HMAC-signed HTTP-only session cookies. The token is never placed in a query string.

Every token carries an expiry. Signing keys are derived per purpose from
``PLATFORM_SESSION_SECRET`` so a session cookie cannot be replayed as an OIDC
state value, or the other way round.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any
from uuid import UUID

COOKIE_NAME = "govagent_platform_session"
SESSION_PURPOSE = "session"


class SessionError(ValueError):
    """The cookie is missing, altered, expired, or not a platform or tenant session."""


def derive_key(secret: str, purpose: str) -> bytes:
    return hmac.new(secret.encode("utf-8"), b"govagent-platform:" + purpose.encode(), hashlib.sha256).digest()


def sign_payload(payload: dict[str, Any], secret: str, *, purpose: str, ttl_seconds: int) -> str:
    now = int(time.time())
    raw = json.dumps({**payload, "iat": now, "exp": now + ttl_seconds}, separators=(",", ":"), sort_keys=True)
    body = base64.urlsafe_b64encode(raw.encode("utf-8")).rstrip(b"=")  # no padding: '=' would force a quoted cookie
    signature = hmac.new(derive_key(secret, purpose), body, hashlib.sha256).hexdigest()
    return body.decode("ascii") + "." + signature


def unsign_payload(token: str, secret: str, *, purpose: str) -> dict[str, Any]:
    if not token or "." not in token:
        raise SessionError("Authentication required")
    body, signature = token.rsplit(".", 1)
    try:
        expected = hmac.new(derive_key(secret, purpose), body.encode("ascii"), hashlib.sha256).hexdigest()
    except UnicodeEncodeError as exc:
        raise SessionError("Authentication required") from exc
    if not hmac.compare_digest(expected, signature):
        raise SessionError("Authentication required")
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii") + b"=" * (-len(body) % 4)))
    except (ValueError, json.JSONDecodeError) as exc:
        raise SessionError("Authentication required") from exc
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) <= int(time.time()):
        raise SessionError("Authentication required")
    return payload


def sign_session(payload: dict[str, Any], secret: str, ttl_seconds: int = 8 * 3600) -> str:
    return sign_payload(payload, secret, purpose=SESSION_PURPOSE, ttl_seconds=ttl_seconds)


def unsign_session(token: str, secret: str) -> dict[str, Any]:
    payload = unsign_payload(token, secret, purpose=SESSION_PURPOSE)
    if payload.get("scope") not in {"platform", "tenant"}:
        raise SessionError("Authentication required")
    if "identity_id" not in payload:
        raise SessionError("Authentication required")
    return payload


def cookie_identity(payload: dict[str, Any]) -> tuple[UUID, str, UUID | None]:
    identity_id = UUID(str(payload["identity_id"]))
    scope = str(payload["scope"])
    raw_tenant = payload.get("tenant_id")
    tenant_id = UUID(str(raw_tenant)) if raw_tenant else None
    return identity_id, scope, tenant_id
