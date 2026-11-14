"""License tokens and the offline decision about what an install may do.

``evaluate_license`` is a pure function: same inputs, same answer, no network and no database,
so it is trivial to test and safe to call on every request.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from govagent_platform.config import Settings
from govagent_platform.licensing import jws
from govagent_platform.licensing.tiers import STARTER, default_seats, normalize_tier

KIND_CLOUD = "cloud"
KIND_SELF_HOSTED = "self_hosted"

_PEM = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.DOTALL)
_KEYFILE = Path(__file__).with_name("public_keys.json")


@dataclass(frozen=True)
class LicenseClaims:
    license_id: str
    org: str
    tier: str
    seats: int | None
    kind: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class CheckinState:
    """What this install remembers. ``last_ok_at`` is when the registry last confirmed the license."""

    last_ok_at: datetime | None = None
    revoked: bool = False


@dataclass(frozen=True)
class EffectiveLicense:
    tier: str
    seats: int | None
    status: str  # licensed | grace | stale | expired | revoked | unlicensed
    reason: str
    license_id: str | None = None
    expires_at: datetime | None = None


def trusted_public_keys(settings: Settings) -> list[str]:
    """Keys shipped in the image plus any supplied by the operator, never fetched from the network."""

    keys = list(_PEM.findall(settings.license_public_keys.replace("\\n", "\n")))
    try:
        shipped = json.loads(_KEYFILE.read_text())
        keys.extend(str(item) for item in shipped.get("keys", []) if item)
    except (OSError, ValueError):
        pass
    return keys


def _ts(value: Any) -> datetime:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise jws.TokenError("timestamp claim must be a number")
    return datetime.fromtimestamp(float(value), tz=UTC)


def parse_claims(claims: dict[str, Any]) -> LicenseClaims:
    try:
        seats = claims.get("seats")
        if seats is not None and (isinstance(seats, bool) or not isinstance(seats, int) or seats < 1):
            raise jws.TokenError("seats must be a positive integer")
        kind = str(claims.get("kind") or KIND_SELF_HOSTED)
        if kind not in {KIND_CLOUD, KIND_SELF_HOSTED}:
            raise jws.TokenError("unknown license kind")
        return LicenseClaims(
            license_id=str(claims["sub"]),
            org=str(claims.get("org") or ""),
            tier=normalize_tier(str(claims.get("tier") or "")),
            seats=seats,
            kind=kind,
            issued_at=_ts(claims["iat"]),
            expires_at=_ts(claims["exp"]),
        )
    except KeyError as exc:
        raise jws.TokenError(f"missing claim {exc}") from exc


def verify_token(token: str, settings: Settings) -> LicenseClaims:
    """Signature and structure only. Expiry is a policy decision made by ``evaluate_license``."""

    keys = trusted_public_keys(settings)
    if not keys:
        raise jws.TokenError("no license public key is configured")
    return parse_claims(jws.verify(token, keys))


def issue_token(
    settings: Settings,
    *,
    license_id: uuid.UUID | str,
    org: str,
    tier: str,
    seats: int | None,
    expires_at: datetime,
    kind: str,
    now: datetime | None = None,
) -> str:
    """Sign a license. Only the cloud registry holds ``PLATFORM_LICENSE_SIGNING_KEY``."""

    if not settings.license_signing_key:
        raise jws.TokenError("this deployment has no license signing key")
    issued = now or datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": str(license_id),
        "org": org,
        "tier": normalize_tier(tier),
        "kind": kind,
        "iat": int(issued.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if seats is not None:
        claims["seats"] = int(seats)
    return jws.sign(claims, settings.license_signing_key)


def evaluate_license(
    claims: LicenseClaims | None,
    state: CheckinState,
    now: datetime,
    *,
    grace_days: int,
    checkin_hours: int,
) -> EffectiveLicense:
    """Decide the effective tier. Failure always lands on Starter limits, never on a lockout."""

    if claims is None:
        return EffectiveLicense(STARTER, default_seats(STARTER), "unlicensed", "no valid license")
    lid, exp = claims.license_id, claims.expires_at
    starter_seats = default_seats(STARTER)
    if state.revoked:
        return EffectiveLicense(STARTER, starter_seats, "revoked", "license revoked by the registry", lid, exp)
    grace = timedelta(days=grace_days)
    if now > claims.expires_at + grace:
        return EffectiveLicense(STARTER, starter_seats, "expired", "license expired beyond the grace period", lid, exp)
    if state.last_ok_at is not None:
        silent = now - state.last_ok_at
        if silent > timedelta(hours=checkin_hours) + grace:
            return EffectiveLicense(
                STARTER, starter_seats, "stale", "no successful check-in within the grace period", lid, exp
            )
        if silent > timedelta(hours=checkin_hours):
            return EffectiveLicense(
                claims.tier, claims.seats or default_seats(claims.tier), "grace", "check-in overdue", lid, exp
            )
    if now > claims.expires_at:
        return EffectiveLicense(
            claims.tier, claims.seats or default_seats(claims.tier), "grace", "license expired, in grace", lid, exp
        )
    return EffectiveLicense(
        claims.tier, claims.seats or default_seats(claims.tier), "licensed", "valid", lid, exp
    )
