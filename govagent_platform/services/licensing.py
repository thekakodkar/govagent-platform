"""What a tenant or install is entitled to, license issue, and the check-in protocol.

Entitlement is the lowest of: the tenant's plan, its billing state, and (on a self-hosted install)
the install license. Failures fall back to Starter limits; data is never removed.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from govagent_platform import __version__
from govagent_platform.config import Settings, get_settings
from govagent_platform.domain.models import (
    InstallLicense,
    License,
    Plan,
    Tenant,
    TenantMembership,
)
from govagent_platform.licensing import jws
from govagent_platform.licensing.license import (
    KIND_SELF_HOSTED,
    CheckinState,
    EffectiveLicense,
    LicenseClaims,
    evaluate_license,
    issue_token,
    verify_token,
)
from govagent_platform.licensing.tiers import (
    ENTERPRISE,
    FEATURE_SELF_HOSTED,
    STARTER,
    default_seats,
    has_feature,
    lowest,
    normalize_tier,
)
from govagent_platform.services.errors import ServiceError

logger = logging.getLogger("govagent_platform.licensing")

# past_due stays entitled: Stripe retries the card and sends a cancellation event if it gives up.
ENTITLED_STATUSES = frozenset({"active", "trialing", "past_due"})
CHECKIN_FIELDS = ("license_id", "install_id", "platform_version", "seats_used")


@dataclass(frozen=True)
class Entitlement:
    tier: str
    seats: int | None
    source: str  # plan | license | install | fallback

    def has(self, feature: str) -> bool:
        return has_feature(self.tier, feature)


def _now() -> datetime:
    return datetime.now(UTC)


def install_effective(session: Session, settings: Settings, now: datetime | None = None) -> EffectiveLicense | None:
    """The cap a self-hosted install puts on every tenant. ``None`` on the cloud registry (no cap)."""

    if settings.deployment != "self_hosted":
        return None
    row = session.get(InstallLicense, 1)
    token = (row.token if row else None) or settings.license_key
    claims: LicenseClaims | None = None
    if token:
        try:
            claims = verify_token(token, settings)
        except jws.TokenError as exc:
            logger.warning("installed license rejected", extra={"reason": str(exc)})
    state = CheckinState(row.last_ok_at if row else None, bool(row.revoked) if row else False)
    effective = evaluate_license(
        claims,
        state,
        now or _now(),
        grace_days=settings.license_grace_days,
        checkin_hours=settings.license_checkin_hours,
    )
    if effective.tier != STARTER and not has_feature(effective.tier, FEATURE_SELF_HOSTED):
        return EffectiveLicense(
            STARTER, default_seats(STARTER), "unlicensed", "this tier does not include self-hosting",
            effective.license_id, effective.expires_at,
        )
    return effective


def tenant_entitlement(session: Session, tenant_id: UUID, now: datetime | None = None) -> Entitlement:
    now = now or _now()
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        raise ServiceError(404, "Tenant not found")
    plan = session.get(Plan, tenant.plan_id)
    tier = normalize_tier(plan.code if plan else None)
    seats = default_seats(tier)
    source = "plan"
    license_row = session.scalar(select(License).where(License.tenant_id == tenant_id))
    if license_row is not None:
        live = license_row.status in ENTITLED_STATUSES and (
            license_row.expires_at is None or license_row.expires_at > now
        )
        if live:
            tier = lowest(tier, license_row.tier)
            seats = license_row.seats or default_seats(tier)
            source = "license"
        else:
            tier, seats, source = STARTER, default_seats(STARTER), "fallback"
    cap = install_effective(session, get_settings(), now)
    if cap is not None:
        if lowest(tier, cap.tier) != tier:
            tier, source = cap.tier, "install"
        if cap.seats is not None:
            seats = cap.seats if seats is None else min(seats, cap.seats)
    return Entitlement(tier=tier, seats=seats, source=source)


def seats_used(session: Session, tenant_id: UUID) -> int:
    return int(
        session.scalar(
            select(func.count())
            .select_from(TenantMembership)
            .where(TenantMembership.tenant_id == tenant_id, TenantMembership.status == "active")
        )
        or 0
    )


def assert_seat_available(session: Session, tenant_id: UUID) -> None:
    entitlement = tenant_entitlement(session, tenant_id)
    if entitlement.seats is not None and seats_used(session, tenant_id) >= entitlement.seats:
        raise ServiceError(
            402,
            f"Seat limit reached ({entitlement.seats} on the {entitlement.tier} tier)",
        )


def set_tenant_tier(
    session: Session,
    tenant: Tenant,
    *,
    tier: str,
    status: str = "active",
    seats: int | None = None,
    interval: str | None = None,
    period_end: datetime | None = None,
    stripe_customer_id: str | None = None,
    stripe_subscription_id: str | None = None,
) -> License:
    """Single writer for a cloud tenant's license row and plan. Caller holds platform scope."""

    tier = normalize_tier(tier)
    plan = session.scalar(select(Plan).where(Plan.code == tier))
    if plan is None:
        raise ServiceError(409, f"Plan for tier {tier} is not provisioned")
    tenant.plan_id = plan.id
    row = session.scalar(select(License).where(License.tenant_id == tenant.id))
    if row is None:
        row = License(tenant_id=tenant.id, kind="cloud", org_name=tenant.display_name, tier=tier)
        session.add(row)
    row.tier = tier
    row.status = status
    row.seats = seats
    row.billing_interval = interval or row.billing_interval
    row.current_period_end = period_end or row.current_period_end
    row.expires_at = period_end or row.expires_at
    row.stripe_customer_id = stripe_customer_id or row.stripe_customer_id
    row.stripe_subscription_id = stripe_subscription_id or row.stripe_subscription_id
    row.updated_at = _now()
    session.flush()
    return row


# --- registry side: self-hosted licenses -------------------------------------------------------

def create_self_hosted_license(
    session: Session,
    *,
    org_name: str,
    tier: str,
    seats: int | None,
    days: int,
) -> tuple[License, str]:
    settings = get_settings()
    tier = normalize_tier(tier)
    if not has_feature(tier, FEATURE_SELF_HOSTED):
        raise ServiceError(422, "Only the enterprise tier includes self-hosting")
    row = License(
        kind=KIND_SELF_HOSTED,
        org_name=org_name.strip(),
        tier=tier,
        seats=seats,
        status="active",
        expires_at=_now() + timedelta(days=days),
    )
    session.add(row)
    session.flush()
    return row, mint_token(settings, row)


def mint_token(settings: Settings, row: License) -> str:
    try:
        return issue_token(
            settings,
            license_id=row.id,
            org=row.org_name,
            tier=row.tier,
            seats=row.seats,
            expires_at=row.expires_at or (_now() + timedelta(days=30)),
            kind=row.kind,
        )
    except jws.TokenError as exc:
        raise ServiceError(503, str(exc)) from exc


def handle_checkin(session: Session, payload: dict[str, Any], token: str) -> dict[str, Any]:
    """Registry side of the check-in. Accepts only the four documented fields."""

    settings = get_settings()
    try:
        claims = verify_token(token, settings)
        license_id = UUID(claims.license_id)
    except (jws.TokenError, ValueError) as exc:
        raise ServiceError(401, "License token is not valid") from exc
    extra = set(payload) - set(CHECKIN_FIELDS)
    if extra:
        raise ServiceError(422, f"Unexpected check-in fields: {', '.join(sorted(extra))}")
    row = session.get(License, license_id)
    if row is None:
        raise ServiceError(404, "License not found")
    row.last_checkin_at = _now()
    row.install_id = str(payload.get("install_id") or row.install_id or "")[:64] or None
    if row.status in {"revoked", "canceled", "expired"}:
        session.flush()
        return {"status": "revoked", "reason": row.status}
    refreshed = mint_token(settings, row)
    session.flush()
    return {"status": "ok", "token": refreshed}


# --- self-hosted side ----------------------------------------------------------------------------

def ensure_install_row(session: Session) -> InstallLicense:
    row = session.get(InstallLicense, 1)
    if row is None:
        row = InstallLicense(id=1, install_id=uuid.uuid4().hex, last_ok_at=_now())
        session.add(row)
        session.flush()
    return row


def store_install_token(session: Session, token: str) -> EffectiveLicense:
    settings = get_settings()
    try:
        claims = verify_token(token, settings)
    except jws.TokenError as exc:
        raise ServiceError(422, f"License token rejected: {exc}") from exc
    row = ensure_install_row(session)
    # Re-installing a token the registry already issued must not undo a revocation or reset the
    # check-in clock. Only a different license, or a token issued later than the stored one (an
    # offline renewal), counts as fresh evidence from the registry.
    fresh = True
    if row.token and row.license_id == claims.license_id:
        try:
            previous = verify_token(row.token, settings)
        except jws.TokenError:
            previous = None
        if previous is not None and claims.issued_at <= previous.issued_at:
            fresh = False
    row.token = token.strip()
    row.license_id = claims.license_id
    if fresh:
        row.revoked = False
        row.last_ok_at = _now()
    row.updated_at = _now()
    session.flush()
    effective = install_effective(session, settings)
    assert effective is not None or settings.deployment != "self_hosted"
    return effective or EffectiveLicense(ENTERPRISE, None, "licensed", "cloud registry")


def checkin_payload(session: Session) -> dict[str, Any]:
    """Exactly what leaves the install: four fields, no tenant, user, prompt or audit data."""

    row = ensure_install_row(session)
    seats = int(
        session.scalar(
            select(func.count()).select_from(TenantMembership).where(TenantMembership.status == "active")
        )
        or 0
    )
    return {
        "license_id": row.license_id or "",
        "install_id": row.install_id,
        "platform_version": __version__,
        "seats_used": seats,
    }


def run_checkin(session: Session, client: httpx.Client | None = None) -> str:
    """Self-hosted check-in. Returns ok | revoked | skipped | failed. Never raises on network errors."""

    settings = get_settings()
    if settings.deployment != "self_hosted" or not settings.license_server_url:
        return "skipped"
    row = ensure_install_row(session)
    token = row.token or settings.license_key
    if not token:
        return "skipped"
    body = checkin_payload(session)
    own = client is None
    http = client or httpx.Client(timeout=10.0)
    try:
        response = http.post(
            f"{settings.license_server_url}/license/v1/checkin",
            json=body,
            headers={"Authorization": f"Bearer {token}"},
        )
        data = response.json() if response.content else {}
    except (httpx.HTTPError, ValueError):
        logger.warning("license check-in failed; the grace period applies")
        return "failed"
    finally:
        if own:
            http.close()
    if response.status_code == 200 and data.get("status") == "ok":
        new_token = str(data.get("token") or "")
        try:
            returned = verify_token(new_token, settings)
        except jws.TokenError:
            logger.warning("registry returned a token that does not verify; ignoring it")
            return "failed"
        if row.license_id and returned.license_id != row.license_id:
            logger.warning("registry returned a token for a different license; ignoring it")
            return "failed"
        if not row.license_id:
            row.license_id = returned.license_id
        row.token = new_token
        row.last_ok_at = _now()
        row.revoked = False
        row.updated_at = _now()
        session.flush()
        return "ok"
    if response.status_code == 200 and data.get("status") == "revoked":
        row.revoked = True
        row.last_ok_at = _now()
        row.updated_at = _now()
        session.flush()
        return "revoked"
    return "failed"
