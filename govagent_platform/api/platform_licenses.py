"""Platform-admin routes for tiers, licenses and organisation admins."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.authz.permissions import PLATFORM_LICENSES_WRITE, PLATFORM_TENANTS_READ
from govagent_platform.config import get_settings
from govagent_platform.domain.models import (
    Identity,
    License,
    MembershipRole,
    Role,
    Tenant,
    TenantMembership,
)
from govagent_platform.licensing.tiers import TIERS, normalize_tier
from govagent_platform.security.context import Actor
from govagent_platform.security.dependencies import get_db, require
from govagent_platform.services.audit import write_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import (
    create_self_hosted_license,
    install_effective,
    mint_token,
    set_tenant_tier,
    store_install_token,
    tenant_entitlement,
)

router = APIRouter(prefix="/platform/v1", tags=["platform-licenses"])


def _http(exc: ServiceError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


class TierBody(BaseModel):
    tier: str = Field(min_length=1, max_length=32)
    status: str = "active"
    seats: int | None = Field(default=None, ge=1)
    days: int | None = Field(default=None, ge=1, le=3650)


class SelfHostedBody(BaseModel):
    org_name: str = Field(min_length=1, max_length=200)
    tier: str = "enterprise"
    seats: int | None = Field(default=None, ge=1)
    days: int = Field(default=365, ge=1, le=3650)


class InstallTokenBody(BaseModel):
    token: str = Field(min_length=20)


def _license_payload(row: License) -> dict:
    return {
        "id": str(row.id),
        "kind": row.kind,
        "tenant_id": str(row.tenant_id) if row.tenant_id else None,
        "org_name": row.org_name,
        "tier": row.tier,
        "seats": row.seats,
        "status": row.status,
        "billing_interval": row.billing_interval,
        "current_period_end": row.current_period_end.isoformat() if row.current_period_end else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "last_checkin_at": row.last_checkin_at.isoformat() if row.last_checkin_at else None,
        "has_stripe_subscription": bool(row.stripe_subscription_id),
    }


@router.get("/licenses")
def get_licenses(
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    rows = session.scalars(select(License).order_by(License.created_at)).all()
    return [_license_payload(row) for row in rows]


@router.get("/tiers")
def get_tiers(actor: Actor = Depends(require(PLATFORM_TENANTS_READ))):
    return [
        {"code": tier.code, "name": tier.name, "seats": tier.seats, "features": sorted(tier.features)}
        for tier in TIERS.values()
    ]


@router.post("/tenants/{tenant_id}/tier")
def post_tenant_tier(
    tenant_id: UUID,
    body: TierBody,
    actor: Actor = Depends(require(PLATFORM_LICENSES_WRITE)),
    session: Session = Depends(get_db),
):
    """Manual tier for a cloud tenant (invoicing outside Stripe, trials, support exceptions)."""

    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    if body.status not in {"active", "trialing", "past_due", "canceled", "revoked", "expired"}:
        raise HTTPException(status_code=422, detail="Unknown license status")
    before = session.scalar(select(License).where(License.tenant_id == tenant_id))
    before_state = {"tier": before.tier, "status": before.status} if before else None
    try:
        row = set_tenant_tier(
            session,
            tenant,
            tier=normalize_tier(body.tier),
            status=body.status,
            seats=body.seats,
            period_end=datetime.now(UTC) + timedelta(days=body.days) if body.days else None,
        )
    except ServiceError as exc:
        raise _http(exc) from exc
    write_audit(
        session,
        actor=actor,
        action="license.set_tier",
        target_type="tenant",
        target_id=str(tenant_id),
        before=before_state,
        after={"tier": row.tier, "status": row.status, "seats": row.seats},
        tenant_id=None,
    )
    return _license_payload(row)


@router.post("/licenses/self-hosted", status_code=201)
def post_self_hosted(
    body: SelfHostedBody,
    actor: Actor = Depends(require(PLATFORM_LICENSES_WRITE)),
    session: Session = Depends(get_db),
):
    """Issue a signed license for a self-hosted install. The token is returned once; re-issue it from the id."""

    try:
        row, token = create_self_hosted_license(
            session, org_name=body.org_name, tier=body.tier, seats=body.seats, days=body.days
        )
    except ServiceError as exc:
        raise _http(exc) from exc
    write_audit(
        session,
        actor=actor,
        action="license.issue_self_hosted",
        target_type="license",
        target_id=str(row.id),
        after={"org": row.org_name, "tier": row.tier, "seats": row.seats},
        tenant_id=None,
    )
    return {"license": _license_payload(row), "token": token}


@router.post("/licenses/{license_id}/token")
def post_reissue(
    license_id: UUID,
    actor: Actor = Depends(require(PLATFORM_LICENSES_WRITE)),
    session: Session = Depends(get_db),
):
    row = session.get(License, license_id)
    if row is None or row.kind != "self_hosted":
        raise HTTPException(status_code=404, detail="Self-hosted license not found")
    try:
        return {"license": _license_payload(row), "token": mint_token(get_settings(), row)}
    except ServiceError as exc:
        raise _http(exc) from exc


@router.post("/licenses/{license_id}/revoke")
def post_revoke(
    license_id: UUID,
    actor: Actor = Depends(require(PLATFORM_LICENSES_WRITE)),
    session: Session = Depends(get_db),
):
    row = session.get(License, license_id)
    if row is None:
        raise HTTPException(status_code=404, detail="License not found")
    row.status = "revoked"
    row.updated_at = datetime.now(UTC)
    session.flush()
    write_audit(
        session,
        actor=actor,
        action="license.revoke",
        target_type="license",
        target_id=str(row.id),
        after={"status": row.status},
        tenant_id=None,
    )
    return _license_payload(row)


@router.get("/install-license")
def get_install_license(
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    settings = get_settings()
    effective = install_effective(session, settings)
    if effective is None:
        return {"deployment": settings.deployment, "status": "registry", "tier": "enterprise"}
    return {
        "deployment": settings.deployment,
        "status": effective.status,
        "reason": effective.reason,
        "tier": effective.tier,
        "seats": effective.seats,
        "license_id": effective.license_id,
        "expires_at": effective.expires_at.isoformat() if effective.expires_at else None,
    }


@router.put("/install-license")
def put_install_license(
    body: InstallTokenBody,
    actor: Actor = Depends(require(PLATFORM_LICENSES_WRITE)),
    session: Session = Depends(get_db),
):
    settings = get_settings()
    if settings.deployment != "self_hosted":
        raise HTTPException(status_code=409, detail="Only self-hosted installs hold an install license")
    try:
        effective = store_install_token(session, body.token)
    except ServiceError as exc:
        raise _http(exc) from exc
    write_audit(
        session,
        actor=actor,
        action="license.install",
        target_type="install_license",
        target_id=effective.license_id,
        after={"tier": effective.tier, "status": effective.status},
        tenant_id=None,
    )
    return {"status": effective.status, "tier": effective.tier, "license_id": effective.license_id}


@router.get("/tenants/{tenant_id}/admins")
def get_org_admins(
    tenant_id: UUID,
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found")
    rows = session.execute(
        select(Identity, TenantMembership.status)
        .join(TenantMembership, TenantMembership.identity_id == Identity.id)
        .join(
            MembershipRole,
            (MembershipRole.tenant_id == TenantMembership.tenant_id)
            & (MembershipRole.identity_id == TenantMembership.identity_id),
        )
        .join(Role, Role.id == MembershipRole.role_id)
        .where(TenantMembership.tenant_id == tenant_id, Role.code == "tenant_admin")
        .order_by(Identity.email)
    ).all()
    entitlement = tenant_entitlement(session, tenant_id)
    return {
        "tenant_id": str(tenant_id),
        "tier": entitlement.tier,
        "admins": [
            {
                "identity_id": str(identity.id),
                "email": identity.email,
                "display_name": identity.display_name,
                "identity_status": identity.status,
                "membership_status": status,
            }
            for identity, status in rows
        ],
    }
