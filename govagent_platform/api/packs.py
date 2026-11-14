"""Tenant routes for policy packs and billing. The tenant comes from the session cookie."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.authz.permissions import (
    TENANT_AUDIT_READ,
    TENANT_BILLING_MANAGE,
    TENANT_EVIDENCE_READ,
    TENANT_PACKS_WRITE,
)
from govagent_platform.config import get_settings
from govagent_platform.domain.models import License
from govagent_platform.licensing.tiers import TIERS
from govagent_platform.security.context import Actor
from govagent_platform.security.dependencies import current_actor, get_db, require, require_any
from govagent_platform.services import billing
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import seats_used, tenant_entitlement
from govagent_platform.services.packs import (
    create_custom_pack,
    delete_custom_pack,
    disable_pack,
    enable_pack,
    list_packs,
    pack_evidence,
)

router = APIRouter(prefix="/tenant/v1", tags=["tenant-packs-billing"])


def _http(exc: ServiceError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


class CheckoutBody(BaseModel):
    tier: str = Field(min_length=1, max_length=32)
    interval: str = "month"


@router.get("/packs")
def get_packs(
    actor: Actor = Depends(require_any(TENANT_PACKS_WRITE, TENANT_EVIDENCE_READ, TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    try:
        return list_packs(session, actor)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.get("/packs/evidence")
def get_pack_evidence(
    actor: Actor = Depends(require(TENANT_EVIDENCE_READ)),
    session: Session = Depends(get_db),
):
    try:
        return pack_evidence(session, actor)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.post("/packs/custom", status_code=201)
def post_custom_pack(
    body: dict,
    actor: Actor = Depends(require(TENANT_PACKS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return create_custom_pack(session, actor, body)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.delete("/packs/custom/{pack_id}", status_code=204)
def remove_custom_pack(
    pack_id: str,
    actor: Actor = Depends(require(TENANT_PACKS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        delete_custom_pack(session, actor, pack_id)
    except ServiceError as exc:
        raise _http(exc) from exc
    return None


@router.post("/packs/{pack_id}/enable")
def post_enable_pack(
    pack_id: str,
    actor: Actor = Depends(require(TENANT_PACKS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return enable_pack(session, actor, pack_id)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.post("/packs/{pack_id}/disable")
def post_disable_pack(
    pack_id: str,
    actor: Actor = Depends(require(TENANT_PACKS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return disable_pack(session, actor, pack_id)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.get("/billing")
def get_billing(actor: Actor = Depends(current_actor), session: Session = Depends(get_db)):
    """Tier, seats and subscription state. Any signed-in member may read it; changing it needs billing rights."""

    if actor.tenant_id is None:
        raise HTTPException(status_code=403, detail="Tenant scope is required")
    settings = get_settings()
    entitlement = tenant_entitlement(session, actor.tenant_id)
    row = session.scalar(select(License).where(License.tenant_id == actor.tenant_id))
    return {
        "tier": entitlement.tier,
        "tier_name": TIERS[entitlement.tier].name,
        "source": entitlement.source,
        "seats": entitlement.seats,
        "seats_used": seats_used(session, actor.tenant_id),
        "features": sorted(TIERS[entitlement.tier].features),
        "subscription": None
        if row is None
        else {
            "status": row.status,
            "interval": row.billing_interval,
            "current_period_end": row.current_period_end.isoformat() if row.current_period_end else None,
            "has_billing_account": bool(row.stripe_customer_id),
        },
        "checkout_available": bool(settings.stripe_secret_key and settings.stripe_prices),
        "available_prices": sorted({key for _, key in settings.stripe_prices}),
        "can_manage": TENANT_BILLING_MANAGE in actor.permissions,
        "stripe_mode": "test",
    }


@router.post("/billing/checkout")
def post_checkout(
    body: CheckoutBody,
    actor: Actor = Depends(require(TENANT_BILLING_MANAGE)),
    session: Session = Depends(get_db),
):
    try:
        return billing.create_checkout(session, actor, body.tier, body.interval)
    except ServiceError as exc:
        raise _http(exc) from exc


@router.post("/billing/portal")
def post_portal(
    actor: Actor = Depends(require(TENANT_BILLING_MANAGE)),
    session: Session = Depends(get_db),
):
    try:
        return billing.create_portal(session, actor)
    except ServiceError as exc:
        raise _http(exc) from exc
