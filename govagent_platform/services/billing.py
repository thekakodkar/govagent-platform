"""Stripe Checkout, Customer Portal and the webhook, in test mode only.

Plain ``httpx`` calls and a short signature check keep this dependency-free and easy to mock. Secrets come
from the environment, are never logged, and a live key is refused when settings load.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from govagent_platform.config import Settings, get_settings
from govagent_platform.db import begin_tenant
from govagent_platform.domain.models import BillingEvent, License, Tenant
from govagent_platform.licensing.tiers import STARTER, normalize_tier
from govagent_platform.security.context import Actor
from govagent_platform.services.audit import write_audit, write_system_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import ENTITLED_STATUSES, set_tenant_tier

logger = logging.getLogger("govagent_platform.billing")

STRIPE_API = "https://api.stripe.com/v1"
SIGNATURE_TOLERANCE_SECONDS = 300
_STATUS = {
    "active": "active",
    "trialing": "trialing",
    "past_due": "past_due",
    "unpaid": "canceled",
    "canceled": "canceled",
    "incomplete_expired": "canceled",
}


class SignatureError(ValueError):
    """The Stripe-Signature header does not match the payload."""


def http_client() -> httpx.Client:
    """Seam for tests: they replace this with a client on ``httpx.MockTransport``."""

    return httpx.Client(timeout=15.0)


def _require_configured(settings: Settings) -> None:
    if not settings.stripe_secret_key:
        raise ServiceError(503, "Billing is not configured on this deployment")


def encode_form(data: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Stripe's bracketed form encoding for nested values."""

    pairs: list[tuple[str, str]] = []
    for key, value in data.items():
        name = f"{prefix}[{key}]" if prefix else str(key)
        if isinstance(value, dict):
            pairs.extend(encode_form(value, name))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, dict):
                    pairs.extend(encode_form(item, f"{name}[{index}]"))
                else:
                    pairs.append((f"{name}[{index}]", str(item)))
        elif isinstance(value, bool):
            pairs.append((name, "true" if value else "false"))
        elif value is not None:
            pairs.append((name, str(value)))
    return pairs


def _post(settings: Settings, path: str, data: dict[str, Any]) -> dict[str, Any]:
    with http_client() as client:
        try:
            response = client.post(
                f"{STRIPE_API}{path}",
                content=urlencode(encode_form(data)),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                auth=(settings.stripe_secret_key, ""),
            )
        except httpx.HTTPError as exc:
            logger.warning("stripe request failed", extra={"path": path, "error": type(exc).__name__})
            raise ServiceError(502, "Billing provider is unreachable") from exc
    if response.status_code >= 400:
        # Stripe error bodies never contain our key; log only the type and status.
        logger.warning("stripe rejected request", extra={"path": path, "status": response.status_code})
        raise ServiceError(502, "Billing provider rejected the request")
    return dict(response.json())


def price_for(settings: Settings, tier: str, interval: str) -> str:
    wanted = f"{normalize_tier(tier)}:{interval}"
    for price_id, key in settings.stripe_prices:
        if key == wanted:
            return price_id
    raise ServiceError(422, f"No Stripe price is configured for {tier} billed per {interval}")


def tier_for_price(settings: Settings, price_id: str | None) -> tuple[str, str] | None:
    for known, key in settings.stripe_prices:
        if known == price_id:
            tier, interval = key.split(":")
            return tier, interval
    return None


def _return_url(settings: Settings, path: str) -> str:
    base = settings.public_base_url or "http://127.0.0.1:8070"
    return f"{base}{path}"


def create_checkout(session: Session, actor: Actor, tier: str, interval: str) -> dict[str, str]:
    settings = get_settings()
    _require_configured(settings)
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    if interval not in {"month", "year"}:
        raise ServiceError(422, "interval must be month or year")
    tier = normalize_tier(tier)
    price = price_for(settings, tier, interval)
    existing = session.scalar(select(License).where(License.tenant_id == actor.tenant_id))
    if existing and existing.stripe_subscription_id and existing.status in ENTITLED_STATUSES:
        raise ServiceError(409, "This organisation already has a subscription; use the billing portal to change it")
    tenant = session.get(Tenant, actor.tenant_id)
    assert tenant is not None
    params: dict[str, Any] = {
        "mode": "subscription",
        "line_items": [{"price": price, "quantity": 1}],
        "success_url": _return_url(settings, "/tenant/billing/?checkout=success"),
        "cancel_url": _return_url(settings, "/tenant/billing/?checkout=cancelled"),
        "client_reference_id": str(actor.tenant_id),
        "metadata": {"tenant_id": str(actor.tenant_id), "tier": tier},
        "subscription_data": {"metadata": {"tenant_id": str(actor.tenant_id), "tier": tier}},
        # VAT and other sales tax are computed by Stripe Tax; the platform stores no tax data.
        "automatic_tax": {"enabled": True},
        "tax_id_collection": {"enabled": True},
        "billing_address_collection": "required",
    }
    if existing and existing.stripe_customer_id:
        params["customer"] = existing.stripe_customer_id
        params["customer_update"] = {"address": "auto", "name": "auto"}
    result = _post(settings, "/checkout/sessions", params)
    url = result.get("url")
    if not url:
        raise ServiceError(502, "Billing provider returned no checkout URL")
    write_audit(
        session,
        actor=actor,
        action="billing.checkout_started",
        target_type="tenant",
        target_id=str(actor.tenant_id),
        after={"tier": tier, "interval": interval},
        tenant_id=actor.tenant_id,
    )
    return {"url": str(url)}


def create_portal(session: Session, actor: Actor) -> dict[str, str]:
    settings = get_settings()
    _require_configured(settings)
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    row = session.scalar(select(License).where(License.tenant_id == actor.tenant_id))
    if row is None or not row.stripe_customer_id:
        raise ServiceError(409, "No billing account yet; start a subscription first")
    result = _post(
        settings,
        "/billing_portal/sessions",
        {"customer": row.stripe_customer_id, "return_url": _return_url(settings, "/tenant/billing/")},
    )
    url = result.get("url")
    if not url:
        raise ServiceError(502, "Billing provider returned no portal URL")
    return {"url": str(url)}


# --- webhook ---------------------------------------------------------------------------------------

def verify_signature(payload: bytes, header: str | None, secret: str, *, now: float | None = None) -> None:
    """Stripe's scheme: ``t=<unix>,v1=<hex hmac of "t.payload">``. Constant-time, with a replay window."""

    if not secret:
        raise SignatureError("webhook secret is not configured")
    if not header:
        raise SignatureError("missing signature header")
    timestamp = ""
    signatures: list[str] = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value)
    if not timestamp.isdigit() or not signatures:
        raise SignatureError("malformed signature header")
    if abs((now if now is not None else time.time()) - int(timestamp)) > SIGNATURE_TOLERANCE_SECONDS:
        raise SignatureError("timestamp outside the tolerance window")
    expected = hmac.new(secret.encode(), f"{timestamp}.".encode() + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        raise SignatureError("signature mismatch")


def sign_payload(payload: bytes, secret: str, *, timestamp: int | None = None) -> str:
    """Build a valid header. Used by tests and local tooling; production signatures come from Stripe."""

    stamp = int(timestamp if timestamp is not None else time.time())
    digest = hmac.new(secret.encode(), f"{stamp}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={stamp},v1={digest}"


def _period_end(subscription: dict[str, Any]) -> datetime | None:
    raw = subscription.get("current_period_end")
    if raw is None:
        items = (subscription.get("items") or {}).get("data") or []
        raw = items[0].get("current_period_end") if items else None
    return datetime.fromtimestamp(int(raw), tz=UTC) if isinstance(raw, (int, float)) else None


def _tenant_for(session: Session, obj: dict[str, Any]) -> Tenant | None:
    candidates = [
        (obj.get("metadata") or {}).get("tenant_id"),
        obj.get("client_reference_id"),
    ]
    for raw in candidates:
        try:
            tenant = session.get(Tenant, UUID(str(raw))) if raw else None
        except ValueError:
            tenant = None
        if tenant is not None:
            return tenant
    for column, value in (
        (License.stripe_subscription_id, obj.get("subscription") if obj.get("object") != "subscription" else obj.get("id")),
        (License.stripe_customer_id, obj.get("customer")),
    ):
        if value:
            row = session.scalar(select(License).where(column == value))
            if row is not None and row.tenant_id is not None:
                return session.get(Tenant, row.tenant_id)
    return None


def apply_event(session: Session, event: dict[str, Any]) -> dict[str, Any]:
    """Apply one verified, not-yet-seen event. Caller already holds platform scope."""

    settings = get_settings()
    kind = str(event.get("type") or "")
    obj = (event.get("data") or {}).get("object") or {}
    if kind not in {
        "checkout.session.completed",
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
        "invoice.payment_failed",
    }:
        return {"handled": False, "type": kind}
    tenant = _tenant_for(session, obj)
    if tenant is None:
        logger.warning("billing event for an unknown tenant", extra={"event_type": kind})
        return {"handled": False, "type": kind, "reason": "unknown tenant"}

    row = session.scalar(select(License).where(License.tenant_id == tenant.id))
    current_tier = row.tier if row else STARTER
    if kind == "checkout.session.completed":
        tier = normalize_tier((obj.get("metadata") or {}).get("tier") or current_tier)
        set_tenant_tier(
            session, tenant, tier=tier, status="active",
            stripe_customer_id=obj.get("customer"), stripe_subscription_id=obj.get("subscription"),
        )
    elif kind in {"customer.subscription.created", "customer.subscription.updated"}:
        status = _STATUS.get(str(obj.get("status")))
        items = (obj.get("items") or {}).get("data") or []
        mapped = tier_for_price(settings, ((items[0].get("price") or {}).get("id")) if items else None)
        if status is None or mapped is None:
            return {"handled": False, "type": kind, "reason": "status or price not mapped"}
        tier, interval = mapped
        if status == "canceled":
            tier = STARTER
        set_tenant_tier(
            session, tenant, tier=tier, status=status, interval=interval, period_end=_period_end(obj),
            stripe_customer_id=obj.get("customer"), stripe_subscription_id=obj.get("id"),
        )
    elif kind == "customer.subscription.deleted":
        set_tenant_tier(
            session, tenant, tier=STARTER, status="canceled", period_end=_period_end(obj),
            stripe_customer_id=obj.get("customer"), stripe_subscription_id=obj.get("id"),
        )
    else:  # invoice.payment_failed
        if row is not None:
            row.status = "past_due"
            session.flush()
    # Platform scope cannot read tenant audit rows back, so the entry is written in the tenant's own scope.
    # It is the last statement of the request, which is why the scope switch is safe here.
    begin_tenant(session, tenant.id)
    write_system_audit(
        session,
        action=f"billing.{kind}",
        target_type="tenant",
        target_id=str(tenant.id),
        after={"event_id": event.get("id"), "tier": session.scalar(select(License.tier).where(License.tenant_id == tenant.id))},
        tenant_id=tenant.id,
    )
    return {"handled": True, "type": kind, "tenant_id": str(tenant.id)}


def process_webhook(session: Session, payload: bytes, signature: str | None, event: dict[str, Any]) -> dict[str, Any]:
    """Verify, deduplicate, apply. The event id is inserted first, so a replay is a no-op."""

    settings = get_settings()
    try:
        verify_signature(payload, signature, settings.stripe_webhook_secret)
    except SignatureError as exc:
        raise ServiceError(400, "Invalid signature") from exc
    event_id = str(event.get("id") or "")
    if not event_id:
        raise ServiceError(400, "Event has no id")
    try:
        with session.begin_nested():
            session.add(BillingEvent(event_id=event_id, event_type=str(event.get("type") or "")))
            session.flush()
    except IntegrityError:
        return {"handled": False, "duplicate": True}
    return apply_event(session, event)
