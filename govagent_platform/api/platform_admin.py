"""Operator routes under /platform/v1. Tenant id is never taken from an anonymous client."""

from __future__ import annotations

import logging
from decimal import Decimal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.authz.permissions import (
    PLATFORM_AUDIT_READ_META,
    PLATFORM_PLANS_WRITE,
    PLATFORM_POLICIES_WRITE,
    PLATFORM_TENANTS_READ,
    PLATFORM_TENANTS_WRITE,
)
from govagent_platform.config import SettingsError, get_settings
from govagent_platform.db import begin_authenticate
from govagent_platform.domain.models import Identity, Tenant, TenantMembership
from govagent_platform.security.client_ip import client_address
from govagent_platform.security.context import Actor
from govagent_platform.security.dependencies import current_actor, get_db, require, role_codes_for_identity
from govagent_platform.security.login import dummy_hash, issue_session
from govagent_platform.security.passwords import verify_password
from govagent_platform.security.ratelimit import enforce, limiter, record_failure
from govagent_platform.security.sessions import COOKIE_NAME
from govagent_platform.services.audit import audit_payload, list_audit_events
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.isolation import IsolationRejected, promote
from govagent_platform.services.memberships import MembershipServiceError, provision_tenant_admin
from govagent_platform.services.oidc import create_oidc_provider, finish_oidc, list_sign_in_providers, start_oidc
from govagent_platform.services.policies import (
    PolicyServiceError,
    activate_global_policy,
    draft_global_policy,
    global_policy_payload,
    list_global_policies,
)
from govagent_platform.services.retention import purge_expired
from govagent_platform.services.session_view import describe_session
from govagent_platform.services.tenants import (
    TenantServiceError,
    assign_plan,
    create_plan,
    create_tenant,
    get_tenant,
    list_plans,
    list_tenants,
    metadata,
    plan_payload,
    suspend_tenant,
)

router = APIRouter(prefix="/platform/v1", tags=["platform-admin"])
logger = logging.getLogger("govagent_platform.auth")


class LoginBody(BaseModel):
    email: str
    password: str


class OidcCallbackBody(BaseModel):
    state: str
    subject: str


class TenantCreateBody(BaseModel):
    slug: str
    display_name: str
    region: str | None = None
    plan_id: UUID | None = None
    isolation_tier: str | None = None


class PlanCreateBody(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    max_agents: int
    monthly_tco_ceiling_usd: Decimal
    retention_days: int
    features: dict = Field(default_factory=dict)


class PlanAssignBody(BaseModel):
    plan_id: UUID


class IsolationBody(BaseModel):
    isolation_tier: str


class GlobalPolicyBody(BaseModel):
    document: dict


class TenantAdminBody(BaseModel):
    email: str
    display_name: str
    password: str = Field(min_length=8)


class OidcProviderBody(BaseModel):
    issuer: str
    client_id: str
    client_secret_locator: str


def _service_error(exc: TenantServiceError | PolicyServiceError | MembershipServiceError) -> HTTPException:
    detail: dict | str
    reasons = getattr(exc, "reasons", None)
    detail = {"detail": exc.detail, "reasons": reasons} if reasons else exc.detail
    return HTTPException(status_code=exc.status_code, detail=detail)


@router.get("/session")
def read_session(actor: Actor = Depends(current_actor), session: Session = Depends(get_db)):
    try:
        return describe_session(session, actor)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/session/oidc/providers")
def oidc_providers(session: Session = Depends(get_db)):
    return list_sign_in_providers(session)


@router.post("/session")
def login(body: LoginBody, request: Request, response: Response, session: Session = Depends(get_db)):
    try:
        settings = get_settings()
    except SettingsError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    email = body.email.strip().lower()
    throttle = enforce(request, email)
    begin_authenticate(session)
    identity = session.scalar(select(Identity).where(Identity.email == email))
    stored_hash = identity.password_hash if identity is not None and identity.status == "active" else None
    # Always run one bcrypt comparison so unknown accounts cost the same time.
    password_ok = verify_password(body.password, stored_hash or dummy_hash())
    if identity is None or identity.status != "active" or stored_hash is None or not password_ok:
        record_failure(throttle)
        logger.warning(
            "sign-in rejected",
            extra={
                "event": "auth.login_failed",
                "client_ip": client_address(request),
                "path": request.url.path,
                "user_agent": (request.headers.get("user-agent") or "")[:255],
            },
        )
        raise HTTPException(status_code=401, detail="Authentication required")

    platform_codes = role_codes_for_identity(session, identity.id)
    if platform_codes:
        scope = "platform"
        tenant_id = None
    else:
        memberships = list(
            session.scalars(
                select(TenantMembership).where(
                    TenantMembership.identity_id == identity.id,
                    TenantMembership.status == "active",
                )
            ).all()
        )
        usable: list[TenantMembership] = []
        for membership in memberships:
            tenant = session.get(Tenant, membership.tenant_id)
            if tenant is not None and tenant.status == "active":
                usable.append(membership)
        if not usable:
            record_failure(throttle)
            logger.warning(
                "sign-in rejected",
                extra={
                    "event": "auth.login_failed",
                    "client_ip": client_address(request),
                    "path": request.url.path,
                    "user_agent": (request.headers.get("user-agent") or "")[:255],
                },
            )
            raise HTTPException(status_code=401, detail="Authentication required")
        if len(usable) > 1:
            raise HTTPException(
                status_code=409,
                detail="Identity belongs to multiple tenants; Phase 1 login accepts one membership",
            )
        scope = "tenant"
        tenant_id = str(usable[0].tenant_id)

    limiter.clear(throttle[1])
    issue_session(response, settings, identity_id=str(identity.id), scope=scope, tenant_id=tenant_id)
    return {"scope": scope, "tenant_id": tenant_id}


@router.get("/session/oidc/start")
def oidc_start(issuer: str, session: Session = Depends(get_db)):
    begin_authenticate(session)
    try:
        return start_oidc(session, issuer)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/session/oidc/callback")
def oidc_callback(
    body: OidcCallbackBody, request: Request, response: Response, session: Session = Depends(get_db)
):
    try:
        settings = get_settings()
    except SettingsError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    throttle = enforce(request, body.subject)
    begin_authenticate(session)
    try:
        logged_in = finish_oidc(session, state=body.state, subject=body.subject)
    except ServiceError as exc:
        if exc.status_code == 401:
            record_failure(throttle)
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    issue_session(
        response,
        settings,
        identity_id=str(logged_in["identity_id"]),
        scope=str(logged_in["scope"]),
        tenant_id=logged_in["tenant_id"],
    )
    return {"scope": logged_in["scope"], "tenant_id": logged_in["tenant_id"]}


@router.delete("/session", status_code=204)
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return None


@router.post("/tenants", status_code=201)
def post_tenant(
    body: TenantCreateBody,
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    if body.isolation_tier not in (None, "", "shared"):
        raise HTTPException(
            status_code=422,
            detail={
                "code": "isolation_tier_not_available",
                "detail": "Only the shared isolation tier can be created",
            },
        )
    try:
        tenant = create_tenant(
            session,
            actor,
            slug=body.slug,
            display_name=body.display_name,
            region=body.region,
            plan_id=body.plan_id,
        )
    except TenantServiceError as exc:
        raise _service_error(exc) from exc
    return metadata(session, tenant)


@router.post("/tenants/{tenant_id}/admins", status_code=201)
def post_tenant_admin(
    tenant_id: UUID,
    body: TenantAdminBody,
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return provision_tenant_admin(
            session,
            actor,
            tenant_id=tenant_id,
            email=body.email,
            display_name=body.display_name,
            password=body.password,
        )
    except MembershipServiceError as exc:
        raise _service_error(exc) from exc


@router.post("/tenants/{tenant_id}/suspend")
def post_suspend(
    tenant_id: UUID,
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        tenant = suspend_tenant(session, actor, tenant_id)
    except TenantServiceError as exc:
        raise _service_error(exc) from exc
    return metadata(session, tenant)


@router.get("/tenants")
def get_tenants(
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    return [metadata(session, tenant) for tenant in list_tenants(session)]


@router.get("/tenants/{tenant_id}")
def get_one_tenant(
    tenant_id: UUID,
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    try:
        tenant = get_tenant(session, tenant_id)
    except TenantServiceError as exc:
        raise _service_error(exc) from exc
    return metadata(session, tenant)


@router.post("/tenants/{tenant_id}/isolation")
def post_isolation(
    tenant_id: UUID,
    body: IsolationBody,
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        tenant = promote(session, actor, tenant_id, body.isolation_tier)
    except IsolationRejected as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "detail": exc.detail},
        ) from exc
    except (TenantServiceError, ServiceError) as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return metadata(session, tenant)


@router.post("/retention/purge")
def post_purge(
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return purge_expired(session, actor)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/plans")
def get_plans(
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    del actor
    return [plan_payload(plan) for plan in list_plans(session)]


@router.get("/global-policies")
def get_global_policies(
    actor: Actor = Depends(require(PLATFORM_POLICIES_WRITE)),
    session: Session = Depends(get_db),
):
    del actor
    return [global_policy_payload(row) for row in list_global_policies(session)]


@router.get("/audit-events")
def get_platform_audit(
    actor: Actor = Depends(require(PLATFORM_AUDIT_READ_META)),
    session: Session = Depends(get_db),
):
    del actor
    return [audit_payload(row) for row in list_audit_events(session)]


@router.get("/oidc-providers")
def get_platform_oidc(
    actor: Actor = Depends(require(PLATFORM_TENANTS_READ)),
    session: Session = Depends(get_db),
):
    del actor
    return list_sign_in_providers(session)


@router.post("/oidc-providers", status_code=201)
def post_platform_oidc(
    body: OidcProviderBody,
    actor: Actor = Depends(require(PLATFORM_TENANTS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        row = create_oidc_provider(
            session,
            actor,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret_locator=body.client_secret_locator,
            tenant_id=None,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return {
        "id": str(row.id),
        "issuer": row.issuer,
        "client_id": row.client_id,
        "tenant_id": None,
        "stub": row.client_secret_locator.startswith("stub://"),
    }


@router.post("/plans", status_code=201)
def post_plan(
    body: PlanCreateBody,
    actor: Actor = Depends(require(PLATFORM_PLANS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        plan = create_plan(
            session,
            actor,
            code=body.code,
            name=body.name,
            max_agents=body.max_agents,
            monthly_tco_ceiling_usd=body.monthly_tco_ceiling_usd,
            retention_days=body.retention_days,
            features=body.features,
        )
    except TenantServiceError as exc:
        raise _service_error(exc) from exc
    return {
        "id": str(plan.id),
        "code": plan.code,
        "name": plan.name,
        "max_agents": plan.max_agents,
        "monthly_tco_ceiling_usd": str(plan.monthly_tco_ceiling_usd),
        "retention_days": plan.retention_days,
        "features": plan.features or {},
    }


@router.put("/tenants/{tenant_id}/plan")
def put_plan(
    tenant_id: UUID,
    body: PlanAssignBody,
    actor: Actor = Depends(require(PLATFORM_PLANS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        tenant = assign_plan(session, actor, tenant_id, body.plan_id)
    except TenantServiceError as exc:
        raise _service_error(exc) from exc
    return metadata(session, tenant)


@router.post("/global-policies", status_code=201)
def post_global_policy(
    body: GlobalPolicyBody,
    actor: Actor = Depends(require(PLATFORM_POLICIES_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        policy = draft_global_policy(session, actor, body.document)
    except PolicyServiceError as exc:
        raise _service_error(exc) from exc
    return {
        "id": str(policy.id),
        "version": policy.version,
        "status": policy.status,
        "checksum": policy.checksum,
    }


@router.post("/global-policies/{policy_id}/activate")
def post_activate_global(
    policy_id: UUID,
    actor: Actor = Depends(require(PLATFORM_POLICIES_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        policy = activate_global_policy(session, actor, policy_id)
    except PolicyServiceError as exc:
        raise _service_error(exc) from exc
    return {"id": str(policy.id), "version": policy.version, "status": policy.status}
