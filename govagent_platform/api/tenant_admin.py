"""Tenant routes under /tenant/v1. The tenant comes from the session cookie."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from govagent_platform.authz.permissions import (
    TENANT_AUDIT_READ,
    TENANT_POLICIES_WRITE,
    TENANT_ROLES_WRITE,
    TENANT_USERS_WRITE,
)
from govagent_platform.licensing.gates import require_feature
from govagent_platform.licensing.tiers import FEATURE_SCIM, FEATURE_SSO
from govagent_platform.security.context import Actor
from govagent_platform.security.dependencies import get_db, require, require_any
from govagent_platform.services.audit import audit_payload, list_audit_events
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.memberships import (
    MembershipServiceError,
    create_identity,
    create_membership,
    grant_role,
    list_assignable_roles,
    list_members,
)
from govagent_platform.services.oidc import create_oidc_provider, list_tenant_providers
from govagent_platform.services.policies import (
    PolicyServiceError,
    activate_tenant_policy,
    active_floor,
    draft_tenant_policy,
    global_policy_payload,
    list_tenant_policies,
    policy_payload,
)
from govagent_platform.services.scim import (
    create_group,
    create_user,
    delete_group,
    get_group,
    get_user,
    list_groups,
    list_users,
    patch_group,
    replace_group,
    replace_user,
)

router = APIRouter(prefix="/tenant/v1", tags=["tenant-admin"])


class IdentityBody(BaseModel):
    email: str
    display_name: str
    password: str


class MembershipBody(BaseModel):
    identity_id: UUID


class RoleGrantBody(BaseModel):
    role_code: str = Field(min_length=1, max_length=64)


class TenantPolicyBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    document: dict


class OidcProviderBody(BaseModel):
    issuer: str
    client_id: str
    client_secret_locator: str


class ScimUserBody(BaseModel):
    model_config = ConfigDict(extra="allow")
    userName: str | None = None
    displayName: str | None = None
    externalId: str | None = None
    active: bool | None = None


class ScimGroupBody(BaseModel):
    model_config = ConfigDict(extra="allow")
    displayName: str | None = None
    externalId: str | None = None
    members: list | None = None


class ScimPatchBody(BaseModel):
    model_config = ConfigDict(extra="allow")
    Operations: list = Field(default_factory=list)


def _membership_error(exc: MembershipServiceError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


def _policy_error(exc: PolicyServiceError) -> HTTPException:
    if exc.reasons:
        return HTTPException(
            status_code=exc.status_code,
            detail={"detail": exc.detail, "reasons": exc.reasons},
        )
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.get("/members")
def get_members(
    actor: Actor = Depends(require_any(TENANT_USERS_WRITE, TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    try:
        return list_members(session, actor)
    except MembershipServiceError as exc:
        raise _membership_error(exc) from exc


@router.get("/roles")
def get_roles(
    actor: Actor = Depends(require_any(TENANT_ROLES_WRITE, TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    try:
        return list_assignable_roles(session, actor)
    except MembershipServiceError as exc:
        raise _membership_error(exc) from exc


@router.get("/policy-floor")
def get_policy_floor(
    actor: Actor = Depends(require_any(TENANT_POLICIES_WRITE, TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    del actor
    try:
        return global_policy_payload(active_floor(session))
    except PolicyServiceError as exc:
        raise _policy_error(exc) from exc


@router.get("/oidc-providers")
def get_oidc_providers(
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return list_tenant_providers(session, actor)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/oidc-providers", status_code=201, dependencies=[Depends(require_feature(FEATURE_SSO))])
def post_oidc_provider(
    body: OidcProviderBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        row = create_oidc_provider(
            session,
            actor,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret_locator=body.client_secret_locator,
            tenant_id=actor.tenant_id,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return {
        "id": str(row.id),
        "issuer": row.issuer,
        "client_id": row.client_id,
        "tenant_id": str(row.tenant_id) if row.tenant_id else None,
        "stub": row.client_secret_locator.startswith("stub://"),
    }


@router.post("/identities", status_code=201)
def post_identity(
    body: IdentityBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        identity = create_identity(
            session,
            actor,
            email=body.email,
            display_name=body.display_name,
            password=body.password,
        )
    except MembershipServiceError as exc:
        raise _membership_error(exc) from exc
    return {"id": str(identity.id), "email": identity.email, "display_name": identity.display_name}


@router.post("/memberships", status_code=201)
def post_membership(
    body: MembershipBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        membership = create_membership(session, actor, identity_id=body.identity_id)
    except MembershipServiceError as exc:
        raise _membership_error(exc) from exc
    return {
        "tenant_id": str(membership.tenant_id),
        "identity_id": str(membership.identity_id),
        "status": membership.status,
    }


@router.post("/memberships/{identity_id}/roles", status_code=201)
def post_role(
    identity_id: UUID,
    body: RoleGrantBody,
    actor: Actor = Depends(require(TENANT_ROLES_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return grant_role(session, actor, identity_id=identity_id, role_code=body.role_code)
    except MembershipServiceError as exc:
        raise _membership_error(exc) from exc


@router.post("/policies", status_code=201)
def post_policy(
    body: TenantPolicyBody,
    actor: Actor = Depends(require(TENANT_POLICIES_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        policy = draft_tenant_policy(session, actor, name=body.name, document=body.document)
    except PolicyServiceError as exc:
        raise _policy_error(exc) from exc
    return policy_payload(policy)


@router.post("/policies/{policy_id}/activate")
def post_activate(
    policy_id: UUID,
    actor: Actor = Depends(require(TENANT_POLICIES_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        policy = activate_tenant_policy(session, actor, policy_id)
    except PolicyServiceError as exc:
        raise _policy_error(exc) from exc
    return policy_payload(policy)


@router.get("/policies")
def get_policies(
    actor: Actor = Depends(require_any(TENANT_POLICIES_WRITE, TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    try:
        rows = list_tenant_policies(session, actor)
    except PolicyServiceError as exc:
        raise _policy_error(exc) from exc
    return [policy_payload(row) for row in rows]


@router.get("/scim/v2/Users", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def get_scim_users(
    filter: str | None = None,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return list_users(session, actor, query_filter=filter)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/scim/v2/Users", status_code=201, dependencies=[Depends(require_feature(FEATURE_SCIM))])
def post_scim_user(
    body: ScimUserBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return create_user(session, actor, body.model_dump(exclude_unset=True))
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/scim/v2/Users/{user_id}", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def get_scim_user(
    user_id: UUID,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return get_user(session, actor, user_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.put("/scim/v2/Users/{user_id}", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def put_scim_user(
    user_id: UUID,
    body: ScimUserBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return replace_user(session, actor, user_id, body.model_dump(exclude_unset=True))
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/scim/v2/Groups", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def get_scim_groups(
    filter: str | None = None,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return list_groups(session, actor, query_filter=filter)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/scim/v2/Groups", status_code=201, dependencies=[Depends(require_feature(FEATURE_SCIM))])
def post_scim_group(
    body: ScimGroupBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return create_group(session, actor, body.model_dump(exclude_unset=True))
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def get_scim_group(
    group_id: UUID,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return get_group(session, actor, group_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.put("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def put_scim_group(
    group_id: UUID,
    body: ScimGroupBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return replace_group(session, actor, group_id, body.model_dump(exclude_unset=True))
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.patch("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_feature(FEATURE_SCIM))])
def patch_scim_group(
    group_id: UUID,
    body: ScimPatchBody,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        return patch_group(session, actor, group_id, body.Operations)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.delete("/scim/v2/Groups/{group_id}", status_code=204, dependencies=[Depends(require_feature(FEATURE_SCIM))])
def delete_scim_group(
    group_id: UUID,
    actor: Actor = Depends(require(TENANT_USERS_WRITE)),
    session: Session = Depends(get_db),
):
    try:
        delete_group(session, actor, group_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return None


@router.get("/audit-events")
def get_audit(
    actor: Actor = Depends(require(TENANT_AUDIT_READ)),
    session: Session = Depends(get_db),
):
    if actor.tenant_id is None:
        raise HTTPException(status_code=403, detail="Forbidden")
    return [audit_payload(row) for row in list_audit_events(session)]
