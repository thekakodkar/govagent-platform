"""Who the signed cookie belongs to. The cookie itself stays HttpOnly."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import (
    Identity,
    MembershipRole,
    Plan,
    PlatformRoleBinding,
    Role,
    Tenant,
)
from govagent_platform.security.context import Actor
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.tenants import plan_payload


def describe_session(session: Session, actor: Actor) -> dict:
    identity = session.get(Identity, actor.identity_id)
    if identity is None or identity.status != "active":
        raise ServiceError(401, "Authentication required")
    if actor.scope == "platform":
        roles = list(
            session.scalars(
                select(Role.code)
                .join(PlatformRoleBinding, PlatformRoleBinding.role_id == Role.id)
                .where(PlatformRoleBinding.identity_id == actor.identity_id, Role.scope == "platform")
                .order_by(Role.code)
            ).all()
        )
        tenant_payload = None
    else:
        roles = list(
            session.scalars(
                select(Role.code)
                .join(MembershipRole, MembershipRole.role_id == Role.id)
                .where(
                    MembershipRole.tenant_id == actor.tenant_id,
                    MembershipRole.identity_id == actor.identity_id,
                )
                .order_by(Role.code)
            ).all()
        )
        tenant = session.get(Tenant, actor.tenant_id) if actor.tenant_id else None
        plan = session.get(Plan, tenant.plan_id) if tenant is not None else None
        tenant_payload = None
        if tenant is not None:
            tenant_payload = {
                "id": str(tenant.id),
                "slug": tenant.slug,
                "display_name": tenant.display_name,
                "status": tenant.status,
                "region": tenant.region,
                "isolation_tier": tenant.isolation_tier,
                "schema_name": tenant.schema_name,
                "plan": None if plan is None else plan_payload(plan),
            }
    return {
        "identity": {
            "id": str(identity.id),
            "email": identity.email,
            "display_name": identity.display_name,
        },
        "scope": actor.scope,
        "roles": roles,
        "permissions": sorted(actor.permissions),
        "tenant": tenant_payload,
    }
