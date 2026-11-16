"""Tenant identity, membership, and role grants."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from govagent_platform.domain.models import (
    AuditEvent,
    Identity,
    MembershipRole,
    Role,
    RolePermission,
    Tenant,
    TenantHitlAssignment,
    TenantMembership,
)
from govagent_platform.security.context import Actor
from govagent_platform.security.passwords import hash_password
from govagent_platform.services.audit import write_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import assert_seat_available


class MembershipServiceError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def create_identity(
    session: Session,
    actor: Actor,
    *,
    email: str,
    display_name: str,
    password: str,
) -> Identity:
    if actor.tenant_id is None:
        raise MembershipServiceError(403, "Tenant scope is required")
    normalized = email.strip().lower()
    if "@" not in normalized:
        raise MembershipServiceError(422, "Email is invalid")
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        raise MembershipServiceError(422, str(exc)) from exc
    identity = Identity(
        email=normalized,
        display_name=display_name.strip(),
        password_hash=password_hash,
        status="active",
    )
    try:
        with session.begin_nested():
            session.add(identity)
            session.flush()
    except IntegrityError as exc:
        raise MembershipServiceError(409, "Email is already registered") from exc
    write_audit(
        session,
        actor=actor,
        action="identity.create",
        target_type="identity",
        target_id=str(identity.id),
        after={"email": identity.email, "display_name": identity.display_name},
        tenant_id=actor.tenant_id,
    )
    return identity


_PROVENANCE_ACTIONS = ("identity.create", "scim.user.create")


def identity_is_managed_by_tenant(session: Session, tenant_id: UUID, identity_id: UUID) -> bool:
    """True when this tenant created the identity or already has a membership row for it.

    Identities are global (they carry no tenant id and no row-level security), so a tenant admin
    who learns another organisation's user id or email must not be able to enrol that person.
    Doing so would hand the foreign account to the attacker's tenant and, because password login
    accepts one membership only, lock the real owner out. Provenance comes from this tenant's own
    audit trail, which row-level security already scopes to the tenant.
    """

    if session.get(TenantMembership, (tenant_id, identity_id)) is not None:
        return True
    created = session.scalar(
        select(AuditEvent.id)
        .where(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.action.in_(_PROVENANCE_ACTIONS),
            AuditEvent.target_type == "identity",
            AuditEvent.target_id == str(identity_id),
        )
        .limit(1)
    )
    return created is not None


def _seat(session: Session, tenant_id: UUID) -> None:
    try:
        assert_seat_available(session, tenant_id)
    except ServiceError as exc:
        raise MembershipServiceError(exc.status_code, exc.detail) from exc


def create_membership(
    session: Session,
    actor: Actor,
    *,
    identity_id: UUID,
) -> TenantMembership:
    if actor.tenant_id is None:
        raise MembershipServiceError(403, "Tenant scope is required")
    identity = session.get(Identity, identity_id)
    if identity is None or not identity_is_managed_by_tenant(session, actor.tenant_id, identity_id):
        raise MembershipServiceError(404, "Identity not found")
    _seat(session, actor.tenant_id)
    membership = TenantMembership(
        tenant_id=actor.tenant_id,
        identity_id=identity.id,
        status="active",
    )
    try:
        with session.begin_nested():
            session.add(membership)
            session.flush()
    except IntegrityError as exc:
        raise MembershipServiceError(409, "Membership already exists") from exc
    write_audit(
        session,
        actor=actor,
        action="membership.create",
        target_type="membership",
        target_id=str(identity.id),
        after={"identity_id": str(identity.id), "status": membership.status},
        tenant_id=actor.tenant_id,
    )
    return membership


def grant_role(
    session: Session,
    actor: Actor,
    *,
    identity_id: UUID,
    role_code: str,
) -> dict:
    if actor.tenant_id is None:
        raise MembershipServiceError(403, "Tenant scope is required")
    membership = session.get(TenantMembership, (actor.tenant_id, identity_id))
    if membership is None or membership.status != "active":
        raise MembershipServiceError(404, "Active membership not found")
    role = session.scalar(
        select(Role).where(Role.scope == "tenant", Role.code == role_code, Role.tenant_id.is_(None))
    )
    if role is None:
        raise MembershipServiceError(404, "Tenant role not found")
    try:
        with session.begin_nested():
            session.add(
                MembershipRole(
                    tenant_id=actor.tenant_id,
                    identity_id=identity_id,
                    role_id=role.id,
                )
            )
            session.flush()
    except IntegrityError as exc:
        raise MembershipServiceError(409, "Role is already granted") from exc
    permissions = list(
        session.scalars(
            select(RolePermission.permission).where(RolePermission.role_id == role.id)
        ).all()
    )
    write_audit(
        session,
        actor=actor,
        action="membership.role_grant",
        target_type="membership",
        target_id=str(identity_id),
        after={"role_code": role.code, "permissions": permissions},
        tenant_id=actor.tenant_id,
    )
    return {
        "identity_id": str(identity_id),
        "role_code": role.code,
        "permissions": permissions,
    }


def provision_tenant_admin(
    session: Session,
    actor: Actor,
    *,
    tenant_id: UUID,
    email: str,
    display_name: str,
    password: str,
) -> dict:
    """Create the first tenant_admin while the caller stays in platform scope.

    Membership inserts are allowed for ``app.actor_scope=platform``. The app
    role still cannot bypass row-level security on tenant payload tables.
    """

    if actor.scope != "platform":
        raise MembershipServiceError(403, "Platform scope is required")
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        raise MembershipServiceError(404, "Tenant not found")
    if tenant.status != "active":
        raise MembershipServiceError(409, "Tenant is not active")
    already = session.scalar(
        select(MembershipRole.identity_id)
        .join(Role, Role.id == MembershipRole.role_id)
        .join(
            TenantMembership,
            (TenantMembership.tenant_id == MembershipRole.tenant_id)
            & (TenantMembership.identity_id == MembershipRole.identity_id),
        )
        .join(Identity, Identity.id == MembershipRole.identity_id)
        .where(
            MembershipRole.tenant_id == tenant.id,
            Role.scope == "tenant",
            Role.code == "tenant_admin",
            # A locked-out organisation can be recovered: only an admin who can still sign in blocks this.
            TenantMembership.status == "active",
            Identity.status == "active",
        )
        .limit(1)
    )
    if already is not None:
        raise MembershipServiceError(409, "This tenant already has an active tenant admin")
    normalized = email.strip().lower()
    if "@" not in normalized or not display_name.strip():
        raise MembershipServiceError(422, "Email and display name are required")
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        raise MembershipServiceError(422, str(exc)) from exc
    identity = session.scalar(select(Identity).where(Identity.email == normalized))
    if identity is None:
        identity = Identity(
            email=normalized,
            display_name=display_name.strip(),
            password_hash=password_hash,
            status="active",
        )
        try:
            with session.begin_nested():
                session.add(identity)
                session.flush()
        except IntegrityError as exc:
            raise MembershipServiceError(409, "Email is already registered") from exc
    elif identity.status != "active":
        raise MembershipServiceError(409, "Identity is disabled")
    elif identity.password_hash is None:
        identity.password_hash = password_hash
        identity.display_name = display_name.strip()
        session.flush()
    role = session.scalar(
        select(Role).where(
            Role.scope == "tenant",
            Role.code == "tenant_admin",
            Role.tenant_id.is_(None),
        )
    )
    if role is None:
        raise MembershipServiceError(409, "Tenant admin role is not seeded")
    membership = session.get(TenantMembership, (tenant.id, identity.id))
    if membership is None or membership.status != "active":
        _seat(session, tenant.id)
    if membership is None:
        membership = TenantMembership(tenant_id=tenant.id, identity_id=identity.id, status="active")
        session.add(membership)
    else:
        membership.status = "active"
    session.flush()
    session.add(
        MembershipRole(tenant_id=tenant.id, identity_id=identity.id, role_id=role.id)
    )
    session.flush()
    write_audit(
        session,
        actor=actor,
        action="tenant.admin_provision",
        target_type="tenant",
        target_id=str(tenant.id),
        after={"email": identity.email, "role_code": "tenant_admin"},
        tenant_id=None,
    )
    return {
        "tenant_id": str(tenant.id),
        "identity_id": str(identity.id),
        "email": identity.email,
        "display_name": identity.display_name,
        "role_code": "tenant_admin",
    }


def list_members(session: Session, actor: Actor) -> list[dict]:
    if actor.tenant_id is None:
        raise MembershipServiceError(403, "Tenant scope is required")
    rows = session.execute(
        select(Identity, TenantMembership)
        .join(TenantMembership, TenantMembership.identity_id == Identity.id)
        .where(TenantMembership.tenant_id == actor.tenant_id)
        .order_by(Identity.email)
    ).all()
    role_rows = session.execute(
        select(MembershipRole.identity_id, Role.code)
        .join(Role, Role.id == MembershipRole.role_id)
        .where(MembershipRole.tenant_id == actor.tenant_id)
    ).all()
    roles_by_identity: dict[UUID, list[str]] = {}
    for identity_id, code in role_rows:
        roles_by_identity.setdefault(identity_id, []).append(code)
    hitl_rows = session.scalars(
        select(TenantHitlAssignment).where(TenantHitlAssignment.tenant_id == actor.tenant_id)
    ).all()
    hitl_by_identity = {row.identity_id: row.hitl_role for row in hitl_rows}
    members = []
    for identity, membership in rows:
        members.append(
            {
                "identity_id": str(identity.id),
                "email": identity.email,
                "display_name": identity.display_name,
                "status": membership.status,
                "roles": sorted(roles_by_identity.get(identity.id, [])),
                "hitl_role": hitl_by_identity.get(identity.id),
            }
        )
    return members


def list_assignable_roles(session: Session, actor: Actor) -> list[dict]:
    if actor.tenant_id is None:
        raise MembershipServiceError(403, "Tenant scope is required")
    roles = session.scalars(
        select(Role)
        .where(
            Role.scope == "tenant",
            (Role.tenant_id.is_(None)) | (Role.tenant_id == actor.tenant_id),
        )
        .order_by(Role.code)
    ).all()
    payload = []
    for role in roles:
        permissions = list(
            session.scalars(
                select(RolePermission.permission).where(RolePermission.role_id == role.id)
            ).all()
        )
        payload.append(
            {
                "id": str(role.id),
                "code": role.code,
                "display_name": role.display_name or role.code,
                "is_system": role.is_system,
                "permissions": sorted(permissions),
            }
        )
    return payload
