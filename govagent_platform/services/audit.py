"""Append-only audit inserts. This is not a telemetry exporter."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import AuditEvent
from govagent_platform.observability import request_id_var
from govagent_platform.security.context import Actor


def write_audit(
    session: Session,
    *,
    actor: Actor,
    action: str,
    target_type: str,
    target_id: str | None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    tenant_id: UUID | None = None,
    request_id: str | None = None,
) -> AuditEvent:
    if request_id is None:
        request_id = request_id_var.get()
    event = AuditEvent(
        tenant_id=tenant_id,
        actor_scope=actor.scope,
        actor_id=actor.identity_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        before=before,
        after=after,
        request_id=request_id,
    )
    session.add(event)
    session.flush()
    return event


def audit_payload(row: AuditEvent) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "tenant_id": str(row.tenant_id) if row.tenant_id else None,
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "actor_scope": row.actor_scope,
        "actor_id": str(row.actor_id) if row.actor_id else None,
        "before": row.before,
        "after": row.after,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def list_audit_events(session: Session, *, limit: int = 200) -> list[AuditEvent]:
    bounded = max(1, min(limit, 200))
    return list(
        session.scalars(select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(bounded)).all()
    )


def write_system_audit(
    session: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    tenant_id: UUID | None = None,
) -> AuditEvent:
    """Audit row for something no signed-in person did, such as a verified Stripe webhook."""

    event = AuditEvent(
        tenant_id=tenant_id,
        actor_scope="system",
        actor_id=None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        before=before,
        after=after,
        request_id=request_id_var.get(),
    )
    session.add(event)
    session.flush()
    return event
