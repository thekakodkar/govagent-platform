"""Enable, disable and describe policy packs for the current tenant, and collect their evidence."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from govagent.compliance import control_ids
from sqlalchemy import Integer, func, select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import (
    ApprovalRequest,
    CustomPolicyPack,
    ExecutionSnapshotRow,
    TenantPolicyPack,
)
from govagent_platform.licensing.tiers import (
    FEATURE_PACKS_ALL,
    FEATURE_PACKS_CORE,
    FEATURE_PACKS_CUSTOM,
    unlocked_by,
)
from govagent_platform.packs import DISCLAIMER, Pack, PackError, PackRules, build_rules, builtin_packs, parse_pack
from govagent_platform.security.context import Actor
from govagent_platform.services.audit import write_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import Entitlement, tenant_entitlement


def _require_tenant(actor: Actor) -> UUID:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    return actor.tenant_id


def _feature_for(pack: Pack) -> str:
    if pack.custom:
        return FEATURE_PACKS_CUSTOM
    return FEATURE_PACKS_CORE if pack.tier == "starter" else FEATURE_PACKS_ALL


def _custom_packs(session: Session) -> dict[str, Pack]:
    packs: dict[str, Pack] = {}
    for row in session.scalars(select(CustomPolicyPack).order_by(CustomPolicyPack.created_at)).all():
        try:
            packs[row.pack_id] = parse_pack(row.document, custom=True)
        except PackError:
            continue  # a stored document that no longer validates is ignored, never executed
    return packs


def catalog(session: Session) -> dict[str, Pack]:
    packs = dict(builtin_packs())
    packs.update(_custom_packs(session))
    return packs


def enabled_packs(session: Session) -> list[Pack]:
    known = catalog(session)
    rows = session.scalars(select(TenantPolicyPack).order_by(TenantPolicyPack.enabled_at)).all()
    return [known[row.pack_id] for row in rows if row.pack_id in known]


def rules_for_tenant(session: Session) -> PackRules:
    return build_rules(enabled_packs(session))


def _mapped(pack: Pack) -> list[dict[str, str]]:
    library = set(control_ids())
    return [
        {"id": control, "source": "govagent" if control in library else "platform"} for control in pack.controls
    ]


def list_packs(session: Session, actor: Actor) -> dict[str, Any]:
    tenant_id = _require_tenant(actor)
    entitlement = tenant_entitlement(session, tenant_id)
    enabled = {row.pack_id: row for row in session.scalars(select(TenantPolicyPack)).all()}
    items = []
    for pack in catalog(session).values():
        row = enabled.get(pack.id)
        item = pack.public()
        item["controls"] = _mapped(pack)
        item["enabled"] = row is not None
        item["enabled_at"] = row.enabled_at.isoformat() if row else None
        item["available"] = entitlement.has(_feature_for(pack))
        item["unlocked_by"] = None if item["available"] else unlocked_by(_feature_for(pack))
        items.append(item)
    return {"tier": entitlement.tier, "disclaimer": DISCLAIMER, "packs": items}


def _check_available(pack: Pack, entitlement: Entitlement) -> None:
    feature = _feature_for(pack)
    if not entitlement.has(feature):
        raise ServiceError(
            402, f"The {pack.title} pack is not in the {entitlement.tier} tier; upgrade to {unlocked_by(feature)}"
        )


def enable_pack(session: Session, actor: Actor, pack_id: str) -> dict[str, Any]:
    tenant_id = _require_tenant(actor)
    pack = catalog(session).get(pack_id)
    if pack is None:
        raise ServiceError(404, "Pack not found")
    _check_available(pack, tenant_entitlement(session, tenant_id))
    existing = session.get(TenantPolicyPack, (tenant_id, pack_id))
    if existing is None:
        session.add(
            TenantPolicyPack(
                tenant_id=tenant_id, pack_id=pack.id, pack_version=pack.version, enabled_by=actor.identity_id
            )
        )
        session.flush()
        write_audit(
            session,
            actor=actor,
            action="policy_pack.enable",
            target_type="policy_pack",
            target_id=pack.id,
            after={"version": pack.version},
            tenant_id=tenant_id,
        )
    return {"id": pack.id, "enabled": True, "version": pack.version}


def disable_pack(session: Session, actor: Actor, pack_id: str) -> dict[str, Any]:
    tenant_id = _require_tenant(actor)
    existing = session.get(TenantPolicyPack, (tenant_id, pack_id))
    if existing is not None:
        session.delete(existing)
        session.flush()
        write_audit(
            session,
            actor=actor,
            action="policy_pack.disable",
            target_type="policy_pack",
            target_id=pack_id,
            after={"enabled": False},
            tenant_id=tenant_id,
        )
    return {"id": pack_id, "enabled": False}


def create_custom_pack(session: Session, actor: Actor, document: dict[str, Any]) -> dict[str, Any]:
    tenant_id = _require_tenant(actor)
    try:
        pack = parse_pack(document, custom=True)
    except PackError as exc:
        raise ServiceError(422, str(exc)) from exc
    if pack.id in builtin_packs():
        raise ServiceError(409, "That id belongs to a built-in pack")
    _check_available(pack, tenant_entitlement(session, tenant_id))
    if session.scalar(select(CustomPolicyPack).where(CustomPolicyPack.pack_id == pack.id)) is not None:
        raise ServiceError(409, "A custom pack with that id already exists")
    session.add(
        CustomPolicyPack(tenant_id=tenant_id, pack_id=pack.id, document=document, created_by=actor.identity_id)
    )
    session.flush()
    write_audit(
        session,
        actor=actor,
        action="policy_pack.create_custom",
        target_type="policy_pack",
        target_id=pack.id,
        after={"version": pack.version},
        tenant_id=tenant_id,
    )
    enable_pack(session, actor, pack.id)
    return pack.public()


def delete_custom_pack(session: Session, actor: Actor, pack_id: str) -> None:
    tenant_id = _require_tenant(actor)
    row = session.scalar(select(CustomPolicyPack).where(CustomPolicyPack.pack_id == pack_id))
    if row is None:
        raise ServiceError(404, "Custom pack not found")
    disable_pack(session, actor, pack_id)
    session.delete(row)
    session.flush()
    write_audit(
        session,
        actor=actor,
        action="policy_pack.delete_custom",
        target_type="policy_pack",
        target_id=pack_id,
        after=None,
        tenant_id=tenant_id,
    )


def pack_evidence(session: Session, actor: Actor) -> dict[str, Any]:
    """Counts from rows that already exist, since each pack was enabled. Nothing is collected twice."""

    _require_tenant(actor)
    known = catalog(session)
    library = set(control_ids())
    sections: list[dict[str, Any]] = []
    for row in session.scalars(select(TenantPolicyPack).order_by(TenantPolicyPack.enabled_at)).all():
        pack = known.get(row.pack_id)
        if pack is None:
            continue
        since = row.enabled_at
        snapshots = select(ExecutionSnapshotRow).where(ExecutionSnapshotRow.created_at >= since).subquery()
        metrics = snapshots.c.metrics
        traces = int(session.scalar(select(func.count()).select_from(snapshots)) or 0)
        data: dict[str, Any] = {}
        wanted = set(pack.evidence)
        if "trace_count" in wanted:
            data["trace_count"] = traces
        if "blocked_by_pack" in wanted:
            data["blocked_by_pack"] = int(
                session.scalar(
                    select(func.count())
                    .select_from(snapshots)
                    .where(metrics["block_reason"].astext.like(f"PACK:{pack.id}:%"))
                )
                or 0
            )
        if "redactions" in wanted:
            data["redactions"] = int(
                session.scalar(
                    select(func.count()).select_from(snapshots).where(metrics["pii_detected"].astext == "true")
                )
                or 0
            )
        if "disclosures" in wanted:
            data["disclosures"] = int(
                session.scalar(
                    select(func.count()).select_from(snapshots).where(metrics["ai_disclosure"].astext == "true")
                )
                or 0
            )
        if "models_used" in wanted:
            rows = session.execute(
                select(metrics["model"].astext, func.count(), func.coalesce(func.sum(metrics["tokens"].astext.cast(Integer)), 0))
                .select_from(snapshots)
                .group_by(metrics["model"].astext)
            ).all()
            data["models_used"] = [
                {"model": model or "undefined", "runs": int(runs), "tokens": int(tokens or 0)}
                for model, runs, tokens in rows
            ]
        if "approvals" in wanted:
            approvals = session.execute(
                select(ApprovalRequest.status, func.count())
                .where(ApprovalRequest.created_at >= since)
                .group_by(ApprovalRequest.status)
            ).all()
            data["approvals"] = {status: int(count) for status, count in approvals}
        sections.append(
            {
                "pack_id": pack.id,
                "version": row.pack_version,
                "title": pack.title,
                "enabled_at": since.isoformat(),
                "articles": list(pack.articles),
                "controls": [
                    {"id": control, "source": "govagent" if control in library else "platform"}
                    for control in pack.controls
                ],
                "evidence": data,
                "residual_gaps": list(pack.residual_gaps),
            }
        )
    return {"disclaimer": DISCLAIMER, "packs": sections}
