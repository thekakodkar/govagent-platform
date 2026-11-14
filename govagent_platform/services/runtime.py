"""Evaluate one tenant agent and persist the trace through the library exporter."""

from __future__ import annotations

import logging
from decimal import Decimal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import Agent, ApprovalRequest, ExecutionSnapshotRow, TenantPolicy, ToolManifestRow
from govagent_platform.runtime.agent import TenantExecutiveAgent
from govagent_platform.runtime.exporter import TenantDatabaseExporter
from govagent_platform.runtime.ledger import opening_balances
from govagent_platform.runtime.llm import build_router
from govagent_platform.runtime.policy_binding import PolicyDocumentRejected, hydrate_policy
from govagent_platform.runtime.tool_map import load_tool_map
from govagent_platform.security.context import Actor
from govagent_platform.services.audit import write_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.packs import rules_for_tenant
from govagent_platform.services.quotas import month_spend_usd, plan_for_tenant

logger = logging.getLogger("govagent_platform.runtime")


async def evaluate_agent(session: Session, actor: Actor, agent_id: UUID, task: str) -> dict:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    if not task or not task.strip():
        raise ServiceError(422, "task is required")
    agent_row = session.get(Agent, agent_id)
    if agent_row is None or agent_row.tenant_id != actor.tenant_id or agent_row.status != "active":
        raise ServiceError(404, "Agent not found")
    policy_row = session.get(TenantPolicy, agent_row.policy_id)
    if policy_row is None or policy_row.status != "active":
        raise ServiceError(409, "Agent policy is not active")
    pack_rules = rules_for_tenant(session)
    try:
        policy = hydrate_policy(pack_rules.document_overlay(policy_row.document))
    except PolicyDocumentRejected as exc:
        raise ServiceError(422, exc.message) from exc
    except PermissionError as exc:
        write_audit(
            session,
            actor=actor,
            action="runtime.evaluate",
            target_type="agent",
            target_id=str(agent_row.id),
            after={"status": "denied", "reason": str(exc)},
            tenant_id=actor.tenant_id,
        )
        return {
            "trace_id": None,
            "status": "denied",
            "output": str(exc),
            "approval_request_id": None,
        }

    plan = plan_for_tenant(session, actor.tenant_id)
    spent = month_spend_usd(session)
    ceiling = float(plan.monthly_tco_ceiling_usd)
    if spent >= ceiling:
        reason = (
            "MONTHLY TCO REJECT: Projected month spend "
            f"${spent:.2f} exceeds the plan ceiling of ${ceiling:.2f}."
        )
        write_audit(
            session,
            actor=actor,
            action="runtime.evaluate",
            target_type="agent",
            target_id=str(agent_row.id),
            after={"status": "blocked", "reason": reason},
            tenant_id=actor.tenant_id,
        )
        return {
            "trace_id": None,
            "status": "blocked",
            "output": reason,
            "approval_request_id": None,
        }

    tools = load_tool_map(list(session.scalars(select(ToolManifestRow)).all()))
    all_time, today = opening_balances(session)
    exporter = TenantDatabaseExporter(session, actor.tenant_id, agent_row.id)

    def on_pending(*, trace_id: str, amount: float, required_score: float, risk_tier: str, tool_name: str, params: dict) -> str:
        row = ApprovalRequest(
            tenant_id=actor.tenant_id,
            agent_id=agent_row.id,
            trace_id=trace_id,
            risk_tier=risk_tier,
            required_score=Decimal(str(required_score)),
            status="pending",
            context={"params": {"amount": amount}, "tool": tool_name, "args": params},
        )
        session.add(row)
        session.flush()
        return str(row.id)

    runner = TenantExecutiveAgent(
        agent_row.persona,
        policy,
        build_router(policy),
        tool_map=tools,
        exporter=exporter,
        all_time=all_time,
        today=today,
        on_pending=on_pending,
        month_spend=spent,
        monthly_ceiling=ceiling,
        pack_rules=pack_rules,
    )
    result = await runner.aexecute(task)
    if result.trace_id and not exporter.exported:
        # Fail closed: a run whose record could not be stored is not acknowledged.
        logger.error("execution snapshot was not persisted trace_id=%s", result.trace_id)
        raise ServiceError(503, "Execution record could not be stored")
    write_audit(
        session,
        actor=actor,
        action="runtime.evaluate",
        target_type="execution",
        target_id=result.trace_id,
        after={"status": result.status, "agent_id": str(agent_row.id)},
        tenant_id=actor.tenant_id,
    )
    response = {
        "trace_id": result.trace_id,
        "status": result.status,
        "output": result.output,
        "approval_request_id": result.approval_request_id,
        "selected_model": result.selected_model,
        "total_tokens": result.total_tokens,
        "cost_usd": result.cost_usd,
        "guards_evaluated": result.guards_evaluated,
        "block_reason": result.block_reason,
    }
    if pack_rules.disclosure:
        response["ai_disclosure"] = pack_rules.disclosure
    return response


def list_executions(session: Session, actor: Actor) -> list[dict]:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    rows = list(
        session.scalars(
            select(ExecutionSnapshotRow)
            .where(ExecutionSnapshotRow.tenant_id == actor.tenant_id)
            .order_by(ExecutionSnapshotRow.created_at.desc())
            .limit(200)
        ).all()
    )
    return [_execution_summary(row) for row in rows]


def _execution_summary(row: ExecutionSnapshotRow) -> dict:
    return {
        "trace_id": row.trace_id,
        "agent_id": str(row.agent_id) if row.agent_id else None,
        "status": row.status,
        "task_input": row.task_input,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def execution_payload(session: Session, actor: Actor, trace_id: str) -> dict:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    row = session.scalar(select(ExecutionSnapshotRow).where(ExecutionSnapshotRow.trace_id == trace_id))
    if row is None:
        raise ServiceError(404, "Execution not found")
    return {
        "trace_id": row.trace_id,
        "agent_id": str(row.agent_id) if row.agent_id else None,
        "status": row.status,
        "task_input": row.task_input,
        "metrics": row.metrics,
        "guards_evaluated": row.guards_evaluated,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
