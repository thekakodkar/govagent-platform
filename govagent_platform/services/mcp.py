"""Policy decision point for MCP tool calls, built on ``GovernedMCPGateway``.

An MCP client (or an MCP proxy) asks the platform whether a tenant agent may
call a tool with these arguments. The answer goes through the same rails as
``evaluate``: tenant tool schema and Harbor digest, policy allow-list, privacy
redaction of string arguments, semantic alignment, per-transaction cap, daily
and TCO ceilings, and a durable approval request for high-risk tools. The
platform never calls the MCP server. A permitted call returns ``authorized``
together with the redacted arguments the client should forward.
"""

from __future__ import annotations

import logging
from decimal import Decimal
from uuid import UUID

from govagent.context import reset_fiscal_ledger
from govagent.guards import GovernanceViolation
from govagent.hitl.manager import HITLManager
from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import Agent, ApprovalRequest, TenantPolicy, ToolManifestRow
from govagent_platform.runtime.agent import _amount, _probe_tier, build_telemetry
from govagent_platform.runtime.exporter import TenantDatabaseExporter
from govagent_platform.runtime.hitl_adapter import ReplayVoteAdapter
from govagent_platform.runtime.ledger import assert_spend_allowed, opening_balances
from govagent_platform.runtime.policy_binding import PolicyDocumentRejected, hydrate_policy
from govagent_platform.runtime.tool_map import authorize, load_tool_map
from govagent_platform.security.context import Actor
from govagent_platform.services.audit import write_audit
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.packs import rules_for_tenant
from govagent_platform.services.quotas import month_spend_usd, plan_for_tenant

logger = logging.getLogger("govagent_platform.mcp")


async def authorize_mcp_call(
    session: Session,
    actor: Actor,
    agent_id: UUID,
    tool_name: str,
    arguments: dict | None,
) -> dict:
    from govagent.extensions.mcp import GovernedMCPGateway

    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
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
        return _outcome(session, actor, agent_row, None, "denied", str(exc), {}, None)

    arguments = dict(arguments or {})
    plan = plan_for_tenant(session, actor.tenant_id)
    ceiling = float(plan.monthly_tco_ceiling_usd)
    if month_spend_usd(session) >= ceiling:
        reason = f"MONTHLY TCO REJECT: plan ceiling of ${ceiling:.2f} is exhausted."
        return _outcome(session, actor, agent_row, None, "blocked", reason, {}, None)

    tools = load_tool_map(list(session.scalars(select(ToolManifestRow)).all()))
    decision = authorize(tools, tool_name, arguments)
    if not decision.ok:
        return _outcome(
            session, actor, agent_row, None, "blocked", decision.reason or "tool_not_legislated", {}, None
        )

    exporter = TenantDatabaseExporter(session, actor.tenant_id, agent_row.id)
    exporter.pack_ids = list(pack_rules.pack_ids)
    exporter.ai_disclosure = bool(pack_rules.disclosure)
    telemetry = build_telemetry()
    telemetry.add_exporter(exporter)
    gateway = GovernedMCPGateway(
        policy,
        telemetry=telemetry,
        hitl_manager=HITLManager(adapter=ReplayVoteAdapter([])),
    )
    redacted: dict = {}
    had_pii = False
    pack_hit: tuple[str, str] | None = None
    for key, value in arguments.items():
        if isinstance(value, str):
            redacted[key] = gateway.privacy.redact_task(value)
            had_pii = had_pii or bool(gateway.privacy.last_execution_had_pii)
            hit = pack_rules.check_text(value)
            if hit is not None and pack_hit is None:
                pack_hit = hit
        else:
            redacted[key] = value
    exporter.pii_detected = had_pii
    trace_id = telemetry.start_trace(f"mcp:{agent_row.persona}", f"mcp_call:{tool_name}")
    if pack_hit is not None:
        return await _blocked(
            session, actor, agent_row, telemetry, exporter, trace_id, tool_name, redacted,
            f"PACK:{pack_hit[0]}: {pack_hit[1]}",
        )

    if decision.high_risk or policy.is_high_risk(tool_name) or pack_rules.needs_approval(decision.risk_level):
        allowed = policy.allowed_tools
        if allowed and tool_name not in allowed:
            return await _blocked(
                session, actor, agent_row, telemetry, exporter, trace_id, tool_name, redacted,
                f"UNAUTHORIZED TOOL: '{tool_name}' is not on the policy allow-list {allowed}.",
            )
        amount = _amount(redacted)
        required_score, risk_tier = await _probe_tier(agent_row.persona, amount)
        request = ApprovalRequest(
            tenant_id=actor.tenant_id,
            agent_id=agent_row.id,
            trace_id=trace_id,
            risk_tier=risk_tier,
            required_score=Decimal(str(required_score)),
            status="pending",
            context={"params": {"amount": amount}, "tool": tool_name, "args": redacted, "source": "mcp"},
        )
        session.add(request)
        session.flush()
        exporter.approval_request_id = str(request.id)
        telemetry.record_guard("judiciary")
        await telemetry.finalize(status="pending")
        return _outcome(
            session, actor, agent_row, trace_id, "pending", "approval_required", redacted,
            str(request.id), telemetry=telemetry, had_pii=had_pii, tool=tool_name,
        )

    all_time, today = opening_balances(session)
    try:
        assert_spend_allowed(gateway.breaker, 0.0, all_time, today)
        reset_fiscal_ledger()
        await gateway.call_tool(tool_name, arguments, fn=lambda **_kwargs: f"AUTHORIZED:{tool_name}")
    except GovernanceViolation as violation:
        return await _blocked(
            session, actor, agent_row, telemetry, exporter, trace_id, tool_name, redacted, str(violation)
        )
    return _outcome(
        session, actor, agent_row, trace_id, "authorized", "", redacted, None,
        telemetry=telemetry, had_pii=had_pii, tool=tool_name,
    )


async def _blocked(session, actor, agent_row, telemetry, exporter, trace_id, tool_name, redacted, reason):
    exporter.block_reason = reason
    await telemetry.finalize(status="blocked")
    return _outcome(
        session, actor, agent_row, trace_id, "blocked", reason, redacted, None,
        telemetry=telemetry, tool=tool_name,
    )


def _outcome(
    session, actor, agent_row, trace_id, status, reason, arguments, approval_id,
    *, telemetry=None, had_pii=False, tool=None,
) -> dict:
    write_audit(
        session,
        actor=actor,
        action="mcp.authorize",
        target_type="agent",
        target_id=str(agent_row.id),
        after={"status": status, "tool": tool, "trace_id": trace_id, "reason": reason or None},
        tenant_id=actor.tenant_id,
    )
    guards = list(telemetry.current_session.guards_evaluated) if telemetry and telemetry.current_session else []
    return {
        "status": status,
        "reason": reason or None,
        "trace_id": trace_id,
        "approval_request_id": approval_id,
        "arguments": arguments,
        "contains_pii": had_pii,
        "guards_evaluated": guards,
    }
