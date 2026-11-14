"""Tenant evaluate path on top of ``govagent.ExecutiveAgent`` (3.5 and later).

What the platform keeps of its own, and why:

* Tool schemas, risk levels and Harbor digests come from the tenant's tool rows,
  never from the process-global registry, so one tenant's tools cannot leak into
  another request. The library's ``aexecute`` validates against the global
  registry, so the loop below mirrors it and swaps only that call.
* The control plane authorises tool calls. It never runs a tenant's tool code:
  ``perform_action`` returns an ``AUTHORIZED:<tool>`` receipt and the caller
  executes the tool in its own environment.
* A high-risk call becomes a durable approval request that humans vote on over
  the API, instead of blocking on a chat adapter.

Everything else (privacy redaction, semantic alignment, per-transaction caps,
allow-lists, ``Policy.is_high_risk``, model resolution, snapshot metrics) is the
library's own code path.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from govagent.agent import ExecutiveAgent
from govagent.context import reset_current_agent, set_current_agent
from govagent.guards import GovernanceViolation
from govagent.hitl.manager import HITLManager
from govagent.llm.base import LLMRequest
from govagent.pricing import PricingEngine
from govagent.telemetry import TelemetryManager
from pydantic import ValidationError

from govagent_platform.config import DEFAULT_DATA_DIR
from govagent_platform.packs import PackRules
from govagent_platform.runtime.hitl_adapter import ReplayVoteAdapter
from govagent_platform.runtime.ledger import assert_spend_allowed
from govagent_platform.runtime.tool_map import authorize
from govagent_platform.runtime.validation import validate_tenant_intent

logger = logging.getLogger("govagent_platform.runtime")

MAX_STEPS = 10


class ApprovalRequired(GovernanceViolation):
    """A human vote is needed. Not a failure: the run ends as ``pending``."""


@dataclass
class RunResult:
    trace_id: str
    status: str
    output: str
    approval_request_id: str | None
    selected_model: str = "None Assigned"
    total_tokens: int = 0
    cost_usd: float = 0.0
    guards_evaluated: list[str] = field(default_factory=list)
    block_reason: str | None = None


def build_telemetry(buffer_dir: str | None = None) -> TelemetryManager:
    """A TelemetryManager that does not write the library's JSONL file.

    The platform stores every execution in its own tables (``execution_snapshots``,
    ``fiscal_ledger_entries``, ``audit_events``). The library default would also
    append to ``logs/audit_trail.jsonl`` inside the container, which is neither
    tenant-scoped nor writable for a non-root user. The dead-letter buffer (used
    only when an exporter raises) lives in the data directory.
    """

    directory = buffer_dir or os.environ.get("PLATFORM_DATA_DIR") or DEFAULT_DATA_DIR
    return TelemetryManager(
        buffer_path=os.path.join(directory, "audit_buffer.jsonl"),
        persist_jsonl=False,
    )


def _number(raw: dict[str, Any], key: str) -> float:
    try:
        return float(raw.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0.0


class TenantExecutiveAgent(ExecutiveAgent):
    def __init__(
        self,
        persona: str,
        policy,
        router,
        *,
        tool_map: dict[str, Any],
        exporter,
        all_time: float,
        today: float,
        on_pending: Callable[..., str],
        month_spend: float = 0.0,
        monthly_ceiling: float | None = None,
        telemetry: TelemetryManager | None = None,
        hitl_manager: HITLManager | None = None,
        pack_rules: PackRules | None = None,
    ):
        hitl = hitl_manager or HITLManager(adapter=ReplayVoteAdapter([]))
        super().__init__(persona, policy, router, telemetry or build_telemetry(), hitl)
        self.tool_map = tool_map
        self.pack_rules = pack_rules or PackRules()
        self.exporter = exporter
        self.all_time = all_time
        self.today = today
        self.on_pending = on_pending
        self.month_spend = month_spend
        self.monthly_ceiling = monthly_ceiling
        self.pricing = PricingEngine()
        self.pending_id: str | None = None
        self._step_model = "None Assigned"
        self._step_tokens = 0
        self._step_cost: float | None = None
        self.telemetry.add_exporter(exporter)
        exporter.pack_ids = list(self.pack_rules.pack_ids)
        exporter.ai_disclosure = bool(self.pack_rules.disclosure)

    async def perform_action(self, action: str, params: dict) -> str:
        """Authorise only. Tenant tools run in the caller's environment."""

        if not action or action == "complete":
            return "Task complete."
        return f"AUTHORIZED:{action}"

    async def evaluate(self, guards, intent=None, value=0.0):
        """Tenant tool authorisation, allow-list, semantic, caps, fiscal, approval."""

        action = str((intent or {}).get("action") or "")
        params = (intent or {}).get("params") or {}
        decision = authorize(self.tool_map, action, params)
        if not decision.ok:
            raise GovernanceViolation(decision.reason or "tool_not_legislated")
        allowed = self.policy.allowed_tools
        if allowed and action not in allowed:
            raise GovernanceViolation(
                f"UNAUTHORIZED TOOL: '{action}' is not on the policy allow-list {allowed}."
            )
        thought = (intent or {}).get("thought") or ""
        self._check_packs(thought)
        self.guard.check_semantic_alignment(thought)
        self.telemetry.record_guard("semantic")
        amount = _amount(params)
        self.guard.check_transaction_limit(amount)
        if "fiscal" in (guards or []):
            model, tokens = self._step_model, self._step_tokens
            step_cost = (
                self._step_cost
                if self._step_cost is not None
                else self.pricing.calculate_cost(model, tokens)
            )
            self.exporter.incremental_steps.append(step_cost)
            self.exporter.model_name = model
            self.exporter.tokens = tokens
            assert_spend_allowed(self.guard, step_cost, self.all_time, self.today)
            self.telemetry.record_guard("fiscal")
            projected_month = self.month_spend + step_cost
            if self.monthly_ceiling is not None and projected_month > self.monthly_ceiling:
                raise GovernanceViolation(
                    "MONTHLY TCO REJECT: Projected month spend "
                    f"${projected_month:.2f} exceeds the plan ceiling of ${self.monthly_ceiling:.2f}."
                )
        if (
            decision.high_risk
            or self.policy.is_high_risk(action)
            or self.pack_rules.needs_approval(decision.risk_level)
        ):
            required_score, risk_tier = await _probe_tier(self.persona, amount)
            session = self.telemetry.current_session
            assert session is not None
            self.pending_id = self.on_pending(
                trace_id=session.trace_id,
                amount=amount,
                required_score=required_score,
                risk_tier=risk_tier,
                tool_name=action,
                params=params,
            )
            self.exporter.approval_request_id = self.pending_id
            self.telemetry.record_guard("judiciary")
            raise ApprovalRequired("approval_required")
        return True

    def _check_packs(self, text: str) -> None:
        hit = self.pack_rules.check_text(text)
        if hit is not None:
            pack_id, category = hit
            raise GovernanceViolation(f"PACK:{pack_id}: {category}")

    async def aexecute(self, task: str) -> RunResult:  # type: ignore[override]
        """The library loop with tenant-scoped schema validation."""

        token = set_current_agent(self)
        sanitized_task = self.guard.privacy.redact_task(task)
        self.exporter.pii_detected = bool(getattr(self.guard.privacy, "last_execution_had_pii", False))
        self.telemetry.start_trace(self.persona, sanitized_task)
        self.telemetry.record_guard("privacy")
        current_step, total_tokens = 0, 0
        model = "None Assigned"
        try:
            if self.pack_rules.pack_ids:
                self._check_packs(task)
                self.telemetry.record_guard("packs")
            self.guard.check_semantic_alignment(sanitized_task)
            self.telemetry.record_guard("semantic")
            while current_step < MAX_STEPS:
                request_payload = LLMRequest(
                    prompt=sanitized_task,
                    system_instruction=f"You are a {self.persona}. Corporate Policy Boundaries apply.",
                    temperature=0.0,
                )
                context_metadata = {
                    "routing_mode": getattr(self.policy, "routing_mode", "LOCAL_ONLY"),
                    "default_provider": getattr(self.policy, "default_provider", "local_ollama"),
                    "agent_risk_profile": self.policy.metadata.get("risk_profile", "standard"),
                    "contains_pii": bool(getattr(self.guard.privacy, "last_execution_had_pii", False)),
                    "current_step": current_step,
                }
                response = await self.router.route_and_generate(request_payload, context_metadata)
                model = str(getattr(response, "selected_model", None) or "None Assigned")
                raw_usage = getattr(response, "raw_usage", {}) or {}
                tokens_used = int(_number(raw_usage, "total_tokens"))
                reported_cost = _number(raw_usage, "estimated_cost_usd")
                total_tokens += tokens_used
                self._step_model = model
                self._step_tokens = tokens_used
                self._step_cost = reported_cost if reported_cost > 0 else None
                self.exporter.model_name = model
                self.exporter.tokens = total_tokens

                if response.tool_calls:
                    call = response.tool_calls[0]
                    intent = {
                        "thought": response.text[:250] + "...",
                        "action": call.get("name"),
                        "params": call.get("args", {}),
                        "full_audit_log": response.text,
                    }
                else:
                    intent = {
                        "thought": response.text[:250] + "...",
                        "action": "complete" if "complete" in response.text.lower() else None,
                        "params": {},
                        "full_audit_log": response.text,
                    }

                if not intent.get("action") or intent["action"] == "complete":
                    return await self._done("success", "Task complete.", total_tokens, model)

                try:
                    validation = validate_tenant_intent(
                        self.tool_map, intent.get("action"), intent.get("params", {})
                    )
                except (ValidationError, ValueError, TypeError) as schema_error:
                    return await self._done(
                        "blocked", f"Schema Violation: {schema_error}", total_tokens, model
                    )
                if isinstance(validation, dict):
                    if not validation.get("valid", False):
                        return await self._done(
                            "blocked",
                            f"Schema Violation: {validation.get('error')}",
                            total_tokens,
                            model,
                        )
                elif validation is not True:
                    return await self._done("blocked", "Schema Violation", total_tokens, model)

                await self.evaluate(guards=["fiscal", "judiciary"], intent=intent)
                session = self.telemetry.current_session
                if session is not None:
                    session.estimated_cost_usd += self.exporter.incremental_steps[-1]
                result = await self.perform_action(str(intent.get("action")), intent.get("params") or {})
                self.telemetry.log_step(
                    str(intent.get("thought") or ""), str(intent.get("action")), str(result)
                )
                if intent.get("action") == "execute_financial_transaction":
                    return await self._done(
                        "success",
                        result,
                        total_tokens,
                        model,
                        impact=_amount(intent.get("params") or {}),
                    )
                current_step += 1

            return await self._done("timeout", "Max steps reached.", total_tokens, model)
        except ApprovalRequired:
            return await self._done("pending", "approval_required", total_tokens, model)
        except GovernanceViolation as violation:
            return await self._done("blocked", str(violation), total_tokens, model)
        except PermissionError as exc:
            return RunResult("", "denied", str(exc), None)
        except Exception as exc:  # noqa: BLE001 - recorded as an error snapshot
            logger.exception("tenant evaluate ended in error")
            return await self._done("error", f"{type(exc).__name__}: {exc}", total_tokens, model)
        finally:
            reset_current_agent(token)

    async def _done(
        self, status: str, output: Any, tokens: int, model: str, *, impact: float = 0.0
    ) -> RunResult:
        self.exporter.block_reason = str(output) if status == "blocked" else None
        snapshot = await self._finalize(status, output, tokens, impact=impact, model_node=model)
        return RunResult(
            trace_id=snapshot.trace_id,
            status=snapshot.status,
            output="" if snapshot.output is None else str(snapshot.output),
            approval_request_id=self.pending_id,
            selected_model=str(snapshot.selected_model),
            total_tokens=int(snapshot.total_tokens or 0),
            cost_usd=float(snapshot.recursive_tco_usd),
            guards_evaluated=list(snapshot.guards_evaluated),
            block_reason=snapshot.block_reason,
        )


def _amount(params: dict) -> float:
    raw = params.get("amount", 0) if isinstance(params, dict) else 0
    try:
        return float(raw)
    except (TypeError, ValueError):
        return 0.0


async def _probe_tier(persona: str, amount: float) -> tuple[float, str]:
    manager = HITLManager(adapter=ReplayVoteAdapter([]))
    await manager.secure_approval(
        agent_id=persona,
        reason="tier probe",
        context={"params": {"amount": amount}},
        triggered_by="judiciary",
        config={},
    )
    recorded = manager.history[-1]
    return float(recorded.required_score), recorded.risk_tier
