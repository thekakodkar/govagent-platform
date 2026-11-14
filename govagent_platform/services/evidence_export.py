"""Per-tenant evidence and CFO views built from stored rows.

The dossier uses the library's ``ComplianceDossier`` and its control mapping
(``govagent.compliance``): ``mapped_controls``, ``control_mapping_version`` and
the not-a-certification disclaimer travel with every export, and the Article 14
section is filled from the tenant's approval requests and signatures.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

from govagent.compliance import DISCLAIMER, control_ids, load_control_mapping
from govagent.governance.cfo_analytics import CFOAnalyticsEngine
from govagent.governance.evidence import (
    Article9RiskMitigation,
    Article12TraceRecord,
    Article14OversightRecord,
    ComplianceDossier,
    SignerRecord,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from govagent_platform.domain.models import (
    ApprovalRequest,
    ApprovalSignature,
    ExecutionSnapshotRow,
    FiscalLedgerEntry,
)
from govagent_platform.security.context import Actor
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.packs import pack_evidence


class _SnapshotView:
    def __init__(self, row: ExecutionSnapshotRow, spend: float, tokens: int):
        self.status = (row.status or "").upper()
        self.recursive_tco_usd = spend
        self.total_tokens = tokens
        self.cost_center = "CC-GENAI-DEFAULT"
        self.gl_account = "GL-640100-SOFTWARE"
        self.requested_exposure_usd = spend if self.status in {"BLOCKED", "PENDING"} else 0.0


def _rows(session: Session) -> list[ExecutionSnapshotRow]:
    return list(
        session.scalars(select(ExecutionSnapshotRow).order_by(ExecutionSnapshotRow.created_at)).all()
    )


def _spend_by_trace(session: Session) -> dict[str, tuple[float, int]]:
    totals: dict[str, tuple[float, int]] = {}
    rows = session.execute(
        select(FiscalLedgerEntry.trace_id, FiscalLedgerEntry.amount_usd, FiscalLedgerEntry.tokens)
    ).all()
    for trace_id, amount, tokens in rows:
        spend, count = totals.get(trace_id, (0.0, 0))
        totals[trace_id] = (spend + float(amount or 0), count + int(tokens or 0))
    return totals


def _oversight_records(session: Session) -> list[Article14OversightRecord]:
    requests = list(session.scalars(select(ApprovalRequest).order_by(ApprovalRequest.created_at)).all())
    signatures: dict[object, list[ApprovalSignature]] = {}
    for signature in session.scalars(select(ApprovalSignature).order_by(ApprovalSignature.created_at)).all():
        signatures.setdefault(signature.request_id, []).append(signature)
    records: list[Article14OversightRecord] = []
    for request in requests:
        signed = signatures.get(request.id, [])
        tool = (request.context or {}).get("tool") if isinstance(request.context, dict) else None
        verdict = {"approved": "APPROVED", "rejected": "REJECTED"}.get(request.status, "PENDING")
        finalized = request.resolved_at or request.created_at
        records.append(
            Article14OversightRecord(
                trace_id=request.trace_id,
                escalation_reason=f"High-risk tool requires human approval: {tool or 'unknown'}",
                signers=[
                    SignerRecord(
                        user_id=str(item.identity_id),
                        role=item.role_code,
                        weight=float(item.weight),
                    )
                    for item in signed
                    if item.decision == "APPROVED"
                ],
                total_quorum_score=float(
                    sum(float(item.weight) for item in signed if item.decision == "APPROVED")
                ),
                required_quorum=float(request.required_score),
                consensus_verdict=verdict,
                finalized_at=finalized.isoformat(),
            )
        )
    return records


def compliance_dossier(session: Session, actor: Actor) -> dict:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    art9 = Article9RiskMitigation()
    art12: list[Article12TraceRecord] = []
    for row in _rows(session):
        verdict = (row.status or "UNKNOWN").upper()
        metrics = row.metrics if isinstance(row.metrics, dict) else {}
        raw_library = metrics.get("library")
        library: dict = raw_library if isinstance(raw_library, dict) else {}
        if verdict in {"BLOCKED", "VETOED"}:
            art9.total_interceptions += 1
            reason = str(metrics.get("block_reason") or "").upper()
            if "PII" in reason or "PRIVACY" in reason:
                art9.privacy_redactions += 1
            elif "SEMANTIC" in reason:
                art9.semantic_intent_blocks += 1
            elif "HARBOR" in reason or "CVE" in reason:
                art9.supply_chain_cve_rejections += 1
        model = str(metrics.get("model") or "undefined")
        art12.append(
            Article12TraceRecord(
                trace_id=row.trace_id,
                parent_trace_id=row.parent_trace_id,
                timestamp=row.created_at.isoformat(),
                model=model,
                cost_usd=float(library.get("recursive_tco_usd") or 0.0),
                state_verdict=verdict,
            )
        )
    mapping = load_control_mapping()
    dossier = ComplianceDossier(
        export_id=str(uuid4()),
        generated_at=datetime.now(UTC).isoformat(),
        system_anchor="govagent-platform",
        eu_ai_act_article_9=art9,
        eu_ai_act_article_12=art12,
        eu_ai_act_article_14=_oversight_records(session),
        control_mapping_version=str(mapping.get("schema_version") or "1.0"),
        mapped_controls=control_ids(),
        control_mapping_disclaimer=str(mapping.get("disclaimer") or DISCLAIMER),
    )
    dossier.seal()
    export = dossier.model_dump()
    # Policy packs: evidence from rows that already exist, covered by a second digest that spans
    # the whole export. The library's own ``dossier_sha256`` keeps sealing its sections.
    export["policy_packs"] = pack_evidence(session, actor)
    export["export_sha256"] = hashlib.sha256(
        json.dumps(export, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return export


def financial_overview(session: Session, actor: Actor) -> dict:
    if actor.tenant_id is None:
        raise ServiceError(403, "Tenant scope is required")
    spend = _spend_by_trace(session)
    engine = CFOAnalyticsEngine()
    for row in _rows(session):
        amount, tokens = spend.get(row.trace_id, (0.0, 0))
        engine.record_execution(_SnapshotView(row, amount, tokens))
    report = engine.analyze()
    payload = report.model_dump()
    payload["allocations_by_center"] = {
        key: value if isinstance(value, dict) else value.model_dump()
        for key, value in payload.get("allocations_by_center", {}).items()
    }
    return payload
