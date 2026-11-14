"""Behaviour that depends on govagent 3.5: MCP gateway, controls mapping, audit routing, LLM clients."""

from __future__ import annotations

import os

import pytest

from tests import accounts
from tests.runtime_support import activate_tenant_policy, make_agent, script_task


def test_library_is_new_enough():
    import govagent

    major, minor, *_ = (int(part) for part in govagent.__version__.split(".")[:2])
    assert (major, minor) >= (3, 5)


def test_compliance_export_carries_mapped_controls_and_the_disclaimer(client):
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client, policy_id, "record_note", requires_approval=False,
        param_schema={"required": []}, agent_name="controls-agent",
    )
    run = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert run.status_code == 200, run.text
    dossier = client.get("/tenant/v1/compliance/export").json()
    assert {"EU-AI-ACT-ART-9", "EU-AI-ACT-ART-12", "EU-AI-ACT-ART-14"} <= set(dossier["mapped_controls"])
    assert any(item.startswith("ISO-42001") for item in dossier["mapped_controls"])
    assert any(item.startswith("NIST") for item in dossier["mapped_controls"])
    assert dossier["control_mapping_version"]
    assert "not a certification" in dossier["control_mapping_disclaimer"]
    assert dossier["framework_version"].startswith("3.")
    assert dossier["dossier_sha256"]
    model = next(row["model"] for row in dossier["eu_ai_act_article_12"] if row["trace_id"] == run.json()["trace_id"])
    assert model == "scripted"


def test_article_14_section_lists_the_approval_request(client):
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client, policy_id, "pay-dossier", requires_approval=True,
        param_schema={"model": "FinancialTransactionIntent"}, agent_name="dossier-payer",
    )
    run = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("pay-dossier", {"amount": 1500})},
    )
    assert run.json()["status"] == "pending", run.text
    dossier = client.get("/tenant/v1/compliance/export").json()
    record = next(r for r in dossier["eu_ai_act_article_14"] if r["trace_id"] == run.json()["trace_id"])
    assert record["consensus_verdict"] == "PENDING"
    assert record["required_quorum"] == 2.5
    assert "pay-dossier" in record["escalation_reason"]


def test_platform_routes_the_audit_trail_to_its_own_store_not_a_jsonl_file(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PLATFORM_DATA_DIR", str(tmp_path / "data"))
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client, policy_id, "record_note", requires_approval=False,
        param_schema={"required": []}, agent_name="audit-agent",
    )
    run = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert run.status_code == 200, run.text
    assert client.get(f"/tenant/v1/executions/{run.json()['trace_id']}").status_code == 200
    assert not (tmp_path / "logs").exists()
    assert not list(tmp_path.rglob("audit_trail.jsonl"))
    stored = client.get(f"/tenant/v1/executions/{run.json()['trace_id']}").json()
    assert stored["metrics"]["govagent_version"].startswith("3.")
    events = client.get("/tenant/v1/audit-events").json()
    assert any(event["action"] == "runtime.evaluate" for event in events)


def _mcp_agent(client, *, tools: list[tuple[str, bool]], allow: list[str] | None = None):
    policy_id = activate_tenant_policy(client, daily=100)
    if allow is not None:
        accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
        document = {
            "metadata": {"agent_name": "McpPolicy"},
            "fiscal_governance": {"global_limits": {"daily_budget_usd": 100, "recursive_tco_limit": 1000}},
            "infrastructure": {"routing_mode": "LOCAL_ONLY", "default_provider": "scripted"},
            "registry_alignment": {"allowed_tools": allow},
        }
        created = client.post("/tenant/v1/policies", json={"name": "mcp-allow", "document": document})
        assert created.status_code == 201, created.text
        assert client.post(f"/tenant/v1/policies/{created.json()['id']}/activate").status_code == 200
        policy_id = created.json()["id"]
    agent_id = None
    for name, approval in tools:
        agent_id = make_agent(
            client, policy_id, name, requires_approval=approval,
            param_schema={"required": []}, agent_name=f"mcp-agent-{name}",
        )
    return agent_id


def test_mcp_gateway_authorizes_and_redacts_pii(client):
    agent_id = _mcp_agent(client, tools=[("search_docs", False)])
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize",
        json={"tool": "search_docs", "arguments": {"query": "find mail from jane.doe@example.com", "limit": 3}},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "authorized", body
    assert "jane.doe@example.com" not in body["arguments"]["query"]
    assert body["arguments"]["limit"] == 3
    assert body["contains_pii"] is True
    assert {"privacy", "semantic", "fiscal"} <= set(body["guards_evaluated"])
    assert client.get(f"/tenant/v1/executions/{body['trace_id']}").status_code == 200


def test_mcp_gateway_enforces_the_registry_alignment_allow_list(client):
    agent_id = _mcp_agent(client, tools=[("search_docs", False), ("delete_all", False)], allow=["search_docs"])
    blocked = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize", json={"tool": "delete_all", "arguments": {}}
    ).json()
    assert blocked["status"] == "blocked"
    assert "UNAUTHORIZED TOOL" in blocked["reason"]
    allowed = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize", json={"tool": "search_docs", "arguments": {}}
    ).json()
    assert allowed["status"] == "authorized"


def test_mcp_gateway_unknown_tool_is_blocked_and_high_risk_needs_approval(client):
    agent_id = _mcp_agent(client, tools=[("wire_money", True)])
    unknown = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize", json={"tool": "nope", "arguments": {}}
    ).json()
    assert unknown["status"] == "blocked"
    pending = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize",
        json={"tool": "wire_money", "arguments": {"amount": 10}},
    ).json()
    assert pending["status"] == "pending"
    assert pending["approval_request_id"]
    detail = client.get(f"/tenant/v1/approvals/{pending['approval_request_id']}")
    assert detail.status_code == 200
    assert detail.json()["context"]["source"] == "mcp"


def test_mcp_authorize_is_tenant_scoped(client):
    agent_id = _mcp_agent(client, tools=[("search_docs", False)])
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/mcp/authorize", json={"tool": "search_docs", "arguments": {}}
    )
    assert response.status_code == 404


def test_llm_provider_selection(monkeypatch):
    from govagent_platform.config import SettingsError
    from govagent_platform.runtime.llm import build_client

    assert build_client("scripted", "")[0] == "scripted"
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(SettingsError, match="OPENAI_API_KEY"):
        build_client("openai", "")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("PLATFORM_LLM_MODEL", "gpt-4o-mini")
    name, openai_client = build_client("openai", "")
    assert name == "openai" and openai_client.config["model"] == "gpt-4o-mini"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    assert build_client("anthropic", "")[0] == "anthropic"
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "x")
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://example.openai.azure.com")
    assert build_client("azure_openai", "")[0] == "azure_openai"
    with pytest.raises(SettingsError):
        build_client("mystery", "")


def test_cloud_client_cost_and_model_flow_into_the_ledger(client, session, monkeypatch):
    """A model that reports its own cost and name is recorded as such, not as 'scripted'."""

    from decimal import Decimal

    from govagent.llm.base import LLMResponse

    from govagent_platform.runtime import llm as llm_mod

    class Fake(llm_mod.ScriptedLLMClient):
        async def generate(self, request):
            first = await super().generate(request)
            return LLMResponse(
                text=first.text,
                tool_calls=first.tool_calls,
                raw_usage={"total_tokens": 100, "estimated_cost_usd": 0.5},
                model_name="gpt-4o",
            )

    monkeypatch.setattr(llm_mod, "ScriptedLLMClient", Fake)
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client, policy_id, "record_note", requires_approval=False,
        param_schema={"required": []}, agent_name="cloud-agent",
    )
    run = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": script_task("record_note")})
    assert run.status_code == 200, run.text
    assert run.json()["selected_model"] == "gpt-4o"
    from sqlalchemy import text

    row = session.execute(
        text("SELECT amount_usd, model FROM fiscal_ledger_entries WHERE trace_id = :t"),
        {"t": run.json()["trace_id"]},
    ).one()
    assert row.model == "gpt-4o"
    assert Decimal(row.amount_usd) == Decimal("0.5")
    assert os.environ.get("PLATFORM_LLM_PROVIDER") == "scripted"
