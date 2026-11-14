from sqlalchemy import text

from tests.runtime_support import activate_tenant_policy, make_agent, script_task


def test_scripted_tool_persists_snapshot_and_ledger(client, session):
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client,
        policy_id,
        "record_note",
        requires_approval=False,
        param_schema={"required": []},
    )
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("record_note", tokens=10)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "success"
    assert body["output"] == "Task complete."
    stored = client.get(f"/tenant/v1/executions/{body['trace_id']}")
    assert stored.status_code == 200, stored.text
    assert stored.json()["status"] == "success"
    spend = session.execute(text("SELECT COALESCE(SUM(amount_usd), 0) FROM fiscal_ledger_entries")).scalar_one()
    assert float(spend) > 0


def test_fiscal_governance_ceiling_blocks_without_changing_policy_class(client):
    policy_id = activate_tenant_policy(client, daily=0.01)
    agent_id = make_agent(
        client,
        policy_id,
        "record_note",
        requires_approval=False,
        param_schema={"required": []},
    )
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("record_note", tokens=10000)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "blocked"
    assert "RECURSIVE TCO REJECT" in body["output"]


def test_non_numeric_amount_is_blocked_and_audited(client, session):
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client,
        policy_id,
        "execute_financial_transaction",
        requires_approval=False,
        param_schema={"model": "FinancialTransactionIntent"},
        agent_name="payer-bad-amount",
    )
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("execute_financial_transaction", {"amount": "nope"}, tokens=10)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "blocked"
    assert "Schema Violation" in body["output"]
    audited = session.execute(
        text(
            "SELECT after->>'status' FROM audit_events "
            "WHERE action = 'runtime.evaluate' AND target_id = :trace_id"
        ),
        {"trace_id": body["trace_id"]},
    ).scalar_one()
    assert audited == "blocked"


def _allow_list_agent(client):
    """Policy allows only ``record_note``; ``shadow_outside_allow_list`` is a tenant tool too."""

    from tests import accounts

    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)
    floor = {
        "metadata": {"agent_name": "Floor"},
        "fiscal_governance": {"global_limits": {"daily_budget_usd": 1000}},
        "tools": [{"name": "record_note"}],
    }
    drafted = client.post("/platform/v1/global-policies", json={"document": floor})
    assert drafted.status_code == 201, drafted.text
    activated = client.post(f"/platform/v1/global-policies/{drafted.json()['id']}/activate")
    assert activated.status_code == 200, activated.text
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    document = {
        "metadata": {"agent_name": "AllowList"},
        "fiscal_governance": {"global_limits": {"daily_budget_usd": 100}},
        "infrastructure": {"routing_mode": "LOCAL_ONLY", "default_provider": "scripted"},
        "tools": [{"name": "record_note"}],
    }
    policy = client.post("/tenant/v1/policies", json={"name": "allow-list", "document": document})
    assert policy.status_code == 201, policy.text
    turned_on = client.post(f"/tenant/v1/policies/{policy.json()['id']}/activate")
    assert turned_on.status_code == 200, turned_on.text
    for name in ("record_note", "shadow_outside_allow_list"):
        tool = client.post(
            "/tenant/v1/tools",
            json={"name": name, "description": name, "risk_level": "low", "param_schema": {"required": []}},
        )
        assert tool.status_code == 201, tool.text
    agent = client.post(
        "/tenant/v1/agents",
        json={"name": "allow-list-agent", "persona": "Clerk", "policy_id": policy.json()["id"]},
    )
    assert agent.status_code == 201, agent.text
    return agent.json()["id"]


def test_tool_outside_the_policy_allow_list_is_blocked_and_audited(client, session):
    agent_id = _allow_list_agent(client)
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={"task": script_task("shadow_outside_allow_list")},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "blocked"
    assert "UNAUTHORIZED TOOL" in body["output"]
    assert body["block_reason"] == body["output"]
    audited = session.execute(
        text(
            "SELECT after->>'status' FROM audit_events "
            "WHERE action = 'runtime.evaluate' AND target_id = :trace_id"
        ),
        {"trace_id": body["trace_id"]},
    ).scalar_one()
    assert audited == "blocked"


def test_allow_listed_tool_runs_and_a_global_registry_tool_does_not_deny_the_tenant(client):
    from govagent.registry import registry, tool

    agent_id = _allow_list_agent(client)

    @tool(name="process_global_shadow", risk_level="low")
    def _shadow():
        return "x"

    try:
        response = client.post(
            f"/tenant/v1/agents/{agent_id}/evaluate",
            json={"task": script_task("record_note")},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["status"] == "success", body
        assert body["selected_model"] == "scripted"
        assert body["total_tokens"] == 11
        assert {"privacy", "semantic", "fiscal"} <= set(body["guards_evaluated"])
    finally:
        registry.tools.pop("process_global_shadow", None)


def test_per_transaction_cap_from_the_policy_blocks_the_call(client):
    from tests import accounts

    policy_id = activate_tenant_policy(client, daily=100)
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    document = {
        "metadata": {"agent_name": "Capped"},
        "fiscal_governance": {"global_limits": {"daily_budget_usd": 100, "recursive_tco_limit": 1000}},
        "global_limits": {"max_per_transaction": 50},
        "infrastructure": {"routing_mode": "LOCAL_ONLY", "default_provider": "scripted"},
    }
    capped = client.post("/tenant/v1/policies", json={"name": "capped", "document": document})
    assert capped.status_code == 201, capped.text
    assert client.post(f"/tenant/v1/policies/{capped.json()['id']}/activate").status_code == 200
    assert policy_id
    agent_id = make_agent(
        client,
        capped.json()["id"],
        "execute_financial_transaction",
        requires_approval=False,
        param_schema={"model": "FinancialTransactionIntent"},
        agent_name="capped-payer",
    )
    response = client.post(
        f"/tenant/v1/agents/{agent_id}/evaluate",
        json={
            "task": script_task(
                "execute_financial_transaction",
                {"amount": 75},
            )
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "blocked", body
    assert "TRANSACTION CEILING REJECT" in body["output"]


def test_task_pii_is_redacted_before_it_is_stored(client):
    policy_id = activate_tenant_policy(client, daily=100)
    agent_id = make_agent(
        client, policy_id, "record_note", requires_approval=False,
        param_schema={"required": []}, agent_name="pii-agent",
    )
    task = "Email jane.doe@example.com about the invoice " + script_task("record_note")
    response = client.post(f"/tenant/v1/agents/{agent_id}/evaluate", json={"task": task})
    assert response.status_code == 200, response.text
    stored = client.get(f"/tenant/v1/executions/{response.json()['trace_id']}").json()
    assert "jane.doe@example.com" not in (stored["task_input"] or "")
