"""UI-supporting reads, first-admin bootstrap, and cross-tenant isolation."""

from uuid import uuid4

from govagent_platform.db import begin_tenant
from govagent_platform.domain.models import ExecutionSnapshotRow

from tests import accounts


def test_session_reports_scope_and_logout_clears_it(client):
    anonymous = client.get("/platform/v1/session")
    assert anonymous.status_code == 401

    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)
    session = client.get("/platform/v1/session")
    assert session.status_code == 200, session.text
    body = session.json()
    assert body["scope"] == "platform"
    assert body["identity"]["email"] == accounts.OPERATOR_EMAIL
    assert "operator" in body["roles"]
    assert "platform.tenants.write" in body["permissions"]
    assert body["tenant"] is None
    assert "password" not in session.text

    logged_out = client.delete("/platform/v1/session")
    assert logged_out.status_code == 204
    assert client.get("/platform/v1/session").status_code == 401


def test_operator_lists_plans_policies_and_audit(client):
    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)
    plans = client.get("/platform/v1/plans")
    assert plans.status_code == 200, plans.text
    assert any(row["code"] == "community" and "max_agents" in row for row in plans.json())

    drafted = client.post(
        "/platform/v1/global-policies",
        json={"document": {"metadata": {"agent_name": "Floor"}}},
    )
    assert drafted.status_code == 201, drafted.text
    listing = client.get("/platform/v1/global-policies")
    assert listing.status_code == 200
    assert any(row["id"] == drafted.json()["id"] and "document" in row for row in listing.json())

    created = client.post("/platform/v1/tenants", json={"slug": "catalog", "display_name": "Catalog"})
    assert created.status_code == 201, created.text
    audit = client.get("/platform/v1/audit-events")
    assert audit.status_code == 200, audit.text
    assert any(row["action"] == "tenant.create" and row["tenant_id"] is None for row in audit.json())

    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    assert client.get("/platform/v1/plans").status_code == 403
    assert client.get("/platform/v1/audit-events").status_code == 403


def test_operator_provisions_the_first_tenant_admin(client):
    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)
    created = client.post(
        "/platform/v1/tenants",
        json={"slug": "northwind", "display_name": "Northwind", "region": "local"},
    )
    assert created.status_code == 201, created.text
    tenant_id = created.json()["id"]
    provisioned = client.post(
        f"/platform/v1/tenants/{tenant_id}/admins",
        json={
            "email": "north-admin@example.com",
            "display_name": "North Admin",
            "password": "north-admin-pass",
        },
    )
    assert provisioned.status_code == 201, provisioned.text
    assert provisioned.json()["role_code"] == "tenant_admin"
    assert "password" not in provisioned.text

    again = client.post(
        f"/platform/v1/tenants/{tenant_id}/admins",
        json={
            "email": "other-admin@example.com",
            "display_name": "Other",
            "password": "other-admin-pass",
        },
    )
    assert again.status_code == 409

    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    denied = client.post(
        f"/platform/v1/tenants/{tenant_id}/admins",
        json={
            "email": "sneak@example.com",
            "display_name": "Sneak",
            "password": "sneak-pass-1",
        },
    )
    assert denied.status_code == 403

    accounts.login(client, "north-admin@example.com", "north-admin-pass")
    session = client.get("/platform/v1/session")
    assert session.status_code == 200, session.text
    assert session.json()["scope"] == "tenant"
    assert session.json()["tenant"]["slug"] == "northwind"
    assert session.json()["tenant"]["plan"]["code"] == "community"
    assert "tenant_admin" in session.json()["roles"]


def test_lists_and_oidc_stay_inside_the_tenant(client, session, world):
    trace_id = f"trace-alpha-{uuid4().hex}"
    begin_tenant(session, world.alpha.id)
    session.add(
        ExecutionSnapshotRow(
            tenant_id=world.alpha.id,
            trace_id=trace_id,
            status="completed",
            task_input="alpha only",
        )
    )
    session.flush()

    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    executions = client.get("/tenant/v1/executions")
    assert executions.status_code == 200, executions.text
    assert all(row["trace_id"] != trace_id for row in executions.json())
    approvals = client.get("/tenant/v1/approvals")
    assert approvals.status_code == 200
    members = client.get("/tenant/v1/members")
    assert members.status_code == 200, members.text
    emails = {row["email"] for row in members.json()}
    assert accounts.BETA_ADMIN_EMAIL in emails
    assert accounts.ALPHA_ADMIN_EMAIL not in emails

    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    visible = client.get("/tenant/v1/executions")
    assert any(row["trace_id"] == trace_id for row in visible.json())
    detail = client.get(f"/tenant/v1/executions/{trace_id}")
    assert detail.status_code == 200
    assert detail.json()["task_input"] == "alpha only"

    created = client.post(
        "/tenant/v1/oidc-providers",
        json={
            "issuer": "https://alpha.idp.example",
            "client_id": "alpha-ui",
            "client_secret_locator": "stub://alpha",
        },
    )
    assert created.status_code == 201, created.text
    assert "client_secret_locator" not in created.json()

    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    hidden = client.get("/tenant/v1/oidc-providers")
    assert hidden.status_code == 200, hidden.text
    assert all(row["issuer"] != "https://alpha.idp.example" for row in hidden.json())

    client.cookies.clear()
    public = client.get("/platform/v1/session/oidc/providers")
    assert public.status_code == 200, public.text
    match = next(row for row in public.json() if row["issuer"] == "https://alpha.idp.example")
    assert match["stub"] is True
    assert "client_secret_locator" not in match


def test_raw_oidc_secret_is_rejected(client):
    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)
    rejected = client.post(
        "/platform/v1/oidc-providers",
        json={
            "issuer": "https://idp.example",
            "client_id": "platform-ui",
            "client_secret_locator": "super-secret-value",
        },
    )
    assert rejected.status_code == 422
