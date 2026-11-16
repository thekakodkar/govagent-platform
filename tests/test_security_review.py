"""Regression tests for the November 2026 security review."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from govagent_platform.authz.permissions import TENANT_USERS_WRITE
from govagent_platform.config import SettingsError, clear_settings_cache, get_settings
from govagent_platform.db import begin_platform, begin_tenant
from govagent_platform.domain.models import MembershipRole, Role, TenantMembership
from govagent_platform.security.context import Actor
from govagent_platform.services import scim
from govagent_platform.services.errors import ServiceError
from govagent_platform.services.licensing import (
    ensure_install_row,
    install_effective,
    run_checkin,
    store_install_token,
)
from tests import accounts
from tests.test_license_api import _issue, _operator

# --- a tenant admin cannot enrol someone else's account --------------------------------------

def test_membership_by_foreign_identity_id_is_refused_and_the_owner_can_still_sign_in(client, world):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    refused = client.post("/tenant/v1/memberships", json={"identity_id": str(world.beta_admin.id)})
    assert refused.status_code == 404, refused.text
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)  # would be 409 if enrolled


def test_scim_cannot_enrol_an_account_that_belongs_to_another_tenant(client, session, world):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    refused = client.post(
        "/tenant/v1/scim/v2/Users", json={"userName": accounts.BETA_ADMIN_EMAIL, "externalId": "grab-me"}
    )
    assert refused.status_code == 409, refused.text
    begin_platform(session)
    assert session.get(TenantMembership, (world.alpha.id, world.beta_admin.id)) is None
    assert world.beta_admin.external_subject is None
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)


def test_a_tenant_can_still_enrol_identities_it_created(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    created = client.post(
        "/tenant/v1/identities",
        json={"email": "new-hire@example.com", "display_name": "New Hire", "password": "a-long-password-1"},
    )
    assert created.status_code == 201, created.text
    joined = client.post("/tenant/v1/memberships", json={"identity_id": created.json()["id"]})
    assert joined.status_code == 201, joined.text
    scimmed = client.post("/tenant/v1/scim/v2/Users", json={"userName": "via-scim@example.com"})
    assert scimmed.status_code == 201, scimmed.text
    # Revoking and re-adding the same SCIM user keeps working.
    user_id = scimmed.json()["id"]
    assert client.put(f"/tenant/v1/scim/v2/Users/{user_id}", json={"active": False}).status_code == 200
    again = client.post("/tenant/v1/scim/v2/Users", json={"userName": "via-scim@example.com"})
    assert again.status_code == 201, again.text


def test_user_manager_without_roles_permission_cannot_edit_system_role_groups(session, world):
    begin_platform(session)
    role = session.scalar(select(Role).where(Role.scope == "tenant", Role.code == "tenant_admin"))
    begin_tenant(session, world.alpha.id)
    manager = Actor(
        identity_id=world.auditor.id,
        scope="tenant",
        tenant_id=world.alpha.id,
        permissions=frozenset({TENANT_USERS_WRITE}),
    )
    operations = [{"op": "add", "path": "members", "value": [{"value": str(world.auditor.id)}]}]
    with pytest.raises(ServiceError) as raised:
        scim.patch_group(session, manager, role.id, operations)
    assert raised.value.status_code == 403
    granted = session.scalars(
        select(MembershipRole).where(
            MembershipRole.tenant_id == world.alpha.id,
            MembershipRole.identity_id == world.auditor.id,
            MembershipRole.role_id == role.id,
        )
    ).all()
    assert granted == []


# --- the public SSO list does not leak tenants ------------------------------------------------

def test_public_oidc_list_hides_tenant_and_client_ids(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    created = client.post(
        "/tenant/v1/oidc-providers",
        json={"issuer": "https://alpha.idp.example", "client_id": "alpha-secretish-id", "client_secret_locator": "stub://a"},
    )
    assert created.status_code == 201, created.text
    client.cookies.clear()
    rows = client.get("/platform/v1/session/oidc/providers").json()
    row = next(item for item in rows if item["issuer"] == "https://alpha.idp.example")
    assert set(row) == {"id", "issuer", "stub"}


# --- licensing: re-installing the same token does not undo a revocation ------------------------

def test_reinstalling_a_revoked_token_does_not_clear_the_revocation(licensing_env, client, session, monkeypatch):
    import httpx

    _operator(client)
    issued = _issue(client)
    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    monkeypatch.setenv("PLATFORM_LICENSE_SERVER_URL", "https://registry.example.test")
    clear_settings_cache()
    assert client.put("/platform/v1/install-license", json={"token": issued["token"]}).status_code == 200

    revoked_answer = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"status": "revoked"}))
    )
    begin_platform(session)
    assert run_checkin(session, revoked_answer) == "revoked"
    assert install_effective(session, get_settings()).status == "revoked"

    # The operator pastes the very same token again, hoping to flip the install back on.
    begin_platform(session)
    effective = store_install_token(session, issued["token"])
    assert effective.status == "revoked"
    assert ensure_install_row(session).revoked is True


def test_a_registry_token_for_a_different_license_is_ignored(licensing_env, client, session, monkeypatch):
    import httpx

    _operator(client)
    first = _issue(client)
    second = _issue(client, org_name="Other Corp")
    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    monkeypatch.setenv("PLATFORM_LICENSE_SERVER_URL", "https://registry.example.test")
    clear_settings_cache()
    assert client.put("/platform/v1/install-license", json={"token": first["token"]}).status_code == 200

    swap = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"status": "ok", "token": second["token"]}))
    )
    begin_platform(session)
    assert run_checkin(session, swap) == "failed"


# --- configuration guard rails ----------------------------------------------------------------

STRONG = "k3Yb9Zp0Qm7Lw2Xv5Nc8Rt1Hd4Gf6Js9Ua3Eo0Ip"
APP_URL = "postgresql+psycopg://govagent_app:Qw8-long-random-app-pw@db:5432/app"


def _env(monkeypatch, **values):
    base = {
        "PLATFORM_ENVIRONMENT": "production",
        "PLATFORM_SESSION_SECRET": STRONG,
        "PLATFORM_APP_DATABASE_URL": APP_URL,
        "PLATFORM_DATABASE_URL": None,
    }
    base.update(values)
    for key, value in base.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    clear_settings_cache()


@pytest.mark.parametrize("spelling", ["prod", "PRD", "live"])
def test_misspelled_production_is_refused_instead_of_running_unprotected(monkeypatch, spelling):
    _env(monkeypatch, PLATFORM_ENVIRONMENT=spelling)
    with pytest.raises(SettingsError, match="not recognised"):
        get_settings()
    clear_settings_cache()


def test_production_requires_https_urls_for_stripe_return_and_license_registry(monkeypatch):
    _env(monkeypatch, STRIPE_SECRET_KEY="sk_test_x", PLATFORM_PUBLIC_BASE_URL="http://console.example")
    with pytest.raises(SettingsError, match="PUBLIC_BASE_URL"):
        get_settings()
    _env(monkeypatch, STRIPE_SECRET_KEY=None, PLATFORM_LICENSE_SERVER_URL="http://registry.example")
    with pytest.raises(SettingsError, match="LICENSE_SERVER_URL"):
        get_settings()
    _env(monkeypatch, STRIPE_SECRET_KEY="sk_test_x", PLATFORM_PUBLIC_BASE_URL="https://console.example",
         PLATFORM_LICENSE_SERVER_URL="https://registry.example")
    assert get_settings().is_production
    clear_settings_cache()


@pytest.mark.parametrize("environment", [None, "prod", "production", "staging"])
def test_bootstrap_refuses_the_published_password_unless_the_environment_is_explicitly_local(monkeypatch, environment):
    from govagent_platform import cli

    monkeypatch.setenv("PLATFORM_BOOTSTRAP_EMAIL", "operator@localhost")
    monkeypatch.setenv("PLATFORM_BOOTSTRAP_PASSWORD", "operator-local-only")
    if environment is None:
        monkeypatch.delenv("PLATFORM_ENVIRONMENT", raising=False)
    else:
        monkeypatch.setenv("PLATFORM_ENVIRONMENT", environment)
    called = []
    monkeypatch.setattr(cli, "bootstrap_operator", lambda *a, **k: called.append(a))
    assert cli.bootstrap_from_env() == 1
    assert called == []


def test_bootstrap_still_works_for_an_explicit_local_environment(monkeypatch):
    from govagent_platform import cli

    monkeypatch.setenv("PLATFORM_BOOTSTRAP_EMAIL", "operator@localhost")
    monkeypatch.setenv("PLATFORM_BOOTSTRAP_PASSWORD", "operator-local-only")
    monkeypatch.setenv("PLATFORM_ENVIRONMENT", "local")
    called = []
    monkeypatch.setattr(cli, "bootstrap_operator", lambda *a, **k: called.append(a))
    assert cli.bootstrap_from_env() == 0
    assert len(called) == 1


# --- input bounds -----------------------------------------------------------------------------

def test_evaluate_rejects_a_huge_task_and_sinks_reject_odd_log_groups(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    bad = client.post("/tenant/v1/sinks", json={"sink_type": "cloudwatch", "locator": "../../other tenant's group"})
    assert bad.status_code == 422, bad.text
    good = client.post("/tenant/v1/sinks", json={"sink_type": "cloudwatch", "locator": "/govagent/alpha/audit"})
    assert good.status_code == 201, good.text
    huge = client.post(
        "/tenant/v1/agents/00000000-0000-4000-8000-000000000000/evaluate", json={"task": "x" * 50_001}
    )
    assert huge.status_code == 422
