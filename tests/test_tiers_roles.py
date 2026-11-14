"""Feature gates, seat limits and the four roles."""

from __future__ import annotations

import pytest

from tests import accounts
from tests.conftest import set_tier


def _admin(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)


def _provider():
    return {"issuer": "https://idp.example.test", "client_id": "cid", "client_secret_locator": "stub://secret"}


def test_starter_is_gated_with_a_402_that_names_the_tier(client, session, world):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    sso = client.post("/tenant/v1/oidc-providers", json=_provider())
    assert sso.status_code == 402
    assert sso.headers["X-Required-Tier"] == "business"
    assert client.get("/tenant/v1/compliance/export").status_code == 402
    scim = client.get("/tenant/v1/scim/v2/Users")
    assert scim.status_code == 402
    assert scim.headers["X-Required-Tier"] == "enterprise"
    # Core features are never gated.
    assert client.get("/tenant/v1/members").status_code == 200
    assert client.get("/tenant/v1/packs").status_code == 200


def test_business_has_sso_and_export_but_not_scim(client, session, world):
    set_tier(session, world.alpha, "business")
    _admin(client)
    assert client.post("/tenant/v1/oidc-providers", json=_provider()).status_code == 201
    assert client.get("/tenant/v1/compliance/export").status_code == 200
    assert client.get("/tenant/v1/scim/v2/Users").status_code == 402


def test_enterprise_has_everything(client, session, world):
    set_tier(session, world.alpha, "enterprise")
    _admin(client)
    assert client.get("/tenant/v1/scim/v2/Users").status_code == 200
    assert client.get("/tenant/v1/compliance/export").status_code == 200


def test_expired_subscription_falls_back_to_starter(client, session, world):
    set_tier(session, world.alpha, "business", status="canceled")
    _admin(client)
    assert client.get("/tenant/v1/compliance/export").status_code == 402


def test_past_due_keeps_the_tier_while_stripe_retries(client, session, world):
    set_tier(session, world.alpha, "business", status="past_due")
    _admin(client)
    assert client.get("/tenant/v1/compliance/export").status_code == 200


def test_gates_are_per_tenant(client, session, world):
    set_tier(session, world.alpha, "starter")
    set_tier(session, world.beta, "business")
    accounts.login(client, accounts.BETA_ADMIN_EMAIL, accounts.BETA_ADMIN_PASSWORD)
    assert client.get("/tenant/v1/compliance/export").status_code == 200
    _admin(client)
    assert client.get("/tenant/v1/compliance/export").status_code == 402


def _invite(client, n: int):
    created = client.post(
        "/tenant/v1/identities",
        json={"email": f"seat{n}@example.com", "display_name": f"Seat {n}", "password": f"seat-pass-{n}"},
    )
    assert created.status_code == 201, created.text
    return client.post("/tenant/v1/memberships", json={"identity_id": created.json()["id"]})


def test_seat_limit_blocks_new_members_and_scim_users(client, session, world):
    set_tier(session, world.alpha, "enterprise", seats=3)  # admin + auditor already use two
    _admin(client)
    assert _invite(client, 1).status_code == 201
    over = _invite(client, 2)
    assert over.status_code == 402
    assert "Seat limit" in over.json()["detail"]
    scim = client.post("/tenant/v1/scim/v2/Users", json={"userName": "scim-over@example.com"})
    assert scim.status_code == 402


def test_scim_reactivation_needs_a_seat(client, session, world):
    set_tier(session, world.alpha, "enterprise", seats=3)
    _admin(client)
    user = client.post("/tenant/v1/scim/v2/Users", json={"userName": "scim-a@example.com"})
    assert user.status_code == 201, user.text
    uid = user.json()["id"]
    assert client.put(f"/tenant/v1/scim/v2/Users/{uid}", json={"active": False}).status_code == 200
    assert _invite(client, 7).status_code == 201  # the freed seat is taken
    assert client.put(f"/tenant/v1/scim/v2/Users/{uid}", json={"active": True}).status_code == 402


def test_starter_default_seat_cap_is_applied(client, session, world):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    results = [_invite(client, n).status_code for n in range(1, 6)]
    assert results[:3] == [201, 201, 201]  # five seats, two already used
    assert results[3] == 402


# --- roles -----------------------------------------------------------------------------------------


def _member_with_role(client, email: str, role: str):
    _admin(client)
    created = client.post(
        "/tenant/v1/identities", json={"email": email, "display_name": email, "password": "member-pass-1"}
    )
    assert created.status_code == 201, created.text
    ident = created.json()["id"]
    assert client.post("/tenant/v1/memberships", json={"identity_id": ident}).status_code == 201
    granted = client.post(f"/tenant/v1/memberships/{ident}/roles", json={"role_code": role})
    assert granted.status_code == 201, granted.text
    accounts.login(client, email, "member-pass-1")
    return ident


def test_member_can_evaluate_and_vote_but_not_administer(client, session, world):
    _member_with_role(client, "member@example.com", "tenant_member")
    assert client.get("/tenant/v1/agents").status_code == 403
    assert client.post("/tenant/v1/packs/prohibited-practices/enable").status_code == 403
    assert client.post("/tenant/v1/billing/portal").status_code == 403
    assert client.post("/tenant/v1/identities", json={"email": "x@example.com", "display_name": "x", "password": "pw-pw-pw-pw"}).status_code == 403
    billing = client.get("/tenant/v1/billing")
    assert billing.status_code == 200 and billing.json()["can_manage"] is False


def test_auditor_reads_but_never_writes(client, world):
    accounts.login(client, accounts.AUDITOR_EMAIL, accounts.AUDITOR_PASSWORD)
    assert client.get("/tenant/v1/audit-events").status_code == 200
    assert client.get("/tenant/v1/packs").status_code == 200
    assert client.get("/tenant/v1/packs/evidence").status_code == 200
    assert client.get("/tenant/v1/compliance/export").status_code == 200
    writes = [
        ("post", "/tenant/v1/packs/prohibited-practices/enable", None),
        ("post", "/tenant/v1/packs/prohibited-practices/disable", None),
        ("post", "/tenant/v1/billing/checkout", {"tier": "business", "interval": "month"}),
        ("post", "/tenant/v1/billing/portal", None),
        ("post", "/tenant/v1/policies", {"name": "p", "document": {}}),
        ("post", "/tenant/v1/identities", {"email": "a@example.com", "display_name": "a", "password": "pw-pw-pw-pw"}),
        ("post", "/tenant/v1/oidc-providers", _provider()),
        ("post", "/tenant/v1/packs/custom", {}),
    ]
    for method, url, body in writes:
        response = getattr(client, method)(url, **({"json": body} if body is not None else {}))
        assert response.status_code == 403, (url, response.status_code)


def test_org_admin_cannot_use_platform_routes(client, world):
    _admin(client)
    assert client.get("/platform/v1/licenses").status_code in {401, 403}
    assert client.post(f"/platform/v1/tenants/{world.alpha.id}/tier", json={"tier": "enterprise"}).status_code in {401, 403}


def test_scim_groups_include_the_member_role(client, session, world):
    set_tier(session, world.alpha, "enterprise")
    _admin(client)
    names = {row["displayName"] for row in client.get("/tenant/v1/scim/v2/Groups").json()["Resources"]}
    assert {"tenant_admin", "tenant_auditor", "tenant_member"} <= names


@pytest.mark.parametrize("path", ["/platform/v1/licenses", "/platform/v1/install-license", "/platform/v1/tiers"])
def test_platform_license_reads_need_a_platform_session(client, path):
    assert client.get(path).status_code in {401, 403}
