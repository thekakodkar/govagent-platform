"""Platform-admin license routes, the check-in protocol and a self-hosted install."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import text

from govagent_platform.config import clear_settings_cache, get_settings
from govagent_platform.db import begin_platform
from govagent_platform.licensing import jws
from govagent_platform.licensing.license import verify_token
from govagent_platform.services.licensing import (
    CHECKIN_FIELDS,
    checkin_payload,
    ensure_install_row,
    install_effective,
    run_checkin,
    tenant_entitlement,
)
from tests import accounts
from tests.conftest import set_tier


def _operator(client):
    accounts.login(client, accounts.OPERATOR_EMAIL, accounts.OPERATOR_PASSWORD)


def _issue(client, **overrides):
    body = {"org_name": "Acme GmbH", "tier": "enterprise", "seats": 25, "days": 365, **overrides}
    response = client.post("/platform/v1/licenses/self-hosted", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def test_operator_sets_a_tenant_tier_and_it_takes_effect(licensing_env, client, session, world):
    _operator(client)
    response = client.post(f"/platform/v1/tenants/{world.beta.id}/tier", json={"tier": "business", "seats": 12})
    assert response.status_code == 200, response.text
    assert (response.json()["tier"], response.json()["seats"]) == ("business", 12)
    begin_platform(session)
    entitlement = tenant_entitlement(session, world.beta.id)
    assert (entitlement.tier, entitlement.seats) == ("business", 12)
    listing = client.get("/platform/v1/licenses").json()
    assert any(row["tenant_id"] == str(world.beta.id) for row in listing)
    bad = client.post(f"/platform/v1/tenants/{world.beta.id}/tier", json={"tier": "business", "status": "free"})
    assert bad.status_code == 422
    assert client.post("/platform/v1/tenants/00000000-0000-4000-8000-000000000000/tier", json={"tier": "business"}).status_code == 404


def test_tier_changes_are_audited_for_the_platform(licensing_env, client, session, world):
    _operator(client)
    client.post(f"/platform/v1/tenants/{world.beta.id}/tier", json={"tier": "business"})
    begin_platform(session)
    count = session.execute(text("SELECT count(*) FROM audit_events WHERE action = 'license.set_tier'")).scalar_one()
    assert count == 1


def test_tenant_admins_cannot_touch_licenses(licensing_env, client, world):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)
    assert client.post(f"/platform/v1/tenants/{world.alpha.id}/tier", json={"tier": "enterprise"}).status_code in {401, 403}
    assert client.post("/platform/v1/licenses/self-hosted", json={"org_name": "x"}).status_code in {401, 403}
    assert client.post("/billing/v1/stripe/webhook", content=b"{}").status_code == 400


def test_self_hosted_license_is_enterprise_only_and_verifiable_offline(licensing_env, client):
    _operator(client)
    assert client.post("/platform/v1/licenses/self-hosted", json={"org_name": "x", "tier": "business"}).status_code == 422
    issued = _issue(client)
    claims = verify_token(issued["token"], get_settings())
    assert (claims.tier, claims.seats, claims.org) == ("enterprise", 25, "Acme GmbH")
    assert claims.license_id == issued["license"]["id"]
    again = client.post(f"/platform/v1/licenses/{issued['license']['id']}/token")
    assert again.status_code == 200 and verify_token(again.json()["token"], get_settings())


def test_token_cannot_be_issued_without_a_signing_key(client, world):
    _operator(client)
    response = client.post("/platform/v1/licenses/self-hosted", json={"org_name": "x"})
    assert response.status_code == 503


def test_checkin_accepts_only_four_documented_fields(licensing_env, client):
    _operator(client)
    issued = _issue(client)
    client.cookies.clear()
    headers = {"Authorization": f"Bearer {issued['token']}"}
    good = {
        "license_id": issued["license"]["id"],
        "install_id": "abc123",
        "platform_version": "0.7.0",
        "seats_used": 4,
    }
    ok = client.post("/license/v1/checkin", json=good, headers=headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "ok"
    verify_token(ok.json()["token"], get_settings())
    for extra in ({"prompt": "secret"}, {"tenant": "alpha"}, {"user_email": "a@b.c"}):
        refused = client.post("/license/v1/checkin", json={**good, **extra}, headers=headers)
        assert refused.status_code == 422, extra
    assert client.post("/license/v1/checkin", json=good).status_code == 401
    assert client.post("/license/v1/checkin", json=good, headers={"Authorization": "Bearer a.b.c"}).status_code == 401


def test_checkin_rejects_a_token_signed_by_someone_else(licensing_env, client):
    other_private, _ = jws.generate_keypair()
    forged = jws.sign(
        {
            "sub": "11111111-1111-4111-8111-111111111111",
            "tier": "enterprise",
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(days=5)).timestamp()),
        },
        other_private,
    )
    response = client.post("/license/v1/checkin", json={}, headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_revoked_license_answers_revoked_and_install_drops_to_starter(licensing_env, client, session, monkeypatch):
    _operator(client)
    issued = _issue(client)
    license_id = issued["license"]["id"]
    assert client.post(f"/platform/v1/licenses/{license_id}/revoke").json()["status"] == "revoked"
    client.cookies.clear()
    answer = client.post("/license/v1/checkin", json={}, headers={"Authorization": f"Bearer {issued['token']}"})
    assert answer.status_code == 200 and answer.json()["status"] == "revoked"

    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    monkeypatch.setenv("PLATFORM_LICENSE_SERVER_URL", "https://registry.example.test")
    clear_settings_cache()

    def registry(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "revoked", "reason": "revoked"})

    begin_platform(session)
    row = ensure_install_row(session)
    row.token = issued["token"]
    session.flush()
    outcome = run_checkin(session, httpx.Client(transport=httpx.MockTransport(registry)))
    assert outcome == "revoked"
    effective = install_effective(session, get_settings())
    assert (effective.tier, effective.status) == ("starter", "revoked")


def test_self_hosted_install_end_to_end(licensing_env, client, session, world, monkeypatch):
    _operator(client)
    issued = _issue(client, seats=3)

    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    monkeypatch.setenv("PLATFORM_LICENSE_SERVER_URL", "https://registry.example.test")
    clear_settings_cache()

    # No license yet: Starter limits, not a lockout.
    begin_platform(session)
    assert tenant_entitlement(session, world.alpha.id).tier == "starter"

    _operator(client)
    stored = client.put("/platform/v1/install-license", json={"token": issued["token"]})
    assert stored.status_code == 200, stored.text
    assert stored.json()["tier"] == "enterprise"
    assert client.put("/platform/v1/install-license", json={"token": "x" * 40}).status_code == 422
    status = client.get("/platform/v1/install-license").json()
    assert (status["status"], status["seats"]) == ("licensed", 3)

    begin_platform(session)
    entitlement = tenant_entitlement(session, world.alpha.id)
    assert (entitlement.tier, entitlement.seats, entitlement.source) == ("enterprise", 3, "plan")

    # The cap applies on top of whatever a tenant bought.
    set_tier(session, world.alpha, "business")
    assert tenant_entitlement(session, world.alpha.id).tier == "business"


def test_install_license_caps_a_tenant_when_the_license_is_lower(licensing_env, client, session, world, monkeypatch):
    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    clear_settings_cache()
    set_tier(session, world.alpha, "enterprise")
    begin_platform(session)
    entitlement = tenant_entitlement(session, world.alpha.id)
    assert (entitlement.tier, entitlement.source) == ("starter", "install")


def test_only_a_self_hosted_install_takes_an_install_license(licensing_env, client):
    _operator(client)
    issued = _issue(client)
    assert client.put("/platform/v1/install-license", json={"token": issued["token"]}).status_code == 409


def test_checkin_payload_leaves_nothing_but_four_fields(licensing_env, session, world, monkeypatch):
    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    clear_settings_cache()
    begin_platform(session)
    payload = checkin_payload(session)
    assert set(payload) == set(CHECKIN_FIELDS)
    assert isinstance(payload["seats_used"], int)
    flat = " ".join(str(v) for v in payload.values())
    assert "alpha" not in flat.lower() and "@" not in flat


def test_checkin_failure_keeps_the_grace_period_and_never_raises(licensing_env, client, session, monkeypatch):
    _operator(client)
    issued = _issue(client)
    monkeypatch.setenv("PLATFORM_DEPLOYMENT", "self_hosted")
    monkeypatch.setenv("PLATFORM_LICENSE_SERVER_URL", "https://registry.example.test")
    clear_settings_cache()
    begin_platform(session)
    row = ensure_install_row(session)
    row.token = issued["token"]
    session.flush()

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("registry unreachable")

    def garbage(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ok", "token": "not.a.token"})

    assert run_checkin(session, httpx.Client(transport=httpx.MockTransport(down))) == "failed"
    assert run_checkin(session, httpx.Client(transport=httpx.MockTransport(garbage))) == "failed"
    assert install_effective(session, get_settings()).tier == "enterprise"  # still licensed within grace


def test_org_admins_can_be_listed_by_the_platform(licensing_env, client, world):
    _operator(client)
    listing = client.get(f"/platform/v1/tenants/{world.alpha.id}/admins")
    assert listing.status_code == 200, listing.text
    assert [a["email"] for a in listing.json()["admins"]] == [accounts.ALPHA_ADMIN_EMAIL]
    refused = client.post(
        f"/platform/v1/tenants/{world.alpha.id}/admins",
        json={"email": "second-admin@example.com", "display_name": "Second", "password": "second-admin-pass"},
    )
    assert refused.status_code == 409  # an active admin exists; they add others themselves
    assert client.get("/platform/v1/tenants/00000000-0000-4000-8000-000000000000/admins").status_code == 404


def test_platform_can_recover_an_organisation_with_no_active_admin(licensing_env, client, session, world):
    begin_platform(session)
    session.execute(
        text("UPDATE tenant_memberships SET status = 'revoked' WHERE tenant_id = :t AND identity_id = :i"),
        {"t": world.alpha.id, "i": world.alpha_admin.id},
    )
    _operator(client)
    added = client.post(
        f"/platform/v1/tenants/{world.alpha.id}/admins",
        json={"email": "rescue-admin@example.com", "display_name": "Rescue", "password": "rescue-admin-pass"},
    )
    assert added.status_code == 201, added.text
    emails = [a["email"] for a in client.get(f"/platform/v1/tenants/{world.alpha.id}/admins").json()["admins"]]
    assert "rescue-admin@example.com" in emails
    accounts.login(client, "rescue-admin@example.com", "rescue-admin-pass")
    assert client.get("/tenant/v1/members").status_code == 200


def test_keygen_writes_a_private_file_and_prints_only_the_public_key(tmp_path, capsys):
    from govagent_platform.cli import main

    target = tmp_path / "license-signing.pem"
    assert main(["license-keygen", "--private-out", str(target)]) == 0
    out = capsys.readouterr().out
    assert "BEGIN PUBLIC KEY" in out and "PRIVATE KEY" not in out
    assert target.read_text().startswith("-----BEGIN PRIVATE KEY-----")
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    assert main(["license-keygen", "--private-out", str(target)]) == 1  # never overwrites
    private = target.read_text()
    public = out[out.index("-----BEGIN PUBLIC KEY-----") :].strip()
    assert jws.verify(jws.sign({"ok": True}, private), [public]) == {"ok": True}
