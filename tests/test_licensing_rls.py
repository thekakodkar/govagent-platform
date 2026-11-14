"""Row-level security for the tables this release adds, attacked directly as govagent_app."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from govagent_platform.db import begin_authenticate, begin_platform, begin_tenant
from tests.conftest import set_tier


def _denied(session, sql: str, params: dict | None = None) -> None:
    with pytest.raises(DBAPIError):
        with session.begin_nested():
            session.execute(text(sql), params or {})


def _count(session, sql: str, params: dict | None = None) -> int:
    return int(session.execute(text(sql), params or {}).scalar_one())


def _seed_pack(session, world, tenant, pack_id="transparency"):
    begin_tenant(session, tenant.id)
    session.execute(
        text(
            "INSERT INTO tenant_policy_packs (tenant_id, pack_id, pack_version, enabled_by) "
            "VALUES (:t, :p, 1, :who)"
        ),
        {"t": tenant.id, "p": pack_id, "who": world.alpha_admin.id},
    )


def test_pack_rows_are_invisible_across_tenants(session, world):
    _seed_pack(session, world, world.alpha)
    begin_tenant(session, world.beta.id)
    assert _count(session, "SELECT count(*) FROM tenant_policy_packs") == 0
    begin_tenant(session, world.alpha.id)
    assert _count(session, "SELECT count(*) FROM tenant_policy_packs") == 1
    begin_platform(session)
    assert _count(session, "SELECT count(*) FROM tenant_policy_packs") == 0  # operators do not see tenant payload


def test_a_tenant_cannot_write_packs_for_another_tenant(session, world):
    begin_tenant(session, world.beta.id)
    _denied(
        session,
        "INSERT INTO tenant_policy_packs (tenant_id, pack_id, pack_version, enabled_by) VALUES (:t, 'x-pack', 1, :w)",
        {"t": world.alpha.id, "w": world.beta_admin.id},
    )
    _seed_pack(session, world, world.alpha)
    begin_tenant(session, world.beta.id)
    session.execute(text("DELETE FROM tenant_policy_packs"))  # matches no visible row
    begin_tenant(session, world.alpha.id)
    assert _count(session, "SELECT count(*) FROM tenant_policy_packs") == 1


def test_custom_packs_are_tenant_private(session, world):
    begin_tenant(session, world.alpha.id)
    session.execute(
        text(
            "INSERT INTO custom_policy_packs (tenant_id, pack_id, document, created_by) "
            "VALUES (:t, 'acme-pack', '{}'::jsonb, :w)"
        ),
        {"t": world.alpha.id, "w": world.alpha_admin.id},
    )
    begin_tenant(session, world.beta.id)
    assert _count(session, "SELECT count(*) FROM custom_policy_packs") == 0
    _denied(
        session,
        "INSERT INTO custom_policy_packs (tenant_id, pack_id, document, created_by) VALUES (:t, 'evil', '{}'::jsonb, :w)",
        {"t": world.alpha.id, "w": world.beta_admin.id},
    )


def test_licenses_are_readable_by_their_tenant_and_writable_only_by_the_platform(session, world):
    set_tier(session, world.alpha, "business")
    set_tier(session, world.beta, "enterprise")
    begin_tenant(session, world.alpha.id)
    assert _count(session, "SELECT count(*) FROM licenses") == 1
    assert session.execute(text("SELECT tier FROM licenses")).scalar_one() == "business"
    assert session.execute(text("UPDATE licenses SET tier = 'enterprise'")).rowcount == 0
    _denied(
        session,
        "INSERT INTO licenses (tenant_id, kind, org_name, tier) VALUES (:t, 'cloud', 'x', 'enterprise')",
        {"t": world.alpha.id},
    )
    begin_tenant(session, world.alpha.id)
    assert session.execute(text("SELECT tier FROM licenses")).scalar_one() == "business"
    begin_platform(session)
    assert _count(session, "SELECT count(*) FROM licenses") == 2


def test_update_without_platform_scope_changes_nothing(session, world):
    set_tier(session, world.alpha, "business")
    begin_tenant(session, world.alpha.id)
    result = session.execute(text("UPDATE licenses SET tier = 'enterprise', seats = 9999"))
    assert result.rowcount == 0
    begin_authenticate(session)
    result = session.execute(text("UPDATE licenses SET tier = 'enterprise'"))
    assert result.rowcount == 0


def test_billing_events_are_platform_only(session, world):
    begin_platform(session)
    session.execute(text("INSERT INTO billing_events (event_id, event_type) VALUES ('evt_rls', 'x')"))
    begin_tenant(session, world.alpha.id)
    assert _count(session, "SELECT count(*) FROM billing_events") == 0
    _denied(session, "INSERT INTO billing_events (event_id, event_type) VALUES ('evt_forged', 'x')")
    _denied(session, "DELETE FROM billing_events")
    begin_platform(session)
    _denied(session, "UPDATE billing_events SET event_type = 'y'")  # no UPDATE grant: events are append-only
    _denied(session, "DELETE FROM billing_events")


def test_install_license_is_a_singleton_only_the_platform_writes(session, world):
    begin_platform(session)
    session.execute(text("INSERT INTO install_license (id, install_id) VALUES (1, 'inst')"))
    _denied(session, "INSERT INTO install_license (id, install_id) VALUES (2, 'second')")
    begin_tenant(session, world.alpha.id)
    result = session.execute(text("UPDATE install_license SET token = 'forged'"))
    assert result.rowcount == 0
    _denied(session, "DELETE FROM install_license")


def test_audit_and_ledger_stay_append_only(session, world):
    begin_tenant(session, world.alpha.id)
    _denied(session, "UPDATE audit_events SET action = 'tampered'")
    _denied(session, "DELETE FROM audit_events")
    _denied(session, "UPDATE fiscal_ledger_entries SET amount_usd = 0")
    _denied(session, "DELETE FROM fiscal_ledger_entries")
