"""Tiers, policy packs, licenses and billing idempotency. Additive only.

Revision ID: 20261115_0009
Revises: 20261114_0008

New tables get forced row-level security. ``audit_events`` and ``fiscal_ledger_entries`` are not
touched. Seed rows are inserts; nothing existing is updated or deleted.
"""

from __future__ import annotations

import sys
from pathlib import Path

from alembic import op

PLATFORM_ROOT = Path(__file__).resolve().parents[2]
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from govagent_platform.authz.permissions import (  # noqa: E402
    PLATFORM_LICENSES_WRITE,
    TENANT_BILLING_MANAGE,
    TENANT_EVIDENCE_READ,
    TENANT_HITL_VOTE,
    TENANT_PACKS_WRITE,
    TENANT_RUNTIME_EVALUATE,
)

revision = "20261115_0009"
down_revision = "20261114_0008"
branch_labels = None
depends_on = None

OPERATOR_ROLE_ID = "11111111-1111-4111-8111-111111111111"
TENANT_ADMIN_ROLE_ID = "22222222-2222-4222-8222-222222222222"
TENANT_AUDITOR_ROLE_ID = "33333333-3333-4333-8333-333333333333"
TENANT_MEMBER_ROLE_ID = "55555555-5555-4555-8555-555555555555"

PLATFORM = "current_setting('app.actor_scope', true) = 'platform'"
OWN_TENANT = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def _table(name: str, ddl: str, grants: str) -> None:
    op.execute(ddl)
    op.execute(f"ALTER TABLE {name} OWNER TO govagent_owner")
    op.execute(f"GRANT {grants} ON {name} TO govagent_app")
    op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")


def upgrade() -> None:
    _table(
        "licenses",
        """
        CREATE TABLE licenses (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid REFERENCES tenants(id) ON DELETE RESTRICT,
            kind varchar(16) NOT NULL,
            org_name text NOT NULL,
            tier varchar(32) NOT NULL,
            seats integer,
            status varchar(16) NOT NULL DEFAULT 'active',
            billing_interval varchar(8),
            current_period_end timestamptz,
            expires_at timestamptz,
            stripe_customer_id text,
            stripe_subscription_id text,
            install_id text,
            last_checkin_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_licenses_kind CHECK (kind IN ('cloud', 'self_hosted')),
            CONSTRAINT ck_licenses_tier CHECK (tier IN ('starter', 'business', 'enterprise')),
            CONSTRAINT ck_licenses_status CHECK (
                status IN ('active', 'trialing', 'past_due', 'canceled', 'revoked', 'expired')
            ),
            CONSTRAINT ck_licenses_seats CHECK (seats IS NULL OR seats > 0),
            CONSTRAINT ck_licenses_cloud_tenant CHECK (kind <> 'cloud' OR tenant_id IS NOT NULL)
        )
        """,
        "SELECT, INSERT, UPDATE",
    )
    op.execute("CREATE UNIQUE INDEX uq_licenses_tenant ON licenses (tenant_id) WHERE tenant_id IS NOT NULL")
    op.execute(
        "CREATE UNIQUE INDEX uq_licenses_subscription ON licenses (stripe_subscription_id) "
        "WHERE stripe_subscription_id IS NOT NULL"
    )
    op.execute(
        f"CREATE POLICY licenses_read ON licenses FOR SELECT USING ({PLATFORM} OR {OWN_TENANT})"
    )
    op.execute(f"CREATE POLICY licenses_insert ON licenses FOR INSERT WITH CHECK ({PLATFORM})")
    op.execute(f"CREATE POLICY licenses_update ON licenses FOR UPDATE USING ({PLATFORM}) WITH CHECK ({PLATFORM})")

    _table(
        "billing_events",
        """
        CREATE TABLE billing_events (
            event_id text PRIMARY KEY,
            event_type text NOT NULL,
            tenant_id uuid,
            received_at timestamptz NOT NULL DEFAULT now()
        )
        """,
        "SELECT, INSERT",
    )
    op.execute(f"CREATE POLICY billing_events_all ON billing_events FOR ALL USING ({PLATFORM}) WITH CHECK ({PLATFORM})")

    _table(
        "tenant_policy_packs",
        """
        CREATE TABLE tenant_policy_packs (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            pack_id varchar(64) NOT NULL,
            pack_version integer NOT NULL,
            enabled_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
            enabled_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (tenant_id, pack_id)
        )
        """,
        "SELECT, INSERT, DELETE",
    )
    op.execute(
        f"CREATE POLICY tenant_isolation ON tenant_policy_packs FOR ALL "
        f"USING ({OWN_TENANT}) WITH CHECK ({OWN_TENANT})"
    )

    _table(
        "custom_policy_packs",
        """
        CREATE TABLE custom_policy_packs (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            pack_id varchar(64) NOT NULL,
            document jsonb NOT NULL,
            created_by uuid NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_custom_policy_packs UNIQUE (tenant_id, pack_id)
        )
        """,
        "SELECT, INSERT, DELETE",
    )
    op.execute(
        f"CREATE POLICY tenant_isolation ON custom_policy_packs FOR ALL "
        f"USING ({OWN_TENANT}) WITH CHECK ({OWN_TENANT})"
    )

    _table(
        "install_license",
        """
        CREATE TABLE install_license (
            id integer PRIMARY KEY DEFAULT 1,
            install_id text NOT NULL,
            token text,
            license_id text,
            last_ok_at timestamptz,
            revoked boolean NOT NULL DEFAULT false,
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_install_license_singleton CHECK (id = 1)
        )
        """,
        "SELECT, INSERT, UPDATE",
    )
    op.execute("CREATE POLICY install_license_read ON install_license FOR SELECT USING (true)")
    op.execute(f"CREATE POLICY install_license_insert ON install_license FOR INSERT WITH CHECK ({PLATFORM})")
    op.execute(
        f"CREATE POLICY install_license_update ON install_license FOR UPDATE USING ({PLATFORM}) WITH CHECK ({PLATFORM})"
    )

    op.execute(
        """
        INSERT INTO plans (code, name, max_agents, monthly_tco_ceiling_usd, retention_days, features) VALUES
            ('starter', 'Starter', 5, 50, 30, '{"tier": "starter"}'::jsonb),
            ('business', 'Business', 50, 1000, 365, '{"tier": "business"}'::jsonb),
            ('enterprise', 'Enterprise', 500, 10000, 1825, '{"tier": "enterprise"}'::jsonb)
        ON CONFLICT (code) DO NOTHING
        """
    )
    op.execute(
        f"INSERT INTO roles (id, scope, tenant_id, code, is_system) VALUES "
        f"('{TENANT_MEMBER_ROLE_ID}', 'tenant', NULL, 'tenant_member', true) ON CONFLICT (id) DO NOTHING"
    )
    _grant(TENANT_MEMBER_ROLE_ID, (TENANT_RUNTIME_EVALUATE, TENANT_HITL_VOTE))
    _grant(TENANT_ADMIN_ROLE_ID, (TENANT_PACKS_WRITE, TENANT_BILLING_MANAGE, TENANT_EVIDENCE_READ))
    _grant(TENANT_AUDITOR_ROLE_ID, (TENANT_EVIDENCE_READ,))
    _grant(OPERATOR_ROLE_ID, (PLATFORM_LICENSES_WRITE,))


def _grant(role_id: str, permissions: tuple[str, ...]) -> None:
    values = ", ".join(f"('{role_id}', '{permission}')" for permission in permissions)
    op.execute(
        f"INSERT INTO role_permissions (role_id, permission) VALUES {values} ON CONFLICT DO NOTHING"
    )


def downgrade() -> None:
    # Roles and plans may already be referenced; only the new tables are dropped.
    for table in ("install_license", "custom_policy_packs", "tenant_policy_packs", "billing_events", "licenses"):
        op.execute(f"DROP TABLE IF EXISTS {table}")
