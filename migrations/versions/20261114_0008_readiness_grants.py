"""Let the application role read the schema revision for the readiness probe.

Revision ID: 20261114_0008
Revises: 20261108_0007

Additive only. ``audit_events`` and ``fiscal_ledger_entries`` are not touched:
the application role keeps INSERT and SELECT on both, and nothing else.
"""

from __future__ import annotations

from alembic import op

revision = "20261114_0008"
down_revision = "20261108_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT SELECT ON alembic_version TO govagent_app")


def downgrade() -> None:
    op.execute("REVOKE SELECT ON alembic_version FROM govagent_app")
