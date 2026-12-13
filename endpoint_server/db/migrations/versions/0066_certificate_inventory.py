"""Isolated certificate scans. No policy or grant is created by upgrading."""
import sqlalchemy as sa
from alembic import op

revision = "0066_certificate_inventory"
down_revision = "0065_core_auto_policy"
branch_labels = None
depends_on = None


def _device(*, primary=False):
    return sa.Column("device_id", sa.Uuid(), sa.ForeignKey("devices.id", ondelete="CASCADE"),
                     primary_key=primary, nullable=False)


def _identity():
    return (
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def upgrade():
    op.add_column("device_sessions", sa.Column("certificate_capable", sa.Boolean()))
    op.create_table("certificate_grants",
        sa.Column("service_client_id", sa.Uuid(), sa.ForeignKey("service_clients.id", ondelete="CASCADE"),
                  primary_key=True),
        _device(primary=True))
    op.create_table("certificate_policies", _device(primary=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("stores", sa.JSON(), nullable=False),
        sa.Column("interval_hours", sa.Integer(), nullable=False))
    op.create_table("certificate_scopes", *_identity(), _device(),
        sa.Column("store", sa.String(32), nullable=False),
        sa.Column("user_ref", sa.String(64)),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("last_complete_id", sa.Uuid()),
        sa.Column("last_attempt_id", sa.Uuid()),
        sa.Column("next_due", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("device_id", "store", "user_ref", postgresql_nulls_not_distinct=True))
    op.create_table("certificate_scans", *_identity(), _device(),
        sa.Column("scope_id", sa.Uuid(), sa.ForeignKey("certificate_scopes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32)),
        sa.Column("observed_at", sa.DateTime(timezone=True)),
        sa.Column("entry_count", sa.Integer()),
        sa.Column("entries", sa.JSON()),
        sa.Column("replaced_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("scope_id", "revision"))
    op.create_table("certificate_parts",
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("certificate_scans.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("part_index", sa.Integer(), primary_key=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON()))


def downgrade():
    for table in ("certificate_parts", "certificate_scans", "certificate_scopes",
                  "certificate_policies", "certificate_grants"):
        op.drop_table(table)
    op.drop_column("device_sessions", "certificate_capable")
