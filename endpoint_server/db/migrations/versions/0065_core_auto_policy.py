"""Opt-in automatic Core rollout per platform. Existing installations stay manual."""

import sqlalchemy as sa
from alembic import op


revision = "0065_core_auto_policy"
down_revision = "0064_core_update_waiting_reason"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "core_auto_policies",
        sa.Column("platform", sa.String(64), primary_key=True),
        sa.Column("build_id", sa.Uuid(), sa.ForeignKey("update_builds.id"), nullable=False),
        sa.Column("canary_id", sa.Uuid(), sa.ForeignKey("update_rollouts.id"), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("max_parallel", sa.Integer(), nullable=False),
        sa.Column("stage", sa.String(32), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.Column("checked_at", sa.DateTime(timezone=True)),
        sa.Column("cursor_id", sa.Uuid()),
        sa.CheckConstraint("platform IN ('windows_amd64', 'linux_amd64')", name="ck_core_auto_platform"),
        sa.CheckConstraint("revision > 0", name="ck_core_auto_revision"),
        sa.CheckConstraint("max_parallel BETWEEN 1 AND 5", name="ck_core_auto_parallel"),
    )


def downgrade() -> None:
    op.drop_table("core_auto_policies")
