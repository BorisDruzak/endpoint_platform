"""Store the current bounded reason a Core update is waiting."""

import sqlalchemy as sa
from alembic import op


revision = "0064_core_update_waiting_reason"
down_revision = "0063_collection_elapsed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("update_targets", sa.Column("waiting_reason", sa.String(32), nullable=True))
    op.create_check_constraint(
        "ck_update_targets_waiting_reason",
        "update_targets",
        "waiting_reason IN ('core_stop_unverified', 'disk_insufficient')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_update_targets_waiting_reason", "update_targets", type_="check")
    op.drop_column("update_targets", "waiting_reason")
