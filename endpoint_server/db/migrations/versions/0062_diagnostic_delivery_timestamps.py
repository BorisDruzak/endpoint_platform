"""Store accepted module delivery transitions independently of the first ACK."""

import sqlalchemy as sa
from alembic import op


revision = "0062_delivery_timestamps"
down_revision = "0061_workstation_diagnostics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("endpoint_operations", "endpoint_operation_steps"):
        op.add_column(table, sa.Column("delivery_transition_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    for table in ("endpoint_operation_steps", "endpoint_operations"):
        op.drop_column(table, "delivery_transition_at")
