"""Store the elapsed time reported by diagnostic command executors."""

import sqlalchemy as sa
from alembic import op


revision = "0063_collection_elapsed"
down_revision = "0062_delivery_timestamps"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("endpoint_operation_steps", sa.Column("collection_elapsed_ms", sa.Integer()))
    op.create_check_constraint(
        "ck_endpoint_operation_steps_collection_elapsed",
        "endpoint_operation_steps",
        "collection_elapsed_ms BETWEEN 0 AND 3600000",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_endpoint_operation_steps_collection_elapsed", "endpoint_operation_steps", type_="check",
    )
    op.drop_column("endpoint_operation_steps", "collection_elapsed_ms")
