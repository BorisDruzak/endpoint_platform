"""Persist Lab-only challenges and source receipts."""
from alembic import op
import sqlalchemy as sa


revision = "0059_setup_lab_source"
down_revision = "0058_setup_windows_profile"
branch_labels = None
depends_on = None

_TABLE = "setup_lab_source_witnesses"
_ASSIGNMENTS = "setup_update_assignments"
_QUALIFICATIONS = "setup_fleet_qualifications"
_PROFILE_KEY = ("release_id", "sha256", "source_foundation", "source_core", "source_msi_sha256",
                "windows_edition", "windows_build")
_PROFILE_CONSTRAINT = "uq_setup_fleet_qualification_profile"


def upgrade():
    op.add_column(_ASSIGNMENTS, sa.Column("lab_source_witness", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column(_QUALIFICATIONS, sa.Column("lab_only", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.drop_constraint(_PROFILE_CONSTRAINT, _QUALIFICATIONS, type_="unique")
    op.create_unique_constraint(_PROFILE_CONSTRAINT, _QUALIFICATIONS, (*_PROFILE_KEY, "lab_only"))
    op.create_table(_TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("release_id", sa.Uuid(), sa.ForeignKey("setup_update_releases.id"), nullable=False),
        sa.Column("assignment_id", sa.Uuid(), sa.ForeignKey("setup_update_assignments.id")),
        sa.Column("phase", sa.String(16), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("challenge", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON()),
        sa.Column("signature", sa.String(128)),
        sa.Column("used_at", sa.DateTime(timezone=True)),
    )
    for column in ("device_id", "assignment_id"):
        op.create_index(f"ix_{_TABLE}_{column}", _TABLE, [column])


def downgrade():
    op.execute(f"""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM {_TABLE} WHERE used_at IS NOT NULL) THEN
                RAISE EXCEPTION 'Preserve consumed Lab Setup evidence before downgrade';
            END IF;
        END $$;
    """)
    op.drop_table(_TABLE)
    op.drop_constraint(_PROFILE_CONSTRAINT, _QUALIFICATIONS, type_="unique")
    op.create_unique_constraint(_PROFILE_CONSTRAINT, _QUALIFICATIONS, _PROFILE_KEY)
    op.drop_column(_QUALIFICATIONS, "lab_only")
    op.drop_column(_ASSIGNMENTS, "lab_source_witness")
