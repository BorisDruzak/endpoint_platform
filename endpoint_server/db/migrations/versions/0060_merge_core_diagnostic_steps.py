"""Join workstation diagnostic steps with the Windows Lab-source schema."""

revision = "0060_merge_core_diagnostic_steps"
down_revision = ("0059_setup_lab_source", "0058_core_diagnostic_steps")
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Both parent revisions have already applied their schema changes.
    pass


def downgrade() -> None:
    # The parent revisions own each schema rollback.
    pass
