"""Retain the Windows profile and exact source identity for native Setup qualification."""
from alembic import op
import sqlalchemy as sa


revision = "0058_setup_windows_profile"
down_revision = "0057_stability_cups_merge"
branch_labels = None
depends_on = None

_TABLES = ("setup_update_clients", "setup_update_assignments", "setup_fleet_qualifications")
_QUALIFICATIONS = "setup_fleet_qualifications"
_SOURCE_KEY = ("release_id", "sha256", "source_foundation")
_PROFILE_KEY = (*_SOURCE_KEY, "source_core", "source_msi_sha256", "windows_edition", "windows_build")


def upgrade() -> None:
    for name in _TABLES:
        op.add_column(name, sa.Column("windows_edition", sa.String(64)))
        op.add_column(name, sa.Column("windows_build", sa.String(19)))
    # Older evidence did not attest the package bytes. Keep it for audit
    # without inferring a digest from a version or from the target proof.
    op.add_column("setup_update_clients", sa.Column("foundation_msi_sha256", sa.String(64)))
    op.add_column("setup_update_assignments", sa.Column("source_msi_sha256", sa.String(64)))
    op.add_column(_QUALIFICATIONS, sa.Column("source_core", sa.String(64)))
    op.add_column(_QUALIFICATIONS, sa.Column("source_msi_sha256", sa.String(64)))
    op.drop_constraint("uq_setup_fleet_qualification", _QUALIFICATIONS, type_="unique")
    op.create_unique_constraint("uq_setup_fleet_qualification_profile", _QUALIFICATIONS, _PROFILE_KEY)


def downgrade() -> None:
    # Fail transactionally if multiple actual profiles would collapse to one
    # source key. The operator must preserve or explicitly archive that evidence.
    op.create_unique_constraint("uq_setup_fleet_qualification", _QUALIFICATIONS, _SOURCE_KEY)
    op.drop_constraint("uq_setup_fleet_qualification_profile", _QUALIFICATIONS, type_="unique")
    op.drop_column(_QUALIFICATIONS, "source_msi_sha256")
    op.drop_column(_QUALIFICATIONS, "source_core")
    op.drop_column("setup_update_assignments", "source_msi_sha256")
    op.drop_column("setup_update_clients", "foundation_msi_sha256")
    for name in reversed(_TABLES):
        op.drop_column(name, "windows_build")
        op.drop_column(name, "windows_edition")
