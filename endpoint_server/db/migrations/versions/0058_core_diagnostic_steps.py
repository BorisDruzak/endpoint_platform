"""Allow the workstation diagnostic steps in persisted operation recipes."""

from importlib import import_module

from alembic import op


revision = "0058_core_diagnostic_steps"
down_revision = "0057_stability_cups_merge"
branch_labels = None
depends_on = None

_previous = import_module("endpoint_server.db.migrations.versions.0028_capability_platform_v2")
CAPABILITY_NAMES = (
    *_previous.CAPABILITY_NAMES,
    "network.service_path",
    "eventlog.metadata",
    "printer.queue.inspect",
    "system.resource_series",
)


def _replace_capability_constraint(capabilities: tuple[str, ...]) -> None:
    name = "ck_endpoint_operation_steps_capability"
    table = "endpoint_operation_steps"
    values = ", ".join(f"'{capability}'" for capability in capabilities)
    op.drop_constraint(name, table, type_="check")
    op.create_check_constraint(name, table, f"capability IN ({values})")


def upgrade() -> None:
    _replace_capability_constraint(CAPABILITY_NAMES)


def downgrade() -> None:
    _replace_capability_constraint(_previous.CAPABILITY_NAMES)
