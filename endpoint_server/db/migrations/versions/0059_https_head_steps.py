"""Allow persisted steps for the fixed HTTPS probe.

Revision ID: 0059_https_head_steps
Revises: 0058_setup_windows_profile
"""

from alembic import op


revision = "0059_https_head_steps"
down_revision = "0058_setup_windows_profile"
branch_labels = None
depends_on = None

CAPABILITY_NAMES = (
    "dns.resolve",
    "network.ping",
    "tcp.connect",
    "route.get",
    "adapter.list",
    "system.service_status",
    "system.resource_snapshot",
    "process.list",
    "process.find",
    "service.list",
    "service.status",
    "printer.list",
    "printer.status",
    "printer.queue.summary",
    "software.list",
    "software.find",
    "filesystem.free_space",
    "filesystem.path_exists",
    "filesystem.file_metadata",
    "eventlog.query",
    "eventlog.recent_errors",
    "https.head",
)


def upgrade() -> None:
    name = "ck_endpoint_operation_steps_capability"
    table = "endpoint_operation_steps"
    op.drop_constraint(name, table, type_="check")
    capabilities = ", ".join(f"'{capability}'" for capability in CAPABILITY_NAMES)
    op.create_check_constraint(name, table, f"capability IN ({capabilities})")


def downgrade() -> None:
    raise RuntimeError("HTTPS step migration is forward-only")
