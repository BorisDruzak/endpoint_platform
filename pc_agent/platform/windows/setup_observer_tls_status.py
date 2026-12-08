"""Project only a bounded authentication failure from the protected Observer journal."""
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path

from endpoint_contracts.runtime_payload import read_json
from endpoint_contracts.setup_updates import SetupObserverTlsDiagnosticV1

from . import durable_state, installer_fence

_STATUS_LIMIT = 4096
_STATUS_FIELDS = {"client_version", "utc", "safe_code", "stage", "line", "assignment_id"}


def read_tls_diagnostic(path: Path, *, now=None) -> SetupObserverTlsDiagnosticV1 | None:
    now = now or datetime.now(UTC)
    try:
        installer_fence.assert_state_security(path.parent, secret=True)
        installer_fence.assert_state_security(path, secret=True, allow_inherited=True)
        with durable_state._pinned_copy_source(path) as descriptor:
            durable_state._copy_identity(os.fstat(descriptor))  # unique regular file
            record = read_json(os.read(descriptor, _STATUS_LIMIT + 1), _STATUS_LIMIT)
        if set(record) != _STATUS_FIELDS or record["stage"] != "authentication":
            return None
        diagnostic = SetupObserverTlsDiagnosticV1.model_validate({
            "client_version": record["client_version"],
            "safe_code": record["safe_code"],
            "observed_at": record["utc"],
        })
    except (OSError, ValueError):
        return None
    if -timedelta(minutes=1) <= now - diagnostic.observed_at <= timedelta(minutes=30):
        return diagnostic
    return None
