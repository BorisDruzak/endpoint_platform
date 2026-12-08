"""Operation-bound offline worker diagnostics for the online agent to report."""

from .core_shutdown import Win32Error
from .durable_state import write_json_atomic
from .update_transaction import _read_state

_FILENAME = "update-waiting.json"
_LIMIT = 4096
_CODES = ("core_stop_unverified", "disk_insufficient")


def read_waiting_reason(paths, pending):
    if not isinstance(pending, dict):
        return None
    try:
        waiting = _read_state(paths.updates_root / _FILENAME, _LIMIT)
    except (OSError, ValueError, Win32Error):
        return None
    if (
        isinstance(waiting, dict)
        and waiting.keys() == {"operation_id", "sha256", "waiting_reason"}
        and waiting["operation_id"] == pending.get("operation_id")
        and waiting["sha256"] == pending.get("sha256")
        and waiting["waiting_reason"] in _CODES
    ):
        return waiting["waiting_reason"]
    return None


def write_waiting_reason(paths, pending, reason, *, protect):
    binding = {"operation_id": pending.operation_id, "sha256": pending.sha256}
    if read_waiting_reason(paths, binding) == reason:
        return
    write_json_atomic(
        paths.updates_root / _FILENAME, {**binding, "waiting_reason": reason},
        trusted_root=paths.updates_root, max_bytes=_LIMIT, protect=protect,
    )
