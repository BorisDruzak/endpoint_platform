"""First-install evidence owned by the authenticated Windows Setup transaction."""

from hashlib import sha256

from endpoint_contracts.runtime_payload import read_json

from . import installation_provenance, msi_inventory
from .core_shutdown import seed_first_installed_core
from .durable_state import write_json_atomic
from .installer_fence import assert_state_security, protect_state, state_root

_LIMIT = 4096
_ABSENT_SERVICES = {"EndpointAgent": "absent", "EndpointAgentUpdater": "absent"}
_ALTERNATE_INSTALLS = {"compound", "recovery_parent", "staged_rollback", "restoration_transaction_id"}


def _initial_transaction(capability):
    return (
        capability["operation"] == "install"
        and not capability["recovery"]
        and not _ALTERNATE_INSTALLS.intersection(capability)
        and capability["selected"] is None
        and capability["previous"] is None
        and capability["service_states"] == _ABSENT_SERVICES
    )


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _related_products():
    return msi_inventory.NativeMsi().related_products(msi_inventory.UPGRADE_CODE)


def observe_pristine_core(paths, capability):
    """Observe absence before Setup materializes the incoming installation."""
    if not _initial_transaction(capability):
        return False
    state = state_root(paths)
    try:
        return all(_absent(path) for path in (
            paths.install_root, paths.updates_root, state / "foundation.json",
            state / "core-owners", state / "retained",
        )) and not _related_products()
    except (OSError, ValueError):
        return False


def _marker_path(paths, capability):
    return state_root(paths) / "provenance" / capability["transaction_id"] / "core-genesis.json"


def _binding(capability, package_sha, selector_bytes):
    return {
        "schema_version": 1,
        "transaction_id": capability["transaction_id"],
        "session_id": capability["session_id"],
        "package_sha256": package_sha,
        "selector_sha256": sha256(selector_bytes).hexdigest(),
    }


def _read_marker(marker):
    assert_state_security(marker.parent)
    assert_state_security(marker)
    return read_json(installation_provenance._read(marker, _LIMIT), _LIMIT)


def record_pristine_core(paths, capability, package_sha, selector_bytes):
    marker = _marker_path(paths, capability)
    binding = _binding(capability, package_sha, selector_bytes)
    if not _absent(marker):
        if _read_marker(marker) != binding:
            raise ValueError("PROVENANCE_CONFLICT")
        return
    assert_state_security(marker.parent)
    write_json_atomic(marker, binding, trusted_root=marker.parent, max_bytes=_LIMIT, protect=protect_state)


def establish_pristine_core(paths, capability, package_sha, selector_bytes):
    """Accept only the proof for this Setup session and installed selector."""
    if not _initial_transaction(capability):
        return False
    marker = _marker_path(paths, capability)
    if _absent(marker) or _read_marker(marker) != _binding(capability, package_sha, selector_bytes):
        return False
    return seed_first_installed_core(paths, selector_bytes)
