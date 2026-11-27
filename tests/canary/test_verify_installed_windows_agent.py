from __future__ import annotations

import copy
from pathlib import Path

import pytest

from tools.canary.verify_installed_windows_agent import (
    CompletionExpectation,
    WindowsPreflightError,
    validate_preflight,
)


COLLECTOR = (
    Path(__file__).resolve().parents[2]
    / "tools"
    / "canary"
    / "Collect-WindowsAgentPreflight.ps1"
)


def _manifest() -> dict[str, object]:
    return {
        "agent": {
            "platform": "windows_amd64",
            "source_revision": "a" * 40,
            "version": "3.2.16",
            "package_sha256": "b" * 64,
        }
    }


def _valid_projection() -> dict[str, object]:
    return {
        "schema_version": "windows_agent_preflight_v1",
        "agent": {
            "platform": "windows_amd64",
            "source_revision": "a" * 40,
            "version": "3.2.16",
        },
        "services": {
            "agent": {
                "name": "EndpointAgent",
                "start_mode": "Automatic",
                "state": "Running",
                "account": "NT AUTHORITY\\LocalService",
                "pid_present": True,
                "host": {
                    "path": "C:\\Program Files\\Endpoint Platform\\Agent\\endpoint-agent-service.exe",
                    "regular": True,
                    "reparse": False,
                    "fixed_entrypoint": True,
                },
                "runtime_children": [
                    {
                        "path": "C:\\Program Files\\Endpoint Platform\\Agent\\versions\\3.2.16\\pc_agent.exe",
                        "regular": True,
                        "reparse": False,
                        "service_child": True,
                        "safe_command": True,
                    }
                ],
            },
            "updater": {
                "name": "EndpointAgentUpdater",
                "start_mode": "Manual",
                "state": "Stopped",
                "account": "LocalSystem",
                "regular": True,
                "listener": False,
                "safe_command": True,
            },
        },
        "runtime": {
            "origin": "msi",
            "selector_regular": True,
            "selector_reparse": False,
            "selector_version": "3.2.16",
            "selector_source_revision": "a" * 40,
            "selected_runtime_present": True,
            "http_fallback": False,
            "helpdesk_reference": False,
        },
        "msi": {
            "version": "3.2.16",
            "source_revision": "a" * 40,
            "sha256": "b" * 64,
            "product_code": "{11111111-1111-4111-8111-111111111111}",
            "owned_files": True,
        },
        "acl": {
            "data_root_protected": True,
            "required_principals": True,
            "ordinary_user_read": False,
            "protected_file_regular": True,
            "protected_file_reparse": False,
            "status_artifact_protected": True,
            "provenance_artifact_protected": True,
            "msi_artifact_protected": True,
        },
        "safe_status": {
            "service": "running",
            "identity_present": True,
            "regular": True,
            "reparse": False,
            "release_version": "3.2.16",
            "release_source_revision": "a" * 40,
        },
        "network": {
            "strict_tls": True,
            "hostname_valid": True,
            "redirected": False,
            "gateway_wss": True,
            "http_fallback": False,
            "capability": "context.diagnostic.collect",
        },
        "completion_proof": {
            "command_id": "00000000-0000-4000-8000-000000000001",
            "capability": "context.diagnostic.collect",
            "status": "succeeded",
            "duration_ms": 1,
            "result_item_count": 1,
            "timestamp": "2026-08-24T00:00:00+00:00",
        },
    }


def test_valid_projection_is_ready() -> None:
    assert validate_preflight(_valid_projection(), _manifest()) == {
        "status": "READY",
        "platform": "windows_amd64",
    }


def _fleet_facts(origin="zip", version="3.2.17"):
    return {
        "schema_version": "endpoint_windows_fleet_preflight_v1",
        "target_version": "3.2.16",
        "eligibility": "ALREADY_CURRENT",
        "snapshot_scope": "local_non_atomic_read_only",
        "core": {
            "version": version,
            "source_revision": "c" * 40,
            "minimum_launcher_version": "3.2.16",
            "origin": origin,
            "verified": True,
            "package_sha256": "d" * 64,
            "package_size": 12000 if origin == "zip" else None,
            "compatibility_scope": "payload_contract",
        },
        "foundation": {
            "version": "3.2.16",
            "source_revision": "a" * 40,
            "package_sha256": "b" * 64,
            "product_code": "{11111111-1111-4111-8111-111111111111}",
            "native_verified": True,
            "feature_state": "complete",
        },
        "msi": {
            "version": "3.2.16",
            "product_code": "{11111111-1111-4111-8111-111111111111}",
            "native_verified": True,
        },
        "origin": {
            "present": False,
            "https_shape_valid": None,
            "scope": "compiled_default",
        },
        "wss": {
            "status_present": True,
            "historical_proof": True,
            "live_connected": None,
            "scope": "historical_status_only",
        },
        "update_lane": {
            "commands": "wss",
            "updates": "https",
            "migration_http_pull_fallback": False,
            "live_owner": None,
        },
        "pending": {
            "active_or_degraded": False,
            "state": None,
            "installer_phase": None,
        },
        "provenance": {"conflict": False, "verified": True},
        "credential": {
            "present": True,
            "shape_valid": True,
            "enrollment_shape_valid": True,
            "authenticated": None,
        },
        "ca": {"present": True, "parseable": True, "strict_live_tls": None},
        "disk": {
            "sufficient": None,
            "scope": "setup_allocation_unknown",
            "free_bytes": 10000000000,
        },
        "services": {
            name: {
                "present": True,
                "state": "running" if name == "EndpointAgent" else "stopped",
                "start_mode": "automatic" if name == "EndpointAgent" else "manual",
                "identity_valid": True,
            }
            for name in ("EndpointAgent", "EndpointAgentUpdater")
        },
    }


@pytest.mark.parametrize("origin", ["zip", "msi", "retained_msi"])
def test_canonical_core_foundation_are_independent_strict_installed_layers(origin):
    projection = _zip_projection()
    if origin != "zip":
        for key in (
            "bundle_sha256",
            "bundle_size",
            "bundle_manifest_verified",
            "bundle_receipt_verified",
            "bundle_acl_protected",
        ):
            projection["runtime"].pop(key)
        projection["runtime"]["origin"] = origin
    projection["fleet_preflight"] = _fleet_facts(origin)
    assert validate_preflight(projection, _split_manifest())["status"] == "READY"


@pytest.mark.parametrize(
    "defect",
    [
        "pending",
        "foundation",
        "core",
        "floor",
        "auth",
        "tls",
        "network",
        "service",
        "unexpected",
        "target",
        "native",
        "hash",
        "integer_bool",
        "product_disagreement",
    ],
)
def test_eligibility_never_substitutes_for_strict_installed_acceptance(defect):
    projection = _zip_projection()
    facts = projection["fleet_preflight"] = _fleet_facts()
    if defect == "pending":
        facts["pending"]["active_or_degraded"] = True
    elif defect == "foundation":
        facts["foundation"]["version"] = "3.2.15"
    elif defect == "core":
        facts["core"]["source_revision"] = "e" * 40
    elif defect == "floor":
        facts["core"]["minimum_launcher_version"] = "3.2.18"
    elif defect == "auth":
        facts["credential"]["authenticated"] = True
    elif defect == "tls":
        facts["ca"]["strict_live_tls"] = True
    elif defect == "network":
        projection["network"]["strict_tls"] = False
    elif defect == "service":
        projection["services"]["agent"]["state"] = "Stopped"
    elif defect == "unexpected":
        facts["credential"]["secret_material"] = "private-never-allowed"
    elif defect == "target":
        facts["target_version"] = "invalid"
    elif defect == "native":
        facts["foundation"]["native_verified"] = False
    elif defect == "hash":
        facts["core"]["package_sha256"] = "e" * 64
    elif defect == "integer_bool":
        facts["pending"]["active_or_degraded"] = 0
    elif defect == "product_disagreement":
        facts["foundation"]["product_code"] = facts["msi"]["product_code"] = (
            "{99999999-9999-4999-8999-999999999999}"
        )
    with pytest.raises(WindowsPreflightError):
        validate_preflight(projection, _split_manifest())


def _zip_projection() -> dict[str, object]:
    projection = _valid_projection()
    projection["agent"].update(version="3.2.17", source_revision="c" * 40)
    projection["runtime"].update(
        origin="zip",
        selector_version="3.2.17",
        selector_source_revision="c" * 40,
        bundle_sha256="d" * 64,
        bundle_size=12000,
        bundle_manifest_verified=True,
        bundle_receipt_verified=True,
        bundle_acl_protected=True,
    )
    projection["safe_status"].update(
        release_version="3.2.17",
        release_source_revision="c" * 40,
    )
    return projection


def _split_manifest() -> dict[str, object]:
    return {
        "installer": {
            "platform": "windows_amd64",
            "version": "3.2.16",
            "source_revision": "a" * 40,
            "package_sha256": "b" * 64,
        },
        "agent": {
            "platform": "windows_amd64",
            "version": "3.2.17",
            "source_revision": "c" * 40,
            "package_sha256": "d" * 64,
        },
    }


def test_newer_zip_runtime_keeps_installed_msi_identity_distinct() -> None:
    assert validate_preflight(_zip_projection(), _split_manifest()) == {
        "status": "READY",
        "platform": "windows_amd64",
    }


def test_zip_runtime_requires_explicit_installer_expectation() -> None:
    with pytest.raises(WindowsPreflightError, match="installer"):
        validate_preflight(_zip_projection(), {"agent": _split_manifest()["agent"]})


@pytest.mark.parametrize(
    "mutation",
    [
        lambda value: value["runtime"].pop("bundle_sha256"),
        lambda value: value["runtime"].update(bundle_sha256="e" * 64),
        lambda value: value["runtime"].update(bundle_size=0),
        lambda value: value["runtime"].update(bundle_manifest_verified=False),
        lambda value: value["runtime"].update(bundle_receipt_verified=False),
        lambda value: value["runtime"].update(bundle_acl_protected=False),
        lambda value: value["runtime"].update(selector_source_revision="e" * 40),
        lambda value: value["msi"].update(source_revision="e" * 40),
    ],
)
def test_zip_runtime_rejects_missing_or_conflicting_evidence(mutation) -> None:
    projection = _zip_projection()
    mutation(projection)
    with pytest.raises(WindowsPreflightError):
        validate_preflight(projection, _split_manifest())


def test_unknown_projection_field_fails_closed() -> None:
    projection = copy.deepcopy(_valid_projection())
    projection["credential"] = "forbidden"

    with pytest.raises(WindowsPreflightError, match="schema"):
        validate_preflight(projection, _manifest())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda value: value["services"].pop("agent"),
        lambda value: value["services"]["agent"].update(account="LocalSystem"),
        lambda value: value["services"]["agent"].update(start_mode="Manual"),
        lambda value: value["services"]["agent"].update(state="Stopped"),
        lambda value: value["services"]["agent"]["host"].update(regular=False),
        lambda value: value["services"]["agent"]["host"].update(reparse=True),
        lambda value: value["services"]["agent"].update(runtime_children=[]),
        lambda value: value["services"]["agent"].update(runtime_children=[{}, {}]),
        lambda value: value["runtime"].update(selector_source_revision="c" * 40),
        lambda value: value["msi"].update(version="3.2.17"),
        lambda value: value["msi"].update(sha256="d" * 64),
        lambda value: value["acl"].update(data_root_protected=False),
        lambda value: value["acl"].update(ordinary_user_read=True),
        lambda value: value["services"]["updater"].update(state="Running"),
        lambda value: value["services"]["updater"].update(start_mode="Automatic"),
        lambda value: value["services"]["updater"].update(listener=True),
        lambda value: value["runtime"].update(http_fallback=True),
        lambda value: value["runtime"].update(helpdesk_reference=True),
        lambda value: value["network"].update(strict_tls=False),
        lambda value: value["network"].update(hostname_valid=False),
        lambda value: value["network"].update(http_fallback=True),
        lambda value: value["network"].update(capability="context.baseline.collect"),
        lambda value: value["safe_status"].update(regular=False),
        lambda value: value["safe_status"].update(reparse=True),
        lambda value: value["acl"].update(status_artifact_protected=False),
        lambda value: value["acl"].update(provenance_artifact_protected=False),
        lambda value: value["acl"].update(msi_artifact_protected=False),
    ],
)
def test_unsafe_projection_is_rejected(mutate) -> None:
    projection = _valid_projection()
    mutate(projection)

    with pytest.raises(WindowsPreflightError):
        validate_preflight(projection, _manifest())


def test_collector_has_fixed_services_and_never_reads_protected_files() -> None:
    source = COLLECTOR.read_text(encoding="utf-8")

    assert "EndpointAgent" in source
    assert "EndpointAgentUpdater" in source
    assert "Get-Content.*device-credential" not in source
    assert "Get-Content.*enrollment-identity.json" not in source
    assert "ConvertTo-CanonicalServiceStartMode" in source
    assert "installer-provenance.json" in source
    assert "canary-status.json" in source
    assert "sha256 = ''" not in source
    assert "$RequireCompletion" in source
    assert "S-1-5-18" in source
    assert "S-1-5-32-544" in source
    assert "ExpectedEndpointHost" in source
    assert "Split-Path -Parent $current.FullName" in source
    assert "$current.Parent" not in source
    assert "$ConsoleHostPath" in source
    assert "$completionStatus = Read-CanaryStatus" in source


def test_preflight_collector_accepts_json_int32_completion_metrics() -> None:
    """Small JSON numbers deserialize as Int32 in PowerShell 7 on Windows."""
    source = COLLECTOR.read_text(encoding="utf-8")

    assert (
        "($Completion.duration_ms -is [int] -or $Completion.duration_ms -is [long])"
        in source
    )
    assert (
        "($Completion.result_item_count -is [int] -or $Completion.result_item_count -is [long])"
        in source
    )


def test_preflight_allows_no_completion_before_an_operation() -> None:
    """A readiness gate cannot require evidence that only the future operation can create."""
    projection = _valid_projection()
    projection["completion_proof"] = None

    assert validate_preflight(projection, _manifest()) == {
        "status": "READY",
        "platform": "windows_amd64",
    }


def test_post_operation_requires_exact_succeeded_diagnostic_completion() -> None:
    """A stale, failed, or unrelated result must not prove a newly scheduled canary."""
    expectation = CompletionExpectation(
        command_id="00000000-0000-4000-8000-000000000001",
        capability="context.diagnostic.collect",
    )
    projection = _valid_projection()

    assert (
        validate_preflight(projection, _manifest(), require_completion=expectation)[
            "status"
        ]
        == "READY"
    )
    projection["completion_proof"] = None
    with pytest.raises(WindowsPreflightError, match="completion"):
        validate_preflight(projection, _manifest(), require_completion=expectation)

@pytest.mark.parametrize(
    "eligibility,message",
    [
        ("LEGACY_BROWSER_ACTIVE", "Close Chrome and Yandex Browser in all sessions"),
        ("LEGACY_BROWSER_STATE_UNKNOWN", "Browser state could not be verified"),
    ],
)
def test_legacy_browser_stop_has_actionable_preflight_failure(eligibility, message):
    projection = _zip_projection()
    projection["fleet_preflight"] = _fleet_facts()
    projection["fleet_preflight"]["eligibility"] = eligibility
    with pytest.raises(WindowsPreflightError, match=message):
        validate_preflight(projection, _split_manifest())
