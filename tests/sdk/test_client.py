from __future__ import annotations

from pathlib import Path
import sys
import traceback
from uuid import UUID, uuid4

import httpx
import pytest


SDK_ROOT = Path(__file__).resolve().parents[2] / "sdk" / "python"
sys.path.insert(0, str(SDK_ROOT))

from endpoint_platform_client import (  # noqa: E402
    EndpointPlatformClient,
    EndpointPlatformConfigurationError,
    EndpointPlatformInvalidRequest,
    EndpointPlatformMalformedResponse,
    EndpointPlatformResponseError,
    EndpointPlatformUnavailable,
)
import endpoint_platform_client.client as client_module  # noqa: E402


class FakeHttpClient:
    def __init__(self, *, responses: list[httpx.Response | Exception], **kwargs: object) -> None:
        self.responses = responses
        self.kwargs = kwargs
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    def request(self, method: str, path: str, **kwargs: object) -> httpx.Response:
        self.calls.append((method, path, kwargs))
        outcome = self.responses.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def close(self) -> None:
        return None


class MalformedJsonResponse:
    status_code = 200

    def json(self) -> object:
        raise ValueError("secret-token raw response body")


def token(tmp_path: Path) -> Path:
    path = tmp_path / "endpoint-platform.token"
    path.write_text("secret-token\n", encoding="utf-8")
    return path


def ca(tmp_path: Path) -> Path:
    path = tmp_path / "endpoint-platform-ca.pem"
    path.write_text("-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----\n", encoding="utf-8")
    return path


def _response(status_code: int, payload: object) -> httpx.Response:
    return httpx.Response(status_code, json=payload)


def _device_payload(device_id: str) -> dict[str, object]:
    return {
        "data": [
            {
                "id": device_id,
                "device_identifier": "workstation-001",
            "display_name": "Workstation 001",
            "retired_at": None,
            "last_seen_at": None,
            "online": True,
            }
        ]
    }


def _baseline_snapshot(snapshot_id: str) -> dict[str, object]:
    return {
        "id": snapshot_id,
        "profile": "baseline_v1",
        "collected_at": "2026-07-29T10:00:00Z",
        "semantic_hash": "a" * 64,
        "warnings": [],
        "sections": {
            "system": {"platform": "linux", "distribution": "ALT", "architecture": "x86_64"},
            "hardware": {"manufacturer": "Acme", "model": "A1", "cpu_model": "CPU", "memory_bytes": 1024},
            "storage": [{"stable_key": "disk:one", "model": "Disk", "size_bytes": 2048}],
            "interfaces": [],
            "software": [],
        },
    }


def _inventory_snapshot(snapshot_id: str) -> dict[str, object]:
    return {
        "id": snapshot_id,
        "profile": "inventory_v1",
        "collected_at": "2026-07-29T10:00:00Z",
        "semantic_hash": "a" * 64,
        "warnings": [],
        "sections": {
            "system": {"hostname": "workstation-001", "platform": "windows", "architecture": "x86_64"},
            "hardware": {"manufacturer": "Acme", "model": "A1"},
            "memory": {"total_bytes": 1024, "module_count": 0, "modules": []},
            "storage": {"physical_devices": [{"stable_key": "disk-1", "size_bytes": 2048, "media_type": "SSD", "bus_type": "NVME"}]},
            "interfaces": [{"stable_key": "mac-aabbccddeeff", "mac": "aabbccddeeff", "name": "Ethernet", "ipv4": ["192.0.2.10"], "ipv6": [], "link_type": "ethernet", "operational_state": "up"}],
        },
    }


def _network_identity_page(
    device_id: str, *, mac_key: str, next_cursor: str | None
) -> dict[str, object]:
    return {
        "data": [
            {
                "id": device_id,
                "device_identifier": "workstation-001",
                "display_name": "Workstation 001",
                "last_seen_at": "2026-07-31T10:00:00Z",
                "online": True,
                "baseline_collected_at": "2026-07-31T09:00:00Z",
                "profiles": [
                    {"profile": "baseline_v1", "collected_at": "2026-07-31T09:00:00Z"}
                ],
                "baseline_mac_keys": [mac_key],
            }
        ],
        "next_cursor": next_cursor,
    }


def test_client_uses_ca_and_redacts_token_on_unavailable_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[FakeHttpClient] = []

    def build(**kwargs: object) -> FakeHttpClient:
        fake = FakeHttpClient(
            responses=[
                httpx.ConnectError("Bearer secret-token connection refused"),
                httpx.ConnectError("Bearer secret-token connection refused"),
                httpx.ConnectError("Bearer secret-token connection refused"),
            ],
            **kwargs,
        )
        created.append(fake)
        return fake

    monkeypatch.setattr(client_module.httpx, "Client", build)
    client = EndpointPlatformClient(
        "https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path), timeout_seconds=2
    )

    with pytest.raises(EndpointPlatformUnavailable) as exc:
        client.list_devices()

    assert "secret-token" not in str(exc.value)
    assert len(created[0].calls) == 3
    assert created[0].kwargs["verify"] == str(ca(tmp_path))
    assert created[0].kwargs["headers"] == {
        "Accept": "application/json",
        "Authorization": "Bearer secret-token",
    }


def test_tls_initialization_failure_is_a_redacted_configuration_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        client_module.httpx,
        "Client",
        lambda **_: (_ for _ in ()).throw(OSError("C:/private/endpoint-platform-ca.pem secret-token")),
    )

    with pytest.raises(EndpointPlatformConfigurationError) as exc:
        EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    assert "secret-token" not in str(exc.value)
    assert "endpoint-platform-ca.pem" not in str(exc.value)


def test_tls_initialization_traceback_does_not_expose_unsafe_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        client_module.httpx,
        "Client",
        lambda **_: (_ for _ in ()).throw(OSError("secret-token /private/endpoint-platform-ca.pem")),
    )

    with pytest.raises(EndpointPlatformConfigurationError) as exc:
        EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert "secret-token" not in rendered
    assert "endpoint-platform-ca.pem" not in rendered
    assert exc.value.__cause__ is None


def test_get_retries_a_bounded_number_of_times_and_returns_typed_devices(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    device_id = str(uuid4())
    fake = FakeHttpClient(
        responses=[
            _response(503, {"raw_error": "do not expose"}),
            _response(200, _device_payload(device_id)),
        ]
    )
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    devices = client.list_devices()

    assert [device.id for device in devices] == [UUID(device_id)]
    assert devices[0].online is True
    assert len(fake.calls) == 2
    assert all(method == "GET" for method, _, _ in fake.calls)
    assert fake.calls[0][1] == "/api/v1/devices"


def test_post_never_retries_and_redacts_http_body(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeHttpClient(responses=[_response(503, {"token": "secret-token", "detail": "down"})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformResponseError) as exc:
        client.request_collection(uuid4(), "baseline_v1", "request-1")

    assert "secret-token" not in str(exc.value)
    assert len(fake.calls) == 1
    method, path, kwargs = fake.calls[0]
    assert method == "POST"
    assert path.endswith("/context/collections")
    assert kwargs["headers"] == {"Idempotency-Key": "request-1"}
    assert kwargs["json"] == {"profile": "baseline_v1"}


def test_diagnostic_profile_is_rejected_before_transport(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeHttpClient(responses=[])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformInvalidRequest):
        client.request_collection(uuid4(), "diagnostic_v1", "request-1")  # type: ignore[arg-type]

    assert fake.calls == []


def test_malformed_safe_response_becomes_typed_redacted_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeHttpClient(responses=[_response(200, {"data": [{"id": "not-a-uuid"}]})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformMalformedResponse) as exc:
        client.list_devices()

    assert "not-a-uuid" not in str(exc.value)


@pytest.mark.parametrize(
    ("outcome", "error_type", "unsafe_text"),
    [
        (httpx.ConnectError("secret-token transport detail"), EndpointPlatformUnavailable, "secret-token"),
        (_response(200, {"data": [{"id": "secret-token"}]}), EndpointPlatformMalformedResponse, "secret-token"),
    ],
)
def test_public_sdk_error_tracebacks_do_not_retain_unsafe_causes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    outcome: httpx.Response | Exception,
    error_type: type[Exception],
    unsafe_text: str,
) -> None:
    fake = FakeHttpClient(responses=[outcome, outcome, outcome] if isinstance(outcome, Exception) else [outcome])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(error_type) as exc:
        client.list_devices()

    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert unsafe_text not in rendered
    assert exc.value.__cause__ is None


def test_malformed_json_traceback_does_not_expose_response_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeHttpClient(responses=[MalformedJsonResponse()])  # type: ignore[list-item]
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformMalformedResponse) as exc:
        client.list_devices()

    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert "secret-token" not in rendered
    assert exc.value.__cause__ is None


def test_http_error_traceback_does_not_expose_response_body(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeHttpClient(responses=[_response(500, {"detail": "secret-token raw response body"})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformResponseError) as exc:
        client.list_devices()

    rendered = "".join(traceback.format_exception(exc.type, exc.value, exc.tb))
    assert "secret-token" not in rendered
    assert exc.value.__cause__ is None


def test_safe_read_methods_validate_normalized_service_projections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    device_id = uuid4()
    snapshot_id = uuid4()
    other_snapshot_id = uuid4()
    collection_id = uuid4()
    snapshot = _baseline_snapshot(str(snapshot_id))
    device = _device_payload(str(device_id))
    fake = FakeHttpClient(
        responses=[
            _response(200, device),
            _response(200, {"data": {"device": device["data"][0], "profiles": [{"profile": "baseline_v1", "status": "completed", "last_collected_at": "2026-07-29T10:00:00Z"}], "snapshots": [snapshot]}}),
            _response(200, {"data": {"collection": {"id": str(collection_id), "device_id": str(device_id), "profile": "baseline_v1", "status": "completed", "requested_at": "2026-07-29T09:59:00Z", "result_received_at": "2026-07-29T10:00:00Z", "completed_at": "2026-07-29T10:00:00Z", "failure_code": None}, "snapshot": snapshot}}),
            _response(200, {"data": {"schema_version": "device_context_diff_v1", "profile": "baseline_v1", "from_hash": "b" * 64, "to_hash": "c" * 64, "changes": [{"code": "HARDWARE_CHANGED", "summary": "Hardware changed"}]}}),
        ]
    )
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    found = client.get_device(device_id)
    latest = client.get_latest_context(device_id, "baseline_v1")
    details = client.get_collection(collection_id)
    comparison = client.compare_context(device_id, snapshot_id, other_snapshot_id)

    assert found.id == device_id
    assert latest is not None and latest.id == snapshot_id
    assert details.collection.id == collection_id
    assert details.snapshot is not None and details.snapshot.profile == "baseline_v1"
    assert comparison.comparison.changes[0].code == "HARDWARE_CHANGED"
    assert fake.calls[-1][1].endswith("/context/snapshots/compare")
    assert fake.calls[-1][2]["params"] == {
        "before_snapshot_id": str(snapshot_id),
        "after_snapshot_id": str(other_snapshot_id),
    }


def test_device_context_preserves_observation_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device_id = uuid4()
    response = {
        "data": {
            "device": _device_payload(str(device_id))["data"][0],
            "profiles": [
                {
                    "profile": "baseline_v1",
                    "status": "completed",
                    "last_collected_at": "2026-07-30T10:00:00Z",
                }
            ],
            "snapshots": [_baseline_snapshot(str(uuid4()))],
        }
    }
    fake = FakeHttpClient(responses=[_response(200, response)])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient(
        "https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path)
    )

    context = client.get_device_context(device_id)

    assert context.device.id == device_id
    assert context.profiles[0].last_collected_at.isoformat() == "2026-07-30T10:00:00+00:00"
    assert context.snapshots[0].collected_at.isoformat() == "2026-07-29T10:00:00+00:00"
    assert fake.calls == [
        ("GET", f"/api/v1/devices/{device_id}/context", {"json": None, "headers": None, "params": None})
    ]


def test_baseline_history_is_typed_bounded_and_rejects_invalid_comparisons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device_id = uuid4()
    first_id = uuid4()
    second_id = uuid4()
    fake = FakeHttpClient(responses=[_response(200, {"data": {"snapshots": [_baseline_snapshot(str(first_id)), _baseline_snapshot(str(second_id))]}})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    history = client.list_baseline_history(device_id, limit=2)

    assert [snapshot.id for snapshot in history] == [first_id, second_id]
    assert fake.calls == [("GET", f"/api/v1/devices/{device_id}/context/snapshots", {"json": None, "headers": None, "params": {"profile": "baseline_v1", "limit": "2"}})]
    with pytest.raises(EndpointPlatformInvalidRequest):
        client.list_baseline_history(device_id, limit=101)
    with pytest.raises(EndpointPlatformInvalidRequest):
        client.compare_context(device_id, first_id, first_id)
    assert len(fake.calls) == 1


def test_inventory_context_is_typed_by_the_sdk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    device_id = uuid4()
    snapshot_id = uuid4()
    device = _device_payload(str(device_id))
    snapshot = _inventory_snapshot(str(snapshot_id))
    fake = FakeHttpClient(responses=[_response(200, {"data": {"device": device["data"][0], "profiles": [{"profile": "inventory_v1", "status": "completed", "last_collected_at": "2026-07-29T10:00:00Z"}], "snapshots": [snapshot]}})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    latest = client.get_latest_context(device_id, "inventory_v1")

    assert latest is not None and latest.id == snapshot_id
    assert latest.sections.storage.physical_devices[0].bus_type == "NVME"


def test_sdk_exposes_specialized_inventory_and_session_contexts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device_id = uuid4()
    inventory_id = uuid4()
    session_id = uuid4()
    device = _device_payload(str(device_id))
    inventory = _inventory_snapshot(str(inventory_id))
    session = {
        "id": str(session_id), "profile": "session_v1", "collected_at": "2026-07-29T10:00:00Z",
        "semantic_hash": None, "warnings": [],
        "sections": {"current_user_login": "operator", "interactive_session_present": True},
    }
    payload = {"data": {"device": device["data"][0], "profiles": [], "snapshots": [inventory, session]}}
    fake = FakeHttpClient(responses=[_response(200, payload), _response(200, payload)])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    latest_inventory = client.get_latest_inventory_context(device_id)
    latest_session = client.get_latest_session_context(device_id)

    assert latest_inventory is not None and latest_inventory.id == inventory_id
    assert latest_inventory.sections.storage.physical_devices[0].media_type == "SSD"
    assert latest_session is not None and latest_session.id == session_id
    assert latest_session.sections.current_user_login == "operator"


def test_inventory_history_is_typed_and_uses_the_inventory_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device_id = uuid4()
    snapshot_id = uuid4()
    fake = FakeHttpClient(responses=[_response(200, {"data": {"snapshots": [_inventory_snapshot(str(snapshot_id))]}})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    history = client.list_inventory_history(device_id)

    assert [snapshot.id for snapshot in history] == [snapshot_id]
    assert fake.calls[0][2]["params"] == {"profile": "inventory_v1", "limit": "50"}


def test_network_identity_feed_follows_typed_cursor_pages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first_id = uuid4()
    second_id = uuid4()
    fake = FakeHttpClient(
        responses=[
            _response(
                200,
                _network_identity_page(
                    str(first_id), mac_key="mac-aabbccddeeff", next_cursor=str(first_id)
                ),
            ),
            _response(
                200,
                _network_identity_page(
                    str(second_id), mac_key="mac-001122334455", next_cursor=None
                ),
            ),
        ]
    )
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    identities = client.list_agent_network_identities()

    assert [identity.id for identity in identities] == [first_id, second_id]
    assert identities[0].baseline_mac_keys == ["mac-aabbccddeeff"]
    assert identities[0].online is True
    assert fake.calls == [
        ("GET", "/api/v1/devices/network-identities", {"json": None, "headers": None, "params": {"limit": "250"}}),
        ("GET", "/api/v1/devices/network-identities", {"json": None, "headers": None, "params": {"limit": "250", "cursor": str(first_id)}}),
    ]


def test_network_identity_feed_rejects_raw_or_noncanonical_response_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device_id = uuid4()
    malformed = _network_identity_page(
        str(device_id), mac_key="MAC-AABBCCDDEEFF", next_cursor=None
    )
    malformed["data"][0]["raw_payload"] = {"token": "secret-token"}  # type: ignore[index]
    fake = FakeHttpClient(responses=[_response(200, malformed)])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    client = EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path))

    with pytest.raises(EndpointPlatformMalformedResponse) as exc:
        client.list_agent_network_identities()

    assert "secret-token" not in str(exc.value)


def test_inventory_installation_sdk_issues_and_reads_private_assignment(tmp_path, monkeypatch):
    assignment_id = f"inventory-{uuid4()}-{uuid4()}-" + "a" * 32
    fingerprint = "sha256:" + "f" * 64
    device_id = uuid4()
    fake = FakeHttpClient(responses=[
        _response(200, {"issued_at": "2026-11-12T01:00:00Z", "expires_at": "2026-11-12T01:30:00Z"}),
        _response(200, {"state": "waiting_connection"}),
        _response(200, {"state": "connected", "device_id": str(device_id),
                        "registered_at": "2026-11-12T01:01:00Z", "heartbeat_at": "2026-11-12T01:02:00Z"}),
        _response(409, {"detail": assignment_id}),
    ])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    with EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path)) as sdk:
        issued = sdk.issue_inventory_installation(assignment_id, fingerprint, "linux")
        assert (issued.expires_at - issued.issued_at).total_seconds() == 1800
        assert sdk.lookup_inventory_installation(assignment_id).state == "waiting_connection"
        receipt = sdk.lookup_inventory_installation(assignment_id)
        assert receipt.state == "connected" and receipt.device_id == device_id
        with pytest.raises(EndpointPlatformResponseError) as failure:
            sdk.lookup_inventory_installation(assignment_id)
        assert failure.value.status_code == 409 and assignment_id not in str(failure.value)
    assert [call[:2] for call in fake.calls] == [
        ("POST", "/api/v1/enrollment/installation-assignments"),
        *[("POST", "/api/v1/enrollment/installation-receipts/lookup")] * 3,
    ]
    assert fake.calls[0][2]["json"] == {
        "installation_id": assignment_id, "hardware_fingerprint": fingerprint, "platform": "linux",
    }
    assert all(call[2]["json"] == {"installation_id": assignment_id} for call in fake.calls[1:])


def test_inventory_installation_sdk_rejects_unbounded_input_and_pending_device_id(tmp_path, monkeypatch):
    assignment_id = f"inventory-{uuid4()}-{uuid4()}-" + "a" * 32
    fake = FakeHttpClient(responses=[_response(200, {"state": "expired", "device_id": str(uuid4())})])
    monkeypatch.setattr(client_module.httpx, "Client", lambda **_: fake)
    with EndpointPlatformClient("https://endpoint.invalid", token_file=token(tmp_path), ca_file=ca(tmp_path)) as sdk:
        with pytest.raises(EndpointPlatformInvalidRequest):
            sdk.lookup_inventory_installation("win-fixture")
        with pytest.raises(EndpointPlatformInvalidRequest):
            sdk.issue_inventory_installation(assignment_id, "not-a-fingerprint", "linux")
        assert fake.calls == []
        with pytest.raises(EndpointPlatformMalformedResponse):
            sdk.lookup_inventory_installation(assignment_id)
