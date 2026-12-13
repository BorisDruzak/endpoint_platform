"""Exercise certificate pagination and redaction against a synthetic HTTP transport."""

from pathlib import Path
import sys
from uuid import uuid4

import httpx
import pytest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))
from endpoint_platform_client import (
    EndpointPlatformClient,
    EndpointPlatformInvalidRequest,
    EndpointPlatformMalformedResponse,
    EndpointPlatformResponseError,
    EndpointPlatformUnavailable,
)


SNAPSHOT = uuid4()
DEVICE = uuid4()
SCOPE = uuid4()
WHEN = "2026-01-01T00:00:00Z"


def _entry(i):
    return {
        "fingerprint_sha256": f"{i:064x}", "serial_hex": f"{i + 1:X}",
        "subject_display": None, "issuer_display": None,
        "not_before": WHEN, "not_after": WHEN, "signature_algorithm_oid": "1.2.643.7.1.1.3.2",
    }


def _page(start=0, stop=1, total=1, cursor=None):
    return {
        "device_id": str(DEVICE), "scope_id": str(SCOPE), "snapshot_id": str(SNAPSHOT),
        "revision": 8, "observed_at": WHEN, "entry_count": total,
        "data": [_entry(i) for i in range(start, stop)], "next_cursor": cursor,
    }


@pytest.fixture
def sdk(monkeypatch, tmp_path):
    requests, responses = [], []

    def send(request):
        requests.append(request)
        result = responses.pop(0)
        if isinstance(result, Exception):
            raise result
        return result if isinstance(result, httpx.Response) else httpx.Response(200, json=result)

    transport = httpx.Client(base_url="https://test.invalid", transport=httpx.MockTransport(send))
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: transport)
    token = tmp_path / "synthetic"
    token.write_text("test-only")
    with EndpointPlatformClient("https://test.invalid", token_file=token, ca_file=token) as api:
        yield api, requests, responses


@pytest.mark.parametrize("total", [0, 1, 32, 33, 500])
def test_read_complete_snapshot(sdk, total):
    api, requests, responses = sdk
    for start in range(0, max(1, total), 32):
        end = min(start + 32, total)
        responses.append(_page(start, end, total, f"page_{end}" if end < total else None))
    entries = list(api.iter_certificate_entries(SNAPSHOT, limit=32))
    assert [entry.fingerprint_sha256 for entry in entries] == [f"{i:064x}" for i in range(total)]
    assert requests[0].url.path == f"/api/v1/certificate-inventory/snapshots/{SNAPSHOT}/entries"
    assert dict(requests[0].url.params) == {"limit": "32"}
    if total > 32:
        assert requests[1].url.params["cursor"] == "page_32"


def test_list_scopes(sdk):
    api, requests, responses = sdk
    responses.extend([
        {"data": [{
            "device_id": str(uuid4()), "scope_id": None, "user_ref": None, "store": None,
            "last_attempt": {"observed_at": WHEN, "status": "unsupported", "reason": None},
            "last_complete": None,
        }], "next_cursor": "next"},
        {"data": [{
            "device_id": str(DEVICE), "scope_id": str(SCOPE), "store": "alt_user_my",
            "user_ref": "a" * 64,
            "last_attempt": {"observed_at": WHEN, "status": "unavailable", "reason": "no_session"},
            "last_complete": {
                "snapshot_id": str(SNAPSHOT), "revision": 8, "observed_at": WHEN, "entry_count": 0,
            },
        }], "next_cursor": None},
    ])
    old, current = api.list_certificate_scopes()
    assert old.last_attempt.status == "unsupported"
    assert current.last_complete.snapshot_id == SNAPSHOT
    assert dict(requests[1].url.params) == {"limit": "100", "cursor": "next"}


@pytest.mark.parametrize("limit", [0, -1, 251, 1.5, True, "100"])
def test_invalid_arguments_never_send(sdk, limit):
    api, requests, _ = sdk
    with pytest.raises(EndpointPlatformInvalidRequest):
        api.list_certificate_scopes(limit=limit)
    with pytest.raises(EndpointPlatformInvalidRequest):
        list(api.iter_certificate_entries(SNAPSHOT, limit=limit))
    with pytest.raises(EndpointPlatformInvalidRequest):
        list(api.iter_certificate_entries("../devices"))
    assert not requests


@pytest.mark.parametrize("invalid", [
    {"snapshot_id": str(uuid4())}, {"device_id": str(uuid4())}, {"scope_id": str(uuid4())},
    {"observed_at": "2026-02-02T00:00:00Z"}, {"revision": 9}, {"entry_count": 3},
    {"entry_count": "2"}, {"next_cursor": "again"}, {"data": []}, {"data": [_entry(0)]},
    {"data": [_entry(1), _entry(2)]}, {"data": [_entry(1) | {"extra": "never-render"}]},
    {"data": [_entry(1) | {"serial_hex": "00"}]}, {"data": [_entry(1) | {"not_before": 0}]},
    {"data": [_entry(1) | {"issuer_display": "name"}]}, {"extra": "never-render"},
    {"data": [_entry(1) | {"signature_algorithm_oid": "1.40"}]},
])
def test_reject_page_drift_truncation_or_unsafe_fields(sdk, invalid):
    api, _, responses = sdk
    responses.extend([_page(0, 1, 2, "again"), _page(1, 2, 2) | invalid])
    with pytest.raises(EndpointPlatformMalformedResponse) as error:
        list(api.iter_certificate_entries(SNAPSHOT, limit=1))
    assert "never-render" not in str(error.value)


def test_cursor_loop_and_page_overflow(sdk):
    api, _, responses = sdk
    responses.extend([_page(0, 1, 3, "again"), _page(1, 2, 3, "again"), _page(0, 2, 2)])
    with pytest.raises(EndpointPlatformMalformedResponse):
        list(api.iter_certificate_entries(SNAPSHOT))
    with pytest.raises(EndpointPlatformMalformedResponse):
        list(api.iter_certificate_entries(SNAPSHOT, limit=1))


@pytest.mark.parametrize("status", [401, 403, 404, 410, 429])
def test_safe_failures_stop_without_retry(sdk, status):
    api, requests, responses = sdk
    responses.append(httpx.Response(status, headers={"Retry-After": "30"}, text="never-render"))
    with pytest.raises(EndpointPlatformResponseError) as error:
        list(api.iter_certificate_entries(SNAPSHOT))
    assert error.value.status_code == status and len(requests) == 1
    assert error.value.retry_after_seconds == (30 if status == 429 else None)
    assert "never-render" not in str(error.value)


def test_timeout_aborts_partial_snapshot(sdk):
    api, _, responses = sdk
    responses.extend([_page(0, 1, 2, "next")] + [httpx.ReadTimeout("never-render")] * 3)
    with pytest.raises(EndpointPlatformUnavailable):
        list(api.iter_certificate_entries(SNAPSHOT))
