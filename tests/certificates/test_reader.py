"""Exercise the service boundary against an isolated, synthetic inventory."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
import sys
from uuid import UUID, uuid4

import httpx
import pytest
import yaml
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from endpoint_server.auth.scopes import ServicePrincipal
from endpoint_server.certificates.models import CertificateGrant, CertificateScan, CertificateScope
from endpoint_server.config import Settings
from endpoint_server.db.models import Device, DeviceSession, ServiceClient, ServiceCredential
from endpoint_server.main import create_app

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))
from endpoint_platform_client.certificates import CertificateEntryPage, CertificateScopePage


BASE = "/api/v1/certificate-inventory"
SCOPES = BASE + "/scopes"
CLIENT, OTHER = uuid4(), uuid4()
DEVICE, UNKNOWN, OLD, UNPOLLED = (UUID(int=i) for i in range(1, 5))
USER, MACHINE = UUID(int=1), UUID(int=2)
FULL, EMPTY, EXPIRED, FAILED = uuid4(), uuid4(), uuid4(), uuid4()
NOW = datetime.now(UTC)
HEADERS = {"Authorization": "Bearer reader"}
OTHER_HEADERS = {"Authorization": "Bearer other"}


def _entries(snapshot):
    return f"{BASE}/snapshots/{snapshot}/entries"


def _entry(i):
    return {
        "fingerprint_sha256": f"{i:064x}", "serial_hex": f"{i + 1:X}",
        "subject_display": None, "issuer_display": None,
        "not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "signature_algorithm_oid": "1.2.643.7.1.1.3.2",
    }


def _principal(client_id, scopes):
    return ServicePrincipal(
        client=ServiceClient(id=client_id),
        credential=ServiceCredential(service_client_id=client_id, scopes=scopes),
    )


@pytest.fixture
async def inventory(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite://")
    maker = async_sessionmaker(engine, expire_on_commit=False)
    tables = [model.__table__ for model in (Device, DeviceSession, CertificateGrant, CertificateScope, CertificateScan)]
    async with engine.begin() as connection:
        await connection.run_sync(lambda conn: Device.metadata.create_all(conn, tables=tables))
    async with maker() as session:
        for device in [DEVICE, UNKNOWN, OLD, UNPOLLED]:
            session.add(Device(id=device, device_identifier=str(device)))
            session.add(CertificateGrant(device_id=device, service_client_id=CLIENT))
        for device, capable in [(OLD, False), (UNPOLLED, True)]:
            session.add(DeviceSession(device_id=device, session_identifier=f"gateway-{device}",
                                      certificate_capable=capable, expires_at=NOW + timedelta(hours=1)))
        session.add_all([
            CertificateScope(id=USER, device_id=DEVICE, store="windows_user_my", user_ref="a" * 64,
                             revision=3, last_complete_id=FULL, last_attempt_id=FAILED, next_due=NOW),
            CertificateScope(id=MACHINE, device_id=DEVICE, store="windows_machine_my",
                             revision=1, last_complete_id=EMPTY, last_attempt_id=EMPTY, next_due=NOW),
            CertificateScan(id=EXPIRED, device_id=DEVICE, scope_id=USER, revision=1,
                            status="expired", entry_count=1, observed_at=NOW),
            CertificateScan(id=FULL, device_id=DEVICE, scope_id=USER, revision=2, status="complete",
                            observed_at=NOW, entries=[_entry(i) for i in range(500)], entry_count=500),
            CertificateScan(id=FAILED, device_id=DEVICE, scope_id=USER, revision=3,
                            status="unavailable", observed_at=NOW, reason="no_session"),
            CertificateScan(id=EMPTY, device_id=DEVICE, scope_id=MACHINE, revision=1,
                            status="complete", observed_at=NOW, entries=[], entry_count=0),
        ])
        await session.commit()

    async def lookup(session, token, pepper):
        return {
            "reader": _principal(CLIENT, ["certificates.read"]),
            "other": _principal(OTHER, ["certificates.read"]),
            "context": _principal(CLIENT, ["devices.read", "context.read", "context.collect"]),
        }.get(token)

    monkeypatch.setattr("endpoint_server.auth.scopes._load_service_principal", lookup)
    app = create_app(Settings(
        database_url="sqlite+aiosqlite://", public_base_url="https://test.invalid",
        service_token_pepper=b"test", session_secret=b"test", device_token_pepper=b"test",
        allowed_agent_cidrs=(ip_network("127.0.0.0/8"),),
        allowed_admin_cidrs=(ip_network("127.0.0.0/8"),), artifact_root=Path("artifacts"),
    ), maker)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://test.invalid",
        ) as client:
            yield client, maker
    finally:
        await engine.dispose()


def _error(response, status):
    assert response.status_code == status and response.headers["Cache-Control"] == "no-store"
    assert set(response.json()) == {"code", "correlation_id"}
    assert response.json()["correlation_id"] == response.headers["X-Correlation-ID"]


async def test_grants_and_tombstones(inventory):
    client, _ = inventory
    for url in [SCOPES, _entries(FULL), _entries(EXPIRED)]:
        _error(await client.get(url), 401)
        _error(await client.get(url, headers={"Authorization": "Bearer context"}), 403)
    assert (await client.get(SCOPES, headers=OTHER_HEADERS)).json() == {"data": [], "next_cursor": None}
    for snapshot in [FULL, EXPIRED, FAILED, uuid4()]:
        _error(await client.get(_entries(snapshot), headers=OTHER_HEADERS), 404)
    _error(await client.get(_entries(FAILED), headers=HEADERS), 404)
    _error(await client.get(_entries(EXPIRED), headers=HEADERS), 410)


async def test_summary_separates_attempt_from_complete_and_devices(inventory):
    client, _ = inventory
    cursor = None
    data = []
    for _ in range(5):
        params = {"limit": 1}
        if cursor:
            params["cursor"] = cursor
        result = await client.get(SCOPES, headers=HEADERS, params=params)
        assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
        assert "fingerprint" not in result.text
        page = CertificateScopePage.model_validate(result.json())
        data.extend(page.data)
        cursor = page.next_cursor
        if cursor:
            _error(await client.get(SCOPES, headers=OTHER_HEADERS, params={"cursor": cursor, "limit": 1}), 422)
    assert cursor is None and [row.scope_id for row in data] == [USER, MACHINE, None, None, None]
    assert data[0].last_attempt.reason == "no_session" and data[0].last_complete.snapshot_id == FULL
    assert data[1].last_complete.entry_count == 0
    assert [row.last_attempt.status for row in data[2:]] == ["unknown", "unsupported", "pending"]


async def test_entries_respect_cursor_binding_and_revocation(inventory):
    client, maker = inventory
    empty = await client.get(_entries(EMPTY), headers=HEADERS)
    assert empty.json()["entry_count"] == 0 and not empty.json()["data"] and empty.json()["next_cursor"] is None
    first = await client.get(_entries(FULL), headers=HEADERS)
    page = CertificateEntryPage.model_validate(first.json())
    assert len(page.data) == 100 and page.entry_count == 500 and page.next_cursor
    result = await client.get(_entries(FULL), headers=HEADERS, params={"limit": 250})
    page_one = CertificateEntryPage.model_validate(result.json())
    result = await client.get(_entries(FULL), headers=HEADERS, params={"limit": 250, "cursor": page_one.next_cursor})
    page_two = CertificateEntryPage.model_validate(result.json())
    assert page_two.next_cursor is None and len(page_one.data + page_two.data) == 500
    params = {"cursor": page.next_cursor}
    for path in [SCOPES, _entries(EMPTY)]:
        _error(await client.get(path, headers=HEADERS, params=params), 422)
    _error(await client.get(_entries(FULL), headers=OTHER_HEADERS, params=params), 422)
    _error(await client.get(_entries(FULL), headers=HEADERS, params=params | {"limit": 250}), 422)
    second = await client.get(_entries(FULL), headers=HEADERS, params=params)
    assert second.json()["data"] == [_entry(i) for i in range(100, 200)]
    async with maker() as session:
        await session.execute(delete(CertificateGrant).where(CertificateGrant.device_id == DEVICE))
        await session.commit()
    _error(await client.get(_entries(FULL), headers=HEADERS, params=params), 404)


async def test_bad_cursor_limits_and_malformed_row_are_redacted(inventory):
    client, maker = inventory
    for params in [{"limit": 251}, {"limit": 0}, {"cursor": "never-render"}, {"cursor": ""}]:
        result = await client.get(SCOPES, headers=HEADERS, params=params)
        _error(result, 422)
        assert "never-render" not in result.text
    async with maker() as session:
        record = await session.get(CertificateScan, EMPTY)
        record.entries = [_entry(0) | {"extra": "never-render"}]
        record.entry_count = 1
        await session.commit()
    result = await client.get(_entries(EMPTY), headers=HEADERS)
    _error(result, 503)
    assert "never-render" not in result.text


def test_published_certificate_read_contract():
    paths = yaml.safe_load(Path("contracts/openapi/endpoint-platform-v1.yaml").read_text(encoding="utf-8"))["paths"]
    for url in [SCOPES, _entries("{snapshot_id}")]:
        assert set(paths[url]) == {"get"}
        operation = paths[url]["get"]
        assert operation["security"] == [{"ServiceBearer": []}]
        assert operation["x-required-scopes"] == ["certificates.read"]
        assert {"401", "403", "422", "429"} <= set(operation["responses"])
        params = {p["name"]: p["schema"] for p in operation["parameters"]}
        assert params["limit"]["default"] == 100 and params["limit"]["maximum"] == 250
    assert {"404", "410"} <= set(paths[_entries("{snapshot_id}")]["get"]["responses"])
