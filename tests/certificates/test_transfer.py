"""Synthetic device to PostgreSQL to service client without a real certificate store."""
import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from endpoint_contracts.certificates import (
    CAPABILITY, MAX_BYTES, CertificateEntry, Delivery, Plan, Poll, ScanJob, ScopeKey,
)
from endpoint_server.auth.service_tokens import create_service_credential
from endpoint_server.certificates.models import (
    CertificateGrant, CertificatePart, CertificatePolicy, CertificateScan, CertificateScope,
)
from endpoint_server.certificates.service import retain_scans
from endpoint_server.db.models import DeviceSession, ServiceClient
from endpoint_server.gateway.presence_service import PresenceService
from endpoint_server.main import create_app
from pc_agent.certificates.client import Outbox, partition, poll, transfer
from pc_agent.transport.protocol import compatibility_agent_hello
from tests.server.test_update_agent_api import _seed_device, _settings
from tests.server.test_update_postgresql import update_service_provider, update_service_database_url  # noqa: F401


def entries(count):
    return [dict(fingerprint_sha256=f"{i:064x}", serial_hex=f"{i + 1:X}".zfill(128),
                 subject_display=None, issuer_display=None, signature_algorithm_oid="1.2.643.7.1.1.3.2",
                 not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z")
            for i in range(count)]


KEY = ScopeKey(store="windows_machine_my", user_ref=None)


@pytest.mark.parametrize("count", [0, 1, 32, 33, 500])
def test_part_sizes(count):
    job = ScanJob(**KEY.model_dump(), scan_id=uuid4(), scope_id=uuid4(), revision=1)
    parts = partition(job, ("complete", None, entries(count)), datetime.now(UTC))
    assert len(parts) == max(1, (count + 23) // 24)
    assert sum(len(part.entries) for part in parts) == count
    for part in parts:
        assert len(Delivery(session_id=uuid4(), part=part).model_dump_json().encode()) <= MAX_BYTES


@pytest.mark.parametrize("field,value", [
    ("subject_display", "Я" * 256), ("issuer_display", "private marker"),
    ("serial_hex", "00"), ("serial_hex", "abc"), ("signature_algorithm_oid", "1.44.0"),
    ("not_after", "2020-01-01T00:00:00Z"), ("not_before", "2026-01-01"),
    ("unknown", "sensitive-marker"),
])
def test_entry_closed(field, value):
    with pytest.raises(ValidationError) as error:
        CertificateEntry.model_validate({**entries(1)[0], field: value})
    assert "sensitive-marker" not in str(error.value)


@pytest.fixture
async def device(update_service_provider):  # noqa: F811 - pytest injects the imported fixture
    provider = update_service_provider
    token = uuid4().hex
    async with provider() as session:
        device = await _seed_device(session, suffix=uuid4().hex, token=token)
        reader = ServiceClient(id=uuid4(), client_identifier=uuid4().hex, display_name="test")
        session.add(reader)
        await session.flush()
        issued = await create_service_credential(
            session, reader.id, _settings().service_token_pepper, actor_kind="admin",
            actor_identifier="test", request_id=uuid4().hex, scopes=["certificates.read"])
        session.add(CertificateGrant(service_client_id=reader.id, device_id=device.id))
        await session.commit()
    hello = compatibility_agent_hello("windows_amd64").model_copy(update={
        "device_id": device.id, "agent_instance_id": uuid4(), "capabilities": [CAPABILITY]})
    presence = await PresenceService(provider).open_session(
        device_id=device.id, hello=hello, source_address="127.0.0.1", effective_capabilities=[CAPABILITY])
    session_id = presence.session_id
    app = create_app(_settings(), provider)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test.invalid",
                                headers={"Authorization": "Bearer " + token}) as http:
        async def post(action, message, cls):
            result = await http.post("/agent/v1/certificates/" + action, json=message.model_dump(mode="json"))
            if cls is None:
                return result.status_code
            assert result.status_code == 200, result.text
            return cls.model_validate_json(result.content)

        async def next_job():
            async with provider() as session:
                for scope in await session.scalars(select(CertificateScope).where(CertificateScope.device_id == device.id)):
                    scope.next_due = datetime.now(UTC) - timedelta(seconds=2)
                await session.commit()
            return (await post("plan", request, Plan)).jobs[0]

        request = Poll(schema_version="certificates_v1", session_id=session_id, scopes=[KEY])
        assert not (await post("plan", request, Plan)).stores
        async with provider() as session:
            session.add(CertificatePolicy(device_id=device.id, enabled=True, stores=[KEY.store]))
            await session.commit()
        assert (await post("plan", request, Plan)).stores == [KEY.store]
        yield SimpleNamespace(provider=provider, post=post, http=http, request=request, next_job=next_job,
                              device_id=device.id, session_id=session_id,
                              auth={"Authorization": "Bearer " + issued.token})


async def test_agent_policy_and_minimized_outbox(tmp_path, monkeypatch):
    from pc_agent.certificates import providers

    settings = SimpleNamespace(data_root=tmp_path)
    session_id = uuid4()
    user = SimpleNamespace(store="windows_user_my", principal="synthetic-private-marker",
                           collect=lambda: ("complete", None, entries(1)))
    job_id, scope_id = uuid4(), uuid4()
    enabled = False
    attempts = 0

    async def post(action, message, cls):
        nonlocal attempts
        assert message.session_id == session_id
        assert user.principal not in message.model_dump_json()
        if action == "parts":
            attempts += 1
            if attempts == 1:
                raise TimeoutError
            from hashlib import sha256
            return cls(schema_version="certificate_ack_v1", scan_id=job_id, part_index=0,
                       digest=sha256(message.part.model_dump_json().encode()).hexdigest())
        assert action == "plan"
        jobs = []
        if message.scopes:
            key, = message.scopes
            assert key.store == user.store
            assert len(key.user_ref) == 64
            jobs.append(ScanJob(**key.model_dump(), scan_id=job_id, scope_id=scope_id, revision=1))
        return Plan(schema_version="certificates_v1", stores=[user.store] if enabled else [], jobs=jobs)

    monkeypatch.setattr(providers, "discover", lambda: pytest.fail("disabled policy"))
    assert not await poll(settings, session_id, post)
    root = tmp_path / "certificate-outbox"
    assert not root.exists()
    enabled = True
    monkeypatch.setattr(providers, "discover", lambda: [user])
    with pytest.raises(ValueError, match="deferred"):
        await poll(settings, session_id, post)
    pending, = root.glob("*.json")
    assert user.principal.encode() not in pending.read_bytes()
    user.collect = lambda: pytest.fail("must reuse observed bytes")
    assert await poll(settings, session_id, post)
    assert attempts == 2
    assert not pending.exists()
    enabled = False
    assert not await poll(settings, session_id, post)


async def test_restart_after_ack_loss_and_paged_read(device, tmp_path):
    job = await device.next_job()
    data = entries(500)
    scope = SimpleNamespace(collect=lambda: ("complete", None, data))

    async def lose_ack(action, message, cls):
        ack = await device.post(action, message, cls)
        if ack.part_index == 2:
            raise TimeoutError
        return ack

    with pytest.raises(TimeoutError):
        await transfer(job, scope, Outbox(tmp_path), device.session_id, lose_ack)
    Outbox(tmp_path).prune()  # A poll during logout cannot erase unacknowledged parts.
    scope.collect = lambda: pytest.fail("must not rescan")
    await transfer(job, scope, Outbox(tmp_path), device.session_id, device.post)
    assert not list(tmp_path.glob("*.json"))
    url = "/api/v1/certificate-inventory"
    summary = await device.http.get(url + "/scopes", headers=device.auth)
    assert summary.json()["data"][0]["last_complete"]["entry_count"] == 500
    cursor = None
    results = []
    for _ in range(5):
        page = await device.http.get(f"{url}/snapshots/{job.scan_id}/entries", headers=device.auth,
                                     params={"cursor": cursor} if cursor else {})
        results.extend(page.json()["data"])
        cursor = page.json()["next_cursor"]
    assert results == data and cursor is None


async def test_conflict_timeout_stale_and_retention(device):
    job = await device.next_job()

    async def send(part):
        return await device.post("parts", Delivery(session_id=device.session_id, part=part), None)

    def parts(job, count=33):
        return partition(job, ("complete", None, entries(count)), datetime.now(UTC))

    first, last = parts(job)
    assert await send(last) == await send(last) == await send(first) == 200
    second = await device.next_job()
    assert await send(first) == 409
    other = parts(second)[0]
    assert await send(other) == 200
    changed = other.model_copy(update={"entries": list(reversed(other.entries))})
    assert await send(changed) == 409
    assert await send(parts(second)[1]) == 409
    third = await device.next_job()
    assert await send(parts(third)[0]) == 200
    async with device.provider() as session:
        now = datetime.now(UTC)
        await retain_scans(session, now=now + timedelta(hours=25))
        await session.commit()
        assert (await session.get(CertificateScan, third.scan_id)).reason == "incomplete"
        assert not await session.get(CertificatePart, (third.scan_id, 0))
        assert (await session.get(CertificateScope, job.scope_id)).last_complete_id == job.scan_id
    fourth = await device.next_job()
    assert await send(parts(fourth, 0)[0]) == 200
    async with device.provider() as session:
        await retain_scans(session, now=now + timedelta(hours=47))
        assert (await session.get(CertificateScan, job.scan_id)).entries == entries(33)
        await retain_scans(session, now=now + timedelta(hours=50))
        await session.commit()
        assert (await session.get(CertificateScan, job.scan_id)).status == "expired"
        assert (await session.get(CertificateScan, fourth.scan_id)).entries == []


async def test_sessionless_marker_and_login(device):
    marker = ScopeKey(store="windows_user_my", user_ref=None)
    async with device.provider() as session:
        (await session.get(CertificatePolicy, device.device_id)).stores = [marker.store]
        await session.commit()
    request = device.request.model_copy(update={"scopes": [marker]})
    await device.post("plan", request, Plan)
    async with device.provider() as session:
        row = await session.scalar(select(CertificateScope).where(
            CertificateScope.device_id == device.device_id, CertificateScope.store == marker.store))
        row.next_due = datetime.now(UTC) - timedelta(seconds=2)
        await session.commit()
    job = (await device.post("plan", request, Plan)).jobs[0]
    part = partition(job, ("unavailable", "no_session", []), datetime.now(UTC))[0]
    assert await device.post("parts", Delivery(session_id=device.session_id, part=part), None) == 200
    url = "/api/v1/certificate-inventory/scopes"
    data = (await device.http.get(url, headers=device.auth)).json()["data"]
    marker_row, = [row for row in data if row["scope_id"] is None]
    assert set(marker_row) == {"device_id", "scope_id", "store", "user_ref", "last_attempt", "last_complete"}
    assert marker_row["store"] is None and marker_row["last_attempt"]["reason"] == "no_session"
    users = [ScopeKey(store=marker.store, user_ref=ref * 64) for ref in ("a", "b")]
    jobs = (await device.post("plan", request.model_copy(update={"scopes": users}), Plan)).jobs
    assert len(jobs) == 2 and jobs[0].scope_id != jobs[1].scope_id
    data = (await device.http.get(url, headers=device.auth)).json()["data"]
    assert all(row["scope_id"] for row in data)
    assert all(row["last_attempt"]["observed_at"] for row in data if row["user_ref"])


async def test_admission_replay_and_privacy(device, caplog):
    job = await device.next_job()
    calls = await asyncio.gather(*(device.post("plan", device.request, Plan) for _ in range(3)))
    assert all(plan.jobs == [job] for plan in calls)
    foreign = device.request.model_copy(update={"session_id": uuid4()})
    assert not (await device.post("plan", foreign, Plan)).stores
    response = await device.http.post("/agent/v1/certificates/plan",
        json={**device.request.model_dump(mode="json"), "device_id": "sensitive-marker"})
    assert response.status_code == 422 and "sensitive-marker" not in response.text + caplog.text
    for supported in (False, None, True):
        async with device.provider() as session:
            (await session.get(DeviceSession, device.session_id)).certificate_capable = supported
            if supported:
                (await session.get(CertificatePolicy, device.device_id)).enabled = False
            await session.commit()
        assert not (await device.post("plan", device.request, Plan)).jobs
