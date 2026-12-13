"""Policy integration with real recommendation ownership, terminal reports and worker locks."""

import asyncio
import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from alembic import command
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from endpoint_server.auth.admin_sessions import require_admin
from endpoint_server.db.models import (
    AuditEvent, Device, DeviceCredential, DeviceInstance, DeviceSession, UpdateBuild, UpdateTarget,
)
from endpoint_server.db.models.updates import CoreAutoPolicy
from endpoint_server.enrollment.linux_models import LinuxEnrollmentBinding
from endpoint_server.main import create_app
from endpoint_server.setup_updates.preparation import OBSERVER_BOOTSTRAP
from endpoint_server.updates.auto_policy import PolicyChange, configure_policy, schedule_core
from endpoint_server.updates.errors import UpdateConflict, UpdateRolloutBlocked
from endpoint_server.updates.service import record_ack, record_report
from tests.server.test_update_admin_api import _principal, _settings, session_provider  # noqa: F401 - shared fixture
from tests.server.test_update_postgresql import _alembic_config, isolated_update_migration_database_urls  # noqa: F401 - shared fixture


pytestmark = pytest.mark.usefixtures("preserve_migration_loggers")
NOW = datetime(2026, 12, 1, tzinfo=UTC)
LATER = NOW + timedelta(minutes=4)
WINDOWS = "windows_amd64"
ALT = "linux_amd64"


@pytest_asyncio.fixture
async def provider(session_provider):  # noqa: F811
    async with session_provider() as session:
        async with session.bind.begin() as conn:
            await conn.run_sync(lambda c: Device.metadata.create_all(
                c, tables=[CoreAutoPolicy.__table__, DeviceSession.__table__],
            ))
    return session_provider


def build_row(platform=WINDOWS, channel="canary"):
    return UpdateBuild(
        id=uuid4(), version="3.3.0", minimum_launcher_version="3.1.0", platform=platform, channel=channel,
        archive_type="zip" if platform == WINDOWS else "tar.gz", build_identifier="pilot-release",
        artifact_identifier="artifact", artifact_url="https://example.test/agent",
        artifact_name="agent.zip" if platform == WINDOWS else "agent.tar.gz",
        sha256_digest="1" * 64, size=4096,
    )


async def agent(db, platform=WINDOWS, *, bound=False, now=NOW, version="3.2.0"):
    device = Device(id=uuid4(), device_identifier=uuid4().hex)
    db.add(device)
    await db.flush()
    instance = DeviceInstance(
        id=uuid4(), device_id=device.id, instance_identifier=uuid4().hex, platform=platform,
        agent_version=version, launcher_version="3.2.0", last_seen_at=now,
    )
    credential = DeviceCredential(id=uuid4(), device_id=device.id, credential_identifier=uuid4().hex,
                                  token_digest=uuid4().hex)
    db.add_all([instance, credential])
    await db.flush()
    link = DeviceSession(
        device_id=device.id, device_instance_id=instance.id, session_identifier=f"gateway-{uuid4().hex}",
        created_at=now, last_seen_at=now, expires_at=now + timedelta(minutes=10),
    )
    db.add(link)
    if bound:
        db.add(LinuxEnrollmentBinding(
            enrollment_request_id=uuid4(), claim_id=uuid4(), credential_id=credential.id,
            native_release_id=uuid4(), claim_fingerprint_digest="2" * 64,
        ))
    await db.flush()
    return instance, link


def change(build, pilot=None, *, revision=0, enabled=True):
    return PolicyChange(platform=build.platform, build_id=build.id, expected_revision=revision,
                        enabled=enabled, max_parallel=1, pilot_device_id=pilot)


async def finish(db, device_id, *, failed=False, now=NOW):
    target = await db.scalar(select(UpdateTarget).where(UpdateTarget.device_id == device_id))
    params = dict(device_id=device_id, operation_id=target.operation_id, request_id="test", now=now)
    for status in ("requested", "scheduled"):
        await record_ack(db, acknowledgement={"schema_version": "agent_update_ack_v1", "status": status}, **params)
    await record_report(db, report={
        "schema_version": "agent_update_report_v1", "status": "failed" if failed else "applied",
        "report_key": "test-outcome", "reported_version": "3.2.0" if failed else "3.3.0",
        "safe_code": "launcher_apply_failed" if failed else "post_restart_handshake_confirmed",
    }, **params)


async def start(db, platform=WINDOWS):
    build = build_row(platform)
    db.add(build)
    pilot, link = await agent(db, platform, bound=platform == ALT)
    policy = await configure_policy(db, change(build, pilot.device_id), uuid4(), "start", now=NOW)
    await db.commit()
    return build, pilot, link, policy


async def assigned(db):
    return set(await db.scalars(select(UpdateTarget.device_id).where(UpdateTarget.status == "assigned")))


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", [WINDOWS, ALT])
async def test_active_pilot_then_stable_wss_then_limited_compatible_admission(provider, platform):
    async with provider() as db:
        build, pilot, link, policy = await start(db, platform)
        await schedule_core(db, platform, now=NOW)
        assert await assigned(db) == {pilot.device_id}
        await finish(db, pilot.device_id)
        # Fresh WSS with the old version or a newly reconnected session cannot pass.
        link.last_seen_at = LATER
        await schedule_core(db, platform, now=LATER)
        assert policy.stage == "stabilizing"
        pilot.agent_version = build.version
        link.created_at = LATER - timedelta(seconds=179)
        await schedule_core(db, platform, now=LATER)
        assert policy.stage == "stabilizing"
        link.created_at = LATER - timedelta(seconds=180)
        for version in ("3.3.0", "4.0.0", "unknown"):
            await agent(db, platform, bound=platform == ALT, now=LATER, version=version)
        old, _ = await agent(db, platform, bound=platform == ALT, now=LATER)
        old.launcher_version = "2.0.0"
        await agent(db, platform, bound=platform == ALT)  # stale
        if platform == ALT:
            await agent(db, platform, now=LATER)  # generic Linux without native binding
        valid = [(await agent(db, platform, bound=platform == ALT, now=LATER))[0] for _ in range(2)]
        await db.commit()
    async with provider() as db:
        await schedule_core(db, platform, now=LATER)
        chosen = await assigned(db)
        assert len(chosen) == 1 and chosen <= {item.device_id for item in valid}
        await schedule_core(db, platform, now=LATER)
        assert await assigned(db) == chosen
        await finish(db, chosen.pop(), failed=True, now=LATER)
        await schedule_core(db, platform, now=LATER)
        policy = await db.get(CoreAutoPolicy, platform)
        assert not policy.enabled and policy.stage == "failure"
        assert not await assigned(db)
        assert await db.scalar(select(AuditEvent.id).where(
            AuditEvent.actor_kind == "system", AuditEvent.action == "updates.target_assigned",
        ))


@pytest.mark.asyncio
async def test_pause_fences_new_assignments_and_revision_and_failed_pilot(provider):
    async with provider() as db:
        build, pilot, _, policy = await start(db)
        with pytest.raises(UpdateConflict):
            await configure_policy(db, change(build), uuid4(), "stale", now=NOW)
        await configure_policy(db, change(build, revision=1, enabled=False), uuid4(), "pause", now=NOW)
        await schedule_core(db, WINDOWS, now=NOW)
        assert policy.stage == "paused"
        await configure_policy(db, change(build, revision=2), uuid4(), "resume", now=NOW)
        await finish(db, pilot.device_id, failed=True)
        await schedule_core(db, WINDOWS, now=NOW)
        assert not policy.enabled and policy.stage == "pilot_failed"
        with pytest.raises(UpdateRolloutBlocked):
            await configure_policy(db, change(build, pilot.device_id, revision=4), uuid4(), "replay", now=NOW)


@pytest.mark.asyncio
async def test_setup_only_bridge_cannot_be_a_fleet_target(provider):
    async with provider() as db:
        bridge = build_row()
        bridge.build_identifier = OBSERVER_BOOTSTRAP
        db.add(bridge)
        with pytest.raises(UpdateRolloutBlocked, match="core_setup_only"):
            await configure_policy(db, change(bridge), uuid4(), "setup-only")


@pytest.mark.asyncio
async def test_admin_requires_scope_explicit_pilot_and_matching_channel(provider, monkeypatch, tmp_path):
    app = create_app(replace(_settings(), artifact_root=tmp_path), provider)
    revalidate = AsyncMock()
    monkeypatch.setattr("endpoint_server.updates.admin_routes.revalidate_admin", revalidate)
    async with provider() as db:
        build = build_row()
        build.artifact_url = f"{_settings().public_base_url}/agent/v1/updates/artifacts/{build.build_identifier}"
        build.sha256_digest = hashlib.sha256(b"a" * build.size).hexdigest()
        db.add(build)
        pilot, _ = await agent(db, now=datetime.now(UTC) - timedelta(seconds=5))
        await db.commit()
    path = "/api/admin/updates/automatic"
    body = change(build).model_dump(mode="json")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 12345)),
        base_url="https://endpoint.sosnadmin.local",
    ) as client:
        app.dependency_overrides[require_admin] = lambda: _principal([])
        assert (await client.post(path, json=body)).status_code == 403
        app.dependency_overrides[require_admin] = lambda: _principal(["updates:write"])
        (tmp_path / build.artifact_identifier).write_bytes(b"b" * build.size)
        assert (await client.post(path, json=body)).json()["detail"] == "core_artifact_unavailable"
        (tmp_path / build.artifact_identifier).write_bytes(b"a" * build.size)
        assert (await client.post(path, json=body)).json()["detail"] == "core_canary_not_successful"
        body["pilot_device_id"] = str(pilot.device_id)
        assert (await client.post(path, json=body)).json() == {"revision": 1}
        revalidate.assert_awaited_once()
        assert (await client.post(path, json=body)).status_code == 409
        assert (await client.get(path)).json()["data"][0]["stage"] == "pilot"
    async with provider() as db:
        alt = build_row(ALT, "stable")
        alt.build_identifier = "unsupported"
        db.add(alt)
        with pytest.raises(UpdateRolloutBlocked, match="alt_core_requires_canary_channel"):
            await configure_policy(db, change(alt), uuid4(), "alt")


def test_two_postgresql_workers_share_one_slot(isolated_update_migration_database_urls):  # noqa: F811
    url, _ = isolated_update_migration_database_urls
    command.upgrade(_alembic_config(url), "head")

    async def run():
        engine = create_async_engine(url)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with sessions() as db:
                build, pilot, link, _ = await start(db)
                await finish(db, pilot.device_id)
                pilot.agent_version, link.last_seen_at = build.version, LATER
                await agent(db, now=LATER)
                await agent(db, now=LATER)
                await db.commit()
            async with sessions() as first, sessions() as second:
                await schedule_core(first, WINDOWS, now=LATER)
                await asyncio.wait_for(schedule_core(second, WINDOWS, now=LATER), timeout=3)
                assert not await assigned(second)
                await first.commit()
                await schedule_core(second, WINDOWS, now=LATER)
                assert len(await assigned(second)) == 1
        finally:
            await engine.dispose()

    asyncio.run(run())
