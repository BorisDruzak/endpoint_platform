"""Domain behavior for immutable builds and controlled update rollouts."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
import hashlib
import json
import zipfile
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from endpoint_contracts import (
    AgentUpdateAcknowledgementV1,
    AgentUpdateReportV1,
    UpdateBuildManifestV1,
)
import endpoint_server.updates.service as update_service_module
from endpoint_server.db.models import (
    AuditEvent,
    Device,
    DeviceCredential,
    DeviceInstance,
    UpdateBuild,
    UpdateReport,
    UpdateRollout,
    UpdateTarget,
)
from endpoint_server.enrollment.linux_models import LinuxEnrollmentBinding
from endpoint_server.installation_lifecycle.linux_sources import LinuxNativeRelease
from endpoint_server.updates.errors import (
    UpdateConflict,
    UpdateNotFound,
    UpdateStateError,
    UpdateValidationError,
)
from endpoint_server.updates.service import (
    activate_rollout,
    complete_rollout,
    create_rollback_rollout,
    create_rollout,
    pause_rollout,
    recommendation_for_device,
    record_ack,
    record_report,
    register_build,
)


NOW = datetime(2026, 7, 29, 10, 0, tzinfo=UTC)
ADMIN_ID = uuid4()
VALID_MANIFEST = {
    "schema_version": "update_build_manifest_v1",
    "build_identifier": "endpoint-linux-2.0.0",
    "version": "2.0.0",
    "platform": "linux_amd64",
    "channel": "stable",
    "artifact_url": "https://releases.example.test/endpoint-linux-2.0.0.tar.gz",
    "artifact_name": "endpoint-linux-2.0.0.tar.gz",
    "archive_type": "tar.gz",
    "sha256": "1" * 64,
    "size": 4096,
    "release_notes": "Endpoint Platform 2.0.0",
}


def _windows_archive(root, version="3.2.83", minimum="3.2.82", name="runtime.zip"):
    contract = {"schema_version": 1, "version": version, "source_revision": "a" * 40,
        "minimum_launcher_version": minimum}
    contents = {"pc_agent.exe": b"compiled runtime fixture",
        "endpoint-runtime-contract.json": json.dumps(contract).encode()}
    bundle = {"schema_version": 1, "version": version, "source_revision": "a" * 40,
        "files": [{"path": key, "size": len(value), "sha256": hashlib.sha256(value).hexdigest()}
            for key, value in contents.items()]}
    path = root / name
    with zipfile.ZipFile(path, "w") as archive:
        for key, value in contents.items():
            archive.writestr(key, value)
        archive.writestr("endpoint-update-manifest.json", json.dumps(bundle))
    return {"platform": "windows_amd64", "version": version, "archive_type": "zip",
        "artifact_name": name, "artifact_url": f"https://releases.example.test/{name}",
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "size": path.stat().st_size,
        "minimum_launcher_version": minimum}


@pytest.mark.asyncio
async def test_windows_registration_requires_trusted_payload_root(session, tmp_path):
    manifest = _manifest(**_windows_archive(tmp_path))
    with pytest.raises(UpdateValidationError):
        await register_build(session, manifest, ADMIN_ID, "missing-root")
    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("defect", [None, "minimum", "missing_minimum", "hash", "size", "version"])
async def test_windows_registration_checks_actual_archive_before_persistence(session, tmp_path, defect):
    values = _windows_archive(tmp_path)
    if defect == "minimum":
        values["minimum_launcher_version"] = "3.2.83"
    elif defect == "missing_minimum":
        values["minimum_launcher_version"] = None
    elif defect == "hash":
        values["sha256"] = "f" * 64
    elif defect == "size":
        values["size"] += 1
    elif defect == "version":
        values["version"] = "3.2.84"
    if defect:
        with pytest.raises(UpdateValidationError):
            await register_build(session, _manifest(**values), ADMIN_ID, "invalid-archive", artifact_root=tmp_path)
        assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 0
    else:
        first = await register_build(session, _manifest(**values), ADMIN_ID, "first", artifact_root=tmp_path)
        # Exact immutable replay does not create or change a build even after archival.
        replay = await register_build(session, _manifest(**values), ADMIN_ID, "replay")
        assert replay.id == first.id


@pytest.mark.asyncio
async def test_windows_build_helper_distinguishes_omitted_from_explicit_null_floor(session):
    defaulted = await _build(session, platform="windows_amd64", version="3.2.83",
                             suffix="floor-default")
    assert defaulted.minimum_launcher_version == "1.0.0"
    with pytest.raises(ValueError, match="Windows fixture requires a package floor"):
        await _build(session, platform="windows_amd64", version="3.2.84",
                     suffix="floor-null", minimum_launcher_version=None)
    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 1


@pytest.mark.asyncio
async def test_windows_null_public_floor_cannot_register_modern_floor_bound_payload(session, tmp_path):
    values = _windows_archive(tmp_path, version="3.2.84", minimum="3.2.82")
    values["minimum_launcher_version"] = None
    with pytest.raises(UpdateValidationError):
        await register_build(session, _manifest(**values), ADMIN_ID,
                             "null-modern-floor", artifact_root=tmp_path)
    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 0


@pytest.mark.parametrize(
    ("field_name", "unsafe_value"),
    [
        ("report_key", "x" + "A" * 43),
        ("reported_version", "1.2.3+x" + "A" * 43),
    ],
)
def test_report_service_revalidates_constructed_contract_secret_fields(
    field_name: str,
    unsafe_value: str,
) -> None:
    """A bypassed Pydantic instance cannot persist an opaque device credential."""
    unsafe_values = {
        "schema_version": "agent_update_report_v1",
        "report_key": "safe-report-key",
        "status": "failed",
        "reported_version": "1.2.3",
        "safe_code": None,
    }
    unsafe_values[field_name] = unsafe_value
    unsafe = AgentUpdateReportV1.model_construct(**unsafe_values)

    with pytest.raises(UpdateValidationError, match="invalid update report"):
        update_service_module._report(unsafe)


@pytest_asyncio.fixture
async def session(tmp_path) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        __import__('endpoint_server.setup_updates.models', fromlist=['SetupAssignment']).SetupAssignment.__table__,
        __import__('endpoint_server.setup_updates.models', fromlist=['SetupPreparation']).SetupPreparation.__table__,
        Device.metadata.tables["installation_states"], Device.__table__,
        DeviceInstance.__table__, DeviceCredential.__table__, LinuxEnrollmentBinding.__table__, LinuxNativeRelease.__table__,
        UpdateBuild.__table__,
        UpdateRollout.__table__,
        UpdateTarget.__table__,
        UpdateReport.__table__,
        AuditEvent.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync_connection: Device.metadata.create_all(
                sync_connection,
                tables=tables,
            )
        )
        # SQLite ignores the PostgreSQL predicate and would otherwise turn the
        # production partial index into an all-history uniqueness constraint.
        await connection.execute(text("DROP INDEX uq_update_targets_active_device"))
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as database_session:
        database_session.info["artifact_root"] = tmp_path
        yield database_session
    await engine.dispose()


def _manifest(**overrides: object) -> UpdateBuildManifestV1:
    return UpdateBuildManifestV1.model_validate({**VALID_MANIFEST, **overrides})


async def _device(session: AsyncSession, suffix: str) -> Device:
    record = Device(
        id=uuid4(),
        device_identifier=f"device-{suffix}",
        display_name=f"Device {suffix}",
        retired_at=None,
    )
    session.add(record)
    await session.flush()
    return record


_OMITTED_FLOOR = object()


async def _build(
    session: AsyncSession,
    *,
    version: str = "2.0.0",
    platform: str = "linux_amd64",
    channel: str = "stable",
    suffix: str = "current",
    minimum_launcher_version: str | None | object = _OMITTED_FLOOR,
) -> UpdateBuild:
    effective_minimum = (
        ("1.0.0" if platform == "windows_amd64" else None)
        if minimum_launcher_version is _OMITTED_FLOOR
        else minimum_launcher_version
    )
    if platform == "windows_amd64" and effective_minimum is None:
        raise ValueError("Windows fixture requires a package floor")
    archive_type = "zip" if platform == "windows_amd64" else "tar.gz"
    artifact_name = f"endpoint-{suffix}.{archive_type}"
    artifact_values = (_windows_archive(session.info["artifact_root"], version,
        effective_minimum, artifact_name)
        if platform == "windows_amd64" else {})
    return await register_build(
        session,
        _manifest(**{
            "build_identifier": f"endpoint-{suffix}", "version": version,
            "platform": platform, "channel": channel,
            "artifact_url": f"https://releases.example.test/{artifact_name}",
            "artifact_name": artifact_name, "archive_type": archive_type,
            "sha256": ("2" if suffix == "old" else "1") * 64,
            "minimum_launcher_version": effective_minimum,
            **artifact_values,
        }),
        ADMIN_ID,
        f"register-{suffix}",
        now=NOW,
        artifact_root=session.info["artifact_root"],
    )


async def _instance(
    session: AsyncSession,
    device: Device,
    launcher_version: str | None,
    *,
    instance_id: UUID | None = None,
    seen_at: datetime = NOW,
    agent_version: str = "3.2.82",
    platform: str | None = None,
) -> DeviceInstance:
    instance = DeviceInstance(
        id=instance_id or uuid4(), device_id=device.id,
        instance_identifier=uuid4().hex, agent_version=agent_version, platform=platform,
        last_seen_at=seen_at,
        launcher_version=launcher_version,
    )
    session.add(instance)
    await session.flush()
    return instance


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["linux_amd64", "windows_amd64"])
@pytest.mark.parametrize(("launcher", "allowed"), [
    ("3.2.81", False), ("3.2.82", True), (None, False),
    ("invalid", False), ("3.02.82", False), ("3.2.82-rc.1", False),
    ("3.2.82+build.1", True),
])
async def test_core83_requires_reported_foundation82(session, platform, launcher, allowed):
    build = await _build(
        session, version="3.2.83", platform=platform, minimum_launcher_version="3.2.82",
    )
    device = await _device(session, "foundation")
    await _instance(session, device, launcher)
    if not allowed:
        code = "core_target_foundation_unknown" if launcher in {None, "invalid", "3.02.82"} else "core_target_foundation_too_old"
        with pytest.raises(UpdateStateError, match=code):
            await create_rollout(session, build.id, "canary", [device.id], None,
                                 ADMIN_ID, "foundation-rollout", now=NOW)
        assert await session.scalar(select(func.count()).select_from(UpdateTarget)) == 0
        return
    await create_rollout(session, build.id, "canary", [device.id], None,
                         ADMIN_ID, "foundation-rollout", now=NOW)
    recommendation = await recommendation_for_device(session, device.id, platform)
    assert (recommendation is not None) is allowed
    if recommendation is not None:
        assert recommendation.version == "3.2.83"
        assert "minimum_launcher_version" not in recommendation.model_dump()


@pytest.mark.asyncio
@pytest.mark.parametrize("equal_seen", [False, True])
async def test_latest_unknown_foundation_does_not_reuse_older_known_instance(session, equal_seen):
    build = await _build(session, version="3.2.83", minimum_launcher_version="3.2.82")
    device = await _device(session, "latest")
    await _instance(session, device, "3.2.82", instance_id=UUID(int=1))
    await _instance(session, device, None, instance_id=UUID(int=2),
                    seen_at=NOW if equal_seen else NOW + timedelta(seconds=1))
    with pytest.raises(UpdateStateError, match="core_target_foundation_unknown"):
        await create_rollout(session, build.id, "canary", [device.id], None,
                             ADMIN_ID, "latest-rollout", now=NOW)


@pytest.mark.asyncio
async def test_missing_instance_cannot_receive_foundation_gated_build(session):
    build = await _build(session, version="3.2.83", minimum_launcher_version="3.2.82")
    device = await _device(session, "missing-instance")
    with pytest.raises(UpdateStateError, match="core_target_foundation_unknown"):
        await create_rollout(session, build.id, "canary", [device.id], None,
                             ADMIN_ID, "missing-rollout", now=NOW)


@pytest.mark.asyncio
@pytest.mark.parametrize(("installed", "platform", "code"), [
    ("1.0.0", "windows_amd64", "core_target_platform_mismatch"),
    ("2.0.0+build.1", "linux_amd64", "core_target_version_already_installed"),
    ("2.1.0", "linux_amd64", "core_target_requires_newer_build"),
    ("unknown", "linux_amd64", "core_target_version_unknown"),
])
async def test_rollout_checks_latest_report_before_assigning_any_targets(session, installed, platform, code):
    build = await _build(session)
    eligible = await _device(session, "eligible")
    blocked = await _device(session, "blocked")
    await _instance(session, blocked, None, agent_version="1.0.0", platform="linux_amd64")
    await _instance(session, blocked, None, agent_version=installed, platform=platform,
                    seen_at=NOW + timedelta(seconds=1))
    with pytest.raises(UpdateStateError, match=code):
        await create_rollout(session, build.id, "canary", [eligible.id, blocked.id], None,
                             ADMIN_ID, "reject-rollout", now=NOW)

    assert await session.scalar(select(func.count()).select_from(UpdateRollout)) == 0
    assert await session.scalar(select(func.count()).select_from(UpdateTarget)) == 0
    assert await session.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.action.in_(("updates.rollout_created", "updates.target_assigned")))) == 0
    await create_rollout(session, build.id, "canary", [eligible.id], None,
                         ADMIN_ID, "valid-rollout", now=NOW)


@pytest.mark.asyncio
async def test_foundation83_allows_rollback_to_core82(session):
    trigger = await _build(session, version="3.2.83", suffix="trigger")
    rollback = await _build(session, version="3.2.82", suffix="rollback",
                            minimum_launcher_version="3.2.82")
    device = await _device(session, "rollback-foundation")
    await _instance(session, device, "3.2.83")
    rollout = await create_rollout(session, trigger.id, "canary", [device.id], None,
                                   ADMIN_ID, "trigger-rollout", now=NOW)
    await _instance(session, device, "3.2.83", agent_version="3.2.83", seen_at=NOW + timedelta(seconds=1))
    target = await session.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id))
    target.status = "applied"
    target.terminal_at = NOW
    await session.flush()
    await create_rollback_rollout(session, rollout.id, rollback.id, [device.id],
                                  "core rollback", ADMIN_ID, "rollback-rollout", now=NOW)
    recommendation = await recommendation_for_device(session, device.id, "linux_amd64")
    assert recommendation.version == "3.2.82"


@pytest.mark.asyncio
async def test_null_foundation_requirement_preserves_canary79(session):
    build = await _build(session, version="3.2.79", channel="canary")
    device = await _device(session, "legacy-foundation")
    await create_rollout(session, build.id, "canary", [device.id], None,
                         ADMIN_ID, "legacy-rollout", now=NOW)
    recommendation = await recommendation_for_device(session, device.id, "linux_amd64")
    assert recommendation.version == "3.2.79"
    assert "minimum_launcher_version" not in recommendation.model_dump()


@pytest.mark.asyncio
async def test_stable_rollout_rejects_native_alt_while_preserving_existing_assignment(session):
    stable = await _build(session)
    canary = await _build(session, channel="canary", suffix="supported-alt")
    alt = await _device(session, "native-alt")
    existing_alt = await _device(session, "legacy-assigned-alt")
    other_linux = await _device(session, "other-linux")
    for device in (alt, existing_alt, other_linux):
        await _instance(session, device, None, agent_version="1.0.0", platform="linux_amd64")

    await create_rollout(session, stable.id, "canary", [existing_alt.id], None,
                         ADMIN_ID, "existing-stable-assignment", now=NOW)
    for device in (alt, existing_alt, other_linux):
        credential = DeviceCredential(id=uuid4(), device_id=device.id,
            credential_identifier="initial", token_digest=uuid4().hex)
        session.add(credential)
        if device is not other_linux:
            session.add(LinuxEnrollmentBinding(enrollment_request_id=uuid4(), native_release_id=uuid4(),
                claim_id=uuid4(), credential_id=credential.id, claim_fingerprint_digest="4" * 64))
    await session.flush()

    with pytest.raises(UpdateStateError, match="alt_core_requires_canary_channel"):
        await create_rollout(session, stable.id, "canary", [alt.id, other_linux.id], None,
                             ADMIN_ID, "blocked-alt-stable-assignment", now=NOW)
    await create_rollout(session, stable.id, "canary", [other_linux.id], None,
                         ADMIN_ID, "valid-linux-stable-assignment", now=NOW)
    await create_rollout(session, canary.id, "canary", [alt.id], None,
                         ADMIN_ID, "valid-alt-canary-assignment", now=NOW)
    assert (await recommendation_for_device(session, existing_alt.id, "linux_amd64")).channel == "stable"


@pytest.mark.asyncio
async def test_build_minimum_foundation_is_immutable_and_projected(session):
    from endpoint_server.updates.admin_routes import _build_response, _safe_build
    manifest = _manifest(minimum_launcher_version="3.2.82")
    first = await register_build(session, manifest, ADMIN_ID, "min-first", now=NOW)
    replay = await register_build(session, manifest, ADMIN_ID, "min-replay", now=NOW)
    assert first.id == replay.id
    assert first.minimum_launcher_version == "3.2.82"
    assert _build_response(first).minimum_launcher_version == "3.2.82"
    assert _safe_build(first)["minimum_launcher_version"] == "3.2.82"
    for minimum in ("3.2.83", None):
        with pytest.raises(UpdateConflict):
            await register_build(session, _manifest(minimum_launcher_version=minimum),
                                 ADMIN_ID, "min-conflict", now=NOW)


@pytest.mark.asyncio
async def test_registration_revalidates_constructed_foundation_requirement(session):
    manifest = _manifest().model_copy(update={"minimum_launcher_version": "3.02.82"})
    with pytest.raises(UpdateValidationError, match="invalid immutable build manifest"):
        await register_build(session, manifest, ADMIN_ID, "invalid-foundation", now=NOW)
    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 0


@pytest.mark.asyncio
async def test_conflicting_manifest_cannot_replace_existing_build(
    session: AsyncSession,
) -> None:
    """Changing an immutable digest must fail while an exact replay is idempotent."""
    first = await register_build(
        session,
        _manifest(),
        ADMIN_ID,
        "req-build-a",
        now=NOW,
    )
    replay = await register_build(
        session,
        _manifest(),
        ADMIN_ID,
        "req-build-replay",
        now=NOW,
    )

    assert replay.id == first.id
    with pytest.raises(UpdateConflict):
        await register_build(
            session,
            _manifest(sha256="f" * 64),
            ADMIN_ID,
            "req-build-conflict",
            now=NOW,
        )

    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 1
    audits = (
        await session.scalars(
            select(AuditEvent).where(AuditEvent.action == "updates.build_registered")
        )
    ).all()
    assert len(audits) == 1
    assert audits[0].details == {
        "build_identifier": "endpoint-linux-2.0.0",
        "channel": "stable",
        "platform": "linux_amd64",
        "version": "2.0.0",
    }
    assert "artifact_url" not in audits[0].details
    assert "sha256" not in audits[0].details


@pytest.mark.asyncio
async def test_build_and_audit_remain_uncommitted_for_caller_atomicity(
    session: AsyncSession,
) -> None:
    """Rolling back the caller transaction must remove both state and audit."""
    await register_build(
        session,
        _manifest(),
        ADMIN_ID,
        "req-rollback",
        now=NOW,
    )
    await session.rollback()

    assert await session.scalar(select(func.count()).select_from(UpdateBuild)) == 0
    assert await session.scalar(select(func.count()).select_from(AuditEvent)) == 0


@pytest.mark.asyncio
async def test_assignment_and_partial_audit_are_rolled_back_together(
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An audit failure mid-assignment must leave no rollout or target state."""
    build = await _build(session)
    device = await _device(session, "audit-failure")
    await session.commit()
    original_append = update_service_module.append_audit_event
    calls = 0

    async def fail_second_audit(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected update audit failure")
        return await original_append(*args, **kwargs)

    monkeypatch.setattr(
        update_service_module,
        "append_audit_event",
        fail_second_audit,
    )
    with pytest.raises(RuntimeError, match="injected update audit failure"):
        await create_rollout(
            session,
            build.id,
            "canary",
            [device.id],
            "audit failure",
            ADMIN_ID,
            "req-audit-failure",
            now=NOW,
        )
    await session.rollback()

    assert await session.scalar(select(func.count()).select_from(UpdateRollout)) == 0
    assert await session.scalar(select(func.count()).select_from(UpdateTarget)) == 0
    assert (
        await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.action.like("updates.rollout_%"))
        )
        == 0
    )
    assert (
        await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.action == "updates.target_assigned")
        )
        == 0
    )


@pytest.mark.asyncio
async def test_bulk_requires_completed_canary_for_same_build(
    session: AsyncSession,
) -> None:
    """Removing the completed-canary gate would permit an untested bulk release."""
    build = await _build(session)
    device = await _device(session, "canary")

    with pytest.raises(UpdateStateError):
        await create_rollout(
            session,
            build.id,
            "bulk",
            [device.id],
            "release",
            ADMIN_ID,
            "req-bulk-early",
            now=NOW,
        )

    canary = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        "canary validation",
        ADMIN_ID,
        "req-canary",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == canary.id)
    )
    assert target is not None
    await record_ack(
        session,
        device_id=device.id,
        operation_id=target.operation_id,
        acknowledgement=AgentUpdateAcknowledgementV1(
            schema_version="agent_update_ack_v1",
            status="requested",
        ),
        request_id="req-ack-requested",
        now=NOW,
    )
    await record_ack(
        session,
        device_id=device.id,
        operation_id=target.operation_id,
        acknowledgement=AgentUpdateAcknowledgementV1(
            schema_version="agent_update_ack_v1",
            status="scheduled",
        ),
        request_id="req-ack-scheduled",
        now=NOW,
    )
    await record_report(
        session,
        device_id=device.id,
        operation_id=target.operation_id,
        report=AgentUpdateReportV1(
            schema_version="agent_update_report_v1",
            report_key="canary-result",
            status="applied",
            reported_version="2.0.0",
        ),
        request_id="req-canary-result",
        now=NOW,
    )
    await complete_rollout(
        session,
        canary.id,
        ADMIN_ID,
        "req-canary-complete",
        now=NOW,
    )

    bulk_device = await _device(session, "bulk")
    bulk = await create_rollout(
        session,
        build.id,
        "bulk",
        [bulk_device.id],
        "release",
        ADMIN_ID,
        "req-bulk",
        now=NOW,
    )
    assert bulk.mode == "bulk"
    assert bulk.status == "active"


@pytest.mark.asyncio
@pytest.mark.parametrize("later_statuses", [("failed",), ("applied", "rolled_back"), (None,)])
async def test_later_unsuccessful_canary_blocks_bulk_even_after_an_earlier_success(session, later_statuses):
    build = await _build(session)

    async def run_canary(statuses, now):
        devices = [await _device(session, uuid4().hex) for _ in statuses]
        rollout = await create_rollout(session, build.id, "canary", [device.id for device in devices],
                                       None, ADMIN_ID, "gate-canary", now=now)
        for device, status in zip(devices, statuses, strict=True):
            if status is None:
                continue
            target = await session.scalar(select(UpdateTarget).where(
                UpdateTarget.rollout_id == rollout.id, UpdateTarget.device_id == device.id))
            for phase in ("requested", "scheduled"):
                await record_ack(session, device_id=device.id, operation_id=target.operation_id,
                                 acknowledgement={"schema_version": "agent_update_ack_v1", "status": phase},
                                 request_id=f"canary-{phase}", now=now)
            await record_report(session, device_id=device.id, operation_id=target.operation_id,
                                report={"schema_version": "agent_update_report_v1", "report_key": "gate-result",
                                        "status": status, "reported_version": "2.0.0", "safe_code": None},
                                request_id="gate-result", now=now)
        return rollout

    await run_canary(("applied",), NOW)
    later = await run_canary(later_statuses, NOW + timedelta(minutes=1))
    assert later.status == ("active" if None in later_statuses else "completed")
    device = await _device(session, "bulk-gated")
    with pytest.raises(UpdateStateError, match="core_canary_not_successful"):
        await create_rollout(session, build.id, "bulk", [device.id], None,
                             ADMIN_ID, "gate-bulk", now=NOW + timedelta(minutes=2))

    await run_canary(("applied",), NOW + timedelta(minutes=3))
    await create_rollout(session, build.id, "bulk", [device.id], None,
                         ADMIN_ID, "gate-bulk-recovery", now=NOW + timedelta(minutes=4))


@pytest.mark.asyncio
async def test_second_active_assignment_is_rejected_before_target_creation(
    session: AsyncSession,
) -> None:
    """A device must never own two active update operations."""
    first_build = await _build(session, suffix="current")
    second_build = await _build(
        session,
        version="2.1.0",
        channel="canary",
        suffix="next",
    )
    device = await _device(session, "exclusive")
    await create_rollout(
        session,
        first_build.id,
        "canary",
        [device.id],
        "first assignment",
        ADMIN_ID,
        "req-first",
        now=NOW,
    )

    with pytest.raises(UpdateConflict):
        await create_rollout(
            session,
            second_build.id,
            "canary",
            [device.id],
            "conflicting assignment",
            ADMIN_ID,
            "req-second",
            now=NOW,
        )

    assert await session.scalar(select(func.count()).select_from(UpdateTarget)) == 1


@pytest.mark.asyncio
async def test_rollback_is_new_older_compatible_rollout_with_trigger_reason(
    session: AsyncSession,
) -> None:
    """Rollback must preserve the trigger and select a different older build."""
    current = await _build(session, version="2.0.0", suffix="current")
    older = await _build(session, version="1.9.1", suffix="old")
    incompatible = await _build(
        session,
        version="1.8.0",
        platform="windows_amd64",
        suffix="windows",
    )
    trigger_device = await _device(session, "trigger")
    second_trigger_device = await _device(session, "trigger-two")
    foreign_device = await _device(session, "foreign-rollback")
    trigger = await create_rollout(
        session,
        current.id,
        "canary",
        [trigger_device.id, second_trigger_device.id],
        "detected regression",
        ADMIN_ID,
        "req-trigger",
        now=NOW,
    )
    trigger_targets = (
        await session.scalars(
            select(UpdateTarget)
            .where(UpdateTarget.rollout_id == trigger.id)
            .order_by(UpdateTarget.device_id)
        )
    ).all()
    assert len(trigger_targets) == 2
    for index, target in enumerate(trigger_targets):
        await record_report(
            session,
            device_id=target.device_id,
            operation_id=target.operation_id,
            report=AgentUpdateReportV1(
                schema_version="agent_update_report_v1",
                report_key=f"trigger-failure-{index}",
                status="failed",
                reported_version="2.0.0",
                safe_code="update.failed",
            ),
            request_id=f"req-trigger-failure-{index}",
            now=NOW,
        )

    with pytest.raises(UpdateStateError):
        await create_rollback_rollout(
            session,
            trigger.id,
            current.id,
            [trigger_device.id],
            "same build is not a rollback",
            ADMIN_ID,
            "req-same",
            now=NOW,
        )
    with pytest.raises(UpdateStateError):
        await create_rollback_rollout(
            session,
            trigger.id,
            incompatible.id,
            [trigger_device.id],
            "foreign platform",
            ADMIN_ID,
            "req-incompatible",
            now=NOW,
        )
    with pytest.raises(UpdateStateError):
        await create_rollback_rollout(
            session,
            trigger.id,
            older.id,
            [foreign_device.id],
            "foreign device is not affected",
            ADMIN_ID,
            "req-foreign-device",
            now=NOW,
        )
    with pytest.raises(UpdateValidationError):
        await create_rollback_rollout(
            session,
            trigger.id,
            older.id,
            [],
            "empty affected set",
            ADMIN_ID,
            "req-empty-targets",
            now=NOW,
        )

    draft_trigger = UpdateRollout(
        id=uuid4(),
        rollout_identifier=f"draft-trigger-{uuid4().hex}",
        build_id=current.id,
        mode="canary",
        reason=None,
        status="draft",
        started_at=None,
        paused_at=None,
        completed_at=None,
        cancelled_at=None,
    )
    session.add(draft_trigger)
    await session.flush()
    with pytest.raises(UpdateStateError):
        await create_rollback_rollout(
            session,
            draft_trigger.id,
            older.id,
            [trigger_device.id],
            "draft has no affected devices",
            ADMIN_ID,
            "req-draft-trigger",
            now=NOW,
        )

    cancelled_trigger = UpdateRollout(
        id=uuid4(),
        rollout_identifier=f"cancelled-trigger-{uuid4().hex}",
        build_id=current.id,
        mode="canary",
        reason=None,
        status="cancelled",
        started_at=NOW,
        paused_at=None,
        completed_at=None,
        cancelled_at=NOW,
    )
    session.add(cancelled_trigger)
    await session.flush()
    with pytest.raises(UpdateStateError):
        await create_rollback_rollout(
            session,
            cancelled_trigger.id,
            older.id,
            [trigger_device.id],
            "legacy trigger has no targets",
            ADMIN_ID,
            "req-targetless-cancelled",
            now=NOW,
        )
    assert (
        await session.scalar(
            select(func.count())
            .select_from(UpdateRollout)
            .where(UpdateRollout.mode == "rollback")
        )
        == 0
    )
    assert (
        await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.action == "updates.rollout_created",
                AuditEvent.details["mode"].as_string() == "rollback",
            )
        )
        == 0
    )

    rollback = await create_rollback_rollout(
        session,
        trigger.id,
        older.id,
        [trigger_device.id],
        "restore last known good",
        ADMIN_ID,
        "req-rollback",
        now=NOW,
    )
    assert rollback.mode == "rollback"
    assert rollback.build_id == older.id
    assert str(trigger.id) in (rollback.reason or "")
    assert trigger.rollout_identifier not in (rollback.reason or "")
    assert "restore last known good" in (rollback.reason or "")
    assert rollback.status == "active"
    rollback_targets = (
        await session.scalars(
            select(UpdateTarget).where(UpdateTarget.rollout_id == rollback.id)
        )
    ).all()
    assert [target.device_id for target in rollback_targets] == [trigger_device.id]


@pytest.mark.asyncio
async def test_recommendation_is_device_platform_and_rollout_scoped(
    session: AsyncSession,
) -> None:
    """A foreign device or platform must not learn an active operation."""
    build = await _build(session)
    assigned = await _device(session, "assigned")
    foreign = await _device(session, "foreign")
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [assigned.id],
        "safe canary reason",
        ADMIN_ID,
        "req-recommendation",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id)
    )
    assert target is not None

    recommendation = await recommendation_for_device(
        session,
        assigned.id,
        "linux_amd64",
        NOW,
    )
    assert recommendation is not None
    assert recommendation.operation_id == UUID(target.operation_id)
    assert recommendation.sha256 == "1" * 64
    assert recommendation.reason == "safe canary reason"
    assert (
        await recommendation_for_device(
            session,
            foreign.id,
            "linux_amd64",
            NOW,
        )
        is None
    )
    assert (
        await recommendation_for_device(
            session,
            assigned.id,
            "windows_amd64",
            NOW,
        )
        is None
    )

    await pause_rollout(
        session,
        rollout.id,
        ADMIN_ID,
        "req-pause",
        now=NOW,
    )
    assert (
        await recommendation_for_device(
            session,
            assigned.id,
            "linux_amd64",
            NOW,
        )
        is None
    )


@pytest.mark.asyncio
async def test_activate_only_resumes_paused_rollout_with_same_targets(
    session: AsyncSession,
) -> None:
    """Activation must not turn an internal targetless draft into live work."""
    build = await _build(session)
    device = await _device(session, "resume")
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        "resume boundary",
        ADMIN_ID,
        "req-create-resume",
        now=NOW,
    )
    target_ids = set(
        (
            await session.scalars(
                select(UpdateTarget.id).where(UpdateTarget.rollout_id == rollout.id)
            )
        ).all()
    )
    await pause_rollout(
        session,
        rollout.id,
        ADMIN_ID,
        "req-pause-resume",
        now=NOW,
    )
    resumed = await activate_rollout(
        session,
        rollout.id,
        ADMIN_ID,
        "req-resume",
        now=NOW,
    )
    assert resumed.status == "active"
    assert (
        set(
            (
                await session.scalars(
                    select(UpdateTarget.id).where(UpdateTarget.rollout_id == rollout.id)
                )
            ).all()
        )
        == target_ids
    )

    draft = UpdateRollout(
        id=uuid4(),
        rollout_identifier=f"draft-{uuid4().hex}",
        build_id=build.id,
        mode="canary",
        reason=None,
        status="draft",
        started_at=None,
        paused_at=None,
        completed_at=None,
        cancelled_at=None,
    )
    session.add(draft)
    draft_device = await _device(session, "draft")
    session.add(
        UpdateTarget(
            id=uuid4(),
            rollout_id=draft.id,
            device_id=draft_device.id,
            target_identifier=f"draft-target-{uuid4().hex}",
            operation_id=str(uuid4()),
            status="assigned",
            assigned_at=NOW,
            requested_at=None,
            scheduled_at=None,
            terminal_at=None,
            safe_reason=None,
            updated_at=NOW,
        )
    )
    await session.flush()
    with pytest.raises(UpdateStateError):
        await activate_rollout(
            session,
            draft.id,
            ADMIN_ID,
            "req-draft-activation",
            now=NOW,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason",
    (
        "operator's approved rollback",
        "approved by R&D",
        "incident #123",
    ),
)
async def test_bounded_operator_prose_is_preserved_without_rewriting(
    session: AsyncSession,
    reason: str,
) -> None:
    """Removing contract-valid punctuation would reject ordinary operator prose."""
    build = await _build(session)
    device = await _device(session, f"prose-{uuid4().hex}")

    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        reason,
        ADMIN_ID,
        "req-operator-prose",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id)
    )
    audit = await session.scalar(
        select(AuditEvent).where(
            AuditEvent.action == "updates.rollout_created",
            AuditEvent.object_identifier == str(rollout.id),
        )
    )

    assert rollout.reason == reason
    assert target is not None
    assert target.safe_reason == reason
    assert audit is not None
    assert audit.details["reason"] == reason


@pytest.mark.asyncio
async def test_nonterminal_rollout_cannot_complete_and_unsafe_reason_is_rejected(
    session: AsyncSession,
) -> None:
    """Completion must not imply success, and raw path/token text must not persist."""
    build = await _build(session)
    device = await _device(session, "terminal-gate")
    hostile_reasons = (
        "C" * 43,
        "D" * 43,
        "rollback /",
        "failed-/var/lib/endpoint/state.json",
        "{}",
        "[]",
        "access_token=abc123",
        "log_output=agent dump",
        "stacktrace follows",
        "pending.update.json payload",
        "password abc123",
        "cookie abc123",
        r"failed at C:\agent\pending_update.json",
        "failed at C:/agent/pending_update.json",
        "failed at C:/",
        "failed at /",
        "failed at /home/agent/endpoint.tar.gz",
        "failed at /opt/endpoint/archive.zip",
        r"failed at \\server\share\endpoint.zip",
        "failed at //server/share/endpoint.zip",
        "artifact endpoint-agent.zip was rejected",
        "pending_update payload was malformed",
        '{"operation_id":"raw-operation","status":"scheduled"}',
        "Bearer raw-token was rejected",
        "raw log follows",
        "stdout captured",
    )
    for index, hostile_reason in enumerate(hostile_reasons):
        with pytest.raises(UpdateValidationError):
            await create_rollout(
                session,
                build.id,
                "canary",
                [device.id],
                hostile_reason,
                ADMIN_ID,
                f"req-unsafe-reason-{index}",
                now=NOW,
            )
    assert await session.scalar(select(func.count()).select_from(UpdateRollout)) == 0
    assert await session.scalar(select(func.count()).select_from(UpdateTarget)) == 0
    unsafe_audits = (
        await session.scalars(
            select(AuditEvent).where(
                AuditEvent.action.in_(
                    ("updates.rollout_created", "updates.target_assigned")
                )
            )
        )
    ).all()
    assert unsafe_audits == []
    with pytest.raises(UpdateValidationError):
        await register_build(
            session,
            _manifest(build_identifier="unsafe-actor-build", version="2.0.1"),
            "Bearer raw-admin-session",
            "req-unsafe-actor",
            now=NOW,
        )
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        "terminal gate",
        ADMIN_ID,
        "req-terminal-gate",
        now=NOW,
    )
    with pytest.raises(UpdateStateError):
        await complete_rollout(
            session,
            rollout.id,
            ADMIN_ID,
            "req-premature-complete",
            now=NOW,
        )


@pytest.mark.asyncio
async def test_build_registration_rejects_sensitive_release_notes_before_persistence(
    session: AsyncSession,
) -> None:
    """Raw credentials and diagnostics must not survive as immutable build metadata."""
    hostile_release_notes = (
        "C" * 43,
        "D" * 43,
        "Bearer raw-release-secret",
        r"failed at C:\agent\pending_update.json",
        "traceback follows",
        "raw log follows",
        '{"operation_id":"raw-operation","status":"scheduled"}',
        "archive endpoint-agent.zip",
    )
    for index, release_notes in enumerate(hostile_release_notes):
        with pytest.raises(UpdateValidationError):
            await register_build(
                session,
                {**VALID_MANIFEST, "release_notes": release_notes},
                ADMIN_ID,
                f"unsafe-release-notes-{index}",
                now=NOW,
            )

    assert await session.scalar(select(UpdateBuild.id)) is None
    assert await session.scalar(select(AuditEvent.id)) is None


@pytest.mark.asyncio
async def test_build_registration_preserves_multiline_safe_release_notes(
    session: AsyncSession,
) -> None:
    """Security validation must not erase ordinary public release prose."""
    release_notes = (
        "Improves update verification.\n"
        "- Adds retry handling\n"
        "- Preserves rollback state"
    )

    build = await register_build(
        session,
        {**VALID_MANIFEST, "release_notes": release_notes},
        ADMIN_ID,
        "safe-release-notes",
        now=NOW,
    )

    assert build.release_notes == release_notes


@pytest.mark.asyncio
async def test_ack_and_report_are_monotonic_idempotent_and_device_bound(
    session: AsyncSession,
) -> None:
    """Removing transition/idempotency checks would allow replay or downgrade."""
    build = await _build(session)
    assigned = await _device(session, "state")
    foreign = await _device(session, "state-foreign")
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [assigned.id],
        "state transitions",
        ADMIN_ID,
        "req-state",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id)
    )
    assert target is not None
    requested = AgentUpdateAcknowledgementV1(
        schema_version="agent_update_ack_v1",
        status="requested",
    )
    scheduled = AgentUpdateAcknowledgementV1(
        schema_version="agent_update_ack_v1",
        status="scheduled",
    )

    with pytest.raises(UpdateStateError):
        await record_ack(
            session,
            device_id=assigned.id,
            operation_id=target.operation_id,
            acknowledgement=scheduled,
            request_id="req-skipped-ack",
            now=NOW,
        )
    with pytest.raises(UpdateNotFound):
        await record_ack(
            session,
            device_id=foreign.id,
            operation_id=target.operation_id,
            acknowledgement=requested,
            request_id="req-foreign-ack",
            now=NOW,
        )

    first_requested = await record_ack(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        acknowledgement=requested,
        request_id="req-requested",
        now=NOW,
    )
    replay_requested = await record_ack(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        acknowledgement=requested,
        request_id="req-requested-replay",
        now=NOW,
    )
    assert replay_requested.id == first_requested.id
    assert target.status == "requested"
    await record_ack(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        acknowledgement=scheduled,
        request_id="req-scheduled",
        now=NOW,
    )
    stale_replay = await record_ack(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        acknowledgement=requested,
        request_id="req-requested-stale",
        now=NOW,
    )
    assert stale_replay.status == "scheduled"

    report = AgentUpdateReportV1(
        schema_version="agent_update_report_v1",
        report_key="launcher-result-1",
        status="applied",
        reported_version="2.0.0",
        safe_code="update.applied",
    )
    first_report = await record_report(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        report=report,
        request_id="req-report",
        now=NOW,
    )
    replay_report = await record_report(
        session,
        device_id=assigned.id,
        operation_id=target.operation_id,
        report=report,
        request_id="req-report-replay",
        now=NOW,
    )
    assert replay_report.id == first_report.id
    assert target.status == "applied"

    with pytest.raises(UpdateConflict):
        await record_report(
            session,
            device_id=assigned.id,
            operation_id=target.operation_id,
            report=report.model_copy(update={"status": "failed"}),
            request_id="req-report-conflict",
            now=NOW,
        )
    assert await session.scalar(select(func.count()).select_from(UpdateReport)) == 1
    report_audits = (
        await session.scalars(
            select(AuditEvent).where(AuditEvent.action == "updates.target_reported")
        )
    ).all()
    assert len(report_audits) == 1
    assert report_audits[0].details == {
        "reported_version": "2.0.0",
        "safe_code": "update.applied",
        "status": "applied",
    }
    assert "report_key" not in report_audits[0].details


@pytest.mark.asyncio
async def test_applied_report_requires_scheduled_ack(session: AsyncSession) -> None:
    """Treating download acknowledgement as success would bypass launcher proof."""
    build = await _build(session)
    device = await _device(session, "not-scheduled")
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        "launcher proof",
        ADMIN_ID,
        "req-launcher-proof",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id)
    )
    assert target is not None

    with pytest.raises(UpdateStateError):
        await record_report(
            session,
            device_id=device.id,
            operation_id=target.operation_id,
            report=AgentUpdateReportV1(
                schema_version="agent_update_report_v1",
                report_key="premature-success",
                status="applied",
                reported_version="2.0.0",
            ),
            request_id="req-premature-success",
            now=NOW,
        )


@pytest.mark.asyncio
async def test_paused_rollout_accepts_terminal_failure_for_scheduled_target(
    session: AsyncSession,
) -> None:
    """Pausing delivery must not strand a target whose launcher has already failed."""
    build = await _build(session)
    device = await _device(session, "paused-terminal-failure")
    rollout = await create_rollout(
        session,
        build.id,
        "canary",
        [device.id],
        "paused terminal outcome",
        ADMIN_ID,
        "req-paused-terminal-outcome",
        now=NOW,
    )
    target = await session.scalar(
        select(UpdateTarget).where(UpdateTarget.rollout_id == rollout.id)
    )
    assert target is not None
    for status in ("requested", "scheduled"):
        await record_ack(
            session,
            device_id=device.id,
            operation_id=target.operation_id,
            acknowledgement=AgentUpdateAcknowledgementV1(
                schema_version="agent_update_ack_v1", status=status
            ),
            request_id=f"req-paused-{status}",
            now=NOW,
        )
    await pause_rollout(session, rollout.id, ADMIN_ID, "req-pause", now=NOW)

    report = await record_report(
        session,
        device_id=device.id,
        operation_id=target.operation_id,
        report=AgentUpdateReportV1(
            schema_version="agent_update_report_v1",
            report_key="paused-launcher-failure",
            status="failed",
            reported_version="2.0.0",
            safe_code="launcher_apply_failed",
        ),
        request_id="req-paused-failure",
        now=NOW,
    )

    assert report.status == "failed"
    assert target.status == "failed"
    assert rollout.status == "completed"
    assert rollout.completed_at == NOW
    completed = await session.scalar(
        select(AuditEvent).where(AuditEvent.action == "updates.rollout_completed")
    )
    assert completed is not None
    assert completed.details == {"status": "completed", "target_count": 1}
