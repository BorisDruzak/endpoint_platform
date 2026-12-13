"""One opt-in Core policy per platform. All rollout and target ownership stays canonical."""

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from endpoint_contracts.setup_updates import ACTIVE_SETUP_PHASES
from endpoint_contracts.updates import UpdatePlatformV1
from endpoint_server.audit.service import append_audit_event
from endpoint_server.console.fleet import PRESENCE_TTL
from endpoint_server.db.instance_order import latest_instance_order
from endpoint_server.db.models import (
    Device, DeviceCredential, DeviceInstance, DeviceSession, UpdateBuild, UpdateRollout, UpdateTarget,
)
from endpoint_server.db.models.updates import CoreAutoPolicy
from endpoint_server.enrollment.linux_models import LinuxEnrollmentBinding
from endpoint_server.installation_lifecycle.models import InstallationState
from endpoint_server.setup_updates.models import SetupAssignment, SetupPreparation
from endpoint_server.setup_updates.preparation import ACTIVE_PREPARATIONS, _PREPARATION_BUILDS
from endpoint_server.setup_updates.service import utc

from .errors import RolloutBlocker, UpdateConflict, UpdateRolloutBlocked, UpdateValidationError
from .service import (
    _ACTIVE_TARGET_STATUSES, _SEMANTIC_VERSION, _compare_semver, _create_active_rollout,
    _foundation_blocker, _latest_canary, _locked_build, _postgresql_advisory_lock,
    _require_successful_canary, _timestamp, create_rollout,
)

_STABILIZATION = timedelta(minutes=3)
_PAGE = 64
_WORKER = "core-auto-policy"


class PolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform: UpdatePlatformV1
    build_id: UUID
    expected_revision: int = Field(strict=True, ge=0)
    enabled: bool = Field(strict=True)
    max_parallel: int = Field(strict=True, ge=1, le=5)
    pilot_device_id: UUID | None = None


def _live_devices(build: UpdateBuild, now: datetime):
    # A fallback HTTP session cannot attest to an agent version. Match the gateway
    # instance and latest-instance ordering used by recommendation and admission.
    latest = select(DeviceInstance.id).where(DeviceInstance.device_id == Device.id).order_by(
        *latest_instance_order(),
    ).limit(1).correlate(Device).scalar_subquery()
    credential = select(DeviceCredential.id).where(
        DeviceCredential.device_id == Device.id,
        DeviceCredential.revoked_at.is_(None),
        or_(DeviceCredential.expires_at.is_(None), DeviceCredential.expires_at > now),
    )
    if build.platform == "linux_amd64":
        credential = credential.join(
            LinuxEnrollmentBinding, LinuxEnrollmentBinding.credential_id == DeviceCredential.id,
        )
    return (
        select(Device.id, DeviceInstance.agent_version, DeviceInstance.launcher_version,
               DeviceSession.created_at, DeviceSession.last_seen_at)
        .select_from(Device)
        .join(DeviceInstance, DeviceInstance.id == latest)
        .join(DeviceSession, DeviceSession.device_instance_id == DeviceInstance.id)
        .where(
            Device.retired_at.is_(None), credential.exists(),
            DeviceInstance.platform == build.platform,
            DeviceSession.device_id == Device.id, DeviceSession.session_identifier.like("gateway-%"),
            DeviceSession.closed_at.is_(None), DeviceSession.expires_at > now,
            DeviceSession.last_seen_at.between(now - PRESENCE_TTL, now),
            ~select(InstallationState.id).where(
                InstallationState.device_id == Device.id, InstallationState.state == "removed",
            ).exists(),
        )
    )


def _candidates(build: UpdateBuild, now: datetime):
    last_outcome = select(case(
        (UpdateRollout.mode == "rollback", "rollback"), else_=UpdateTarget.status,
    )).join_from(UpdateTarget, UpdateRollout).where(UpdateTarget.device_id == Device.id).order_by(
        UpdateTarget.assigned_at.desc(), UpdateTarget.id.desc(),
    ).limit(1).correlate(Device).scalar_subquery()
    return _live_devices(build, now).where(
        DeviceInstance.agent_version != build.version,
        # Never replay a previous attempt, bypass an operator cancellation or
        # counteract a rollback. A manual recovery can establish a new baseline.
        func.coalesce(last_outcome, "applied") == "applied",
        ~select(UpdateTarget.id).join(UpdateRollout).where(
            UpdateTarget.device_id == Device.id,
            or_(UpdateTarget.status.in_(_ACTIVE_TARGET_STATUSES), UpdateRollout.build_id == build.id),
        ).exists(),
        ~select(SetupAssignment.id).where(
            SetupAssignment.device_id == Device.id, SetupAssignment.status.in_(ACTIVE_SETUP_PHASES),
        ).exists(),
        ~select(SetupPreparation.id).where(
            SetupPreparation.device_id == Device.id, SetupPreparation.status.in_(ACTIVE_PREPARATIONS),
        ).exists(),
    )


async def _occupied(session: AsyncSession, platform: str) -> int:
    return await session.scalar(
        select(func.count()).select_from(UpdateTarget)
        .join(UpdateRollout).join(UpdateBuild)
        .where(UpdateBuild.platform == platform, UpdateTarget.status.in_(_ACTIVE_TARGET_STATUSES))
    )


async def _audit(session, policy, actor, request_id, now):
    await append_audit_event(
        session, actor_kind="system" if actor == _WORKER else "admin", actor_identifier=str(actor),
        action="updates.core_policy_changed", object_kind="core_auto_policy",
        object_identifier=policy.platform, request_id=request_id, occurred_at=now,
        details={"build_id": str(policy.build_id), "revision": policy.revision,
                 "canary_id": str(policy.canary_id), "enabled": policy.enabled,
                 "stage": policy.stage, "max_parallel": policy.max_parallel},
    )


async def _select_pilot(session, build, change, actor, request_id, now):
    previous = await _latest_canary(session, build.id)
    if change.pilot_device_id is None:
        if previous is None or previous.status not in ("active", "completed"):
            raise UpdateRolloutBlocked(RolloutBlocker.CANARY_NOT_SUCCESSFUL)
        if previous.status == "completed":
            await _require_successful_canary(session, build.id)
        return previous
    if previous is not None and previous.status in ("active", "paused"):
        raise UpdateConflict("a pilot is already in progress")
    if await _occupied(session, build.platform) >= change.max_parallel:
        raise UpdateConflict("parallel limit reached")
    pilot = change.pilot_device_id
    await session.scalar(select(Device).where(Device.id == pilot).with_for_update())
    if not await session.scalar(_candidates(build, now).where(Device.id == pilot)):
        raise UpdateRolloutBlocked(RolloutBlocker.PILOT_UNAVAILABLE)
    return await create_rollout(
        session, build.id, "canary", [pilot], "Automatic Core pilot", actor, request_id, now=now,
    )


def _validate_build(build, change):
    if build.platform != change.platform:
        raise UpdateValidationError("platform mismatch")
    if build.build_identifier in _PREPARATION_BUILDS:
        raise UpdateRolloutBlocked(RolloutBlocker.SETUP_ONLY)
    if build.platform == "linux_amd64" and build.channel != "canary":
        raise UpdateRolloutBlocked(RolloutBlocker.ALT_REQUIRES_CANARY_CHANNEL)
    if build.archive_type != ("zip" if build.platform == "windows_amd64" else "tar.gz"):
        raise UpdateValidationError("unsupported archive")


async def configure_policy(
    session: AsyncSession, change: PolicyChange, actor: UUID, request_id: str, *, now: datetime | None = None,
) -> CoreAutoPolicy:
    now = _timestamp(now)
    await _postgresql_advisory_lock(session, f"core-policy:{change.platform}")
    policy = await session.scalar(select(CoreAutoPolicy).where(
        CoreAutoPolicy.platform == change.platform,
    ).with_for_update().execution_options(populate_existing=True))
    if (policy.revision if policy else 0) != change.expected_revision:
        raise UpdateConflict("policy changed")
    if not change.enabled:
        if not policy or policy.build_id != change.build_id or change.pilot_device_id:
            raise UpdateConflict("no matching policy to pause")
        policy.enabled, policy.stage = False, "paused"
    else:
        build = await _locked_build(session, change.build_id)
        _validate_build(build, change)
        canary = await _select_pilot(session, build, change, actor, request_id, now)
        if policy is None:
            policy = CoreAutoPolicy(platform=build.platform)
            session.add(policy)
        policy.build_id, policy.canary_id = build.id, canary.id
        policy.enabled, policy.stage = True, "pilot"
        policy.max_parallel = change.max_parallel
        policy.verified_at = policy.checked_at = policy.cursor_id = None
    policy.revision = change.expected_revision + 1
    policy.changed_at = now
    await _audit(session, policy, actor, request_id, now)
    await session.flush()
    return policy


async def _stabilized(session, build, canary, now):
    # All applied targets must have a fresh, uninterrupted authenticated
    # session on the target version through the full observation interval.
    pilots = (await session.execute(select(
        UpdateTarget.device_id, UpdateTarget.terminal_at,
    ).where(UpdateTarget.rollout_id == canary.id))).all()
    sessions = (await session.execute(_live_devices(build, now).where(
        Device.id.in_([pilot.device_id for pilot in pilots]), DeviceInstance.agent_version == build.version,
    ))).all()
    online = {row.id: row for row in sessions}
    for pilot in pilots:
        row = online.get(pilot.device_id)
        if not row or not pilot.terminal_at:
            return False
        start = max(utc(row.created_at), utc(pilot.terminal_at))
        if utc(row.last_seen_at) < start + _STABILIZATION:
            return False
    return bool(pilots)


async def _check_gate(session, policy, build, now):
    canary = await _latest_canary(session, build.id)
    if not canary or canary.id != policy.canary_id:
        return "pilot_changed"
    if canary.status in ("active", "paused"):
        return "pilot" if canary.status == "active" else "pilot_paused"
    try:
        await _require_successful_canary(session, build.id)
    except UpdateRolloutBlocked:
        return "pilot_failed"
    if await session.scalar(select(UpdateTarget.id).join(UpdateRollout).where(
        UpdateRollout.build_id == build.id, UpdateTarget.status.in_(("failed", "rolled_back", "cancelled")),
        UpdateTarget.terminal_at >= policy.changed_at,
    ).limit(1)):
        return "failure"
    if policy.verified_at is None:
        if not await _stabilized(session, build, canary, now):
            return "stabilizing"
        policy.verified_at = now
    return "ready"


def _compatible(row, build):
    if _foundation_blocker(build.minimum_launcher_version, row.launcher_version):
        return False
    try:
        installed = _SEMANTIC_VERSION.validate_python(row.agent_version)
    except ValidationError:
        return False
    return _compare_semver(build.version, installed) > 0


async def _admit(session, policy, build, now, request_id):
    available = policy.max_parallel - await _occupied(session, build.platform)
    if available <= 0:
        return "busy"
    query = _candidates(build, now)
    if policy.cursor_id:
        query = query.where(Device.id > policy.cursor_id)
    rows = (await session.execute(query.order_by(Device.id).limit(_PAGE))).all()
    eligible = [row.id for row in rows if _compatible(row, build)][:available]
    policy.cursor_id = rows[-1].id if len(rows) == _PAGE else None
    if not eligible:
        return "scanning" if policy.cursor_id else "watching"
    # Lock Device after Build. Recheck mutable eligibility under those locks.
    await session.execute(select(Device.id).where(Device.id.in_(eligible)).order_by(Device.id).with_for_update())
    locked = (await session.execute(_candidates(build, now).where(Device.id.in_(eligible)))).all()
    devices = [row.id for row in locked if _compatible(row, build)]
    if devices:
        await _create_active_rollout(
            session, build, "bulk", devices, "Automatic Core update",
            actor_kind="system", actor_id=_WORKER, request_id=request_id, now=now,
        )
    return "rolling"


async def schedule_core(session: AsyncSession, platform: str, *, now: datetime | None = None) -> None:
    policy = await session.scalar(select(CoreAutoPolicy).where(
        CoreAutoPolicy.platform == platform, CoreAutoPolicy.enabled.is_(True),
    ).with_for_update(skip_locked=True).execution_options(populate_existing=True))
    if not policy:
        return
    now = _timestamp(now)
    request_id = f"server_{uuid4().hex}"
    build = await _locked_build(session, policy.build_id)
    if build.platform != platform:
        raise UpdateConflict("policy platform changed")
    policy.checked_at = now
    policy.stage = await _check_gate(session, policy, build, now)
    if policy.stage in {"pilot_failed", "pilot_changed", "failure"}:
        policy.enabled = False
        policy.revision += 1
        await _audit(session, policy, _WORKER, request_id, now)
    elif policy.stage == "ready":
        policy.stage = await _admit(session, policy, build, now, request_id)
