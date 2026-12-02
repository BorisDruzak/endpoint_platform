"""Audited, serialized full Setup assignment and independent acceptance gates."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import select

from endpoint_contracts.setup_updates import (
    ACTIVE_SETUP_PHASES, TERMINAL_SETUP_PHASES, PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS, QUALIFIED_SETUP_CLIENT_VERSIONS,
    INTERRUPTED_SOURCE_RECOVERY_OBSERVER_VERSIONS, LEGACY_SETUP_CLIENT_VERSION, SetupReleaseManifestV1,
    SetupClientHelloV1, SetupInterruptedSourceV1, SetupObserverTlsDiagnosticV1, SetupProgressV1, validate_setup_transition,
)
from endpoint_contracts.update_safety import validate_public_update_prose
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import AuditEvent, Device, DeviceInstance, DeviceSession, UpdateTarget
from endpoint_server.db.instance_order import latest_instance_order
from endpoint_server.updates.agent_routes import _artifact_path

from .models import SetupRelease, SetupAssignment, SetupClientPresence, SetupPreparation, SetupFleetDecision


class SetupConflict(ValueError):
    """No authority or proof for this requested transition."""


WINDOWS_PROFILE_QUALIFICATION_CHANGED = 'windows_profile_qualification_changed'
WINDOWS_PROFILE_SOURCE_MISSING = 'windows_profile_source_missing'


def utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def now_utc(value=None):
    return utc(value or datetime.now(UTC))


def qualified_presence(presence, now):
    # Explicit canaries may also use candidate 1.0.10 with both source
    # versions. Fleet admission requires its own qualified observer set.
    if presence is None or not presence.ready:
        return False
    client_version = presence.client_version
    if client_version in ('1.0.10', '1.0.13', *PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS) and not (presence.foundation_version and presence.core_version):
        return False
    supported = client_version in (*QUALIFIED_SETUP_CLIENT_VERSIONS, LEGACY_SETUP_CLIENT_VERSION, '1.0.10')
    return bool(supported and -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(minutes=10))


def release_manifest(release):
    fields = SetupReleaseManifestV1.model_fields
    return SetupReleaseManifestV1.model_validate({
        'schema_version': 'windows_setup_release_v1',
        **{key: getattr(release, key) for key in fields if key != 'schema_version'},
    })


async def audit(session, assignment, action, actor, request_id, now):
    details = {'device_id': str(assignment.device_id), 'release_id': str(assignment.release_id),
               'status': assignment.status, 'safe_code': assignment.safe_code}
    report = getattr(assignment, 'last_report', None)
    if report and report.get('safe_code') != assignment.safe_code:
        details['reported_safe_code'] = report.get('safe_code')
    await append_audit_event(session, actor_kind='operator' if actor else 'agent',
        actor_identifier=str(actor) if actor else str(assignment.device_id),
        action='setup_updates.' + action, object_kind='setup_update_assignment',
        object_identifier=str(assignment.id), request_id=request_id,
        details=details, occurred_at=now)


async def lock_device(session, device_id):
    device = await session.scalar(select(Device).where(
        Device.id == device_id, Device.retired_at.is_(None)).with_for_update())
    if device is None:
        raise SetupConflict('active device unavailable')
    return device


async def register_release(session, manifest, *, artifact_root, actor, request_id):
    manifest = SetupReleaseManifestV1.model_validate(
        manifest.model_dump() if isinstance(manifest, SetupReleaseManifestV1) else manifest)
    artifact = _artifact_path(Path(artifact_root), manifest.artifact_name)
    if artifact is None or artifact.stat().st_size != manifest.size:
        raise SetupConflict('immutable Setup artifact unavailable')
    with artifact.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != manifest.sha256:
        raise SetupConflict('immutable Setup artifact differs')
    existing = await session.scalar(select(SetupRelease).where(
        SetupRelease.release_identifier == manifest.release_identifier).with_for_update())
    if existing:
        if release_manifest(existing) != manifest:
            raise SetupConflict('Setup release is immutable')
        return existing
    same_name = await session.scalar(select(SetupRelease.id).where(
        SetupRelease.artifact_name == manifest.artifact_name))
    if same_name:
        raise SetupConflict('Setup artifact name is immutable')
    release = SetupRelease(id=uuid4(), **manifest.model_dump(exclude={'schema_version'}))
    session.add(release)
    await session.flush()
    await append_audit_event(session, actor_kind='operator', actor_identifier=str(actor),
        action='setup_updates.release_registered', object_kind='setup_update_release',
        object_identifier=str(release.id), request_id=request_id,
        details={'release_identifier': release.release_identifier, 'version': release.version,
                 'artifact_name': release.artifact_name, 'sha256': release.sha256})
    return release


async def record_presence(session, device_id, hello, *, now=None):
    hello = SetupClientHelloV1.model_validate(hello.model_dump() if isinstance(hello, SetupClientHelloV1) else hello)
    await lock_device(session, device_id)
    presence = await session.scalar(select(SetupClientPresence).where(
        SetupClientPresence.device_id == device_id).with_for_update())
    if presence is None:
        presence = SetupClientPresence(id=uuid4(), device_id=device_id)
        session.add(presence)
    for key, value in hello.model_dump().items():
        setattr(presence, key, value)
    presence.last_seen_at = now_utc(now)
    await session.flush()
    return presence


async def setup_platform_unsupported(session, device_id):
    # Call under the Device row lock before creating or handing off a job.
    platform = await session.scalar(select(DeviceInstance.platform).where(DeviceInstance.device_id == device_id)
        .order_by(*latest_instance_order()).limit(1))
    return platform is not None and platform != 'windows_amd64'


_SUPPORT_INSTALL_RESULT = 'setup_updates.support_install_result'
_SUPPORT_INSTALL_FAILURE_DETAIL = 'setup_updates.support_install_failure_detail'
_SUPPORT_RESULT_MAX_AGE = timedelta(days=30)
_OBSERVER_TLS_ACTION = 'setup_updates.observer_tls'
_OBSERVER_TLS_MAX_AGE = timedelta(minutes=30)


async def latest_observer_tls(session, device_id, *, after=None, now=None):
    now = now_utc(now)
    entry = await session.scalar(select(AuditEvent).where(
        AuditEvent.action == _OBSERVER_TLS_ACTION, AuditEvent.object_kind == 'device',
        AuditEvent.object_identifier == str(device_id),
        AuditEvent.created_at >= now - _OBSERVER_TLS_MAX_AGE,
    ).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(1))
    if entry is None:
        return None
    result = SetupObserverTlsDiagnosticV1.model_validate(entry.details)
    if (now - result.observed_at > _OBSERVER_TLS_MAX_AGE or (after is not None
            and min(result.observed_at, utc(entry.created_at)) <= utc(after))):
        return None
    return result


async def record_observer_tls(session, device_id, result, *, request_id, now=None):
    """Caller holds the authenticated Support row lock for this device."""
    from endpoint_server.device_binding.service import consume_budget

    now = now_utc(now)
    if not -timedelta(minutes=1) <= now - result.observed_at <= _OBSERVER_TLS_MAX_AGE:
        raise SetupConflict('Observer diagnostic timestamp is outside its reporting window')
    previous = await latest_observer_tls(session, device_id, now=now)
    if previous is not None and result.observed_at <= previous.observed_at:
        return
    await consume_budget(session, 'windows-setup-observer-tls:' + str(device_id),
                         limit=12, window_seconds=3600, now=now)
    await append_audit_event(session, actor_kind='agent', actor_identifier=str(device_id),
        action=_OBSERVER_TLS_ACTION, object_kind='device', object_identifier=str(device_id),
        request_id=request_id, details=result.model_dump(mode='json'), occurred_at=now)


async def latest_support_install_result(session, device_id, *, now=None):
    from endpoint_contracts.setup_updates import SetupSupportInstallResultV1

    now = now_utc(now)
    scope = (
        AuditEvent.object_kind == 'device',
        AuditEvent.object_identifier == str(device_id),
        AuditEvent.created_at >= now - _SUPPORT_RESULT_MAX_AGE,
    )
    latest_ids = [
        select(AuditEvent.id).where(AuditEvent.action == action, *scope)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).limit(1)
        .correlate(None).scalar_subquery()
        for action in (_SUPPORT_INSTALL_RESULT, _SUPPORT_INSTALL_FAILURE_DETAIL)
    ]
    details = await session.scalars(select(AuditEvent.details).where(AuditEvent.id.in_(latest_ids)))
    results = (SetupSupportInstallResultV1.model_validate(detail) for detail in details)
    return max((result for result in results if now - result.observed_at <= _SUPPORT_RESULT_MAX_AGE),
               key=lambda result: result.observed_at, default=None)


async def record_support_install_result(session, device_id, result, *, request_id, now=None):
    from endpoint_server.device_binding.service import consume_budget
    from endpoint_server.installation_lifecycle.service import removed

    now = now_utc(now)
    if not -timedelta(minutes=5) <= now - result.observed_at <= _SUPPORT_RESULT_MAX_AGE:
        raise SetupConflict('Support Setup result timestamp is outside its reporting window')
    await lock_device(session, device_id)
    if await setup_platform_unsupported(session, device_id) or await removed(session, device_id):
        raise SetupConflict('Support Setup result is unavailable for this source')
    previous = await latest_support_install_result(session, device_id, now=now)
    if previous is not None and result.observed_at <= previous.observed_at:
        return
    await consume_budget(session, 'windows-setup-support:' + str(device_id), limit=12, window_seconds=3600, now=now)
    # Older providers validate the legacy audit action against their fixed schema.
    details = result.model_dump(mode='json')
    action = _SUPPORT_INSTALL_FAILURE_DETAIL
    if details['error_code'] is None:
        details.pop('error_code')
        action = _SUPPORT_INSTALL_RESULT
    await append_audit_event(session, actor_kind='agent', actor_identifier=str(device_id),
        action=action, object_kind='device', object_identifier=str(device_id),
        request_id=request_id, details=details, occurred_at=now)


async def assign_setup(session, device_id, release_id, reason, *, actor, request_id, now=None, assignment_id=None,
                       lab_config=None):
    now = now_utc(now)
    await lock_device(session, device_id)
    from endpoint_server.installation_lifecycle.service import removed
    if await removed(session, device_id):
        raise SetupConflict('installation removed')
    release = await session.get(SetupRelease, release_id)
    if release is None:
        raise SetupConflict('Setup release unavailable')
    reason = validate_public_update_prose(reason, field_name='reason', max_length=256)
    if not reason or len(reason) > 256:
        raise SetupConflict('bounded reason is required')
    if await setup_platform_unsupported(session, device_id):
        raise SetupConflict('Windows Setup is unavailable for this platform')
    presence = await session.scalar(select(SetupClientPresence).where(
        SetupClientPresence.device_id == device_id))
    if not qualified_presence(presence, now):
        raise SetupConflict('fresh ready Setup client required')
    active = await session.scalar(select(SetupAssignment.id).where(
        SetupAssignment.device_id == device_id, SetupAssignment.status.in_(ACTIVE_SETUP_PHASES)))
    core_active = await session.scalar(select(UpdateTarget.id).where(
        UpdateTarget.device_id == device_id, UpdateTarget.status.in_(['assigned', 'requested', 'scheduled'])))
    prep_active = await session.scalar(select(SetupPreparation.id).where(
        SetupPreparation.device_id == device_id,
        SetupPreparation.status.in_(['preparing_client', 'restoring_core'])))
    if active or core_active or prep_active:
        raise SetupConflict('device already has an active update')
    profiled = presence.client_version in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS
    if lab_config is not None:
        from .lab_source import live_witness
        source_witness, evidence = await live_witness(session, lab_config, release, device_id, None, 'assignment', now)
    else:
        source_witness = evidence = None
    job = SetupAssignment(id=assignment_id or uuid4(), device_id=device_id, release_id=release_id, status='assigned',
        reason=reason, assigned_at=now, updated_at=now,
        source_foundation_version=presence.foundation_version,
        source_core_version=presence.core_version, source_client_version=presence.client_version,
        source_msi_sha256=evidence.foundation_msi_sha256 if evidence else presence.foundation_msi_sha256 if profiled else None,
        windows_edition=evidence.windows_edition if evidence else presence.windows_edition if profiled else None,
        windows_build=evidence.windows_build if evidence else presence.windows_build if profiled else None,
        lab_source_witness=source_witness is not None)
    session.add(job)
    await session.flush()
    if source_witness:
        source_witness.assignment_id, source_witness.used_at = job.id, now
    await audit(session, job, 'assigned', actor, request_id, now)
    return job


async def locked_assignment(session, assignment_id, device_id=None):
    owner = await session.scalar(select(SetupAssignment.device_id).where(SetupAssignment.id == assignment_id))
    if owner is None or (device_id is not None and owner != device_id):
        raise SetupConflict('Setup operation unavailable')
    await lock_device(session, owner)
    job = await session.scalar(select(SetupAssignment).where(SetupAssignment.id == assignment_id)
                               .with_for_update().execution_options(populate_existing=True))
    if job is None:
        raise SetupConflict('Setup operation unavailable')
    return job


async def cancel_assignment(session, assignment_id, *, actor, request_id, now=None):
    now = now_utc(now)
    job = await locked_assignment(session, assignment_id)
    try:
        validate_setup_transition(job.status, 'cancelled')
    except ValueError as error:
        raise SetupConflict('native operation may have started; wait for its outcome') from error
    if job.status != 'cancelled':
        await _cancel_locked_assignment(session, job, actor, request_id, now)
    return job


async def _cancel_locked_assignment(session, job, actor, request_id, now):
    job.status = 'cancelled'
    job.updated_at = job.finished_at = now
    await audit(session, job, 'cancelled', actor, request_id, now)


async def require_new_wss(session, job, release, now):
    instance = await session.scalar(select(DeviceInstance).where(DeviceInstance.device_id == job.device_id)
        .order_by(*latest_instance_order()).limit(1))
    connection = await session.scalar(select(DeviceSession).where(
        DeviceSession.device_id == job.device_id, DeviceSession.closed_at.is_(None))
        .order_by(DeviceSession.created_at.desc(), DeviceSession.id.desc()).limit(1))
    if (instance is None or connection is None or instance.agent_version != release.version
            or instance.launcher_version != release.version or instance.last_seen_at is None
            or connection.last_seen_at is None or connection.device_instance_id != instance.id
            or job.started_at is None or utc(connection.created_at) <= utc(job.started_at)
            or now - utc(instance.last_seen_at) > timedelta(seconds=90)
            or now - utc(connection.last_seen_at) > timedelta(seconds=90)):
        raise SetupConflict('fresh post-install WSS and target versions required')
    return instance, connection


async def require_recovered_target(session, job, release, report, now):
    """A recovered target releases ownership as FAILED, retaining native exit 21."""
    from .preparation import ACTIVE_PREPARATIONS

    proof = report.proof
    presence = await session.scalar(select(SetupClientPresence).where(
        SetupClientPresence.device_id == job.device_id))
    if (job.status != 'recovery_required' or job.safe_code != 'native_exit_requires_recovery'
            or job.attempt_id is None or job.attempt_id != report.attempt_id
            or release is None or proof.foundation_version != release.version
            or proof.core_version != release.version or proof.source_revision != release.source_revision
            or proof.msi_sha256 != release.msi_sha256
            or presence is None or presence.client_version not in {'1.0.6', '1.0.7', '1.0.8', '1.0.11', '1.0.13', *PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS}
            or not presence.ready
            or presence.foundation_version != release.version or presence.core_version != release.version
            or not -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(seconds=90)
            or job.started_at is None or utc(presence.last_seen_at) <= utc(job.started_at)):
        raise SetupConflict('verified target recovery and fresh qualified observer required')
    core_active = await session.scalar(select(UpdateTarget.id).where(
        UpdateTarget.device_id == job.device_id, UpdateTarget.status.in_(['assigned', 'requested', 'scheduled'])))
    preparations = (await session.scalars(select(SetupPreparation).where(
        SetupPreparation.device_id == job.device_id,
        (SetupPreparation.assignment_id == job.id) | SetupPreparation.status.in_(ACTIVE_PREPARATIONS)))).all()
    if core_active or any(prep.status != 'completed' for prep in preparations):
        raise SetupConflict('completed preparation and no competing update required')

    instance, connection = await require_new_wss(session, job, release, now)
    if (instance.platform != 'windows_amd64' or utc(connection.expires_at) <= now
            or utc(connection.created_at) > now + timedelta(seconds=30)
            or now - utc(instance.last_seen_at) < -timedelta(seconds=30)
            or now - utc(connection.last_seen_at) < -timedelta(seconds=30)):
        raise SetupConflict('current Windows post-install WSS required')

    await require_fresh_active_user(session, job, now)


async def require_fresh_active_user(session, job, now):
    from endpoint_server.context.models import ContextCurrent
    from endpoint_server.policy.models import PolicyDeviceState, PolicySensorHealthCurrent
    from endpoint_server.policy.service import resolve_effective_policy

    effective = await resolve_effective_policy(session, job.device_id)
    policy = await session.scalar(select(PolicyDeviceState).where(PolicyDeviceState.device_id == job.device_id))
    health = await session.scalar(select(PolicySensorHealthCurrent).where(
        PolicySensorHealthCurrent.device_id == job.device_id))
    if (effective is None or policy is None or policy.status != 'APPLIED'
            or policy.policy_version_id != effective.id or policy.policy_digest != effective.digest
            or not effective.document.get('activity', {}).get('enabled')
            or health is None or health.policy_id != effective.definition_id
            or health.policy_version != effective.version or health.activity_listener_state != 'READY'):
        raise SetupConflict('current applied activity policy and matching sensor health required')
    for sampled_at in (health.observed_at, health.received_at, health.user_sensor_last_seen_at):
        if (sampled_at is None or utc(sampled_at) <= utc(job.started_at)
                or not -timedelta(seconds=30) <= now - utc(sampled_at) <= timedelta(seconds=150)):
            raise SetupConflict('fresh post-install active user sensor required')
    activity = await session.scalar(select(ContextCurrent).where(
        ContextCurrent.device_id == job.device_id, ContextCurrent.profile == 'activity_v1'))
    if activity is None:
        raise SetupConflict('fresh post-install activity required')
    # Identical activity advances last_observed_at without changing updated_at.
    if (activity.last_observed_at is None or utc(activity.last_observed_at) <= utc(job.started_at)
            or not -timedelta(seconds=30) <= now - utc(activity.last_observed_at) <= timedelta(seconds=150)
            or utc(activity.updated_at) > now + timedelta(seconds=30)):
        raise SetupConflict('fresh post-install activity required')


async def require_restored_source(session, job, release, report, now):
    """Close a failed attempt only after independent source recovery evidence."""
    from endpoint_contracts.runtime_payload import version_tuple
    from endpoint_server.db.models import WindowsSetupRelease
    from .preparation import ACTIVE_PREPARATIONS

    proof, descriptor = report.proof, report.proof.source_recovery
    presence = await session.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
    interrupted = isinstance(descriptor, SetupInterruptedSourceV1)
    if interrupted:
        # A recovered source can receive an approved newer Observer after the failed assignment.
        source_observer = job.source_client_version
        reporting_observer = presence.client_version if presence is not None else None
        if (source_observer not in {'1.0.11', '1.0.13', *PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS}
                or reporting_observer is None
                or (reporting_observer != source_observer and (
                    reporting_observer not in INTERRUPTED_SOURCE_RECOVERY_OBSERVER_VERSIONS
                    or version_tuple(reporting_observer) <= version_tuple(source_observer)))):
            raise SetupConflict('matching qualified source observer required')
    elif job.source_client_version not in {'1.0.7', '1.0.8'} or presence is None or presence.client_version != '1.0.8':
        raise SetupConflict('known native21 and fresh qualified source recovery required')
    if (job.status != 'recovery_required' or job.safe_code != 'native_exit_requires_recovery'
            or job.attempt_id is None or job.attempt_id != report.attempt_id or job.started_at is None
            or release is None or version_tuple(proof.foundation_version) < (3, 2, 177)
            or proof.core_version != proof.foundation_version
            or job.source_core_version != proof.core_version or job.source_foundation_version != proof.foundation_version
            or descriptor.target_version != release.version or descriptor.target_source_revision != release.source_revision
            or descriptor.target_msi_sha256 != release.msi_sha256 or descriptor.target_setup_sha256 != release.sha256
            or not presence.ready
            or presence.core_version != proof.core_version or presence.foundation_version != proof.foundation_version
            or not -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(seconds=90)
            or utc(presence.last_seen_at) <= utc(job.started_at)):
        raise SetupConflict('matching attempt and fresh qualified source recovery required')
    catalog = await session.scalar(select(WindowsSetupRelease).where(WindowsSetupRelease.version == proof.foundation_version))
    if (catalog is None or catalog.retired_at is not None or catalog.agent_version != proof.core_version
            or catalog.msi_source_commit != proof.source_revision or catalog.msi_sha256 != proof.msi_sha256
            or catalog.product_code != descriptor.source_product_code
            or catalog.authenticode_status != 'valid' or catalog.msi_authenticode_status != 'valid'
            or not catalog.authenticode_publisher or catalog.authenticode_publisher != catalog.msi_authenticode_publisher):
        raise SetupConflict('exact trusted immutable source installer required')
    competing = await session.scalar(select(UpdateTarget.id).where(UpdateTarget.device_id == job.device_id,
        UpdateTarget.status.in_(['assigned', 'requested', 'scheduled'])))
    preparations = (await session.scalars(select(SetupPreparation).where(SetupPreparation.device_id == job.device_id,
        (SetupPreparation.assignment_id == job.id) | SetupPreparation.status.in_(ACTIVE_PREPARATIONS)))).all()
    if competing or any(item.status != 'completed' for item in preparations):
        raise SetupConflict('completed preparation and no competing update required')
    instance = await session.scalar(select(DeviceInstance).where(DeviceInstance.device_id == job.device_id)
        .order_by(*latest_instance_order()).limit(1))
    connection = await session.scalar(select(DeviceSession).where(DeviceSession.device_id == job.device_id,
        DeviceSession.closed_at.is_(None)).order_by(DeviceSession.created_at.desc(), DeviceSession.id.desc()).limit(1))
    if (instance is None or connection is None or connection.device_instance_id != instance.id
            or instance.platform != 'windows_amd64' or instance.agent_version != proof.core_version
            or instance.launcher_version != proof.foundation_version or utc(connection.expires_at) <= now
            or utc(connection.created_at) > now + timedelta(seconds=30)
            or (interrupted and utc(connection.created_at) <= utc(job.started_at))
            or any(value is None or utc(value) <= utc(job.started_at)
                or not -timedelta(seconds=30) <= now - utc(value) <= timedelta(seconds=90)
                for value in (instance.last_seen_at, connection.last_seen_at))):
        raise SetupConflict('fresh matching source WSS required')
    await require_fresh_active_user(session, job, now)


async def latest_setup_wss(session, device_id):
    instance = await session.scalar(select(DeviceInstance).where(DeviceInstance.device_id == device_id)
        .order_by(*latest_instance_order()).limit(1).execution_options(populate_existing=True))
    connection = await session.scalar(select(DeviceSession).where(DeviceSession.device_id == device_id,
        DeviceSession.closed_at.is_(None), DeviceSession.session_identifier.like('gateway-%'))
        .order_by(DeviceSession.created_at.desc(), DeviceSession.id.desc()).limit(1)
        .execution_options(populate_existing=True))
    return instance, connection


def fresh_setup_wss(instance, connection, now):
    return (instance is not None and connection is not None and connection.device_instance_id == instance.id
            and utc(connection.expires_at) > now
            and all(value is not None and -timedelta(seconds=30) <= now - utc(value) <= timedelta(seconds=90)
                    for value in (instance.last_seen_at, connection.last_seen_at)))


async def record_progress(session, device_id, assignment_id, report, *, now=None, lab_config=None,
                          credential_id=None):
    report = SetupProgressV1.model_validate(report.model_dump() if isinstance(report, SetupProgressV1) else report)
    job = await locked_assignment(session, assignment_id, device_id)
    now = now_utc(now)
    if job.attempt_id is not None and job.attempt_id != report.attempt_id:
        raise SetupConflict('Setup attempt differs')
    if report.safe_code in (WINDOWS_PROFILE_QUALIFICATION_CHANGED, WINDOWS_PROFILE_SOURCE_MISSING):
        raise SetupConflict('Setup disposition reason is provider-owned')
    ordinary_start = report.phase == 'installing' and report.safe_code is None and report.proof is None
    unstarted_attempt = ordinary_start and job.attempt_id == report.attempt_id and job.started_at is None
    if unstarted_attempt and (job.status, job.safe_code) in (
        ('blocked', WINDOWS_PROFILE_QUALIFICATION_CHANGED), ('cancelled', WINDOWS_PROFILE_SOURCE_MISSING),
    ):
        return job  # The provider may have committed the disposition before the reply was lost.
    if job.status != report.phase:
        try:
            validate_setup_transition(job.status, report.phase)
        except ValueError as error:
            raise SetupConflict('Setup progress transition refused') from error
    first_start = report.phase == 'installing' and job.status == 'verified'
    if job.lab_source_witness:
        if first_start:
            from .lab_source import require_native_start
            if not ordinary_start:
                raise SetupConflict('Standard Lab native start required')
            witness = await require_native_start(session, lab_config, job, now, credential_id=credential_id)
            witness.used_at = now
        # Same-attempt retries retain the admission while the native outcome
        # may be unknown. A stale witness never dismisses recovery ownership.
    elif first_start or (ordinary_start and job.status == 'installing'):
        automatic = await session.scalar(select(SetupFleetDecision.id).where(
            SetupFleetDecision.job_id == job.id, SetupFleetDecision.device_id == device_id,
            SetupFleetDecision.release_id == job.release_id))
        from .policy import current_windows_profile, has_windows_profile, matches_windows_profile
        if automatic is not None and (
            job.source_client_version not in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS or not has_windows_profile(job)
            or not job.source_msi_sha256
        ):
            if not unstarted_attempt:
                raise SetupConflict('Setup start differs from verified attempt')
            job.safe_code = WINDOWS_PROFILE_SOURCE_MISSING
            await _cancel_locked_assignment(session, job, None, str(report.attempt_id), now)
            await session.flush()
            return job
        if first_start or automatic is not None or job.source_msi_sha256:
            presence = await session.scalar(select(SetupClientPresence).where(
                SetupClientPresence.device_id == device_id).execution_options(populate_existing=True))
            if not qualified_presence(presence, now):
                raise SetupConflict('fresh qualified Setup executor required before native start')
        if automatic is not None or job.source_msi_sha256:
            instance, connection = await latest_setup_wss(session, device_id)
            fresh_profile = current_windows_profile(presence, now)
            fresh_windows_wss = fresh_setup_wss(instance, connection, now) and instance.platform == 'windows_amd64'
            matching_versions = fresh_windows_wss and (instance.launcher_version, instance.agent_version) == (
                presence.foundation_version, presence.core_version)
            matching_source = (
                matches_windows_profile(job, presence)
                and (presence.foundation_version, presence.core_version, presence.foundation_msi_sha256) == (
                    job.source_foundation_version, job.source_core_version, job.source_msi_sha256)
            )
        if automatic is None and job.source_msi_sha256:
            # A manual run can proceed after drift, but it cannot attest the
            # source originally selected for that canary.
            if not (ordinary_start and fresh_profile and matching_versions and matching_source):
                job.source_msi_sha256 = None
        if automatic is not None:
            from .policy import qualifications, windows_qualification_code
            if not fresh_profile:
                raise SetupConflict('fresh Windows profile required before native start')
            if not fresh_windows_wss:
                raise SetupConflict('fresh Windows WSS required before native start')
            if not matching_versions:
                raise SetupConflict('Setup observer and WSS source versions differ before native start')
            proofs = await qualifications(session, job.release_id, now=now)
            if (not matching_source or windows_qualification_code(
                proofs, job.source_foundation_version, job.source_core_version, presence, now
            )):
                if not unstarted_attempt:
                    raise SetupConflict('Setup start differs from verified attempt')
                report = SetupProgressV1(attempt_id=report.attempt_id, phase='blocked',
                                         safe_code=WINDOWS_PROFILE_QUALIFICATION_CHANGED)
    safe_code = report.safe_code
    if (job.status == 'recovery_required' or (job.status == 'verifying' and job.safe_code is not None)):
        if report.phase in ('recovery_required', 'verifying'):
            # Observation updates cannot manufacture a known native exit, including
            # a recovery -> verifying -> recovery cycle. Keep its original classification.
            safe_code = job.safe_code or 'setup_outcome_unknown'
            if report.safe_code == 'native_exit_requires_recovery' and safe_code != report.safe_code:
                raise SetupConflict('unknown native hold cannot be promoted to a known exit')
    payload = report.model_dump(mode='json')
    # Preserve pre108 terminal wire receipts exactly. Only the new optional
    # descriptor is omitted when absent; existing explicit nulls keep meaning.
    if payload.get('proof') is not None and payload['proof'].get('source_recovery') is None:
        payload['proof'].pop('source_recovery', None)
    if job.status == report.phase:
        if job.last_report == payload:
            return job
        if job.status in TERMINAL_SETUP_PHASES:
            raise SetupConflict('replayed Setup report differs')
        job.last_report = payload
        job.safe_code = safe_code
        job.updated_at = now
        await audit(session, job, 'progress', None, str(report.attempt_id), now)
        await session.flush()
        return job
    release = await session.get(SetupRelease, job.release_id)
    if report.safe_code == 'native_failed_target_recovered':
        await require_recovered_target(session, job, release, report, now)
    elif report.safe_code in ('native_failed_source_restored', 'native_interrupted_source_restored'):
        await require_restored_source(session, job, release, report, now)
    elif report.phase == 'failed' and job.status == 'recovery_required':
        presence = await session.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device_id))
        recovery = await session.scalar(select(SetupPreparation).where(SetupPreparation.assignment_id == job.id)
            .order_by(SetupPreparation.created_at.desc()).limit(1))
        returned = (await session.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == recovery.return_rollout_id,
            UpdateTarget.device_id == device_id))) if recovery and recovery.return_rollout_id else None
        if (report.proof is None or report.safe_code != 'native_failed_source_verified'
                or job.safe_code != 'native_exit_requires_recovery' or not qualified_presence(presence, now)
                or report.proof.core_version != '3.2.157' or report.proof.foundation_version != '3.2.158'
                or presence.core_version != '3.2.157' or presence.foundation_version != '3.2.158'
                or report.proof.msi_sha256 != release.msi_sha256 or report.proof.source_revision != release.source_revision
                or (recovery and (recovery.status != 'completed' or returned is None or returned.status != 'applied'))):
            raise SetupConflict('verified source recovery required before releasing native ownership')
        instance = await session.scalar(select(DeviceInstance).where(DeviceInstance.device_id == device_id)
            .order_by(*latest_instance_order()).limit(1))
        connection = await session.scalar(select(DeviceSession).where(DeviceSession.device_id == device_id,
            DeviceSession.closed_at.is_(None)).order_by(DeviceSession.created_at.desc()).limit(1))
        if (instance is None or connection is None or connection.device_instance_id != instance.id
                or instance.agent_version != report.proof.core_version
                or instance.launcher_version != report.proof.foundation_version
                or instance.last_seen_at is None or connection.last_seen_at is None
                or now - utc(instance.last_seen_at) > timedelta(seconds=90)
                or now - utc(connection.last_seen_at) > timedelta(seconds=90)):
            raise SetupConflict('fresh source WSS required for native failure recovery')
    if report.phase in ('applied', 'already_current'):
        proof = report.proof
        if (proof.foundation_version != release.version or proof.core_version != release.version
                or proof.source_revision != release.source_revision or proof.msi_sha256 != release.msi_sha256):
            raise SetupConflict('native proof differs from assigned Setup')
        if report.phase == 'applied':
            await require_new_wss(session, job, release, now)
    job.status = report.phase
    job.attempt_id = report.attempt_id
    job.safe_code = safe_code
    job.last_report = payload
    job.updated_at = now
    if report.phase == 'installing':
        job.started_at = now
    if report.phase in TERMINAL_SETUP_PHASES:
        job.finished_at = now
    await audit(session, job, report.phase, None, str(report.attempt_id), now)
    await session.flush()
    return job
