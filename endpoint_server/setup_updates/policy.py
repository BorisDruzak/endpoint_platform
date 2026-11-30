"""Read-only fleet admission and audited controls for exact full Setup releases."""
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, text

from endpoint_contracts.setup_qualification import (
    SUPPORT_QUALIFICATION_EVIDENCE, SUPPORT_QUALIFICATION_FROM, windows_qualification_evidence_code,
)
from endpoint_contracts.setup_updates import (
    ACTIVE_SETUP_PHASES, PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS, QUALIFIED_SETUP_CLIENT_VERSIONS, SetupProgressV1,
)
from endpoint_contracts.update_safety import validate_public_update_prose
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import AuditEvent, Device, UpdateBuild, UpdateTarget
from endpoint_server.support_access.models import SupportAccess
from endpoint_server.support_access.platforms import WINDOWS
from endpoint_server.support_access.service import source_active
from .models import (SetupRelease, SetupAssignment, SetupPreparation, SetupClientPresence,
                     SetupFleetPolicy, SetupFleetDecision, SetupFleetQualification)
from .preparation import (
    ACTIVE_PREPARATIONS, BRIDGE_VERSION, OBSERVER_BOOTSTRAP,
    bootstrap_observer_absent, direct_setup_ready, legacy_preparation_builds,
    modern_bootstrap_source, ready as setup_client_ready,
)
from .service import SetupConflict, fresh_setup_wss, latest_setup_wss, lock_device, now_utc, utc, require_new_wss
from .lab_source import LAB_EVIDENCE_CODE, TARGET_OBSERVER, require_lab_qualification

FLEET_LOCK = 735306158
QUALIFIED_BRIDGE = 'endpoint-windows-core-3.2.163-setup-client'
SOURCE156_RETURN = 'endpoint-windows-core-3.2.155-setup-source-725739f'
SOURCE157_RETURN = 'endpoint-windows-core-3.2.157-setup-source'
MIN_QUALIFIED_SUPPORT_VERSION = (1, 1, 14)


class SupportQualificationRequired(SetupConflict):
    """The canary lacks a healthy independent Windows Support report."""

    def __init__(self, message, *, manually_reset=False):
        super().__init__(message)
        self.code = ('windows_support_reset_during_setup' if manually_reset
                     else 'windows_support_qualification_required')


class FleetPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    expected_revision: int = Field(ge=0)
    enabled: bool = False
    release_id: UUID | None = None
    scope: Literal['all_active', 'selected'] = 'all_active'
    device_ids: list[UUID] = Field(default_factory=list, max_length=500)
    max_parallel: int = Field(default=1, ge=1, le=2)
    reason: str = Field(min_length=1, max_length=256)

    @model_validator(mode='after')
    def valid_scope(self):
        self.reason = validate_public_update_prose(self.reason, field_name='reason', max_length=256, required=True)
        if self.enabled and self.release_id is None:
            raise ValueError('A full Setup target is required')
        if self.scope == 'selected' and not self.device_ids:
            raise ValueError('Select at least one device')
        if self.scope == 'all_active' and self.device_ids:
            raise ValueError('All-active scope cannot include a device selection')
        if len(set(self.device_ids)) != len(self.device_ids):
            raise ValueError('Duplicate devices')
        return self


async def fleet_lock(session, *, wait=False):
    """One lock for worker admission and policy edits, before Build/Device locks."""
    if session.bind.dialect.name != 'postgresql':
        return True
    if wait:
        await session.execute(text('SELECT pg_advisory_xact_lock(:key)'), {'key': FLEET_LOCK})
        return True
    return bool(await session.scalar(text('SELECT pg_try_advisory_xact_lock(:key)'), {'key': FLEET_LOCK}))


def version(value):
    try:
        parts = tuple(int(p) for p in value.split('.'))
        return parts if len(parts) == 3 and all(p >= 0 for p in parts) else None
    except (ValueError, AttributeError):
        return None


def product_release(release):
    # Full Setup has its own EXE registry. Core bridge ZIP numbers are not a
    # product-version ceiling: future signed Setups need their own qualification.
    value = version(release.version) if release else None
    return (isinstance(release, SetupRelease) and value is not None and value >= (3, 2, 156)
        and release.artifact_name.endswith('.exe'))


def qualification_evidence_issue(qualification, release):
    code = qualification.evidence_code
    if qualification.lab_only or code == LAB_EVIDENCE_CODE:
        return 'lab_only'
    release_version = version(release.version)
    if release_version and release_version >= SUPPORT_QUALIFICATION_FROM and code != SUPPORT_QUALIFICATION_EVIDENCE:
        return 'support_required'
    return None


def valid_qualification(qualification, release, now):
    return bool(qualification and version(release.version) and qualification.sha256 == release.sha256
        and qualification_evidence_issue(qualification, release) is None
        and qualification.source_core and qualification.source_msi_sha256 and has_windows_profile(qualification)
        and utc(qualification.qualified_at) <= now <= utc(qualification.expires_at))


def has_windows_profile(record):
    return bool(record and record.windows_edition and record.windows_build)


def matches_windows_profile(first, second):
    return (has_windows_profile(first) and has_windows_profile(second)
            and first.windows_edition == second.windows_edition
            and first.windows_build == second.windows_build)


def current_windows_profile(presence, now):
    return (has_windows_profile(presence)
            and presence.client_version in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS
            and -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(seconds=150))


def windows_qualification_code(qualifications, foundation, core, presence, now):
    source_proofs = [q for q in qualifications
        if q.source_foundation == foundation and q.source_core == core]
    if not source_proofs:
        return 'source_not_qualified'
    if not current_windows_profile(presence, now):
        return 'windows_profile_unknown'
    source_proofs = [q for q in source_proofs if q.source_msi_sha256 == presence.foundation_msi_sha256]
    if not source_proofs:
        return 'source_not_qualified'
    if not any(matches_windows_profile(q, presence) for q in source_proofs):
        return 'windows_profile_not_qualified'
    return None


async def qualification_records(session, release_id):
    return (await session.scalars(select(SetupFleetQualification).where(
        SetupFleetQualification.release_id == release_id))).all()


async def qualifications(session, release_id, *, now):
    release = await session.get(SetupRelease, release_id)
    if release is None or not product_release(release):
        return []
    return [row for row in await qualification_records(session, release_id) if valid_qualification(row, release, now)]


async def require_healthy_support(session, job, now):
    support = await session.scalar(select(SupportAccess).where(
        SupportAccess.device_id == job.device_id, SupportAccess.platform == WINDOWS
    ).with_for_update().execution_options(populate_existing=True))
    if support is None:
        raise SupportQualificationRequired('Fresh independent Windows Support Access required')
    reset = await session.scalar(select(AuditEvent.id).where(
        AuditEvent.object_kind == 'support_access', AuditEvent.object_identifier == str(support.id),
        AuditEvent.action.in_(('support_access.registration_reset_authorized',
                               'support_access.registration_reset_consumed')),
        AuditEvent.created_at >= job.started_at).limit(1))
    if reset is not None:
        raise SupportQualificationRequired('Support registration was manually reset during the canary', manually_reset=True)
    if (not support.installed or support.revoked_at is not None or support.reset_registration_allowed
            or support.last_error_code is not None
            or (version(support.component_version) or ()) < MIN_QUALIFIED_SUPPORT_VERSION
            or support.reported_at is None or utc(support.reported_at) < utc(job.finished_at)
            or not -timedelta(seconds=30) <= now - utc(support.reported_at) <= timedelta(seconds=90)
            or not await source_active(session, support, now)):
        raise SupportQualificationRequired('Fresh independent Windows Support Access required')
    return support


async def qualify_release(session, release_id, evidence_assignment_id, *, actor, request_id, now=None, lab_config=None):
    """Qualify an exact full target and persisted source profile after native proof.

    Call through an operator maintenance transaction after native canary acceptance.
    This does not create, enable, resume or widen a fleet policy.
    """
    now = now_utc(now)
    await fleet_lock(session, wait=True)
    release = await session.get(SetupRelease, release_id)
    job = await session.get(SetupAssignment, evidence_assignment_id)
    if (not product_release(release) or job is None
            or job.release_id != release_id or job.status != 'applied' or job.finished_at is None
            or not timedelta(0) <= now - utc(job.finished_at) <= timedelta(days=1)):
        raise SetupConflict('Fresh applied native evidence required')
    lab = job.lab_source_witness
    release_version = version(release.version)
    requires_support = release_version >= SUPPORT_QUALIFICATION_FROM
    if lab or requires_support:
        await lock_device(session, job.device_id)
    if lab:
        await require_lab_qualification(session, lab_config, job, release, now)
    source_foundation, source_core = version(job.source_foundation_version), version(job.source_core_version)
    if ((not lab and job.source_client_version not in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS)
            or source_foundation is None or source_core is None
            or not job.source_msi_sha256
            or not (3, 2, 156) <= source_foundation <= version(release.version)
            or source_core > version(release.version)):
        raise SetupConflict('Persisted qualified source profile required')
    try:
        report = SetupProgressV1.model_validate(job.last_report)
    except (ValueError, TypeError):
        raise SetupConflict('Complete native evidence required') from None
    proof = report.proof
    if (report.phase != 'applied' or report.attempt_id != job.attempt_id or proof is None
            or proof.exit_code != 0 or not proof.native_verified or not proof.core_verified
            or not proof.provenance_verified or not proof.services_verified or not proof.companions_restored
            or proof.pending or proof.foundation_version != release.version or proof.core_version != release.version
            or proof.source_revision != release.source_revision or proof.msi_sha256 != release.msi_sha256
            or proof.soak.sensor_count < 1 or proof.soak.duration_seconds < 180
            or not proof.soak.services_stable or not proof.soak.companions_stable or not proof.soak.connected):
        raise SetupConflict('Native and active user sensor qualification required')
    presence = await session.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
    accepted_observers = (TARGET_OBSERVER,) if lab else PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS
    if (presence is None or presence.client_version not in accepted_observers or not presence.ready
            or presence.foundation_version != release.version or presence.core_version != release.version
            or presence.foundation_msi_sha256 != release.msi_sha256
            or job.started_at is None or utc(presence.last_seen_at) <= utc(job.started_at)
            or not -timedelta(seconds=30) <= now-utc(presence.last_seen_at) <= timedelta(seconds=90)):
        raise SetupConflict('Fresh qualified client required')
    if not matches_windows_profile(job, presence):
        raise SetupConflict('Matching Windows edition and full build required before and after native Setup')
    await require_new_wss(session, job, release, now)
    if lab:
        instance, connection = await latest_setup_wss(session, job.device_id)
        if (not fresh_setup_wss(instance, connection, now) or instance.platform != 'windows_amd64'
                or (instance.launcher_version, instance.agent_version) != (release.version, release.version)
                or utc(connection.created_at) <= utc(job.started_at)):
            raise SetupConflict('Fresh target Windows WSS required')
    from endpoint_server.db.models import PolicySensorHealthCurrent
    health = await session.scalar(select(PolicySensorHealthCurrent).where(
        PolicySensorHealthCurrent.device_id == job.device_id))
    if (health is None or health.activity_listener_state != 'READY' or health.user_sensor_last_seen_at is None
            or not -timedelta(seconds=30) <= now-utc(health.received_at) <= timedelta(seconds=150)
            or not -timedelta(seconds=30) <= now-utc(health.user_sensor_last_seen_at) <= timedelta(seconds=150)):
        raise SetupConflict('Fresh active user sensor health required')
    if lab and (health.observed_at is None
                or not -timedelta(seconds=30) <= now - utc(health.observed_at) <= timedelta(seconds=150)
                or utc(health.observed_at) <= utc(job.started_at)
                or utc(health.received_at) <= utc(job.started_at)
                or utc(health.user_sensor_last_seen_at) <= utc(job.started_at)
                or now - utc(job.started_at) < timedelta(seconds=180)):
        raise SetupConflict('Observed target health and 180 seconds of native soak required')
    support = await require_healthy_support(session, job, now) if requires_support else None
    prep = await session.scalar(select(SetupPreparation).where(
        SetupPreparation.assignment_id == job.id, SetupPreparation.device_id == job.device_id,
        SetupPreparation.release_id == release_id))
    if prep is not None:
        from endpoint_server.db.models import UpdateRollout
        if prep.return_build_id is None:
            raise SetupConflict('Historical observer bootstrap does not attest the Windows profile')
        expected_source = {'3.2.156': SOURCE156_RETURN, '3.2.157': SOURCE157_RETURN,
                           '3.2.158': SOURCE157_RETURN}.get(job.source_foundation_version)
        if prep.status != 'completed' or prep.return_rollout_id is None or expected_source is None:
            raise SetupConflict('Completed supported source preparation evidence required')
        chain = (await session.execute(select(UpdateRollout.id, UpdateBuild.id, UpdateBuild.build_identifier, UpdateTarget.status)
            .join(UpdateRollout, UpdateRollout.build_id == UpdateBuild.id)
            .join(UpdateTarget, UpdateTarget.rollout_id == UpdateRollout.id)
            .where(UpdateTarget.device_id == job.device_id,
                UpdateRollout.id.in_([prep.bridge_rollout_id, prep.return_rollout_id])))).all()
        by_rollout = {rollout_id: (build_id, name, status) for rollout_id, build_id, name, status in chain}
        bridge = by_rollout.get(prep.bridge_rollout_id)
        source = by_rollout.get(prep.return_rollout_id)
        if (len(chain) != 2 or bridge is None or source is None
                or bridge[1:] != (QUALIFIED_BRIDGE, 'applied')
                or source != (prep.return_build_id, expected_source, 'applied')):
            raise SetupConflict('Exact applied bridge and compatible source return required')
    row = await session.scalar(select(SetupFleetQualification).where(
        SetupFleetQualification.release_id == release_id, SetupFleetQualification.sha256 == release.sha256,
        SetupFleetQualification.source_foundation == job.source_foundation_version,
        SetupFleetQualification.source_core == job.source_core_version,
        SetupFleetQualification.source_msi_sha256 == job.source_msi_sha256,
        SetupFleetQualification.windows_edition == job.windows_edition,
        SetupFleetQualification.windows_build == job.windows_build,
        SetupFleetQualification.lab_only.is_(lab)).with_for_update())
    if row is None:
        row = SetupFleetQualification(id=uuid4(), release_id=release_id, sha256=release.sha256,
            source_foundation=job.source_foundation_version, source_core=job.source_core_version,
            source_msi_sha256=job.source_msi_sha256,
            windows_edition=job.windows_edition, windows_build=job.windows_build, lab_only=lab)
        session.add(row)
    row.evidence_assignment_id = job.id
    row.qualified_at, row.expires_at = now, now + timedelta(days=30)
    row.qualified_by = str(actor)
    if lab:
        row.evidence_code = LAB_EVIDENCE_CODE
    else:
        row.evidence_code = windows_qualification_evidence_code(release_version)
    await session.flush()
    await append_audit_event(session, actor_kind='operator', actor_identifier=str(actor),
        action='setup_updates.fleet_release_qualified', object_kind='setup_fleet_qualification',
        object_identifier=str(row.id), request_id=request_id, occurred_at=now,
        details={'release_id': str(release_id), 'sha256': release.sha256,
            'source_foundation': row.source_foundation, 'evidence_assignment_id': str(job.id),
            'source_core': row.source_core, 'source_msi_sha256': row.source_msi_sha256,
            'windows_edition': row.windows_edition, 'windows_build': row.windows_build, 'lab_only': row.lab_only,
            **({'support_component_version': support.component_version,
                'support_reported_at': utc(support.reported_at).isoformat()} if support is not None else {})})
    return row


async def update_policy(session, body, *, actor, request_id, now=None):
    body = FleetPolicyUpdate.model_validate(body)
    now = now_utc(now)
    await fleet_lock(session, wait=True)
    policy = await session.scalar(select(SetupFleetPolicy).with_for_update().execution_options(populate_existing=True))
    if (policy.revision if policy else 0) != body.expected_revision:
        raise SetupConflict('Fleet policy revision changed')
    if body.release_id:
        release = await session.get(SetupRelease, body.release_id)
        if not product_release(release):
            raise SetupConflict('Qualified full Setup product required')
        if body.enabled and not await qualifications(session, body.release_id, now=now):
            raise SetupConflict('Exact Setup artifact has no current Windows profile qualification')
    if body.scope == 'selected':
        actual = set((await session.scalars(select(Device.id).where(
            Device.id.in_(body.device_ids), Device.retired_at.is_(None)))).all())
        if actual != set(body.device_ids):
            raise SetupConflict('Active selected devices required')
    if policy is None:
        policy = SetupFleetPolicy(id=uuid4(), revision=0)
        session.add(policy)
    policy.revision += 1
    for name in ('enabled', 'release_id', 'scope', 'max_parallel', 'reason'):
        setattr(policy, name, getattr(body, name))
    policy.device_ids = [str(i) for i in body.device_ids]
    policy.updated_at, policy.updated_by, policy.safe_code = now, str(actor), None
    await session.flush()
    await append_audit_event(session, actor_kind='operator', actor_identifier=str(actor),
        action='setup_updates.fleet_policy_changed', object_kind='setup_fleet_policy',
        object_identifier=str(policy.id), request_id=request_id, occurred_at=now,
        details={'revision': policy.revision, 'enabled': policy.enabled,
            'release_id': str(policy.release_id) if policy.release_id else None,
            'scope': policy.scope, 'device_count': len(policy.device_ids),
            'max_parallel': policy.max_parallel, 'reason': policy.reason})
    return policy


@dataclass(frozen=True)
class Decision:
    status: str
    code: str


async def load_device_facts(session, device_id, release_id, *, now, setup_builds=None):
    from endpoint_server.installation_lifecycle.service import removed
    installation_removed = await removed(session, device_id)
    device = await session.get(Device, device_id)
    release = await session.get(SetupRelease, release_id)
    target_sha256 = release.sha256 if release else ''
    instance, connection = await latest_setup_wss(session, device_id)
    prep = await session.scalar(select(SetupPreparation.id).where(SetupPreparation.device_id == device_id,
        SetupPreparation.status.in_(ACTIVE_PREPARATIONS)))
    assignment = await session.scalar(select(SetupAssignment.status).where(SetupAssignment.device_id == device_id,
        SetupAssignment.status.in_(ACTIVE_SETUP_PHASES)))
    core = await session.scalar(select(UpdateTarget.id).where(UpdateTarget.device_id == device_id,
        UpdateTarget.status.in_(('assigned', 'requested', 'scheduled'))))
    previous = await session.scalar(select(SetupAssignment.id).join(SetupRelease,
        SetupRelease.id == SetupAssignment.release_id).where(SetupAssignment.device_id == device_id,
        SetupRelease.sha256 == target_sha256))
    previous_prep = await session.scalar(select(SetupPreparation.id).join(SetupRelease,
        SetupRelease.id == SetupPreparation.release_id).where(SetupPreparation.device_id == device_id,
        SetupRelease.sha256 == target_sha256, SetupPreparation.status.in_(('blocked', 'cancelled'))))
    previous_rejection = await session.scalar(select(SetupFleetDecision.id).where(
        SetupFleetDecision.device_id == device_id, SetupFleetDecision.target_sha256 == target_sha256,
        SetupFleetDecision.safe_code.in_(('canonical_request_rejected', 'owned_job_missing'))))
    client = await session.scalar(select(SetupClientPresence).where(
        SetupClientPresence.device_id == device_id).execution_options(populate_existing=True))
    bootstrap = None
    if bootstrap_observer_absent(client, now):
        if setup_builds is None:
            bootstrap = await session.scalar(select(UpdateBuild).where(UpdateBuild.build_identifier == OBSERVER_BOOTSTRAP))
        else:
            bootstrap = setup_builds.get(OBSERVER_BOOTSTRAP)
    return dict(installation_removed=installation_removed, device=device, instance=instance, connection=connection, prep=prep, assignment=assignment,
        core=core, client=client, previous=previous or previous_prep or previous_rejection,
        observer_bootstrap=bootstrap,
        qualifications=await qualifications(session, release_id, now=now))


def _setup_observation_wait(client, instance, client_ready, now):
    if client is None or not -timedelta(seconds=30) <= now - utc(client.last_seen_at) <= timedelta(minutes=10):
        return None
    if ((client.foundation_version is not None and client.foundation_version != instance.launcher_version)
            or (client.core_version is not None and client.core_version != instance.agent_version)
            or (client_ready and (client.foundation_version is None or client.core_version is None))):
        return 'waiting_source_confirmation'
    if client.client_version in QUALIFIED_SETUP_CLIENT_VERSIONS and not client.ready:
        return 'waiting_setup_client'
    return None


def evaluate_device(policy, release, facts, *, now):
    """Pure: an eligible result is admission permission, never native success."""
    device, instance, connection = facts['device'], facts['instance'], facts['connection']
    if facts.get('installation_removed'):
        return Decision('blocked', 'installation_removed')
    if device is None or device.retired_at is not None:
        return Decision('blocked', 'device_retired')
    if policy.scope == 'selected' and str(device.id) not in policy.device_ids:
        return Decision('outside_scope', 'outside_scope')
    if not product_release(release):
        return Decision('blocked', 'target_not_product')
    if instance is None or instance.platform is None:
        return Decision('blocked', 'platform_unknown')
    if instance.platform != 'windows_amd64':
        return Decision('outside_scope', 'platform_unsupported')
    if not fresh_setup_wss(instance, connection, now):
        return Decision('waiting', 'waiting_reconnect')
    if facts['assignment'] == 'recovery_required':
        return Decision('blocked', 'native_recovery_required')
    if facts['prep'] or facts['assignment'] or facts['core']:
        return Decision('waiting', 'active_operation')
    foundation, core, target = version(instance.launcher_version), version(instance.agent_version), version(release.version)
    if foundation is None or core is None:
        return Decision('blocked', 'source_unknown')
    if foundation >= target:
        return Decision('already_current', 'already_current')
    # A Core-only update at the target already owns the native Setup staging slot.
    if core >= target or foundation < (3, 2, 156) or core < (3, 2, 156):
        return Decision('blocked', 'source_unsupported')
    if facts['previous']:
        return Decision('blocked', 'previous_attempt_requires_review')
    client = facts['client']
    if code := windows_qualification_code(
        facts['qualifications'], instance.launcher_version, instance.agent_version, client, now
    ):
        return Decision('blocked', code)
    client_ready = setup_client_ready(client, now)
    # WSS and Setup hello are independent observations of the native source.
    if code := _setup_observation_wait(client, instance, client_ready, now):
        return Decision('waiting', code)
    # Modern Core already carries the qualified observer. A late/missing hello
    # cannot be repaired by downgrading it through the legacy preparation bridge.
    if core >= version(BRIDGE_VERSION) and not client_ready:
        # Wait for a late hello first. A deliberately registered *upward* Core
        # bootstrap may repair an absent modern observer; never downgrade it
        # through the historical163 bridge or collide with the native target.
        if (not modern_bootstrap_source(instance, release, facts.get('observer_bootstrap'))
                or connection.created_at is None or now-utc(connection.created_at) < timedelta(minutes=3)):
            return Decision('waiting', 'waiting_setup_client')
    if not policy.enabled:
        return Decision('waiting', 'policy_paused')
    return Decision('eligible', 'eligible')


def describe_setup_route(release, facts, decision, builds, *, now):
    """Report the observed route without granting qualification or dispatch."""
    if decision.code not in ('eligible', 'source_not_qualified', 'windows_profile_unknown', 'windows_profile_not_qualified'):
        return None
    client, instance, connection = facts['client'], facts['instance'], facts['connection']
    if _setup_observation_wait(client, instance, setup_client_ready(client, now), now):
        return None
    if direct_setup_ready(client, release, now):
        return {'kind': 'direct', 'steps': []}
    bootstrap = builds.get(OBSERVER_BOOTSTRAP)
    if modern_bootstrap_source(instance, release, bootstrap):
        if (not bootstrap_observer_absent(client, now) or connection.created_at is None
                or now - utc(connection.created_at) < timedelta(minutes=3)):
            return None
        kind, steps = 'observer_bootstrap', (bootstrap,)
    else:
        steps = legacy_preparation_builds(instance, release, builds)
        if steps is None:
            return None
        kind = 'legacy_bridge_return'
    return {'kind': kind, 'steps': [dict(build_id=str(build.id), version=build.version, sha256=build.sha256_digest)
                                     for build in steps]}


async def active_chain_devices(session):
    """Reserve full Setup chains, including manual jobs/holds, once per device.

    A preparation owns its Core children. Unrelated Core-only rollouts do not
    consume the native fleet limit; their per-device exclusion remains intact.
    """
    result = set((await session.scalars(select(SetupPreparation.device_id).where(
        SetupPreparation.status.in_(ACTIVE_PREPARATIONS)))).all())
    result.update((await session.scalars(select(SetupAssignment.device_id).where(
        SetupAssignment.status.in_(ACTIVE_SETUP_PHASES)))).all())
    return result


async def reserve_fleet_admission(session, device_id):
    """Canonical manual/worker entry, before Build/Device locks.

    Policy pause leaves explicit operator canaries available. While enabled,
    every new full Setup chain obeys the same fleet limit, including manual
    requests; continuation of an already reserved chain does not double-charge.
    The transaction-scoped global lock remains held until the request commits.
    """
    await fleet_lock(session, wait=True)
    policy = await session.scalar(select(SetupFleetPolicy).with_for_update()
        .execution_options(populate_existing=True))
    if policy is not None and policy.enabled:
        active = await active_chain_devices(session)
        if device_id not in active and len(active) >= policy.max_parallel:
            raise SetupConflict('Full Setup fleet concurrency limit reached')
