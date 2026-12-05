"""Fleet admission is distinct from native acceptance and never repeats an attempt."""
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from endpoint_server.db.models import DeviceInstance, DeviceSession, UpdateTarget
from endpoint_server.setup_updates.models import SetupAssignment, SetupFleetPolicy, SetupFleetDecision, SetupFleetQualification
from endpoint_server.setup_updates.policy import evaluate_device, load_device_facts, update_policy, qualify_release, FleetPolicyUpdate
from endpoint_server.setup_updates import scheduler
from endpoint_server.setup_updates.scheduler import schedule_one
from endpoint_server.setup_updates.service import SetupConflict, utc
from tests.server.test_setup_update_service import db, state, NOW, proof

SOURCE_MSI_SHA256 = '1' * 64


@pytest.fixture
async def fleet(db, state):
    # Reuse the real canonical Setup service and its ownership tables.
    async with db.bind.begin() as conn:
        await conn.run_sync(lambda c: SetupFleetPolicy.metadata.create_all(c, tables=[
            SetupFleetPolicy.__table__, SetupFleetDecision.__table__, SetupFleetQualification.__table__]))
    device, release, *_ = state
    from endpoint_server.setup_updates.service import record_presence
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True, foundation_msi_sha256=SOURCE_MSI_SHA256,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version='3.2.156', core_version='3.2.156'), now=NOW)
    instance = DeviceInstance(id=uuid4(), device_id=device.id, instance_identifier='fleet156',
        platform='windows_amd64', agent_version='3.2.156', launcher_version='3.2.156', last_seen_at=NOW)
    db.add(instance)
    await db.flush()
    db.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
        session_identifier='gateway-fleet', expires_at=NOW + timedelta(minutes=2), last_seen_at=NOW))
    from endpoint_server.db.models import Device
    witness = Device(id=uuid4(), device_identifier='retired-qualification-fixture', retired_at=NOW)
    db.add(witness); await db.flush()
    evidence = SetupAssignment(id=uuid4(), device_id=witness.id, release_id=release.id, status='applied',
        reason='Isolated qualification fixture', assigned_at=NOW, updated_at=NOW)
    db.add(evidence); await db.flush()
    db.add(SetupFleetQualification(id=uuid4(), release_id=release.id, sha256=release.sha256,
        source_foundation='3.2.156', source_core='3.2.156', source_msi_sha256=SOURCE_MSI_SHA256,
        windows_edition='EnterpriseEval', windows_build='19045.6456', evidence_assignment_id=evidence.id, qualified_at=NOW,
        expires_at=NOW + timedelta(days=30), qualified_by='test-only', evidence_code='isolated_fixture'))
    await db.flush()
    policy = await update_policy(db, FleetPolicyUpdate(expected_revision=0, enabled=True,
        release_id=release.id, scope='all_active', max_parallel=1, reason='Isolated fleet test'),
        actor='test-admin', request_id='policy', now=NOW)
    return device, release, policy, instance


async def decision(db, fleet):
    device, release, policy, _ = fleet
    facts = await load_device_facts(db, device.id, release.id, now=NOW)
    return evaluate_device(policy, release, facts, now=NOW)


@pytest.mark.parametrize('client_version', ['1.0.5', '1.0.6', '1.0.7', '1.0.8', '1.0.13'])
async def test_legacy_observer_remains_ready_for_manual_setup_without_fleet_qualification(db, fleet, client_version):
    from endpoint_server.setup_updates.models import SetupClientPresence
    from endpoint_server.setup_updates.preparation import ready
    from endpoint_server.setup_updates.service import qualified_presence
    job, _ = await qualification_evidence(db, fleet)
    job.source_client_version = client_version
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
    presence.client_version = client_version
    assert qualified_presence(presence, NOW)
    assert ready(presence, NOW)
    with pytest.raises(SetupConflict, match='Persisted qualified source profile required'):
        await qualify_release(db, fleet[1].id, job.id,
            actor='test-admin', request_id='observer-compatible', now=NOW)


@pytest.mark.parametrize('location', ['source', 'presence'])
@pytest.mark.parametrize('client_version', ['1.0.9', '1.0.12', '1.0.13'])
async def test_unqualified_observer_cannot_supply_native_qualification(db, fleet, location, client_version):
    from endpoint_server.setup_updates.models import SetupClientPresence
    job, _ = await qualification_evidence(db, fleet)
    if location == 'source':
        job.source_client_version = client_version
    else:
        presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
        presence.client_version = client_version
    with pytest.raises(SetupConflict):
        await qualify_release(db, fleet[1].id, job.id,
            actor='test-admin', request_id='unqualified-observer', now=NOW)


async def test_candidate_observer_accepts_an_explicit_setup_assignment(db, fleet):
    from endpoint_server.setup_updates.preparation import request_setup
    from endpoint_server.setup_updates.service import record_presence

    client_version, source, target = '1.0.10', '3.2.165', '3.2.167'
    device, release, _, instance = fleet
    release.version = target
    instance.agent_version = instance.launcher_version = source
    qualification = await db.scalar(select(SetupFleetQualification).where(SetupFleetQualification.release_id == release.id))
    qualification.source_foundation = qualification.source_core = source
    await record_presence(db, device.id, dict(client_version=client_version, ready=True,
        foundation_version=source, core_version=source), now=NOW)
    assert (await decision(db, fleet)).code == 'windows_profile_unknown'
    with pytest.raises(SetupConflict):
        await request_setup(db, device.id, release.id, 'Automatic compatibility check',
            actor='test-admin', request_id='automatic-observer', now=NOW)
    job = await request_setup(db, device.id, release.id, 'Observer compatibility canary',
        actor='test-admin', request_id='candidate-observer', now=NOW, explicit_observer=True)
    assert job.source_client_version == client_version
    assert job.source_foundation_version == job.source_core_version == source


@pytest.mark.parametrize('missing', ['foundation_version', 'core_version'])
async def test_observer_113_without_source_version_cannot_fetch_native_setup(db, fleet, missing):
    from endpoint_server.setup_updates.models import SetupClientPresence
    from endpoint_server.setup_updates.service import qualified_presence, record_presence

    fields = dict(client_version='1.0.13', ready=True, foundation_version='3.2.236', core_version='3.2.236')
    fields.pop(missing)
    await record_presence(db, fleet[0].id, fields, now=NOW)
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == fleet[0].id))
    assert not qualified_presence(presence, NOW)


async def test_fleet_requires_exact_authenticated_platform_and_fresh_open_wss(db, fleet):
    assert (await decision(db, fleet)).code == 'eligible'
    fleet[3].platform = None
    assert (await decision(db, fleet)).code == 'platform_unknown'
    fleet[3].platform = 'linux_amd64'
    assert (await decision(db, fleet)).code == 'platform_unsupported'
    fleet[3].platform = 'windows_amd64'
    fleet[3].last_seen_at = NOW - timedelta(minutes=5)
    assert (await decision(db, fleet)).code == 'waiting_reconnect'


async def test_same_or_newer_foundation_is_never_reinstalled_or_downgraded(db, fleet):
    for version in ('3.2.158', '3.2.163'):
        fleet[3].launcher_version = version
        fleet[3].agent_version = version
        assert (await decision(db, fleet)).code == 'already_current'


async def test_fleet_does_not_stage_setup_over_an_existing_target_core(db, fleet):
    from endpoint_server.setup_updates.service import record_presence

    device, release, _, instance = fleet
    instance.agent_version = release.version
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version=instance.launcher_version, core_version=release.version), now=NOW)

    result = await decision(db, fleet)
    assert (result.status, result.code) == ('blocked', 'source_unsupported')


async def test_unknown_and_unqualified_source_are_persistably_blocked(db, fleet):
    fleet[3].launcher_version = '3.2.157'
    assert (await decision(db, fleet)).code == 'source_not_qualified'
    fleet[3].launcher_version = None
    assert (await decision(db, fleet)).code == 'source_unknown'


async def test_policy_revision_conflict_cannot_overwrite_operator_choice(db, fleet):
    with pytest.raises(SetupConflict):
        await update_policy(db, FleetPolicyUpdate(expected_revision=0, enabled=False,
            release_id=fleet[1].id, scope='all_active', max_parallel=1, reason='Stale tab'),
            actor='other', request_id='stale', now=NOW)
    assert fleet[2].enabled


async def test_preview_is_read_only_and_pause_stops_new_chains(db, fleet):
    fleet[2].enabled = False
    assert await schedule_one(db, now=NOW) is False
    assert (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == fleet[0].id))).all() == []
    assert (await db.scalars(select(SetupFleetDecision))).all() == []


@pytest.mark.parametrize('scenario,kind,versions', [
    ('direct', 'direct', []),
    ('unqualified', 'direct', []),
    ('busy', None, []),
    ('discordant', None, []),
    ('legacy156', 'legacy_bridge_return', ['3.2.163', '3.2.155']),
    ('legacy158', 'legacy_bridge_return', ['3.2.163', '3.2.157']),
    ('missing_return', None, []),
    ('bootstrap', 'observer_bootstrap', ['3.2.166']),
    ('bootstrap_grace', None, []),
])
async def test_read_only_preview_reports_the_exact_setup_route(db, fleet, monkeypatch, scenario, kind, versions):
    from endpoint_server.setup_updates import fleet_routes
    from endpoint_server.setup_updates.models import SetupClientPresence, SetupPreparation
    from endpoint_server.setup_updates.preparation import BRIDGE, OBSERVER_BOOTSTRAP, RETURN, RETURN156
    from tests.server.test_setup_preparation import build

    device, release, policy, instance = fleet
    release.version = '3.2.167'
    policy.enabled = False
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    connection = await db.scalar(select(DeviceSession).where(DeviceSession.device_id == device.id))
    connection.created_at = NOW - timedelta(minutes=4)
    qualification = await db.scalar(select(SetupFleetQualification).where(SetupFleetQualification.release_id == release.id))
    rows = []
    if scenario == 'unqualified':
        qualification.qualified_at = NOW - timedelta(days=2)
        qualification.expires_at = NOW - timedelta(days=1)
    elif scenario == 'busy':
        presence.ready = False
    elif scenario == 'discordant':
        presence.core_version = '3.2.157'
    elif scenario.startswith('legacy') or scenario == 'missing_return':
        source = '3.2.156' if scenario != 'legacy158' else '3.2.158'
        instance.launcher_version = instance.agent_version = qualification.source_foundation = qualification.source_core = source
        presence.client_version = '1.0.4'
        presence.core_version = presence.foundation_version = source
        rows.append(build('3.2.163', BRIDGE))
        if scenario != 'missing_return':
            rows.append(build('3.2.155', RETURN156) if scenario == 'legacy156' else build('3.2.157', RETURN))
    elif scenario.startswith('bootstrap'):
        instance.launcher_version = instance.agent_version = qualification.source_foundation = qualification.source_core = '3.2.165'
        await db.delete(presence)
        bootstrap = build('3.2.166', OBSERVER_BOOTSTRAP)
        bootstrap.minimum_launcher_version = '3.2.158'
        rows.append(bootstrap)
        if scenario == 'bootstrap_grace':
            connection.created_at = NOW - timedelta(minutes=2)
    db.add_all(rows)
    await db.flush()

    @asynccontextmanager
    async def provider():
        yield db

    monkeypatch.setattr(fleet_routes, 'now_utc', lambda: NOW)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_provider=provider)))
    before = await decision(db, fleet)
    result = await fleet_routes.preview(fleet_routes.FleetPreviewRequest(release_id=release.id), request, None)
    row, = result['data']
    assert result['read_only'] and not result['truncated']
    assert row['device_id'] == device.id
    assert row['status'] == (before.status if before.code != 'policy_paused' else 'eligible')
    if scenario == 'unqualified':
        assert (row['status'], row['safe_code']) == ('blocked', 'source_not_qualified')
    if kind is None:
        assert row['native_route'] is None
    else:
        assert row['native_route']['kind'] == kind
        assert [step['version'] for step in row['native_route']['steps']] == versions
        assert [step['build_id'] for step in row['native_route']['steps']] == [str(item.id) for item in rows]
        assert [step['sha256'] for step in row['native_route']['steps']] == [item.sha256_digest for item in rows]
    assert not (await db.scalars(select(SetupPreparation))).all()
    assert not (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == device.id))).all()
    assert not (await db.scalars(select(SetupFleetDecision))).all()
    assert not policy.enabled


async def test_scheduler_measures_wait_for_first_and_repeat_evaluation(db, fleet):
    device, _, policy, _ = fleet
    device.created_at = NOW + timedelta(seconds=3)
    first = await scheduler.schedule_one_with_backlog(db, now=NOW + timedelta(seconds=5))
    assert (first.evaluated, first.oldest_due_age_seconds) == (True, 2)
    repeat = await scheduler.schedule_one_with_backlog(db, now=NOW + timedelta(seconds=12))
    assert (repeat.evaluated, repeat.oldest_due_age_seconds) == (True, 7)
    policy.enabled = False
    paused = await scheduler.schedule_one_with_backlog(db, now=NOW + timedelta(seconds=13))
    assert (paused.evaluated, paused.oldest_due_age_seconds) == (False, 0)


async def test_active_manual_native_hold_occupies_capacity_and_is_not_cancelled(db, fleet):
    from endpoint_server.db.models import Device
    other = Device(id=uuid4(), device_identifier='manual-held')
    db.add(other); await db.flush()
    job = SetupAssignment(id=uuid4(), device_id=other.id, release_id=fleet[1].id,
        status='recovery_required', reason='Manual unresolved native', assigned_at=NOW, updated_at=NOW)
    db.add(job); await db.flush()
    await schedule_one(db, now=NOW)
    await schedule_one(db, now=NOW)
    row = await db.scalar(select(SetupFleetDecision).where(SetupFleetDecision.device_id == fleet[0].id))
    assert row.safe_code == 'capacity_full'
    assert job.status == 'recovery_required'
    assert len((await db.scalars(select(SetupAssignment).where(SetupAssignment.status == 'recovery_required'))).all()) == 1


async def test_previous_native_failure_cannot_be_retried_by_new_policy_revision(db, fleet):
    device, release, *_ = fleet
    db.add(SetupAssignment(id=uuid4(), device_id=device.id, release_id=release.id,
        status='failed', reason='Previous attempt', assigned_at=NOW, updated_at=NOW))
    await db.flush()
    assert (await decision(db, fleet)).code == 'previous_attempt_requires_review'


async def test_new_qualification_rejects_sensor_absence_before_writing_record(db, state):
    device, release, *_ = state
    job = SetupAssignment(id=uuid4(), device_id=device.id, release_id=release.id, status='applied',
        reason='Evidence', assigned_at=NOW, updated_at=NOW, started_at=NOW-timedelta(minutes=4),
        finished_at=NOW, attempt_id=uuid4())
    evidence = proof(); evidence['soak']['sensor_count'] = 0
    job.last_report = dict(attempt_id=str(job.attempt_id), phase='applied', proof=evidence)
    db.add(job); await db.flush()
    with pytest.raises(SetupConflict):
        await qualify_release(db, release.id, job.id, actor='test-admin', request_id='qualify', now=NOW)


async def test_scheduler_requests_canonical_job_once_across_restart_and_policy_revision(db, fleet):
    device, release, policy, _ = fleet
    await schedule_one(db, now=NOW)
    row = await db.scalar(select(SetupFleetDecision))
    assert row.job_id is not None and row.status == 'assigned'
    assert (await db.get(SetupAssignment, row.job_id)).release_id == release.id
    await schedule_one(db, now=NOW+timedelta(seconds=1))
    policy.revision += 1
    await schedule_one(db, now=NOW+timedelta(seconds=2))
    assert len((await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == device.id))).all()) == 1


async def test_owned_native_hold_preserves_capacity_and_allows_healthy_sibling(db, fleet):
    from endpoint_server.db.models import AuditEvent, Device
    from endpoint_server.setup_updates.service import record_presence
    from endpoint_server.setup_updates.policy import active_chain_devices

    await schedule_one(db, now=NOW)
    row = await db.scalar(select(SetupFleetDecision))
    job = await db.get(SetupAssignment, row.job_id)
    job.status = 'recovery_required'
    job.safe_code = 'native_exit_requires_recovery'
    peer = Device(id=uuid4(), device_identifier='healthy-peer')
    db.add(peer)
    await db.flush()
    instance = DeviceInstance(id=uuid4(), device_id=peer.id, instance_identifier='healthy-instance',
        platform='windows_amd64', agent_version='3.2.156', launcher_version='3.2.156', last_seen_at=NOW)
    db.add(instance)
    await db.flush()
    db.add(DeviceSession(id=uuid4(), device_id=peer.id, device_instance_id=instance.id,
        session_identifier='gateway-healthy', expires_at=NOW+timedelta(minutes=2), last_seen_at=NOW))
    await record_presence(db, peer.id, dict(client_version='1.0.14', ready=True,
        foundation_version='3.2.156', core_version='3.2.156', foundation_msi_sha256=SOURCE_MSI_SHA256,
        windows_edition='EnterpriseEval', windows_build='19045.6456'), now=NOW)
    await db.flush()
    revision = fleet[2].revision
    assert await schedule_one(db, now=NOW+timedelta(seconds=1))
    peer_decision = await db.scalar(select(SetupFleetDecision).where(SetupFleetDecision.device_id == peer.id))
    assert peer_decision.safe_code == 'capacity_full'
    assert row.status == 'recovery_required' and row.safe_code == 'native_exit_requires_recovery'
    assert fleet[2].enabled and fleet[2].revision == revision
    assert await active_chain_devices(db) == {job.device_id}

    fleet[2].max_parallel = 2
    for tick in (2, 3, 4):
        await schedule_one(db, now=NOW+timedelta(seconds=tick))
    peer_job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == peer.id))
    assert peer_job is not None and peer_job.status == 'assigned'
    assert job.status == 'recovery_required'
    assert fleet[2].enabled and fleet[2].revision == revision
    events = (await db.scalars(select(AuditEvent).where(
        AuditEvent.action == 'setup_updates.fleet_device_requires_review'))).all()
    assert len(events) == 1
    assert events[0].object_identifier == str(row.id)
    assert events[0].details['job_id'] == str(job.id)


async def qualification_evidence(db, fleet, *, bridge='3.2.163', source_foundation='3.2.156'):
    from endpoint_server.db.models import UpdateBuild, UpdateRollout, PolicySensorHealthCurrent
    from endpoint_server.setup_updates.models import SetupPreparation
    from endpoint_server.setup_updates.service import record_presence
    from tests.server.test_setup_preparation import build
    device, release, _, instance = fleet
    instance.agent_version = instance.launcher_version = release.version
    job = SetupAssignment(id=uuid4(), device_id=device.id, release_id=release.id, status='applied',
        reason='Real-shaped qualification proof', assigned_at=NOW-timedelta(minutes=6), updated_at=NOW,
        started_at=NOW-timedelta(minutes=4), finished_at=NOW, attempt_id=uuid4(),
        source_foundation_version=source_foundation, source_msi_sha256=SOURCE_MSI_SHA256,
        windows_edition='EnterpriseEval', windows_build='19045.6456',
        source_core_version='3.2.155' if source_foundation == '3.2.156' else '3.2.157', source_client_version='1.0.14')
    native_proof = proof()
    native_proof['foundation_version'] = native_proof['core_version'] = release.version
    job.last_report = dict(attempt_id=str(job.attempt_id), phase='applied', proof=native_proof)
    db.add(job)
    bridge_name = f'endpoint-windows-core-{bridge}-setup-client'
    source_name = ('endpoint-windows-core-3.2.155-setup-source-725739f'
        if source_foundation == '3.2.156' else 'endpoint-windows-core-3.2.157-setup-source')
    bridge_build = await db.scalar(select(UpdateBuild).where(UpdateBuild.build_identifier == bridge_name))
    source_build = await db.scalar(select(UpdateBuild).where(UpdateBuild.build_identifier == source_name))
    bridge_build = bridge_build or build(bridge, bridge_name)
    source_build = source_build or build('3.2.155' if source_foundation == '3.2.156' else '3.2.157', source_name)
    db.add_all([bridge_build, source_build]); await db.flush()
    rollouts = []
    for b in (bridge_build, source_build):
        rollout = UpdateRollout(id=uuid4(), rollout_identifier=uuid4().hex, build_id=b.id, mode='canary', status='completed')
        db.add(rollout); await db.flush()
        db.add(UpdateTarget(id=uuid4(), rollout_id=rollout.id, device_id=device.id,
            target_identifier=uuid4().hex, operation_id=uuid4().hex, status='applied', assigned_at=NOW))
        rollouts.append(rollout)
    db.add(SetupPreparation(id=uuid4(), device_id=device.id, release_id=release.id, assignment_id=job.id,
        bridge_rollout_id=rollouts[0].id, return_rollout_id=rollouts[1].id, return_build_id=source_build.id,
        status='completed', reason='Source156 qualification', requested_by='test-admin', updated_at=NOW))
    connection = await db.scalar(select(DeviceSession).where(DeviceSession.device_id == device.id))
    connection.created_at = NOW-timedelta(minutes=3)
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True, foundation_msi_sha256=release.msi_sha256,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version=release.version, core_version=release.version), now=NOW)
    async with db.bind.begin() as conn:
        await conn.run_sync(lambda c: PolicySensorHealthCurrent.__table__.create(c, checkfirst=True))
    health = PolicySensorHealthCurrent(id=uuid4(), device_id=device.id, observation_id=uuid4(),
        policy_id=uuid4(), policy_version=1, observed_at=NOW, received_at=NOW,
        activity_listener_state='READY', user_sensor_last_seen_at=NOW,
        security_spool_state='READY', usb_source_state='READY', print_source_state='READY')
    db.add(health); await db.flush()
    return job, health


@pytest.mark.parametrize('target_observer', ['1.0.14', '1.0.17', '1.0.18'])
async def test_exact_completed_163_chain_and_fresh_user_sensor_qualifies_without_enabling_policy(db, fleet, target_observer):
    from endpoint_server.setup_updates.models import SetupClientPresence

    job, _ = await qualification_evidence(db, fleet)
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
    presence.client_version = target_observer
    fleet[2].enabled = False
    result = await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='qualify', now=NOW)
    assert result.evidence_assignment_id == job.id and result.sha256 == fleet[1].sha256
    assert result.source_foundation == '3.2.156'
    assert fleet[2].enabled is False


@pytest.mark.parametrize('fault', ['old_bridge', 'stale_sensor', 'target_msi'])
async def test_qualification_rejects_mismatched_or_stale_evidence(db, fleet, fault):
    job, health = await qualification_evidence(db, fleet, bridge='3.2.162' if fault == 'old_bridge' else '3.2.163')
    if fault == 'stale_sensor':
        health.user_sensor_last_seen_at = NOW-timedelta(minutes=10)
    if fault == 'target_msi':
        from endpoint_server.setup_updates.models import SetupClientPresence
        presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == job.device_id))
        presence.foundation_msi_sha256 = SOURCE_MSI_SHA256
    with pytest.raises(SetupConflict):
        await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='qualify', now=NOW)


async def test_failed_canonical_request_rolls_back_partial_job_and_blocks_only_device(db, fleet, monkeypatch):
    import endpoint_server.setup_updates.scheduler as scheduler
    async def reject(session, device_id, release_id, *args, **kwargs):
        session.add(SetupAssignment(id=uuid4(), device_id=device_id, release_id=release_id,
            status='assigned', reason='Must roll back', assigned_at=NOW, updated_at=NOW))
        await session.flush()
        raise SetupConflict('private error must not escape')
    monkeypatch.setattr(scheduler, 'request_setup', reject)
    await schedule_one(db, now=NOW)
    assert fleet[2].enabled
    row = await db.scalar(select(SetupFleetDecision))
    assert row.safe_code == 'canonical_request_rejected' and row.job_id is None
    assert (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == fleet[0].id))).all() == []
    assert (await decision(db, fleet)).code == 'previous_attempt_requires_review'


async def test_complete_chain_reserves_one_slot_including_a_manual_core_child(db, fleet):
    from endpoint_server.setup_updates.policy import active_chain_devices
    from endpoint_server.setup_updates.models import SetupPreparation
    from endpoint_server.db.models import UpdateRollout
    from tests.server.test_setup_preparation import build
    device, release, *_ = fleet
    core = build('3.2.163', 'endpoint-windows-core-3.2.163-setup-client')
    db.add(core); await db.flush()
    rollout = UpdateRollout(id=uuid4(), rollout_identifier=uuid4().hex, build_id=core.id, mode='canary', status='active')
    db.add(rollout); await db.flush()
    db.add(UpdateTarget(id=uuid4(), rollout_id=rollout.id, device_id=device.id,
        target_identifier=uuid4().hex, operation_id=uuid4().hex, status='assigned', assigned_at=NOW))
    await db.flush()
    assert await active_chain_devices(db) == set()
    assert (await decision(db, fleet)).code == 'active_operation'
    db.add(SetupPreparation(id=uuid4(), device_id=device.id, release_id=release.id,
        bridge_rollout_id=rollout.id, status='preparing_client', reason='Manual chain', requested_by='test', updated_at=NOW))
    await db.flush()
    assert await active_chain_devices(db) == {device.id}
    assert (await decision(db, fleet)).code == 'active_operation'


async def test_manual_full_setup_cannot_exceed_enabled_policy_limit_but_pause_allows_operator_canary(db, fleet):
    from endpoint_server.setup_updates.policy import reserve_fleet_admission
    from endpoint_server.db.models import Device
    held = Device(id=uuid4(), device_identifier='manual-admission-hold')
    db.add(held); await db.flush()
    db.add(SetupAssignment(id=uuid4(), device_id=held.id, release_id=fleet[1].id,
        status='recovery_required', reason='Existing native owner', assigned_at=NOW, updated_at=NOW))
    await db.flush()
    with pytest.raises(SetupConflict):
        await reserve_fleet_admission(db, fleet[0].id)
    # Continuations already owning a slot are not charged a second slot.
    await reserve_fleet_admission(db, held.id)
    fleet[2].enabled = False
    await reserve_fleet_admission(db, fleet[0].id)


@pytest.mark.parametrize('target', ['3.2.159', '3.2.164'])
async def test_actual_qualified_future_full_setup_can_be_selected_without_core_version_ceiling(db, fleet, target):
    fleet[1].version = target
    job, _ = await qualification_evidence(db, fleet)
    qualification = await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='future', now=NOW)
    assert qualification.evidence_assignment_id == job.id
    policy = await update_policy(db, FleetPolicyUpdate(expected_revision=fleet[2].revision, enabled=True,
        release_id=fleet[1].id, scope='all_active', max_parallel=1, reason='Actual future native qualification'),
        actor='test-admin', request_id='future-policy', now=NOW)
    assert policy.release_id == fleet[1].id and policy.enabled


def test_core_only_build_is_not_a_full_setup_target_even_if_number_is_newer():
    from endpoint_server.setup_updates.policy import product_release
    from tests.server.test_setup_preparation import build
    core = build('3.2.164', 'future-core-only')
    assert not product_release(core)
    core.artifact_name = 'MislabelledCore.exe'
    assert not product_release(core)


@pytest.mark.parametrize(('source', 'target', 'client_version'), [
    ('3.2.158', '3.2.169', '1.0.14'),
    ('3.2.236', '3.2.237', '1.0.14'),
])
async def test_qualified_client_accepts_direct_native_proof_without_enabling_fleet(db, fleet, source, target, client_version):
    from endpoint_server.setup_updates.models import SetupClientPresence, SetupPreparation
    device, release, policy, _ = fleet
    release.version = target
    policy.enabled = False
    job, _ = await qualification_evidence(db, fleet)
    prep = await db.scalar(select(SetupPreparation).where(SetupPreparation.assignment_id == job.id))
    await db.delete(prep)
    job.source_foundation_version = job.source_core_version = source
    job.source_client_version = client_version
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    presence.client_version = client_version
    qualification = await qualify_release(db, release.id, job.id, actor='test-admin', request_id='direct', now=NOW)
    assert qualification.source_foundation == source
    assert qualification.sha256 == release.sha256 and qualification.evidence_assignment_id == job.id
    assert policy.enabled is False


@pytest.mark.parametrize('support_state', [
    'missing', 'stale', 'before_completion', 'obsolete', 'failed', 'revoked',
    'credential_revoked', 'manual_reset', 'pending_reset', 'disabled_healthy',
])
async def test_setup_290_direct_qualification_requires_fresh_independent_support(db, fleet, support_state):
    from endpoint_contracts.setup_qualification import SUPPORT_QUALIFICATION_EVIDENCE
    from endpoint_server.audit.service import append_audit_event
    from endpoint_server.db.models import DeviceCredential
    from endpoint_server.setup_updates.models import SetupClientPresence, SetupPreparation
    from endpoint_server.setup_updates.policy import qualifications, SupportQualificationRequired
    from endpoint_server.support_access.models import SupportAccess

    async with db.bind.begin() as conn:
        await conn.run_sync(lambda c: SupportAccess.__table__.create(c, checkfirst=True))
    device, release, policy, _ = fleet
    release.version = '3.2.290'
    policy.enabled = False
    job, _ = await qualification_evidence(db, fleet)
    preparation = await db.scalar(select(SetupPreparation).where(SetupPreparation.assignment_id == job.id))
    await db.delete(preparation)
    job.source_foundation_version = job.source_core_version = '3.2.287'
    job.source_client_version = '1.0.16'
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    presence.client_version = '1.0.16'
    if support_state == 'stale':
        job.started_at = NOW - timedelta(minutes=9)
        job.finished_at = NOW - timedelta(minutes=5)
    assert await qualifications(db, release.id, now=NOW) == []
    if support_state != 'missing':
        credential = DeviceCredential(id=uuid4(), device_id=device.id,
            credential_identifier='canary', token_digest='fixture-support-credential',
            revoked_at=NOW if support_state == 'credential_revoked' else None)
        db.add(credential)
        await db.flush()
        report_time = NOW - {'stale': timedelta(minutes=5), 'before_completion': timedelta(seconds=1)}.get(
            support_state, timedelta())
        support = SupportAccess(id=uuid4(), device_id=device.id, source_credential_id=credential.id,
            tunnel_public_key='fixture-tunnel-key', host_public_key='fixture-host-key', remote_port=32000,
            component_version='1.1.12' if support_state == 'obsolete' else '1.1.14', enabled=False, installed=True,
            reported_at=report_time,
            last_error_code='support_service_not_ready' if support_state == 'failed' else None,
            revoked_at=NOW if support_state in ('revoked', 'pending_reset') else None,
            reset_registration_allowed=support_state == 'pending_reset')
        db.add(support)
        if support_state in ('manual_reset', 'pending_reset'):
            await append_audit_event(db, actor_kind='admin', actor_identifier='test-admin',
                action='support_access.registration_reset_authorized', object_kind='support_access',
                object_identifier=str(support.id), request_id='reset', details={}, occurred_at=NOW-timedelta(seconds=15))
        await db.flush()
    if support_state == 'disabled_healthy':
        qualification = await qualify_release(db, release.id, job.id, actor='test-admin', request_id='direct', now=NOW)
        assert qualification.evidence_assignment_id == job.id and qualification.source_foundation == '3.2.287'
        assert qualification.evidence_code == SUPPORT_QUALIFICATION_EVIDENCE
        assert await qualifications(db, release.id, now=NOW) == [qualification]
    else:
        with pytest.raises(SupportQualificationRequired) as rejected:
            await qualify_release(db, release.id, job.id, actor='test-admin', request_id='direct', now=NOW)
        expected = ('windows_support_reset_during_setup' if support_state in ('manual_reset', 'pending_reset')
                    else 'windows_support_qualification_required')
        assert rejected.value.code == expected
        assert await db.scalar(select(SetupFleetQualification).where(
            SetupFleetQualification.evidence_assignment_id == job.id)) is None
    assert job.status == 'applied'
    assert policy.enabled is False


@pytest.mark.parametrize('field,value', [('source_foundation_version', None), ('source_core_version', None),
                                        ('source_msi_sha256', None), ('source_client_version', '1.0.4')])
async def test_qualification_rejects_missing_or_legacy_immutable_source_facts(db, fleet, field, value):
    job, _ = await qualification_evidence(db, fleet)
    setattr(job, field, value)
    with pytest.raises(SetupConflict):
        await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='source', now=NOW)


@pytest.mark.parametrize('source', ['3.2.157', '3.2.158'])
async def test_qualified_source_preparation_requires_its_exact_compatible_return(db, fleet, source):
    from endpoint_server.setup_updates.models import SetupPreparation
    from endpoint_server.db.models import UpdateBuild
    fleet[1].version = '3.2.169'
    job, _ = await qualification_evidence(db, fleet, source_foundation=source)
    qualified = await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='mapped', now=NOW)
    assert qualified.source_foundation == source
    prep = await db.scalar(select(SetupPreparation).where(SetupPreparation.assignment_id == job.id))
    returned = await db.get(UpdateBuild, prep.return_build_id)
    returned.build_identifier = 'wrong-source-return'
    with pytest.raises(SetupConflict):
        await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='wrong', now=NOW)


async def same_artifact_alias(db, release):
    from endpoint_server.setup_updates.models import SetupRelease
    alias = SetupRelease(id=uuid4(), release_identifier=uuid4().hex, artifact_name=uuid4().hex+'.exe',
        **{key: getattr(release, key) for key in ('version', 'sha256', 'size', 'source_revision', 'msi_sha256', 'tray_sha256', 'sensor_sha256')})
    db.add(alias); await db.flush()
    return alias


async def test_same_bytes_under_another_release_uuid_cannot_replay_failed_native(db, fleet):
    alias = await same_artifact_alias(db, fleet[1])
    db.add(SetupAssignment(id=uuid4(), device_id=fleet[0].id, release_id=alias.id,
        status='failed', reason='Same native bytes under old name', assigned_at=NOW, updated_at=NOW))
    await db.flush()
    assert (await decision(db, fleet)).code == 'previous_attempt_requires_review'


@pytest.mark.parametrize('same_bytes', [True, False])
async def test_target_switch_records_earlier_failure_without_pausing_policy(db, fleet, same_bytes):
    await schedule_one(db, now=NOW)
    owned = await db.scalar(select(SetupFleetDecision))
    job = await db.get(SetupAssignment, owned.job_id)
    job.status = 'failed'
    job.safe_code = 'native_failed_source_restored'
    alias = await same_artifact_alias(db, fleet[1])
    if not same_bytes:
        alias.sha256 = 'f'*64
    fleet[2].release_id = alias.id
    fleet[2].max_parallel = 2
    assert await schedule_one(db, now=NOW+timedelta(seconds=1))
    assert fleet[2].enabled
    assert (owned.status, owned.safe_code) == ('failed', 'native_failed_source_restored')

async def test_all_active_policy_includes_later_registrations_and_reconnects_with_two_global_slots(db, fleet):
    from endpoint_server.db.models import Device
    from endpoint_server.setup_updates.service import record_presence
    device, release, policy, original = fleet
    original.launcher_version = release.version  # Original cohort is already current.
    policy.max_parallel = 2
    later = []
    for index in range(3):
        row = Device(id=uuid4(), device_identifier=f'later-registration-{index}')
        db.add(row); await db.flush()
        instance = DeviceInstance(id=uuid4(), device_id=row.id, instance_identifier=uuid4().hex,
            platform='windows_amd64', agent_version='3.2.156', launcher_version='3.2.156',
            last_seen_at=NOW-timedelta(minutes=10))
        db.add(instance); await db.flush()
        connection = DeviceSession(id=uuid4(), device_id=row.id, device_instance_id=instance.id,
            session_identifier='gateway-'+uuid4().hex, expires_at=NOW+timedelta(minutes=5), last_seen_at=NOW-timedelta(minutes=10))
        db.add(connection)
        await record_presence(db, row.id, dict(client_version='1.0.14', ready=True,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version='3.2.156', core_version='3.2.156',
        foundation_msi_sha256=SOURCE_MSI_SHA256), now=NOW-timedelta(minutes=10))
        later.append((row, instance, connection))
    await db.flush()
    for tick in range(4):
        await schedule_one(db, now=NOW+timedelta(seconds=tick))
    assert (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id.in_([r.id for r, _, _ in later])))).all() == []
    waiting = (await db.scalars(select(SetupFleetDecision).where(SetupFleetDecision.device_id.in_([r.id for r, _, _ in later])))).all()
    assert len(waiting) == 3 and all(row.safe_code == 'waiting_reconnect' for row in waiting)
    for row, instance, connection in later:
        instance.last_seen_at = connection.last_seen_at = NOW+timedelta(seconds=5)
        await record_presence(db, row.id, dict(client_version='1.0.14', ready=True,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version='3.2.156', core_version='3.2.156',
        foundation_msi_sha256=SOURCE_MSI_SHA256), now=NOW+timedelta(seconds=5))
    for tick in range(8):
        await schedule_one(db, now=NOW+timedelta(seconds=tick+10))
    assignments = (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id.in_([r.id for r, _, _ in later])))).all()
    assert len(assignments) == 2
    assert len({job.device_id for job in assignments}) == 2
    decisions = (await db.scalars(select(SetupFleetDecision).where(SetupFleetDecision.device_id.in_([r.id for r, _, _ in later])))).all()
    assert sum(row.job_id is not None for row in decisions) == 2
    assert sum(row.safe_code == 'capacity_full' for row in decisions) == 1
    assert policy.scope == 'all_active' and policy.device_ids == []

async def _modern_source(db, fleet):
    from endpoint_server.setup_updates.models import SetupClientPresence
    device, release, policy, instance = fleet
    release.version = '3.2.165'
    instance.agent_version, instance.launcher_version = '3.2.164', '3.2.158'
    qualification = await db.scalar(select(SetupFleetQualification).where(SetupFleetQualification.release_id == release.id))
    qualification.source_foundation = '3.2.158'
    qualification.source_core = '3.2.164'
    client = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    client.client_version, client.foundation_version, client.core_version = '1.0.14', '3.2.158', '3.2.164'
    await db.flush()
    return device, release, policy, instance, client


@pytest.mark.parametrize('client_state', ['missing', 'stale', 'busy'])
async def test_reconnect_waits_for_setup_hello_without_poisoning_future_admission(db, fleet, client_state):
    from endpoint_server.setup_updates.service import record_presence
    device, release, policy, instance, client = await _modern_source(db, fleet)
    if client_state == 'missing':
        await db.delete(client)
    elif client_state == 'stale':
        client.last_seen_at = NOW-timedelta(minutes=12)
    else:
        client.ready = False
    await db.flush()
    await schedule_one(db, now=NOW)
    row = await db.scalar(select(SetupFleetDecision).where(SetupFleetDecision.device_id == device.id))
    expected = ('waiting', 'waiting_setup_client') if client_state == 'busy' else ('blocked', 'windows_profile_unknown')
    assert (row.status, row.safe_code, row.job_id) == (*expected, None)
    assert policy.enabled and policy.safe_code is None
    assert (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == device.id))).all() == []
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version='3.2.158', core_version='3.2.164',
        foundation_msi_sha256=SOURCE_MSI_SHA256), now=NOW+timedelta(seconds=1))
    await schedule_one(db, now=NOW+timedelta(seconds=1))
    job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == device.id))
    assert job is not None and job.status == 'assigned'
    assert (job.source_foundation_version, job.source_core_version) == ('3.2.158', '3.2.164')
    assert policy.enabled


@pytest.mark.parametrize('foundation,core', [('3.2.156', '3.2.156'), ('3.2.158', '3.2.163'), (None, None)])
async def test_fleet_never_uses_a_different_observer_source_than_qualified_wss(db, fleet, foundation, core):
    from endpoint_server.setup_updates.models import SetupPreparation
    from endpoint_server.setup_updates.service import record_presence
    device, release, policy, instance, client = await _modern_source(db, fleet)
    client.foundation_version, client.core_version = foundation, core
    await db.flush()
    await schedule_one(db, now=NOW)
    row = await db.scalar(select(SetupFleetDecision).where(SetupFleetDecision.device_id == device.id))
    expected = 'waiting_setup_client' if foundation is None else 'waiting_source_confirmation'
    assert (row.status, row.safe_code, row.job_id) == ('waiting', expected, None)
    assert policy.enabled
    assert (await db.scalars(select(SetupAssignment).where(SetupAssignment.device_id == device.id))).all() == []
    assert (await db.scalars(select(SetupPreparation).where(SetupPreparation.device_id == device.id))).all() == []
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True,
        windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_version='3.2.158', core_version='3.2.164',
        foundation_msi_sha256=SOURCE_MSI_SHA256), now=NOW+timedelta(seconds=1))
    await schedule_one(db, now=NOW+timedelta(seconds=1))
    job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == device.id))
    assert job is not None and job.status == 'assigned'
    assert job.source_foundation_version == '3.2.158'

@pytest.mark.parametrize(('edition', 'build', 'expected'), [
    ('EnterpriseEval', '19045.6456', 'eligible'),
    ('Professional', '19045.6456', 'windows_profile_not_qualified'),
    ('EnterpriseEval', '19045.6457', 'windows_profile_not_qualified'),
    (None, None, 'windows_profile_unknown'),
])
async def test_fleet_requires_same_windows_profile(db, fleet, edition, build, expected):
    from endpoint_server.setup_updates.models import SetupClientPresence

    qualification = await db.scalar(select(SetupFleetQualification))
    qualification.windows_edition = 'EnterpriseEval'
    qualification.windows_build = '19045.6456'
    presence = await db.scalar(select(SetupClientPresence))
    presence.windows_edition = edition
    presence.windows_build = build
    assert (await decision(db, fleet)).code == expected

@pytest.mark.parametrize('current_edition', ['EnterpriseEval', 'Professional'])
async def test_automatic_setup_rechecks_assigned_profile_before_installing(db, fleet, current_edition):
    from endpoint_server.setup_updates.service import record_presence, record_progress
    from tests.server.test_setup_update_service import progress

    device, release, _, _ = fleet
    await schedule_one(db, now=NOW)
    job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == device.id))
    assert job.windows_edition == 'EnterpriseEval'
    assert job.windows_build == '19045.6456'
    attempt = uuid4()
    for phase in ('downloading', 'verified'):
        await record_progress(db, device.id, job.id, progress(phase, attempt), now=NOW)
    await record_presence(db, device.id, dict(client_version='1.0.14', ready=True,
        foundation_version='3.2.156', core_version='3.2.156',
        windows_edition=current_edition, windows_build='19045.6456', foundation_msi_sha256=SOURCE_MSI_SHA256), now=NOW)
    if current_edition == job.windows_edition:
        await record_progress(db, device.id, job.id, progress('installing', attempt), now=NOW)
        assert job.status == 'installing'
    else:
        blocked = await record_progress(db, device.id, job.id, progress('installing', attempt), now=NOW)
        assert (blocked.status, blocked.safe_code, blocked.started_at) == (
            'blocked', 'windows_profile_qualification_changed', None)


async def test_legacy_qualification_cannot_authorize_automatic_rollout(db, fleet):
    device, release, policy, _ = fleet
    qualification = await db.scalar(select(SetupFleetQualification))
    qualification.windows_edition = qualification.windows_build = None
    await db.flush()
    assert (await decision(db, fleet)).code == 'source_not_qualified'
    with pytest.raises(SetupConflict, match='no current Windows profile qualification'):
        await update_policy(db, FleetPolicyUpdate(expected_revision=policy.revision, enabled=True,
            release_id=release.id, reason='Check legacy evidence'),
            actor='test-admin', request_id='legacy-profile', now=NOW)
    from endpoint_server.setup_updates.preparation import request_setup
    from endpoint_server.setup_updates.service import record_presence
    await record_presence(db, device.id, dict(client_version='1.0.13', ready=True,
        foundation_version='3.2.156', core_version='3.2.156'), now=NOW)
    job = await request_setup(db, device.id, release.id, 'Explicit operator pilot',
        actor='test-admin', request_id='legacy-pilot', now=NOW, explicit_observer=True)
    assert job.status == 'assigned' and job.windows_edition is None and job.windows_build is None


async def test_native_evidence_for_second_windows_edition_preserves_previous_profile(db, fleet):
    from endpoint_server.setup_updates.models import SetupClientPresence
    device, release, _, _ = fleet
    job, _ = await qualification_evidence(db, fleet)
    job.windows_edition = 'Professional'
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    presence.windows_edition = 'Professional'
    await qualify_release(db, release.id, job.id, actor='test-admin', request_id='second-profile', now=NOW)
    rows = (await db.scalars(select(SetupFleetQualification).where(
        SetupFleetQualification.release_id == release.id))).all()
    assert {(q.windows_edition, q.windows_build) for q in rows} == {
        ('EnterpriseEval', '19045.6456'), ('Professional', '19045.6456')}

async def test_missing_owned_job_cannot_be_requeued_after_policy_revision(db, fleet):
    device, release, policy, _ = fleet
    assert await schedule_one(db, now=NOW)
    owned = await db.scalar(select(SetupFleetDecision))
    await db.delete(await db.get(SetupAssignment, owned.job_id))
    await db.flush()

    await update_policy(db, FleetPolicyUpdate(expected_revision=policy.revision, enabled=True,
        release_id=release.id, reason='Reapply scoped policy'),
        actor='test-admin', request_id='policy-missing-job', now=NOW+timedelta(seconds=1))
    assert await schedule_one(db, now=NOW+timedelta(seconds=2))
    assert (owned.status, owned.safe_code) == ('blocked', 'owned_job_missing')
    replacement = await db.scalar(select(SetupFleetDecision).where(
        SetupFleetDecision.policy_revision == policy.revision, SetupFleetDecision.device_id == device.id))
    assert replacement.job_id is None and replacement.safe_code == 'previous_attempt_requires_review'
    assert await db.scalar(select(SetupAssignment.id).where(SetupAssignment.device_id == device.id)) is None


async def test_legacy_observer_cannot_claim_profile_or_schedule_using_stored_fields(db, fleet):
    from pydantic import ValidationError
    from endpoint_server.setup_updates.models import SetupClientPresence
    from endpoint_server.setup_updates.service import record_presence

    device = fleet[0]
    legacy = dict(client_version='1.0.13', ready=True, foundation_version='3.2.156', core_version='3.2.156')
    await record_presence(db, device.id, legacy, now=NOW)
    with pytest.raises(ValidationError, match='profile-capable'):
        await record_presence(db, device.id,
            dict(legacy, windows_edition='EnterpriseEval', windows_build='19045.6456'), now=NOW)
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    presence.windows_edition, presence.windows_build = 'EnterpriseEval', '19045.6456'
    await db.flush()
    assert (await decision(db, fleet)).code == 'windows_profile_unknown'

@pytest.mark.parametrize('defect,expected', [
    ('observer_core', 'wait'),
    ('wss_core', 'wait'),
    ('confirmed_core', 'block'),
    ('confirmed_foundation', 'block'),
    ('stale_wss', 'wait'),
    ('http_only', 'wait'),
])
async def test_automatic_start_confirms_exact_source_over_fresh_wss(db, fleet, defect, expected):
    from endpoint_server.setup_updates.models import SetupClientPresence
    from endpoint_server.setup_updates.service import record_progress
    from tests.server.test_setup_update_service import progress

    device, _, _, instance = fleet
    await schedule_one(db, now=NOW)
    job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == device.id))
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    wss = await db.scalar(select(DeviceSession).where(DeviceSession.device_id == device.id))
    attempt = uuid4()
    for phase in ('downloading', 'verified'):
        await record_progress(db, device.id, job.id, progress(phase, attempt), now=NOW)
    if defect in ('observer_core', 'confirmed_core'):
        presence.core_version = '3.2.157'
    if defect in ('wss_core', 'confirmed_core'):
        instance.agent_version = '3.2.157'
    if defect == 'confirmed_foundation':
        instance.launcher_version = presence.foundation_version = '3.2.157'
    if defect == 'stale_wss':
        wss.last_seen_at = NOW - timedelta(seconds=91)
    if defect == 'http_only':
        wss.session_identifier = 'http-pull-only'
    if expected == 'wait':
        with pytest.raises(SetupConflict):
            await record_progress(db, device.id, job.id, progress('installing', attempt), now=NOW)
        assert job.status == 'verified' and job.started_at is None
    else:
        await record_progress(db, device.id, job.id, progress('installing', attempt), now=NOW)
        assert job.status == 'blocked' and job.started_at is None
    assert job.source_core_version == job.source_foundation_version == '3.2.156'


async def test_automatic_start_ack_retry_rechecks_source_without_releasing_owned_attempt(db, fleet):
    from endpoint_contracts.setup_updates import SetupProgressV1
    from endpoint_server.setup_updates.models import SetupClientPresence
    from endpoint_server.setup_updates.service import record_progress
    from tests.server.test_setup_update_service import progress

    device, _, _, instance = fleet
    await schedule_one(db, now=NOW)
    job = await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == device.id))
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    attempt = uuid4()
    for phase in ('downloading', 'verified', 'installing'):
        await record_progress(db, device.id, job.id, progress(phase, attempt), now=NOW)
    start = progress('installing', attempt)
    assert utc((await record_progress(db, device.id, job.id, start, now=NOW)).started_at) == NOW
    instance.agent_version = presence.core_version = '3.2.157'
    with pytest.raises(SetupConflict):
        await record_progress(db, device.id, job.id, start, now=NOW)
    assert job.status == 'installing' and utc(job.started_at) == NOW
    observation = SetupProgressV1(attempt_id=attempt, phase='installing', safe_code='native_trial')
    assert (await record_progress(db, device.id, job.id, observation, now=NOW)).safe_code == 'native_trial'
