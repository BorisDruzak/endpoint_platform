"""A missing modern observer receives an upward Core child, never bridge163."""
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from endpoint_server.db.models import DeviceInstance, DeviceSession, UpdateTarget, UpdateRollout
from endpoint_server.setup_updates.models import SetupClientPresence, SetupAssignment, SetupFleetQualification, SetupFleetDecision
from endpoint_server.setup_updates.preparation import request_setup, advance_preparations
from endpoint_server.setup_updates.service import record_presence, record_progress
from tests.server.test_setup_preparation import build
from tests.server.test_setup_update_service import db, state, NOW, progress
from tests.server.test_setup_fleet_policy import fleet, decision, qualification_evidence
from endpoint_server.setup_updates.policy import qualify_release
from endpoint_server.setup_updates.service import SetupConflict


async def modern_source(db, state):
    device, release, *_ = state
    release.version = '3.2.167'
    await db.execute(delete(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    instance = DeviceInstance(id=uuid4(), device_id=device.id,
        instance_identifier='modern-no-observer', platform='windows_amd64',
        agent_version='3.2.165', launcher_version='3.2.165', last_seen_at=NOW)
    bootstrap = build('3.2.166', 'endpoint-windows-core-3.2.166-observer-bootstrap')
    bootstrap.minimum_launcher_version = '3.2.158'
    db.add_all([instance, bootstrap]); await db.flush()
    connection = DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
        session_identifier='gateway-modern-source', created_at=NOW-timedelta(minutes=4),
        last_seen_at=NOW, expires_at=NOW+timedelta(minutes=2))
    db.add(connection); await db.flush()
    return device, release, instance, connection, bootstrap


async def test_modern_missing_observer_prepares_upward_then_assigns_without_return(db, state):
    device, release, instance, connection, bootstrap = await modern_source(db, state)
    prep = await request_setup(db, device.id, release.id, 'Prepare observer through Endpoint',
        actor='test-admin', request_id='modern-bootstrap', now=NOW)
    assert prep.status == 'preparing_client' and prep.return_build_id is None
    child = await db.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == prep.bridge_rollout_id))
    assert (await db.get(UpdateRollout, child.rollout_id)).build_id == bootstrap.id
    child.status = 'applied'
    instance.agent_version = '3.2.166'
    await record_presence(db, device.id, dict(client_version='1.0.6', ready=True,
        core_version='3.2.166', foundation_version='3.2.165'), now=NOW)
    await advance_preparations(db, now=NOW)
    job = await db.get(SetupAssignment, prep.id)
    assert prep.status == 'completed' and prep.return_rollout_id is None
    assert job.status == 'assigned' and job.source_core_version == '3.2.166'
    assert job.source_foundation_version == '3.2.165' and job.source_client_version == '1.0.6'
    assert len((await db.scalars(select(UpdateTarget))).all()) == 1


@pytest.mark.parametrize('fault', ['old_observer', 'not_ready', 'wss_core_mismatch'])
async def test_direct_preparation_waits_for_matching_fixed_observer_and_wss(db, state, fault):
    device, release, instance, connection, bootstrap = await modern_source(db, state)
    prep = await request_setup(db, device.id, release.id, 'Prepare observer through Endpoint',
        actor='test-admin', request_id='modern-wait', now=NOW)
    child = await db.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == prep.bridge_rollout_id))
    child.status = 'applied'
    instance.agent_version = '3.2.165' if fault == 'wss_core_mismatch' else '3.2.166'
    await record_presence(db, device.id, dict(client_version='1.0.5' if fault == 'old_observer' else '1.0.6',
        ready=fault != 'not_ready', core_version='3.2.166', foundation_version='3.2.165'), now=NOW)
    await advance_preparations(db, now=NOW)
    assert prep.status == 'preparing_client'
    assert await db.get(SetupAssignment, prep.id) is None


async def test_newer_http_pull_does_not_shadow_matching_bootstrap_wss(db, state):
    device, release, instance, connection, _ = await modern_source(db, state)
    prep = await request_setup(db, device.id, release.id, 'Prepare observer through Endpoint',
        actor='test-admin', request_id='http-shadow', now=NOW)
    child = await db.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == prep.bridge_rollout_id))
    child.status = 'applied'; instance.agent_version = '3.2.166'
    db.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=None,
        session_identifier='http-pull-newer', created_at=NOW-timedelta(seconds=2),
        last_seen_at=NOW, expires_at=NOW+timedelta(minutes=2)))
    await record_presence(db, device.id, dict(client_version='1.0.6', ready=True,
        core_version='3.2.166', foundation_version='3.2.165'), now=NOW)
    await advance_preparations(db, now=NOW)
    assert prep.status == 'completed'
    assert await db.get(SetupAssignment, prep.id) is not None


async def test_applied_historical_bootstrap_does_not_attest_a_new_profile(db, fleet):
    from endpoint_server.setup_updates.models import SetupPreparation

    fleet[1].version = '3.2.167'
    job, _ = await qualification_evidence(db, fleet, source_foundation='3.2.165')
    prep = await db.scalar(select(SetupPreparation).where(SetupPreparation.assignment_id == job.id))
    prep.return_build_id = prep.return_rollout_id = None
    with pytest.raises(SetupConflict, match='Historical observer bootstrap'):
        await qualify_release(db, fleet[1].id, job.id, actor='test-admin', request_id='direct-proof', now=NOW)


async def fleet_bootstrap_source(db, fleet):
    device, release, policy, instance = fleet
    release.version = '3.2.167'
    instance.agent_version = instance.launcher_version = '3.2.165'
    await db.execute(delete(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    connection = await db.scalar(select(DeviceSession).where(DeviceSession.device_id == device.id))
    connection.created_at = NOW-timedelta(minutes=4)
    q = await db.scalar(select(SetupFleetQualification).where(SetupFleetQualification.release_id == release.id))
    q.source_foundation = q.source_core = '3.2.165'
    bootstrap = build('3.2.166', 'endpoint-windows-core-3.2.166-observer-bootstrap')
    bootstrap.minimum_launcher_version = '3.2.158'
    db.add(bootstrap); await db.flush()
    return connection, q, bootstrap


async def test_missing_profile_keeps_bootstrap_available_only_as_a_manual_pilot(db, fleet):
    await fleet_bootstrap_source(db, fleet)
    assert (await decision(db, fleet)).code == 'windows_profile_unknown'
    device, release, _, _ = fleet
    prep = await request_setup(db, device.id, release.id, 'Manual observer preparation',
        actor='test-admin', request_id='direct-unknown-profile', now=NOW, explicit_observer=True)
    assert prep.status == 'preparing_client'


@pytest.mark.parametrize('fault', ['late_hello', 'missing_build', 'busy_observer', 'same_version_target'])
async def test_observer_bootstrap_does_not_replace_busy_late_or_unsupported_sources(db, fleet, fault):
    connection, _, bootstrap = await fleet_bootstrap_source(db, fleet)
    if fault == 'late_hello':
        connection.created_at = NOW
    elif fault == 'missing_build':
        await db.delete(bootstrap)
    elif fault == 'busy_observer':
        await record_presence(db, fleet[0].id, dict(client_version='1.0.14', ready=False,
            core_version='3.2.165', foundation_version='3.2.165',
            windows_edition='EnterpriseEval', windows_build='19045.6456', foundation_msi_sha256='1' * 64), now=NOW)
    else:
        fleet[1].version = '3.2.166'
    await db.flush()
    expected = 'waiting_setup_client' if fault == 'busy_observer' else 'windows_profile_unknown'
    assert (await decision(db, fleet)).code == expected


@pytest.mark.parametrize('fault', ['deleted_qualification', 'unprofiled_legacy_observer', 'unqualified_prepared_core'])
async def test_automatic_direct_preparation_rechecks_source_qualification_before_native(db, fleet, fault):
    _, qualification, _ = await fleet_bootstrap_source(db, fleet)
    device, release, policy, instance = fleet
    prep = await request_setup(db, device.id, release.id, 'Automatic observer preparation',
        actor='test-admin', request_id='direct-qualified', now=NOW)
    db.add(SetupFleetDecision(id=uuid4(), policy_id=policy.id, policy_revision=policy.revision,
        device_id=device.id, release_id=release.id, target_sha256=release.sha256,
        status='preparing_client', safe_code='chain_requested', job_id=prep.id, evaluated_at=NOW))
    child = await db.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == prep.bridge_rollout_id))
    child.status = 'applied'; instance.agent_version = '3.2.166'
    if fault == 'unprofiled_legacy_observer':
        qualification.source_core = '3.2.166'
    await record_presence(db, device.id, dict(client_version='1.0.6', ready=True,
        core_version='3.2.166', foundation_version='3.2.165'), now=NOW)
    if fault == 'deleted_qualification':
        await db.delete(qualification)
    await db.flush()
    await advance_preparations(db, now=NOW)
    expected = 'windows_profile_unknown' if fault == 'unprofiled_legacy_observer' else 'source_not_qualified'
    assert prep.status == 'blocked' and prep.safe_code == expected
    assert await db.get(SetupAssignment, prep.id) is None


@pytest.mark.parametrize('current_observer', ['1.0.6', '1.0.14'])
async def test_preparation_handoff_keeps_automatic_provenance_at_native_start(db, fleet, current_observer):
    from endpoint_server.setup_updates.policy import active_chain_devices

    await fleet_bootstrap_source(db, fleet)
    device, release, policy, instance = fleet
    prep = await request_setup(db, device.id, release.id, 'Prepare signed source Core',
        actor='test-admin', request_id='prep-native-start-profile', now=NOW)
    decision = SetupFleetDecision(id=uuid4(), policy_id=policy.id, policy_revision=policy.revision,
        device_id=device.id, release_id=release.id, target_sha256=release.sha256,
        status='preparing_client', safe_code='chain_requested', job_id=prep.id, evaluated_at=NOW)
    child = await db.scalar(select(UpdateTarget).where(UpdateTarget.rollout_id == prep.bridge_rollout_id))
    child.status = 'applied'
    instance.agent_version = '3.2.166'
    hello = dict(client_version='1.0.6', ready=True, core_version='3.2.166',
        foundation_version='3.2.165')
    await record_presence(db, device.id, hello, now=NOW)
    await advance_preparations(db, now=NOW)
    job = await db.get(SetupAssignment, prep.assignment_id)
    assert prep.status == 'completed'
    assert job.id == prep.assignment_id == prep.id == decision.job_id
    # Model a legacy automatic handoff persisted before the profile gate.
    db.add(decision)
    await db.flush()
    attempt = uuid4()
    for phase in ('downloading', 'verified'):
        await record_progress(db, device.id, job.id, progress(phase, attempt), now=NOW)
    if current_observer == '1.0.14':
        await record_presence(db, device.id, dict(hello, client_version=current_observer,
            windows_edition='EnterpriseEval', windows_build='19045.6456'), now=NOW)
    assert device.id in await active_chain_devices(db)
    with pytest.raises(SetupConflict, match='attempt differs'):
        await record_progress(db, device.id, job.id, progress('installing', uuid4()), now=NOW)
    assert job.status == 'verified'
    request = progress('installing', attempt)
    cancelled = await record_progress(db, device.id, job.id, request, now=NOW)
    assert (cancelled.status, cancelled.safe_code, cancelled.started_at) == (
        'cancelled', 'windows_profile_source_missing', None)
    assert cancelled.finished_at == NOW and device.id not in await active_chain_devices(db)
    replay = await record_progress(db, device.id, job.id, request, now=NOW+timedelta(seconds=1))
    assert replay.status == 'cancelled' and replay.finished_at.replace(tzinfo=NOW.tzinfo) == NOW
