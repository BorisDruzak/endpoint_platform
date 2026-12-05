"""Real isolated PostgreSQL: migration, last-slot races, cookie/CSRF and revisions."""
import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import asyncpg
import httpx
import pytest
from alembic import command
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from endpoint_server.auth.admin_sessions import ADMIN_SESSION_COOKIE, issue_admin_session
from endpoint_server.db.models import Device, DeviceInstance, DeviceSession, AdminUser
from endpoint_server.db.session import AsyncSessionProvider
from endpoint_server.main import create_app
from endpoint_server.setup_updates.models import SetupRelease, SetupAssignment, SetupFleetQualification, SetupFleetPolicy, SetupFleetDecision
from endpoint_server.setup_updates.policy import FleetPolicyUpdate, update_policy
from endpoint_server.setup_updates.scheduler import schedule_one, schedule_one_with_backlog
from endpoint_server.setup_updates.preparation import request_setup
from endpoint_server.setup_updates.service import record_presence, SetupConflict
from tests.server.test_update_agent_api import _settings
from tests.server.test_update_postgresql import isolated_update_migration_database_urls
from tests.server.test_update_postgresql import update_migration_database_urls, _alembic_config, _fetch, _insert_historical_device

pytestmark = pytest.mark.usefixtures('preserve_migration_loggers')


@pytest.fixture(scope='module')
def fleet_database(update_migration_database_urls, preserve_migration_loggers):
    url, plain = update_migration_database_urls
    command.upgrade(_alembic_config(url), 'head')
    return url, plain


async def seed(session, *, count=2):
    now = datetime.now(UTC)
    release = SetupRelease(id=uuid4(), release_identifier='fleet-'+uuid4().hex, version='3.2.158',
        artifact_name=uuid4().hex+'.exe', sha256='a'*64, size=10, source_revision='b'*40,
        msi_sha256='c'*64, tray_sha256='d'*64, sensor_sha256='e'*64)
    witness = Device(id=uuid4(), device_identifier='witness-'+uuid4().hex, retired_at=now)
    session.add_all([release, witness]); await session.flush()
    evidence = SetupAssignment(id=uuid4(), device_id=witness.id, release_id=release.id, status='applied',
        reason='Isolated test fixture only', assigned_at=now, updated_at=now)
    session.add(evidence); await session.flush()
    session.add(SetupFleetQualification(id=uuid4(), release_id=release.id, sha256=release.sha256,
        source_foundation='3.2.156', source_core='3.2.156', source_msi_sha256='1' * 64,
        windows_edition='EnterpriseEval', windows_build='19045.6456', evidence_assignment_id=evidence.id, qualified_at=now,
        expires_at=now+timedelta(days=1), qualified_by='isolated-test', evidence_code='isolated_fixture'))
    devices = []
    for _ in range(count):
        device = Device(id=uuid4(), device_identifier='fleet-'+uuid4().hex)
        session.add(device); await session.flush()
        instance = DeviceInstance(id=uuid4(), device_id=device.id, instance_identifier=uuid4().hex,
            platform='windows_amd64', agent_version='3.2.156', launcher_version='3.2.156', last_seen_at=now)
        session.add(instance); await session.flush()
        session.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
            session_identifier='gateway-'+uuid4().hex, expires_at=now+timedelta(minutes=5), last_seen_at=now))
        await record_presence(session, device.id, dict(client_version='1.0.14', ready=True,
            windows_edition='EnterpriseEval', windows_build='19045.6456', core_version='3.2.156',
            foundation_version='3.2.156', foundation_msi_sha256='1' * 64), now=now)
        devices.append(device)
    await session.flush()
    existing = await session.scalar(select(SetupFleetPolicy))
    policy = await update_policy(session, FleetPolicyUpdate(expected_revision=existing.revision if existing else 0,
        enabled=True, release_id=release.id, scope='selected', device_ids=[d.id for d in devices],
        max_parallel=1, reason='Isolated fleet race'), actor='test-admin', request_id=uuid4().hex, now=now)
    await session.commit()
    return release, devices, policy, now


def test_same_core_version_uses_latest_platform_for_full_setup_selection(fleet_database):
    from endpoint_server.console.fleet import list_fleet
    from endpoint_server.context.models import ContextCollection, ContextCurrent, ContextSnapshot
    from endpoint_server.setup_updates.policy import evaluate_device, load_device_facts

    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        try:
            async with provider() as db:
                release, (linux, windows), policy, now = await seed(db)
                release.version = '3.2.205'
                instances = {item.device_id: item for item in (await db.scalars(select(DeviceInstance).where(
                    DeviceInstance.device_id.in_([linux.id, windows.id])))).all()}
                for instance in instances.values():
                    instance.agent_version = instance.launcher_version = '3.2.192'
                instances[linux.id].last_seen_at = now - timedelta(minutes=1)
                db.add_all([
                    DeviceInstance(device_id=linux.id, instance_identifier='latest-linux', platform='linux_amd64',
                        agent_version='3.2.192', launcher_version='3.2.192', last_seen_at=now),
                    DeviceInstance(device_id=windows.id, instance_identifier='old-linux', platform='linux_amd64',
                        agent_version='3.2.192', launcher_version='3.2.192', last_seen_at=now-timedelta(minutes=1)),
                ])
                inventory = ContextCollection(id=uuid4(), device_id=linux.id, profile='inventory_v1',
                    requested_by='test-admin', idempotency_key=uuid4().hex, status='validated', requested_at=now)
                db.add(inventory)
                await db.flush()
                snapshot = ContextSnapshot(id=uuid4(), collection_id=inventory.id, device_id=linux.id,
                    profile='inventory_v1', collected_at=now-timedelta(minutes=1),
                    normalized_projection={'sections': {'system': {'platform': 'windows'}}})
                db.add(snapshot)
                await db.flush()
                db.add(ContextCurrent(device_id=linux.id, profile='inventory_v1', snapshot_id=snapshot.id, updated_at=now))
                await db.flush()

                windows_page = await list_fleet(db, platform='windows', agent_version='3.2.192')
                linux_page = await list_fleet(db, platform='linux', agent_version='3.2.192')
                assert [(d['id'], d['platform']) for d in windows_page['data']] == [(str(windows.id), 'windows')]
                assert [(d['id'], d['platform']) for d in linux_page['data']] == [(str(linux.id), 'linux')]
                facts = await load_device_facts(db, linux.id, release.id, now=now)
                assert evaluate_device(policy, release, facts, now=now).code == 'platform_unsupported'
                with pytest.raises(SetupConflict, match='unavailable for this platform'):
                    await request_setup(db, linux.id, release.id, 'Manual canary', actor='test-admin',
                        request_id='linux-candidate', now=now, explicit_observer=True)
                assert await db.scalar(select(SetupAssignment).where(SetupAssignment.device_id == linux.id)) is None
                assignment = await request_setup(db, windows.id, release.id, 'Manual canary', actor='test-admin',
                    request_id='windows-candidate', now=now, explicit_observer=True)
                assert assignment.device_id == windows.id
        finally:
            await provider.close()

    asyncio.run(scenario())


def test_fleet_migration_is_additive_disabled_and_reversible(isolated_update_migration_database_urls):
    url, plain = isolated_update_migration_database_urls
    config = _alembic_config(url)
    command.upgrade(config, '0044_setup_recovery_hold')
    async def preserve():
        provider = AsyncSessionProvider(url)
        async with provider() as session:
            device_id = await _insert_historical_device(session, 'preserve-before-fleet')
            # Use the actual previous schema: the new ORM has fields that must
            # not exist before0045. Keep this active instance unchanged.
            await session.execute(text('INSERT INTO device_instances '
                '(id,device_id,instance_identifier,agent_version,launcher_version,last_result_sequence) '
                'VALUES (:id,:device_id,:name,:version,:version,0)'),
                dict(id=uuid4(), device_id=device_id, name='preserved-source156', version='3.2.156'))
            await session.commit()
        await provider.close()
    asyncio.run(preserve())
    command.upgrade(config, '0058_setup_windows_profile')
    assert asyncio.run(_fetch(plain, 'SELECT count(*) AS n FROM setup_fleet_policy'))[0]['n'] == 0
    assert asyncio.run(_fetch(plain, 'SELECT count(*) AS n FROM setup_fleet_qualifications'))[0]['n'] == 0
    preserved = asyncio.run(_fetch(plain, "SELECT agent_version,launcher_version,platform FROM device_instances WHERE instance_identifier='preserved-source156'"))[0]
    assert dict(preserved) == dict(agent_version='3.2.156', launcher_version='3.2.156', platform=None)
    command.downgrade(config, '0044_setup_recovery_hold')
    assert asyncio.run(_fetch(plain, "SELECT count(*) AS n FROM devices WHERE device_identifier='preserve-before-fleet'"))[0]['n'] == 1
    command.upgrade(config, '0058_setup_windows_profile')


def test_exact_source_migration_preserves_historical_proof_and_refuses_lossy_downgrade(isolated_update_migration_database_urls):
    url, plain = isolated_update_migration_database_urls
    config = _alembic_config(url)
    previous = '0057_stability_cups_merge'
    command.upgrade(config, previous)
    evidence_id, release_id, legacy_id = uuid4(), uuid4(), uuid4()

    async def insert_legacy():
        provider = AsyncSessionProvider(url)
        async with provider() as session:
            device_id = await _insert_historical_device(session, 'historical-source-qualification')
            await session.execute(text("""
                INSERT INTO setup_update_releases (id, release_identifier, version, artifact_name, sha256, size,
                    source_revision, msi_sha256, tray_sha256, sensor_sha256)
                VALUES (:release, 'historical-source-qualification', '3.2.158', 'historical-source.exe',
                    repeat('a',64), 10, repeat('b',40), repeat('c',64), repeat('d',64), repeat('e',64))
            """), {'release': release_id})
            await session.execute(text("""
                INSERT INTO setup_update_assignments (id, device_id, release_id, status, reason, assigned_at, updated_at,
                    source_foundation_version, source_core_version, source_client_version)
                VALUES (:evidence, :device, :release, 'applied', 'Previous schema', now(), now(),
                    '3.2.156', '3.2.156', '1.0.13')
            """), {'evidence': evidence_id, 'device': device_id, 'release': release_id})
            await session.execute(text("""
                INSERT INTO setup_fleet_qualifications (id, release_id, sha256, source_foundation,
                    evidence_assignment_id, qualified_at, expires_at, qualified_by, evidence_code)
                VALUES (:legacy, :release, repeat('a',64), '3.2.156', :evidence, now(), now()+interval '1 day',
                    'test', 'previous_schema')
            """), {'legacy': legacy_id, 'release': release_id, 'evidence': evidence_id})
            await session.commit()
        await provider.close()

    async def exact_rows(*, remove=False):
        from endpoint_server.setup_updates.policy import qualifications
        provider = AsyncSessionProvider(url)
        async with provider() as session:
            legacy = await session.get(SetupFleetQualification, legacy_id)
            assert legacy is not None and legacy.source_core is None and legacy.source_msi_sha256 is None
            assert (await session.get(SetupAssignment, evidence_id)).source_msi_sha256 is None
            if remove:
                result = await qualifications(session, release_id, now=datetime.now(UTC))
                assert {(q.source_core, q.source_msi_sha256) for q in result} == {
                    ('3.2.156', '1' * 64), ('3.2.157', '1' * 64), ('3.2.156', '2' * 64),
                }
                for qualification in result:
                    await session.delete(qualification)
            else:
                assert not await qualifications(session, release_id, now=datetime.now(UTC))
                for core, digest in [('3.2.156', '1' * 64), ('3.2.157', '1' * 64), ('3.2.156', '2' * 64)]:
                    session.add(SetupFleetQualification(id=uuid4(), release_id=release_id, sha256='a' * 64,
                        source_foundation='3.2.156', source_core=core, source_msi_sha256=digest,
                        windows_edition='Professional', windows_build='19045.6456', evidence_assignment_id=evidence_id,
                        qualified_at=legacy.qualified_at, expires_at=legacy.expires_at, qualified_by='test',
                        evidence_code='new_schema'))
            await session.commit()
        await provider.close()

    asyncio.run(insert_legacy())
    command.upgrade(config, '0058_setup_windows_profile')
    asyncio.run(exact_rows())
    with pytest.raises(IntegrityError):
        command.downgrade(config, previous)
    asyncio.run(exact_rows(remove=True))
    command.downgrade(config, previous)
    preserved = asyncio.run(_fetch(plain, "SELECT evidence_code FROM setup_fleet_qualifications"))
    assert [row['evidence_code'] for row in preserved] == ['previous_schema']
    command.upgrade(config, '0058_setup_windows_profile')


def test_release_catalog_snapshot_reports_exact_assignment_backed_windows_qualifications(
        isolated_update_migration_database_urls):
    url, plain = isolated_update_migration_database_urls
    config = _alembic_config(url)
    command.upgrade(config, '0057_stability_cups_merge')
    snapshot_sql = (Path(__file__).resolve().parents[2] / 'tools/release/agent_catalog_snapshot.sql').read_text(
        encoding='utf-8')
    header, report_query = snapshot_sql.split('\nWITH ', 1)
    report_query, footer = report_query.rsplit('\nCOMMIT;', 1)
    release_id, historical_id = uuid4(), uuid4()
    exact_device_ids = (uuid4(), uuid4(), uuid4())

    async def read_qualifications(connection):
        await connection.execute(header)
        assert await connection.fetchval('SHOW transaction_read_only') == 'on'
        report = json.loads(await connection.fetchval('WITH ' + report_query))
        await connection.execute('COMMIT;' + footer)
        return report['release_planning']['windows_qualifications']

    async def seed_legacy():
        connection = await asyncpg.connect(plain)
        try:
            await connection.execute("""
                INSERT INTO setup_update_releases (id, release_identifier, version, artifact_name, sha256, size,
                    source_revision, msi_sha256, tray_sha256, sensor_sha256)
                VALUES ($1, 'release-snapshot-target', '3.2.278', 'release-snapshot.exe', repeat('a',64), 10,
                    repeat('b',40), repeat('c',64), repeat('d',64), repeat('e',64))
            """, release_id)
            device_id, assignment_id = uuid4(), uuid4()
            await connection.execute("INSERT INTO devices (id, device_identifier) VALUES ($1, 'legacy-snapshot')", device_id)
            await connection.execute("""
                INSERT INTO setup_update_assignments
                    (id, release_id, device_id, status, reason, assigned_at, updated_at, source_foundation_version,
                     source_core_version, source_client_version)
                VALUES ($1, $2, $3, 'applied', 'Snapshot fixture', now(), now(), '3.2.205', '3.2.205', '1.0.13')
            """, assignment_id, release_id, device_id)
            await connection.execute("""
                INSERT INTO setup_fleet_qualifications (id, release_id, sha256, source_foundation,
                    evidence_assignment_id, qualified_at, expires_at, qualified_by, evidence_code)
                VALUES ($1, $2, repeat('a',64), '3.2.205', $3, now(), now()+interval '1 day',
                    'snapshot-fixture', 'native0_sensor_source_verified')
            """, historical_id, release_id, assignment_id)
            legacy, = await read_qualifications(connection)
            assert legacy['qualification_id'] == str(historical_id)
            assert legacy['source_core'] == '3.2.205'
            assert 'source_msi_sha256' not in legacy
        finally:
            await connection.close()

    async def assert_exact():
        provider = AsyncSessionProvider(url)
        try:
            async with provider() as session:
                profiles = (
                    ('EnterpriseSEval', '26100.1742', '1', 'EnterpriseSEval'),
                    ('EnterpriseS', '26100.9457', '2', 'EnterpriseS'),
                    ('Professional', '19045.6456', '3', 'ProfessionalEducation'),
                )
                now = datetime.now(UTC)
                for device_id, (edition, build, digest, assignment_edition) in zip(exact_device_ids, profiles, strict=True):
                    session.add(Device(id=device_id, device_identifier=device_id.hex))
                    await session.flush()
                    job = SetupAssignment(id=uuid4(), device_id=device_id, release_id=release_id,
                        status='applied', reason='Snapshot fixture', assigned_at=now, updated_at=now,
                        source_foundation_version='3.2.205', source_core_version='3.2.205', source_client_version='1.0.14',
                        source_msi_sha256=digest * 64, windows_edition=assignment_edition, windows_build=build)
                    session.add(job)
                    await session.flush()
                    session.add(SetupFleetQualification(id=uuid4(), release_id=release_id, sha256='a' * 64,
                        source_foundation='3.2.205', source_core='3.2.205', source_msi_sha256=digest * 64,
                        windows_edition=edition, windows_build=build, evidence_assignment_id=job.id, qualified_at=now,
                        expires_at=now+timedelta(days=1), qualified_by='snapshot-fixture',
                        evidence_code='native0_sensor_source_verified'))
                await session.commit()
        finally:
            await provider.close()
        connection = await asyncpg.connect(plain)
        try:
            current = await read_qualifications(connection)
            assert {row['source_foundation'] for row in current} == {'3.2.205'}
            assert {(row['windows_edition'], row['windows_build'], row['source_msi_sha256']) for row in current} == {
                ('EnterpriseSEval', '26100.1742', '1' * 64), ('EnterpriseS', '26100.9457', '2' * 64),
            }
        finally:
            await connection.close()

    asyncio.run(seed_legacy())
    command.upgrade(config, '0058_setup_windows_profile')
    asyncio.run(assert_exact())


def test_competing_workers_cannot_claim_the_last_slot_or_replay_on_restart(fleet_database):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        try:
            async with provider() as session:
                release, devices, policy, now = await seed(session)
            async with provider() as first:
                assert await schedule_one(first, now=now)
                # The first request remains uncommitted: a second worker skips
                # admission rather than reading the same apparently free slot.
                async with provider() as second:
                    contended = await asyncio.wait_for(schedule_one_with_backlog(second, now=now), 2)
                    assert not contended.evaluated
                    assert contended.oldest_due_age_seconds is None
                    await second.commit()
                await first.commit()
            async with provider() as restarted:
                for tick in range(4):
                    await schedule_one(restarted, now=now+timedelta(seconds=tick+1)); await restarted.commit()
                jobs = (await restarted.scalars(select(SetupAssignment).where(
                    SetupAssignment.device_id.in_([d.id for d in devices])))).all()
                assert len(jobs) == 1 and jobs[0].status == 'assigned'
                decisions = (await restarted.scalars(select(SetupFleetDecision).where(
                    SetupFleetDecision.release_id == release.id))).all()
                assert len(decisions) == 2
                assert sum(d.job_id is not None for d in decisions) == 1
                assert any(d.safe_code == 'capacity_full' for d in decisions)
        finally:
            await provider.close()
    asyncio.run(scenario())


def test_manual_request_waits_for_worker_commit_then_obeys_same_native_limit(fleet_database):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        try:
            # Previous isolated scenarios may leave active chains intentionally;
            # retire neither those records nor devices. They must still reserve
            # capacity, so use the whole policy's existing active count below.
            async with provider() as session:
                release, devices, policy, now = await seed(session, count=2)
                from endpoint_server.setup_updates.policy import active_chain_devices
                active = await active_chain_devices(session)
                # This test needs one free slot. Earlier test attempts remain
                # immutable, and a fresh policy limit2 includes their one slot.
                policy.max_parallel = min(2, len(active)+1)
                await session.commit()
            async with provider() as worker:
                assert await schedule_one(worker, now=now)
                admitted = await worker.scalar(select(SetupFleetDecision.device_id).where(
                    SetupFleetDecision.release_id == release.id, SetupFleetDecision.job_id.is_not(None)))
                manual_device = next(device for device in devices if device.id != admitted)
                started = asyncio.Event()
                async def manual():
                    async with provider() as session:
                        started.set()
                        try:
                            await request_setup(session, manual_device.id, release.id, 'Competing manual request',
                                actor='test-admin', request_id=uuid4().hex, now=now)
                        except SetupConflict:
                            await session.rollback(); return 'capacity-conflict'
                        await session.rollback(); return 'unexpected-admission'
                task = asyncio.create_task(manual())
                await started.wait(); await asyncio.sleep(.1)
                assert not task.done()
                await worker.commit()
                assert await asyncio.wait_for(task, 5) == 'capacity-conflict'
        finally:
            await provider.close()
    asyncio.run(scenario())


def test_two_administrators_cannot_lose_an_update(fleet_database):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        try:
            async with provider() as session:
                release, devices, policy, now = await seed(session, count=1)
                revision = policy.revision
            body = FleetPolicyUpdate(expected_revision=revision, enabled=False, release_id=release.id,
                scope='selected', device_ids=[devices[0].id], max_parallel=1, reason='Pause isolated fleet')
            async def change():
                async with provider() as session:
                    try:
                        result = await update_policy(session, body, actor='admin', request_id=uuid4().hex, now=now)
                        await session.commit(); return result.revision
                    except SetupConflict:
                        await session.rollback(); return 'conflict'
            results = await asyncio.gather(change(), change())
            assert sorted(map(str, results)) == sorted([str(revision+1), 'conflict'])
        finally:
            await provider.close()
    asyncio.run(scenario())


def test_real_cookie_csrf_scope_preview_and_optimistic_conflict(fleet_database, tmp_path):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        settings = replace(_settings(tmp_path), database_url=fleet_database[0])
        try:
            async with provider() as session:
                release, devices, policy, _ = await seed(session, count=1)
                admin = AdminUser(id=uuid4(), username='fleet-'+uuid4().hex, password_digest='test-only', scopes=['updates:write'])
                session.add(admin); await session.flush()
                issued = issue_admin_session(admin.id, settings.session_secret); session.add(issued.record)
                await session.commit()
            app = create_app(settings, provider)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 12345)),
                base_url=settings.public_base_url, cookies={ADMIN_SESSION_COOKIE: issued.token}) as client:
                base = '/api/admin/setup-updates/fleet'
                body = dict(expected_revision=policy.revision, enabled=False, release_id=str(release.id),
                    scope='selected', device_ids=[str(devices[0].id)], max_parallel=2, reason='HTTP isolated pause')
                assert (await client.put(base, json=body)).status_code == 403
                headers = {'X-CSRF-Token': issued.csrf_token}
                async with provider() as session:
                    before = len((await session.scalars(select(SetupFleetDecision))).all())
                preview = await client.post(base+'/preview', headers=headers, json=dict(release_id=str(release.id),
                    scope='selected', device_ids=[str(devices[0].id)], max_parallel=2))
                assert preview.status_code == 200 and preview.json()['read_only'] is True
                async with provider() as session:
                    assert len((await session.scalars(select(SetupFleetDecision))).all()) == before
                saved = await client.put(base, json=body, headers=headers)
                assert saved.status_code == 200, saved.text
                assert saved.json()['data']['enabled'] is False
                assert (await client.put(base, json=body, headers=headers)).status_code == 409
                async with provider() as session:
                    user = await session.get(AdminUser, admin.id); user.scopes=[]; await session.commit()
                body['expected_revision'] += 1
                assert (await client.put(base, json=body, headers={**headers, 'X-Scope':'updates:write'})).status_code == 403
                assert (await client.get(base)).status_code == 200
        finally:
            await provider.close()
    asyncio.run(scenario())
