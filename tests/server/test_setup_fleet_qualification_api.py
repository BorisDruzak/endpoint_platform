"""Console qualification exercises real PostgreSQL, cookie authority and native proof."""
import asyncio
from datetime import datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from endpoint_server.auth.admin_sessions import ADMIN_SESSION_COOKIE, issue_admin_session
from endpoint_server.db.models import AdminUser, AuditEvent, DeviceCredential, DeviceInstance
from endpoint_server.db.session import AsyncSessionProvider
from endpoint_server.main import create_app
from endpoint_server.setup_updates.models import SetupFleetQualification
from endpoint_server.support_access.models import SupportAccess
from tests.server.test_setup_fleet_postgresql import fleet_database, seed, update_migration_database_urls
from tests.server.test_update_agent_api import _settings
from tests.server import test_setup_fleet_policy as evidence_fixtures

pytestmark = pytest.mark.usefixtures('preserve_migration_loggers')


@pytest.mark.parametrize('fault', ['none', 'missing', 'foreign', 'stale', 'sensor', 'zero_sensor', 'unprofiled',
    'browser_proof', 'revoked_after_wait', 'support_missing', 'support_healthy'])
def test_console_qualification_native_proof_and_transactional_authority(fleet_database, tmp_path, monkeypatch, fault):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        from dataclasses import replace
        settings = replace(_settings(tmp_path), database_url=fleet_database[0])
        try:
            async with provider() as db:
                release, devices, policy, now = await seed(db, count=2 if fault == 'none' else 1)
                policy.enabled = False
                if fault in ('support_missing', 'support_healthy'):
                    release.version = '3.2.290'
                instance = await db.scalar(select(DeviceInstance).where(DeviceInstance.device_id == devices[0].id))
                monkeypatch.setattr(evidence_fixtures, 'NOW', now)
                job, health = await evidence_fixtures.qualification_evidence(db, (devices[0], release, policy, instance))
                if fault == 'none':
                    job.source_core_version = '3.2.156'
                if fault == 'support_healthy':
                    credential = DeviceCredential(id=uuid4(), device_id=devices[0].id,
                        credential_identifier='canary', token_digest=uuid4().hex)
                    db.add(credential)
                    await db.flush()
                    db.add(SupportAccess(id=uuid4(), device_id=devices[0].id, source_credential_id=credential.id,
                        tunnel_public_key=f'tunnel-{uuid4()}', host_public_key=f'host-{uuid4()}', remote_port=32000,
                        component_version='1.1.14', enabled=False, installed=True, reported_at=now))
                user = AdminUser(id=uuid4(), username='qualification-'+uuid4().hex, password_digest='fixture', scopes=['updates:write'])
                db.add(user); await db.flush()
                issued = issue_admin_session(user.id, settings.session_secret)
                db.add(issued.record)
                body = dict(release_id=str(release.id), evidence_assignment_id=str(job.id))
                if fault == 'missing': body['evidence_assignment_id'] = str(uuid4())
                if fault == 'foreign': body['release_id'] = str((await evidence_fixtures.same_artifact_alias(db, release)).id)
                if fault == 'stale': job.finished_at = now-timedelta(days=2)
                if fault == 'sensor': health.user_sensor_last_seen_at = now-timedelta(minutes=10)
                if fault == 'zero_sensor':
                    evidence = job.last_report
                    job.last_report = {**evidence, 'proof': {**evidence['proof'],
                        'soak': {**evidence['proof']['soak'], 'sensor_count': 0}}}
                if fault == 'unprofiled':
                    job.windows_edition = job.windows_build = None
                if fault == 'browser_proof': body['proof'] = {'native_verified': True}
                await db.commit()
                release_id, evidence_id, user_id = release.id, job.id, user.id
            app = create_app(settings, provider)
            if fault == 'revoked_after_wait':
                import endpoint_server.setup_updates.fleet_routes as routes
                real = routes.qualify_release
                async def revoked_after_wait(session, *args, **kwargs):
                    result = await real(session, *args, **kwargs)
                    # A separate committed identity change during the domain wait.
                    async with provider() as authority:
                        user = await authority.get(AdminUser, user_id)
                        user.scopes = []; await authority.commit()
                    return result
                monkeypatch.setattr(routes, 'qualify_release', revoked_after_wait)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 12345)),
                base_url=settings.public_base_url, cookies={ADMIN_SESSION_COOKIE: issued.token}) as client:
                path = '/api/admin/setup-updates/fleet/qualifications'
                response = await client.post(path, json=body, headers={'X-CSRF-Token': issued.csrf_token})
                if fault == 'none':
                    from endpoint_server.setup_updates.models import SetupClientPresence
                    source_id = devices[1].id
                    preview_body = {'release_id': str(release_id), 'scope': 'selected', 'device_ids': [str(source_id)]}
                    for core, msi_digest, expected_code in [
                        ('3.2.156', '1' * 64, 'eligible'),
                        ('3.2.157', '1' * 64, 'source_not_qualified'),
                        ('3.2.156', '2' * 64, 'source_not_qualified'),
                    ]:
                        async with provider() as db:
                            instance = await db.scalar(select(DeviceInstance).where(DeviceInstance.device_id == source_id))
                            presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == source_id))
                            instance.launcher_version = presence.foundation_version = '3.2.156'
                            instance.agent_version = presence.core_version = core
                            presence.foundation_msi_sha256 = msi_digest
                            await db.commit()
                        checked = await client.post('/api/admin/setup-updates/fleet/preview', json=preview_body,
                            headers={'X-CSRF-Token': issued.csrf_token})
                        assert checked.status_code == 200, checked.text
                        assert checked.json()['data'][0]['safe_code'] == expected_code
                    fleet = await client.get('/api/admin/setup-updates/fleet')
                    assert fleet.status_code == 200
                    assert {item['source_core'] for item in fleet.json()['qualifications'][str(release_id)]} == {'3.2.156'}
            expected = 200 if fault in ('none', 'support_healthy') else 422 if fault == 'browser_proof' else 403 if fault == 'revoked_after_wait' else 409
            assert response.status_code == expected, response.text
            if fault == 'support_missing':
                assert response.json()['detail'] == 'windows_support_qualification_required'
            async with provider() as db:
                qualification = await db.scalar(select(SetupFleetQualification).where(SetupFleetQualification.evidence_assignment_id == evidence_id))
                audit = await db.scalar(select(AuditEvent).where(AuditEvent.action == 'setup_updates.fleet_release_qualified', AuditEvent.actor_identifier == str(user_id)))
                if fault == 'none':
                    assert response.json()['data']['evidence_assignment_id'] == str(evidence_id)
                    assert qualification is not None and qualification.release_id == release_id and qualification.qualified_by == str(user_id)
                    assert response.json()['data']['windows_edition'] == qualification.windows_edition == 'EnterpriseEval'
                    assert response.json()['data']['windows_build'] == audit.details['windows_build'] == '19045.6456'
                    assert response.json()['data']['source_core'] == qualification.source_core == '3.2.156'
                    assert response.json()['data']['source_msi_sha256'] == qualification.source_msi_sha256 == '1' * 64
                    assert audit.details['evidence_assignment_id'] == str(evidence_id)
                elif fault == 'support_healthy':
                    code = 'native0_sensor_source_support_verified'
                    assert response.json()['data']['evidence_code'] == code
                    assert qualification is not None and qualification.evidence_code == code
                    assert audit is not None and audit.details['support_component_version'] == '1.1.14'
                else:
                    assert qualification is None and audit is None
                from endpoint_server.setup_updates.models import SetupFleetPolicy
                assert (await db.scalar(select(SetupFleetPolicy))).enabled is False
        finally:
            await provider.close()
    asyncio.run(scenario())


def test_console_qualification_requires_real_cookie_csrf_and_persisted_scope(fleet_database, tmp_path):
    async def scenario():
        provider = AsyncSessionProvider(fleet_database[0])
        from dataclasses import replace
        settings = replace(_settings(tmp_path), database_url=fleet_database[0])
        try:
            async with provider() as db:
                release, *_ = await seed(db, count=1)
                current = await db.scalar(select(SetupFleetQualification).where(
                    SetupFleetQualification.release_id == release.id))
                db.add(SetupFleetQualification(id=uuid4(), release_id=release.id, sha256=release.sha256,
                    source_foundation=current.source_foundation, evidence_assignment_id=current.evidence_assignment_id,
                    qualified_at=current.qualified_at, expires_at=current.expires_at, qualified_by='previous-schema',
                    evidence_code='retained_historical_evidence'))
                user = AdminUser(id=uuid4(), username='qualification-read-'+uuid4().hex, password_digest='fixture', scopes=['updates:write'])
                db.add(user); await db.flush()
                issued = issue_admin_session(user.id, settings.session_secret); db.add(issued.record)
                await db.commit(); user_id = user.id
            app = create_app(settings, provider)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 12345)),
                base_url=settings.public_base_url, cookies={ADMIN_SESSION_COOKIE: issued.token}) as client:
                path = '/api/admin/setup-updates/fleet/qualifications'
                body = dict(release_id=str(release.id), evidence_assignment_id=str(uuid4()))
                status = await client.get('/api/admin/setup-updates/fleet')
                assert status.status_code == 200
                displayed = status.json()['qualifications'][str(release.id)]
                assert {(item['source_core'], item['source_msi_sha256']) for item in displayed} == {
                    ('3.2.156', '1' * 64), (None, None),
                }
                assert {datetime.fromisoformat(item['qualified_at']) for item in displayed} == {current.qualified_at}
                assert {datetime.fromisoformat(item['expires_at']) for item in displayed} == {current.expires_at}
                assert (await client.post(path, json=body)).status_code == 403
                async with provider() as db:
                    user = await db.get(AdminUser, user_id); user.scopes = []; await db.commit()
                assert (await client.post(path, json=body, headers={'X-CSRF-Token': issued.csrf_token, 'X-Scope': 'updates:write'})).status_code == 403
                client.cookies.clear()
                assert (await client.post(path, json=body)).status_code == 401
        finally:
            await provider.close()
    asyncio.run(scenario())
