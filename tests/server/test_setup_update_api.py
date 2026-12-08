from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest

from endpoint_server.main import create_app
from endpoint_server.db.models import Device, DeviceCredential, DeviceInstance, DeviceSession
from endpoint_server.enrollment.credentials import device_token_digest
from endpoint_server.setup_updates.routes import agent_router
from endpoint_server.setup_updates.service import record_presence, assign_setup
from tests.server.test_update_agent_api import _settings
from tests.server.test_setup_update_service import db, state


async def test_setup_mutation_requires_persisted_update_scope_and_cannot_be_header_granted(db, state):
    from endpoint_server.auth.admin_sessions import require_admin
    from tests.server.test_update_admin_api import _principal
    app, _ = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, release, *_ = state
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 12345)), base_url='https://endpoint.sosnadmin.local') as client:
        for path, body in [('/api/admin/setup-updates/assignments', dict(device_id=str(device.id), release_id=str(release.id), reason='Canary')),
                           (f'/api/admin/setup-updates/assignments/{uuid4()}/cancel', None)]:
            result = await client.post(path, json=body, headers={'X-Scope': 'updates:write'})
            assert result.status_code == 403


async def boundary(db, state):
    device, release, _, root = state
    settings = _settings(root)
    token = 's' * 43
    db.add(DeviceCredential(id=uuid4(), device_id=device.id, credential_identifier='setup-client',
                           token_digest=device_token_digest(token, settings.device_token_pepper)))
    await db.commit()
    @asynccontextmanager
    async def provider():
        yield db
    app = create_app(settings, provider)
    return app, token


async def test_independent_support_can_report_tls_failure_before_observer_hello(db, state):
    from sqlalchemy import func, select
    from endpoint_contracts.support_access import SupportRegistration
    from endpoint_server.auth.admin_sessions import require_admin
    from endpoint_server.db.models import AuditEvent
    from endpoint_server.support_access.service import register, support_token
    from tests.contracts.test_support_access import key
    from tests.server.test_update_admin_api import _principal

    app, core_token = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, *_ = state
    credential = await db.scalar(select(DeviceCredential).where(DeviceCredential.device_id == device.id))
    support = await register(db, device.id, credential.id, SupportRegistration(
        tunnel_public_key=key(), host_public_key=key(2), component_version='1.1.14'))
    token = support_token(support, app.state.settings.device_token_pepper)
    await db.commit()
    now = datetime.now(UTC)
    diagnostic = {
        'client_version': '1.0.17', 'safe_code': 'endpoint_tls_trust_failed',
        'observed_at': (now - timedelta(seconds=2)).isoformat(),
    }
    agent_path = '/agent/v1/support-access'
    path = agent_path + '/setup-observer-tls'
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local') as client:
        auth = {'Authorization': 'Bearer ' + token}
        assert (await client.get(agent_path+'/policy', headers=auth)).headers['X-Endpoint-Setup-Observer-Tls'] == '1'
        assert (await client.post(path, headers={'Authorization': 'Bearer '+core_token}, json=diagnostic)).status_code == 401
        assert (await client.post(path, headers=auth, json=dict(diagnostic, device_id=str(uuid4())))).status_code == 422
        assert (await client.post(path, headers=auth, json=dict(diagnostic, safe_code='artifact_file_busy'))).status_code == 422
        for _ in range(2):
            assert (await client.post(path, headers=auth, json=diagnostic)).status_code == 204
        summary = f'/api/admin/setup-updates/devices/{device.id}'
        current = (await client.get(summary)).json()
        assert current['observer_tls']['safe_code'] == 'endpoint_tls_trust_failed'
        assert current['client']['client_version'] == '1.0.4'
        assert current['data'] == []
        assert await db.scalar(select(func.count()).select_from(AuditEvent).where(
            AuditEvent.action == 'setup_updates.observer_tls')) == 1
        await record_presence(db, device.id, dict(client_version='1.0.17', ready=True,
                                                 foundation_version='3.2.156', core_version='3.2.156'), now=now)
        await db.commit()
        assert (await client.get(summary)).json()['observer_tls'] is None


@pytest.mark.parametrize('condition', ['edition', 'build', 'expired', 'missing', 'stale', 'manual', 'started',
                                        'legacy_106', 'legacy_113', 'lost_start_ack_core_drift', 'digest',
                                        'manual_exact', 'manual_digest', 'manual_core'])
async def test_automatic_native_start_confirms_terminal_profile_block_and_replays(db, state, condition):
    from endpoint_server.setup_updates.models import SetupFleetDecision, SetupFleetPolicy, SetupFleetQualification

    app, token = await boundary(db, state)
    device, release, *_ = state
    now = datetime.now(UTC)
    source = dict(client_version='1.0.14', ready=True, foundation_version='3.2.156', foundation_msi_sha256='1' * 64,
                  core_version='3.2.156', windows_edition='Professional', windows_build='19045.6456')
    await record_presence(db, device.id, source, now=now)
    job = await assign_setup(db, device.id, release.id, 'Windows pilot fixture', actor='test-admin', request_id='assign')
    assert job.source_msi_sha256 == source['foundation_msi_sha256']
    manual = condition.startswith('manual')
    if condition.startswith('legacy_'):
        job.source_client_version = '1.0.6' if condition == 'legacy_106' else '1.0.13'
        job.windows_edition = job.windows_build = None
    if condition != 'manual':
        instance = DeviceInstance(id=uuid4(), device_id=device.id, instance_identifier='active-gateway-source',
                                  platform='windows_amd64', agent_version=source['core_version'],
                                  launcher_version=source['foundation_version'], last_seen_at=now)
        db.add(instance)
        await db.flush()
        db.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
                             session_identifier='gateway-source', expires_at=now+timedelta(minutes=2),
                             last_seen_at=now))
    if not manual:
        policy = SetupFleetPolicy(id=uuid4(), revision=1, enabled=True, release_id=release.id,
                                  reason='Fleet test', updated_at=now, updated_by='test-admin')
        db.add(policy)
        await db.flush()
        db.add(SetupFleetDecision(id=uuid4(), policy_id=policy.id, policy_revision=1, device_id=device.id,
                                  release_id=release.id, target_sha256=release.sha256, status='assigned',
                                  safe_code='chain_requested', job_id=job.id, evaluated_at=now))
        db.add(SetupFleetQualification(id=uuid4(), release_id=release.id, sha256=release.sha256,
                                        source_foundation=source['foundation_version'], source_core=source['core_version'],
                                        source_msi_sha256=source['foundation_msi_sha256'],
                                        windows_edition=source['windows_edition'], windows_build=source['windows_build'],
                                        evidence_assignment_id=job.id, qualified_at=now-timedelta(days=1),
                                        expires_at=now+timedelta(minutes=-1 if condition == 'expired' else 10),
                                        qualified_by='test-admin', evidence_code='test'))
    await db.commit()
    assignment_id = str(job.id)
    attempt = str(uuid4())
    path = f'/agent/v1/setup-updates/assignments/{assignment_id}'
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local',
                                headers={'Authorization': 'Bearer ' + token}) as client:
        install = dict(phase='installing', attempt_id=attempt)
        assert (await client.post(path+'/progress', json=install)).status_code == 409
        for phase in ('downloading', 'verified'):
            assert (await client.post(path+'/progress', json=dict(phase=phase, attempt_id=attempt))).status_code == 200

        if condition in ('started', 'lost_start_ack_core_drift'):
            accepted = await client.post(path+'/progress', json=install)
            assert accepted.status_code == 200 and accepted.json()['phase'] == 'installing'
            await db.refresh(job)
            native_start = job.started_at
            assert native_start is not None

        changed = source.copy()
        if condition in ('edition', 'manual', 'started'):
            changed['windows_edition'] = 'Enterprise'
        if condition in ('lost_start_ack_core_drift', 'manual_core'):
            changed['core_version'] = instance.agent_version = '3.2.157'
        if condition in ('digest', 'manual_digest'):
            changed['foundation_msi_sha256'] = '2' * 64
        if condition == 'build':
            changed['windows_build'] = '19045.6457'
        if condition == 'missing':
            changed.update(windows_edition=None, windows_build=None)
        if condition == 'legacy_106':
            changed.update(client_version='1.0.6', windows_edition=None, windows_build=None, foundation_msi_sha256=None)
        await record_presence(db, device.id, changed, now=now-timedelta(minutes=3) if condition == 'stale' else now)
        await db.commit()
        assert (await client.post(path+'/progress', json=install, headers={'Authorization': 'Bearer invalid'})).status_code == 401
        assert (await client.post(path+'/progress', json={**install, 'attempt_id': str(uuid4())})).status_code == 409
        forged = dict(phase='blocked', attempt_id=attempt, safe_code='windows_profile_qualification_changed')
        assert (await client.post(path+'/progress', json=forged)).status_code == 409
        response = await client.post(path+'/progress', json=install)
        if condition in ('started', 'lost_start_ack_core_drift'):
            assert response.status_code == 409
            assert (await client.get(path+'/status')).json() == accepted.json()
            native_report = await client.post(path+'/progress', json={**install, 'safe_code': 'native_trial'})
            assert native_report.status_code == 200 and native_report.json()['phase'] == 'installing'
            await db.refresh(job)
            assert job.started_at == native_start and job.finished_at is None
            return
        if condition in ('missing', 'stale'):
            assert response.status_code == 409
            assert (await client.get(path+'/status')).json()['phase'] == 'verified'
            await record_presence(db, device.id, source, now=datetime.now(UTC))
            await db.commit()
            response = await client.post(path+'/progress', json=install)
            assert response.status_code == 200 and response.json()['phase'] == 'installing'
            return
        assert response.status_code == 200
        if manual:
            assert response.json()['phase'] == 'installing'
            await db.refresh(job)
            assert job.source_core_version == source['core_version']
            assert job.source_msi_sha256 == (source['foundation_msi_sha256'] if condition == 'manual_exact' else None)
            return
        if condition.startswith('legacy_'):
            receipt = dict(assignment_id=assignment_id, attempt_id=attempt, phase='cancelled')
            assert response.json() == receipt
            assert (await client.get(path+'/status')).json() == receipt
            assert (await client.post(path+'/progress', json=install)).json() == receipt
            await db.refresh(job)
            assert job.safe_code == 'windows_profile_source_missing' and job.started_at is None
            return
        receipt = dict(assignment_id=assignment_id, attempt_id=attempt, phase='blocked',
                       safe_code='windows_profile_qualification_changed')
        assert response.json() == receipt
        replay = await client.post(path+'/progress', json=install)
        assert replay.status_code == 200 and replay.json() == receipt
        await db.refresh(job)
        assert job.started_at is None and job.finished_at is not None
        assert (await client.post(path+'/progress', json={**install, 'attempt_id': str(uuid4())})).status_code == 409
        assert (await client.post(path+'/progress', json={**install, 'safe_code': 'different'})).status_code == 409


async def test_new_device_channel_requires_existing_credential(db, state):
    app, token = await boundary(db, state)
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local') as client:
        for auth in ({}, {'Authorization': 'Bearer invalid'}):
            assert (await client.get('/agent/v1/setup-updates/recommendation', headers=auth)).status_code == 401
        headers = {'Authorization': 'Bearer ' + token}
        assert (await client.get('/agent/v1/setup-updates/recommendation', headers=headers)).status_code == 204


async def test_full_setup_is_never_returned_to_old_core_recommendation(db, state):
    app, token = await boundary(db, state)
    device, release, *_ = state
    await record_presence(db, device.id, dict(client_version='1.0.4', ready=True), now=datetime.now(UTC))
    job = await assign_setup(db, device.id, release.id, 'full Setup canary', actor='test-admin', request_id='assign')
    await db.commit()
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local',
                                headers={'Authorization': 'Bearer ' + token}) as client:
        old = await client.get('/agent/v1/updates/recommendation?platform=windows_amd64&channel=canary')
        assert old.status_code == 204
        full = await client.get('/agent/v1/setup-updates/recommendation')
        assert full.status_code == 200 and full.json()['assignment_id'] == str(job.id)
        artifact = await client.get(f'/agent/v1/setup-updates/assignments/{job.id}/artifact')
        assert artifact.status_code == 200 and artifact.content == b'published immutable full Setup fixture'


@pytest.mark.parametrize('before_native', [True, False])
async def test_artifact_security_block_keeps_the_native_start_boundary(db, state, before_native):
    from endpoint_server.auth.admin_sessions import require_admin
    from tests.server.test_update_admin_api import _principal

    app, token = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, release, *_ = state
    await record_presence(db, device.id, dict(client_version='1.0.4', ready=True))
    job = await assign_setup(db, device.id, release.id, 'Full Setup canary',
                             actor='test-admin', request_id='assign')
    job_id = job.id
    await db.commit()
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    path = f'/agent/v1/setup-updates/assignments/{job_id}/progress'
    owner = {'attempt_id': str(uuid4())}
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local',
                                headers={'Authorization': 'Bearer ' + token}) as client:
        assert (await client.post(path, json={**owner, 'phase': 'downloading'})).status_code == 200
        if not before_native:
            for phase in ('verified', 'installing'):
                assert (await client.post(path, json={**owner, 'phase': phase})).status_code == 200
        report = {**owner, 'phase': 'blocked', 'safe_code': 'artifact_security_blocked'}
        result = await client.post(path, json=report)
        if before_native:
            assert result.status_code == 200
            assert result.json()['phase'] == 'blocked'
            dashboard = await client.get(f'/api/admin/setup-updates/devices/{device.id}')
            assert dashboard.status_code == 200
            console_job = next(row for row in dashboard.json()['data'] if row['id'] == str(job_id))
            assert (console_job['status'], console_job['safe_code']) == ('blocked', 'artifact_security_blocked')
            assert (await client.get('/agent/v1/setup-updates/recommendation')).status_code == 204
        else:
            assert result.status_code == 409
    await db.refresh(job)
    assert (job.status, job.safe_code) == (
        ('blocked', 'artifact_security_blocked') if before_native else ('installing', None)
    )
    assert (job.started_at is None) is before_native


async def test_another_authenticated_device_cannot_read_assignment_artifact(db, state):
    app, token = await boundary(db, state)
    device, release, *_ = state
    await record_presence(db, device.id, dict(client_version='1.0.4', ready=True), now=datetime.now(UTC))
    job = await assign_setup(db, device.id, release.id, 'full Setup canary', actor='test-admin', request_id='assign')
    other = Device(id=uuid4(), device_identifier='another-device')
    db.add(other)
    await db.flush()
    other_token = 'z' * 43
    db.add(DeviceCredential(id=uuid4(), device_id=other.id, credential_identifier='other',
        token_digest=device_token_digest(other_token, _settings().device_token_pepper)))
    await db.commit()
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local',
                                headers={'Authorization': 'Bearer ' + other_token}) as client:
        assert (await client.get(f'/agent/v1/setup-updates/assignments/{job.id}/artifact')).status_code == 404
        assert (await client.get('/agent/v1/setup-updates/recommendation')).status_code == 204


async def test_progress_revalidates_bearer_after_domain_lock_and_rolls_back_on_revocation(db, state, monkeypatch):
    from fastapi import HTTPException
    import endpoint_server.setup_updates.routes as routes
    from endpoint_server.setup_updates.models import SetupAssignment
    app, token = await boundary(db, state)
    device, release, *_ = state
    await record_presence(db, device.id, dict(client_version='1.0.4', ready=True))
    job = await assign_setup(db, device.id, release.id, 'full Setup canary', actor='test-admin', request_id='assign')
    job_id = job.id
    await db.commit()
    calls = []
    real = routes.record_progress
    async def domain(*args, **kwargs):
        calls.append('domain')
        return await real(*args, **kwargs)
    async def revoked(*args, **kwargs):
        assert calls == ['domain']
        calls.append('revalidate')
        raise HTTPException(401, 'revoked fixture')
    monkeypatch.setattr(routes, 'record_progress', domain)
    monkeypatch.setattr(routes, '_revalidate_device_principal', revoked)
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local',
                                headers={'Authorization': 'Bearer ' + token}) as client:
        response = await client.post(f'/agent/v1/setup-updates/assignments/{job_id}/progress',
                                     json={'attempt_id': str(uuid4()), 'phase': 'downloading'})
        assert response.status_code == 401
    await db.refresh(await db.get(SetupAssignment, job_id))
    assert (await db.get(SetupAssignment, job_id)).status == 'assigned'
    assert calls == ['domain', 'revalidate']

async def test_local_native_advisory_is_visible_without_an_assignment(db, state):
    from endpoint_server.auth.admin_sessions import require_admin
    from tests.server.test_update_admin_api import _principal

    app, token = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, *_ = state
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local') as client:
        hello = {'client_version': '1.0.14', 'ready': False, 'safe_code': 'local_native_outcome_unconfirmed'}
        auth = {'Authorization': 'Bearer ' + token}
        assert (await client.post('/agent/v1/setup-updates/hello', json=hello, headers=auth)).status_code == 200
        response = await client.get(f'/api/admin/setup-updates/devices/{device.id}')
        assert response.status_code == 200
        assert response.json()['data'] == []
        assert response.json()['client']['safe_code'] == hello['safe_code']
        assert response.json()['client']['ready'] is False
        observed = datetime.fromisoformat(response.json()['client']['last_seen_at'])
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=UTC)
        assert timedelta(0) <= datetime.now(UTC) - observed <= timedelta(seconds=10)
        assert (await client.get('/agent/v1/setup-updates/recommendation', headers=auth)).status_code == 204


@pytest.mark.parametrize(('client_version', 'version', 'msi_sha256'), [
    ('1.0.16', '3.2.290', 'cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400'),
    ('1.0.17', '3.2.295', '57d92ae423f3d139f425495bc984070f6b395701e7ee523ce0bee80ead852d74'),
    ('1.0.18', '3.2.297', 'd6cd9c78bc843bef4063cb2e0d3fc23744461b94b85846dc1268e003fbf42842'),
])
async def test_observer_reports_exact_signed_setup_hello(db, state, client_version, version, msi_sha256):
    from sqlalchemy import select
    from endpoint_server.setup_updates.models import SetupClientPresence

    app, token = await boundary(db, state)
    device, *_ = state
    hello = {
        "client_version": client_version, "ready": True, "safe_code": None,
        "foundation_version": version, "core_version": version,
        "foundation_msi_sha256": msi_sha256,
        "windows_edition": "Professional", "windows_build": "19045.6456",
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 12345)),
        base_url="https://endpoint.sosnadmin.local",
    ) as client:
        response = await client.post(
            "/agent/v1/setup-updates/hello", json=hello, headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "device_id": str(device.id), "client_version": client_version,
        "support_install_result_v1": True, "support_install_error_code_v1": True,
    }
    stored = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    assert {field: getattr(stored, field) for field in hello} == hello


async def test_support_servicing_diagnostic_is_visible_without_support_registration_or_change_to_setup(db, state):
    from sqlalchemy import func, select
    from endpoint_server.auth.admin_sessions import require_admin
    from endpoint_server.db.models import AuditEvent
    from tests.server.test_update_admin_api import _principal

    app, token = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, *_ = state
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    auth = {'Authorization': 'Bearer ' + token}
    path = '/agent/v1/setup-updates/support-install-result'
    console = f'/api/admin/setup-updates/devices/{device.id}'
    now = datetime.now(UTC)
    failure = {'installed': False, 'reason': 'servicing_reboot_not_observed', 'observed_at': now.isoformat()}
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local') as client:
        hello = {'client_version': '1.0.17', 'ready': True, 'foundation_version': '3.2.295', 'core_version': '3.2.295'}
        response = await client.post('/agent/v1/setup-updates/hello', json=hello, headers=auth)
        assert response.status_code == 200 and response.json()['support_install_result_v1'] is True
        assert (await client.post(path, json=failure)).status_code == 401
        assert (await client.post(path, json=dict(failure, reason='private exception'), headers=auth)).status_code == 422
        assert (await client.post(path, json=dict(failure, device_id=str(uuid4())), headers=auth)).status_code == 422
        assert (await client.post(path, json=dict(failure, installed=True), headers=auth)).status_code == 422
        for _ in range(2):
            assert (await client.post(path, json=failure, headers=auth)).status_code == 204
        assert await db.scalar(select(func.count(AuditEvent.id)).where(
            AuditEvent.action == 'setup_updates.support_install_result')) == 1
        view = (await client.get(console)).json()
        assert view['data'] == [] and view['client']['ready'] is True and view['client']['safe_code'] is None
        assert view['support_setup']['reason'] == failure['reason']
        success = {'installed': True, 'reason': None, 'observed_at': (now + timedelta(seconds=1)).isoformat()}
        assert (await client.post(path, json=success, headers=auth)).status_code == 204
        assert (await client.post(path, json=failure, headers=auth)).status_code == 204
        assert (await client.get(console)).json()['support_setup']['installed'] is True


@pytest.mark.parametrize('code', ['support_install_failed', 'support_registration_conflict',
                                 'support_dependency_reboot_required'])
async def test_support_setup_failure_code_is_reported_without_support_registration(db, state, code):
    from sqlalchemy import select
    from endpoint_server.audit.service import append_audit_event
    from endpoint_server.auth.admin_sessions import require_admin
    from endpoint_server.db.models import AuditEvent
    from tests.server.test_update_admin_api import _principal

    app, token = await boundary(db, state)
    app.dependency_overrides[require_admin] = lambda: _principal([])
    device, *_ = state
    transport = httpx.ASGITransport(app=app, client=('127.0.0.1', 12345))
    auth = {'Authorization': 'Bearer ' + token}
    path = '/agent/v1/setup-updates/support-install-result'
    now = datetime.now(UTC)
    failure = {'installed': False, 'error_code': code, 'observed_at': now.isoformat()}
    async with httpx.AsyncClient(transport=transport, base_url='https://endpoint.sosnadmin.local') as client:
        hello = {'client_version': '1.0.17', 'ready': True, 'foundation_version': '3.2.295', 'core_version': '3.2.295'}
        response = await client.post('/agent/v1/setup-updates/hello', json=hello, headers=auth)
        assert response.status_code == 200 and response.json()['support_install_result_v1'] is True
        assert (await client.post(path, json=failure, headers=auth)).status_code == 204
        assert response.json()['support_install_error_code_v1'] is True
        assert (await client.post(path, json=dict(failure, error_code='private_exception'), headers=auth)).status_code == 422
        assert (await client.post(path, json=dict(failure, installed=True), headers=auth)).status_code == 422
        assert (await client.post(path, json=dict(failure, reason='worker_lock_missing'), headers=auth)).status_code == 422
        console = f'/api/admin/setup-updates/devices/{device.id}'
        legacy_action = 'setup_updates.support_install_result'
        # A previous Gateway can write an older servicing receipt after a rollback.
        legacy = {'installed': False, 'reason': 'worker_lock_missing',
                  'observed_at': (now - timedelta(seconds=1)).isoformat()}
        await append_audit_event(db, actor_kind='agent', actor_identifier=str(device.id),
            action=legacy_action, object_kind='device', object_identifier=str(device.id),
            request_id=str(uuid4()), details=legacy)
        await db.commit()
        view = (await client.get(console)).json()
        assert view['data'] == [] and view['client']['ready'] is True and view['client']['safe_code'] is None
        assert view['support_setup']['error_code'] == code
        success = {'installed': True, 'observed_at': (now + timedelta(seconds=1)).isoformat()}
        assert (await client.post(path, json=success, headers=auth)).status_code == 204
        assert (await client.post(path, json=failure, headers=auth)).status_code == 204
        assert (await client.get(console)).json()['support_setup']['installed'] is True
        old_gateway_rows = (await db.scalars(select(AuditEvent.details).where(AuditEvent.action == legacy_action))).all()
        assert len(old_gateway_rows) == 2
        assert all('error_code' not in details for details in old_gateway_rows)
