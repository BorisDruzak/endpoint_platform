from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import select

from endpoint_contracts.installation_lifecycle import InstallationEventV1
from endpoint_contracts.support_access import SupportAcceptedUpgradeRegistration, SupportRegistration
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import WindowsSetupRelease
from endpoint_server.installation_lifecycle.models import InstallationState
from endpoint_server.installation_lifecycle.service import accept_event
from endpoint_server.setup_updates.models import SetupAssignment, SetupRelease
from endpoint_server.support_access.models import SupportAccess
from endpoint_server.support_access.service import SupportConflict, register
from tests.contracts.test_installation_lifecycle import event_data
from tests.contracts.test_support_access import key
from tests.server.test_installation_lifecycle import seed, sessions
from tests.server.test_support_install_access import configured


@pytest.fixture
async def upgrade(sessions, request):
    async with sessions() as session:
        connection = await session.connection()
        await connection.run_sync(lambda conn: SetupRelease.metadata.create_all(
            conn, tables=[SetupRelease.__table__, SetupAssignment.__table__]))
        principal = await seed(session)
        device, credential = principal.device.id, principal.credential.id
        first = InstallationEventV1.model_validate(event_data(device_id=str(device)))
        previous = await session.scalar(select(WindowsSetupRelease))
        returning = getattr(request, 'param', None) == 'return'
        native = first.native.model_copy(update={'version': '3.2.290' if returning else '3.2.289', 'msi_sha256': 'd' * 64})
        media = WindowsSetupRelease(version=native.version, agent_version=native.version,
            artifact_identifier='candidate', filename='candidate.exe', setup_sha256='e' * 64,
            msi_sha256=native.msi_sha256, source_commit=native.source_revision,
            msi_source_commit=native.source_revision, product_code=native.product_code,
            authenticode_status='valid', msi_authenticode_status='valid')
        release = SetupRelease(release_identifier='test', version=native.version, artifact_name='candidate.exe',
            sha256=media.setup_sha256, size=4000, source_revision=native.source_revision,
            msi_sha256=native.msi_sha256, tray_sha256='f' * 64, sensor_sha256='f' * 64)
        session.add_all([media, release])
        await session.flush()
        initial = first.model_copy(update={'native': native}) if returning else first
        await accept_event(session, principal, initial, request_id='source')
        if returning:
            old = await register(session, device, credential, SupportRegistration(
                tunnel_public_key=key(3), host_public_key=key(4), component_version='1.1.14'))
            removed_at = datetime.now(UTC)
            old.revoked_at = removed_at
            old.revision += 1
            old.generation += 1
            await append_audit_event(session, actor_kind='device', actor_identifier=str(device),
                action='support_access.component_removed', object_kind='support_access', object_identifier=str(old.id),
                request_id='removal', details={'revision': old.revision}, occurred_at=removed_at)
            removal = first.model_copy(update={'event_id':uuid4(), 'previous_event_id': first.event_id,
                'sequence':2, 'action':'removed', 'native':native,
                'cleanup':first.cleanup.model_copy(update={'support':'complete'})})
            await accept_event(session, principal, removal, request_id='removed', now=removed_at)
            first = first.model_copy(update={'event_id':uuid4(), 'previous_event_id': removal.event_id, 'sequence':3})
            await accept_event(session, principal, first, request_id='reinstalled')
        now = datetime.now(UTC)
        job = SetupAssignment(device_id=device, release_id=release.id, status='applied', reason='Lab',
            assigned_at=now, started_at=now, updated_at=now, attempt_id=uuid4(),
            source_msi_sha256=previous.msi_sha256, source_foundation_version=first.native.version)
        session.add(job)
        second = first.model_copy(update={'event_id': uuid4(), 'previous_event_id': first.event_id,
            'sequence': first.sequence + 1, 'occurred_at': now, 'native': native})
        await accept_event(session, principal, second, request_id='target')
        await session.flush()
        body = SupportAcceptedUpgradeRegistration(assignment_id=job.id, attempt_id=job.attempt_id,
            installation_event_id=second.event_id, tunnel_public_key=key(1), host_public_key=key(2),
            component_version='1.1.13')
        yield session, device, credential, body, job, media


@pytest.mark.parametrize('upgrade', ['return'], indirect=True)
@pytest.mark.parametrize('case', ['valid', 'expired', 'changed_revision', 'operator_reset',
                                  'other_attempt', 'auto_eligible', 'other_device_key'])
@pytest.mark.asyncio
async def test_deferred_exact_return_spends_only_its_original_reinstall_ticket(upgrade, tmp_path, case):
    session, device, credential, body, _, _ = upgrade
    support = await session.scalar(select(SupportAccess))
    state = await session.scalar(select(InstallationState))
    assert state.support_rebind_until is not None
    assert not state.support_auto_eligible and support.revoked_at is not None
    if case == 'changed_revision':
        support.revision += 1
    if case == 'operator_reset':
        support.reset_registration_allowed = True
    if case == 'other_attempt':
        body = body.model_copy(update={'attempt_id':uuid4()})
    if case == 'auto_eligible':
        state.support_auto_eligible = True
    if case == 'other_device_key':
        other = await seed(session)
        await register(session, other.device.id, other.credential.id, SupportRegistration(
            tunnel_public_key=key(8), host_public_key=key(1), component_version='1.1.14'))
    now = datetime.now(UTC) + timedelta(minutes=16 if case == 'expired' else 0)
    settings = configured(tmp_path)
    if case != 'valid':
        with pytest.raises(SupportConflict):
            await register(session, device, credential, body, settings=settings, now=now)
        assert support.revoked_at is not None and support.host_public_key == key(4)
        return
    assert await register(session, device, credential, body, settings=settings, now=now) is support
    assert state.support_rebind_until is None and support.revoked_at is None
    assert not support.enabled and support.installation_access_pending_until is None
    assert await register(session, device, credential, body, settings=settings, now=now) is support
    with pytest.raises(SupportConflict):
        await register(session, device, credential, body.model_copy(update={'host_public_key':key(7)}), settings=settings, now=now)


@pytest.mark.asyncio
async def test_deferred_registration_never_queues_first_access_or_rotates_keys(upgrade):
    session, device, credential, body, _, _ = upgrade
    settings = configured(Path('.'))
    row = await register(session, device, credential, body, settings=settings)
    normal = SupportRegistration.model_validate(body.model_dump(include=set(SupportRegistration.model_fields)))
    for request in [body, normal]:
        assert await register(session, device, credential, request, settings=settings) is row
        assert not row.enabled and not row.operator_public_keys
        assert row.installation_access_pending_until is None
    with pytest.raises(SupportConflict):
        await register(session, device, credential, body.model_copy(update={'host_public_key': key(6)}))
    row.reset_registration_allowed = True
    with pytest.raises(SupportConflict):
        await register(session, device, credential, body)
    assert row.reset_registration_allowed and row.generation == 1
    row.reset_registration_allowed = False
    row.revoked_at = datetime.now(UTC)
    with pytest.raises(SupportConflict):
        await register(session, device, credential, body)


@pytest.mark.parametrize('revision', ['signed', 'unsigned', 'missing'])
@pytest.mark.asyncio
async def test_deferred_registration_verifies_the_assigned_wrapper_for_a_reused_msi(upgrade, revision):
    session, device, credential, body, job, original = upgrade
    release = await session.get(SetupRelease, job.release_id)
    release.sha256 = '1' * 64
    if revision != 'missing':
        session.add(WindowsSetupRelease(version=original.version + '+setup.1', agent_version=original.agent_version,
            artifact_identifier='revised-wrapper', filename='revised.exe', setup_sha256=release.sha256,
            msi_sha256=original.msi_sha256, source_commit='2' * 40, msi_source_commit=original.msi_source_commit,
            product_code=original.product_code, authenticode_status='valid' if revision == 'signed' else 'unsigned',
            msi_authenticode_status='valid'))
    await session.flush()
    if revision == 'signed':
        support = await register(session, device, credential, body)
        assert support.source_credential_id == credential and not support.enabled
    else:
        with pytest.raises(SupportConflict):
            await register(session, device, credential, body)


@pytest.mark.asyncio
async def test_deferred_registration_prevents_later_defaults_for_existing_disabled_row(upgrade, tmp_path):
    session, device, credential, body, _, _ = upgrade
    settings = configured(tmp_path)
    normal = SupportRegistration.model_validate(body.model_dump(include=set(SupportRegistration.model_fields)))
    row = await register(session, device, credential, normal,
                         settings=replace(settings, support_install_auto_enable=False))
    assert row.revision == 1 and row.installation_access_pending_until is None

    assert await register(session, device, credential, body, settings=settings) is row
    assert await register(session, device, credential, normal, settings=settings) is row
    assert row.installation_access_pending_until is None
    assert not row.enabled and not row.operator_public_keys and row.expires_at is None
    assert row.revision == 2 and row.generation == 1
    assert await register(session, device, credential, body, settings=settings) is row
    assert row.revision == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('condition', ['event', 'attempt', 'assignment', 'cancelled', 'source',
                                      'old_attempt', 'retired', 'expired'])
async def test_deferred_registration_requires_exact_live_accepted_transition(upgrade, condition):
    session, device, credential, body, job, media = upgrade
    if condition in ('event', 'attempt', 'assignment'):
        field = {'event': 'installation_event_id', 'attempt': 'attempt_id', 'assignment': 'assignment_id'}[condition]
        body = body.model_copy(update={field: uuid4()})
    elif condition == 'cancelled':
        job.status = 'cancelled'
    elif condition == 'source':
        job.source_msi_sha256 = '0' * 64
    elif condition == 'old_attempt':
        job.started_at = job.started_at - timedelta(hours=1)
    elif condition == 'retired':
        media.retired_at = datetime.now(UTC)
    await session.flush()
    with pytest.raises(SupportConflict):
        await register(session, device, credential, body,
                       now=datetime.now(UTC) + timedelta(hours=1) if condition == 'expired' else None)
