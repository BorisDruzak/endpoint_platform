"""Validated Console catalog registration owns no rollout or enrollment state."""

from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from endpoint_contracts.setup_updates import SetupReleaseManifestV1
from endpoint_server.auth.admin_sessions import ADMIN_SESSION_COOKIE, issue_admin_session
from endpoint_server.db.models import AdminUser, AuditEvent, WindowsSetupRelease
from endpoint_server.db.session import AsyncSessionProvider
from endpoint_server.main import create_app
from endpoint_server.setup_updates.models import SetupRelease
from endpoint_server.setup_updates import verified_releases
from tests.server.test_update_agent_api import _settings
from tests.server.test_setup_fleet_postgresql import fleet_database, update_migration_database_urls


def pe_fixture():
    header = bytearray(512)
    header[:2] = b'MZ'
    header[60:64] = (128).to_bytes(4, 'little')
    header[128:134] = b'PE\x00\x00\x64\x86'
    header[134:136] = (1).to_bytes(2, 'little')
    header[148:152] = b'\xf0\x00\x02\x00'
    header[152:154] = b'\x0b\x02'
    return bytes(header)


CASES = [
    'hidden', 'published', 'native_absent', 'retired', 'unsigned', 'wrong_source',
    'wrong_msi', 'wrong_size', 'wrong_sha', 'non_pe', 'payload_tamper', 'unknown_receipt',
    'csrf_missing', 'readonly', 'revised', 'repacked', 'repacked_wrong_setup_revision',
    'repacked_wrong_msi_revision',
]
SUCCESS_CASES = ('hidden', 'published', 'revised', 'repacked')


@pytest.mark.parametrize('case', CASES)
async def test_registered_release_is_bound_to_reviewed_native_receipt(fleet_database, tmp_path, monkeypatch, case):
    version = f'3.2.{900 + CASES.index(case)}'
    repacked = case.startswith('repacked')
    setup_version = f'{version}-setup.5' if case == 'revised' or repacked else version
    filename = f'EndpointAgentSetup-{setup_version}-x64.exe'
    binary = b'Wrong format despite matching hash' if case == 'non_pe' else pe_fixture()
    (tmp_path / filename).write_bytes(binary)
    manifest = SetupReleaseManifestV1(schema_version='windows_setup_release_v1',
        release_identifier=f'verified-setup-{version}', version=version, artifact_name=filename,
        sha256=sha256(binary).hexdigest(), size=len(binary), source_revision='a' * 40, msi_sha256='b' * 64,
        tray_sha256='c' * 64, sensor_sha256='d' * 64)
    publisher = 'CN=Reviewed fixture'
    product = '{26162E0F-4890-4ED8-8DF8-3BFE692A448B}'
    receipt_fields = {'setup_source_revision': '1' * 40} if repacked else {}
    receipt = verified_releases.VerifiedSetupReceipt(
        manifest=manifest, product_code=product, publisher=publisher, **receipt_fields,
    )
    previous_binary = binary + b'original'
    previous = manifest.model_copy(update={
        'release_identifier': f'verified-setup-original-{version}',
        'artifact_name': f'EndpointAgentSetup-{version}-x64.exe',
        'sha256': sha256(previous_binary).hexdigest(),
        'size': len(previous_binary),
    })
    receipts = (receipt,)
    if case == 'revised' or repacked:
        (tmp_path / previous.artifact_name).write_bytes(previous_binary)
        receipts = (receipt.model_copy(update={'manifest': previous}), receipt)
    monkeypatch.setattr(verified_releases, 'reviewed_receipts', lambda: receipts)
    if case == 'wrong_size':
        (tmp_path / filename).write_bytes(binary + b'X')
    if case == 'wrong_sha':
        (tmp_path / filename).write_bytes(binary[:-1] + b'X')
    provider = AsyncSessionProvider(fleet_database[0])
    try:
        settings = replace(_settings(tmp_path), database_url=fleet_database[0])
        async with provider() as db:
            native = WindowsSetupRelease(id=uuid4(), version=setup_version, agent_version=manifest.version,
                artifact_identifier=filename, filename=filename, setup_sha256=manifest.sha256,
                msi_sha256='e' * 64 if case == 'wrong_msi' else manifest.msi_sha256,
                source_commit=(
                    'f' * 40 if case == 'wrong_source'
                    else '1' * 40 if repacked and case != 'repacked_wrong_setup_revision'
                    else manifest.source_revision
                ),
                msi_source_commit='1' * 40 if case == 'repacked_wrong_msi_revision' else manifest.source_revision,
                product_code=product,
                authenticode_status='unsigned' if case == 'unsigned' else 'valid',
                msi_authenticode_status='valid', authenticode_publisher=publisher,
                msi_authenticode_publisher=publisher, download_published=(case == 'published'),
                retired_at=datetime.now(UTC) if case == 'retired' else None)
            if case != 'native_absent':
                db.add(native)
            user = AdminUser(id=uuid4(), username=f'publisher-{case}', password_digest='fixture',
                             scopes=[] if case == 'readonly' else ['updates:write'])
            db.add(user)
            await db.flush()
            issued = issue_admin_session(user.id, settings.session_secret)
            db.add(issued.record)
            await db.commit()
        app = create_app(settings, provider)
        path = '/api/admin/setup-updates/releases/verified'
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=('127.0.0.1', 12345)),
            base_url=settings.public_base_url, cookies={ADMIN_SESSION_COOKIE: issued.token}) as client:
            listing = await client.get(path)
            headers = {} if case == 'csrf_missing' else {'X-CSRF-Token': issued.csrf_token}
            body = {'release_identifier': manifest.release_identifier}
            if case == 'unknown_receipt':
                body['release_identifier'] = 'unlisted-setup'
            if case == 'payload_tamper':
                body['sensor_sha256'] = '0' * 64
            response = await client.post(path, json=body, headers=headers)
            expected = 201 if case in SUCCESS_CASES else 403 if case in ('csrf_missing', 'readonly') else 422 if case == 'payload_tamper' else 409
            assert response.status_code == expected, response.text
            if case in SUCCESS_CASES:
                assert listing.json()['data'] == [manifest.model_dump()]
                data = response.json()['data']
                assert data['tray_sha256'] == manifest.tray_sha256 and data['sensor_sha256'] == manifest.sensor_sha256
                assert (await client.get(path)).json()['data'] == []
                assert (await client.post(path, json=body, headers=headers)).json()['data']['id'] == data['id']
            elif case in ('native_absent', 'retired', 'unsigned', 'wrong_source', 'wrong_msi', 'wrong_size',
                          'wrong_sha', 'non_pe', 'repacked_wrong_setup_revision', 'repacked_wrong_msi_revision'):
                assert listing.json()['data'] == []
            if case in ('hidden', 'revised', 'repacked'):
                altered = manifest.model_copy(update={'tray_sha256': '1' * 64})
                assert (await client.post('/api/admin/setup-updates/releases', json=altered.model_dump(),
                                          headers=headers)).status_code == 409
            if case in ('revised', 'repacked'):
                manual_path = '/api/admin/setup-updates/releases'
                assert (await client.post(manual_path, json=manifest.model_dump(), headers=headers)).status_code == 201
                unreviewed_binary = previous_binary + b'unknown'
                (tmp_path / 'unreviewed.exe').write_bytes(unreviewed_binary)
                unreviewed = manifest.model_copy(update={
                    'release_identifier': 'unreviewed-revision', 'artifact_name': 'unreviewed.exe',
                    'sha256': sha256(unreviewed_binary).hexdigest(), 'size': len(unreviewed_binary),
                })
                assert (await client.post(manual_path, json=unreviewed.model_dump(), headers=headers)).status_code == 409
        async with provider() as db:
            release = await db.scalar(select(SetupRelease).where(SetupRelease.release_identifier == manifest.release_identifier))
            audit = (await db.scalars(select(AuditEvent).where(AuditEvent.action == 'setup_updates.release_registered', AuditEvent.actor_identifier == str(user.id)))).all()
            if case in SUCCESS_CASES:
                assert release is not None and len(audit) == 1 and audit[0].actor_identifier == str(user.id)
                assert (await db.get(WindowsSetupRelease, native.id)).download_published == (case == 'published')
            else:
                assert release is None and not audit
    finally:
        await provider.close()
