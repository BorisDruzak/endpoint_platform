"""Modern preparation cancellation closes the original known21 as FAILED."""
from datetime import timedelta
from uuid import uuid4

import pytest

from endpoint_contracts.setup_updates import SetupProgressV1
from endpoint_server.db.models import WindowsSetupRelease
from endpoint_server.setup_updates.service import SetupConflict, record_progress
from tests.server.test_setup_target_recovery import recovered
from tests.server.test_setup_update_service import db, state


@pytest.fixture
async def source_restored(db, recovered):
    r = recovered
    connection = await db.connection()
    await connection.run_sync(lambda c: WindowsSetupRelease.metadata.create_all(c, tables=[WindowsSetupRelease.__table__]))
    r.job.source_core_version = r.job.source_foundation_version = '3.2.177'
    r.job.source_client_version = '1.0.7'
    r.presence.client_version = '1.0.8'
    r.presence.core_version = r.presence.foundation_version = '3.2.177'
    r.instance.agent_version = r.instance.launcher_version = '3.2.177'
    # Source did not restart: current connection may predate the failed update.
    r.wss.created_at = r.job.started_at - timedelta(hours=1)
    r.release.version = '3.2.185'
    r.catalog = WindowsSetupRelease(id=uuid4(), version='3.2.177', agent_version='3.2.177',
        artifact_identifier='trusted177', filename='Setup177.exe', setup_sha256='1' * 64,
        msi_sha256='2' * 64, source_commit='3' * 40, msi_source_commit='3' * 40,
        authenticode_status='valid', msi_authenticode_status='valid',
        authenticode_publisher='CN=Trusted', msi_authenticode_publisher='CN=Trusted',
        product_code='{77777777-7777-4777-8777-777777777777}')
    db.add(r.catalog)
    raw = r.report.model_dump()
    raw['safe_code'] = 'native_failed_source_restored'
    raw['proof'].update(foundation_version='3.2.177', core_version='3.2.177', source_revision='3' * 40,
        msi_sha256='2' * 64, native_phase='unchanged', source_recovery=dict(
            schema_version='windows_setup_source_recovery_v1', operation_id=str(uuid4()),
            binding_sha256='4' * 64, inputs_sha256='5' * 64, owner_sha256='6' * 64,
            target_version=r.release.version, target_source_revision=r.release.source_revision,
            target_msi_sha256=r.release.msi_sha256, target_setup_sha256=r.release.sha256,
            source_product_code=r.catalog.product_code))
    r.report = SetupProgressV1.model_validate(raw)
    await db.flush()
    return r


async def test_restored_source_settles_original_failed_native21_without_qualifying_target(db, source_restored):
    r = source_restored
    started = r.job.started_at
    await record_progress(db, r.job.device_id, r.job.id, r.report, now=r.when)
    assert r.job.status == 'failed' and r.job.safe_code == 'native_failed_source_restored'
    assert r.job.started_at == started and r.job.last_report['proof']['exit_code'] == 21
    assert r.job.last_report['proof']['source_recovery']['target_version'] == '3.2.185'
    await record_progress(db, r.job.device_id, r.job.id, r.report, now=r.when + timedelta(hours=1))


@pytest.mark.parametrize('fault', [None, 'observer', 'assigned_msi', 'reported_msi', 'build', 'edition'])
async def test_profiled_observer_settles_known_native21_only_with_its_source_profile(db, source_restored, fault):
    r = source_restored
    r.catalog.version = '3.2.290-setup.8'
    r.catalog.agent_version = '3.2.290'
    r.job.source_core_version = r.job.source_foundation_version = '3.2.290'
    r.presence.core_version = r.presence.foundation_version = '3.2.290'
    r.instance.agent_version = r.instance.launcher_version = '3.2.290'
    r.job.source_client_version = r.presence.client_version = '1.0.16'
    r.job.windows_edition = r.presence.windows_edition = 'EnterpriseSEval'
    r.job.windows_build = r.presence.windows_build = '26100.9457'
    r.job.source_msi_sha256 = r.presence.foundation_msi_sha256 = r.catalog.msi_sha256
    r.release.version = '3.2.315'
    raw = r.report.model_dump()
    raw['proof'].update(foundation_version='3.2.290', core_version='3.2.290')
    raw['proof']['source_recovery']['target_version'] = r.release.version

    if fault == 'observer':
        r.presence.client_version = '1.0.18'
    elif fault == 'assigned_msi':
        r.job.source_msi_sha256 = None
    elif fault == 'reported_msi':
        r.presence.foundation_msi_sha256 = 'f' * 64
    elif fault == 'build':
        r.presence.windows_build = '26100.9974'
    elif fault == 'edition':
        r.presence.windows_edition = 'EnterpriseS'
    await db.flush()

    if fault is not None:
        with pytest.raises(SetupConflict, match='matching qualified source observer and Windows profile required'):
            await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
        assert r.job.status == 'recovery_required'
        assert r.job.finished_at is None
    else:
        await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
        assert r.job.status == 'failed'
        assert r.job.finished_at == r.when
        assert r.job.safe_code == 'native_failed_source_restored'
        assert r.job.last_report['proof']['exit_code'] == 21


@pytest.mark.parametrize('fault', ['unknown_hold', 'old_observer', 'stale_observer', 'source_version',
    'catalog_digest', 'catalog_source', 'catalog_unsigned', 'catalog_retired', 'product',
    'target_digest', 'target_setup', 'target_source', 'target_version', 'stale_sensor',
    'prestart_activity', 'wss_expired', 'wss_future', 'no_sensor'])
async def test_restored_source_refuses_unverified_or_unrelated_evidence(db, source_restored, fault):
    r = source_restored
    raw = r.report.model_dump()
    descriptor = raw['proof']['source_recovery']
    if fault == 'unknown_hold': r.job.safe_code = 'setup_outcome_unknown'
    elif fault == 'old_observer': r.presence.client_version = '1.0.7'
    elif fault == 'stale_observer': r.presence.last_seen_at = r.when - timedelta(seconds=91)
    elif fault == 'source_version': r.job.source_core_version = '3.2.176'
    elif fault == 'catalog_digest': r.catalog.msi_sha256 = '0' * 64
    elif fault == 'catalog_source': r.catalog.msi_source_commit = '0' * 40
    elif fault == 'catalog_unsigned': r.catalog.msi_authenticode_status = 'unsigned'
    elif fault == 'catalog_retired': r.catalog.retired_at = r.when
    elif fault == 'product': descriptor['source_product_code'] = '{88888888-8888-4888-8888-888888888888}'
    elif fault == 'target_digest': descriptor['target_msi_sha256'] = '0' * 64
    elif fault == 'target_setup': descriptor['target_setup_sha256'] = '0' * 64
    elif fault == 'target_source': descriptor['target_source_revision'] = '0' * 40
    elif fault == 'target_version': descriptor['target_version'] = '3.2.184'
    elif fault == 'stale_sensor': r.health.user_sensor_last_seen_at = r.when - timedelta(seconds=151)
    elif fault == 'prestart_activity': r.activity.last_observed_at = r.job.started_at
    elif fault == 'wss_expired': r.wss.expires_at = r.when
    elif fault == 'wss_future': r.wss.last_seen_at = r.when + timedelta(seconds=31)
    elif fault == 'no_sensor': raw['proof']['soak']['sensor_count'] = 0
    await db.flush()
    with pytest.raises((SetupConflict, ValueError)):
        await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
    assert r.job.status == 'recovery_required' and r.job.finished_at is None


def interrupted_report(r):
    r.job.source_client_version = r.presence.client_version = '1.0.11'
    r.wss.created_at = r.job.started_at + timedelta(seconds=30)
    raw = r.report.model_dump()
    raw['safe_code'] = 'native_interrupted_source_restored'
    proof = raw['proof']
    proof['exit_code'] = None
    descriptor = proof['source_recovery']
    for key in ('binding_sha256', 'inputs_sha256', 'owner_sha256'):
        descriptor.pop(key)
    descriptor.update(schema_version='windows_setup_interrupted_source_v1',
        native_attempt_id=uuid4(), restore_receipt_sha256='a' * 64, scope_sha256='b' * 64,
        native_outcome='unconfirmed')
    return raw


@pytest.mark.parametrize('reporting_observer', ['1.0.11', '1.0.17', '1.0.18'])
async def test_interrupted_source_closes_only_the_failed_attempt(db, source_restored, reporting_observer):
    r = source_restored
    raw = interrupted_report(r)
    r.presence.client_version = reporting_observer
    await db.flush()
    await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
    assert r.job.status == 'failed' and r.job.finished_at == r.when
    assert r.job.last_report['proof']['exit_code'] is None
    assert r.job.last_report['proof']['source_recovery']['native_outcome'] == 'unconfirmed'
    await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when + timedelta(hours=1))


@pytest.mark.parametrize('reported_msi', ['revised', 'original'])
async def test_interrupted_source_uses_the_assigned_msi_with_two_catalog_revisions(db, source_restored, reported_msi):
    r = source_restored
    r.catalog.version = '3.2.290-setup.5'
    r.catalog.agent_version = '3.2.290'
    r.job.source_core_version = r.job.source_foundation_version = '3.2.290'
    r.job.source_msi_sha256 = r.presence.foundation_msi_sha256 = r.catalog.msi_sha256
    r.presence.core_version = r.presence.foundation_version = '3.2.290'
    r.instance.agent_version = r.instance.launcher_version = '3.2.290'
    r.release.version = '3.2.291'
    original = WindowsSetupRelease(
        id=uuid4(), version='3.2.290', agent_version='3.2.290',
        artifact_identifier='original290', filename='Original290.exe', setup_sha256='7' * 64,
        msi_sha256='8' * 64, source_commit='9' * 40, msi_source_commit='9' * 40,
        authenticode_status='valid', msi_authenticode_status='valid',
        authenticode_publisher='CN=Trusted', msi_authenticode_publisher='CN=Trusted',
        product_code='{88888888-8888-4888-8888-888888888888}',
    )
    db.add(original)
    raw = interrupted_report(r)
    r.job.source_client_version = r.presence.client_version = '1.0.14'
    proof = raw['proof']
    proof.update(foundation_version='3.2.290', core_version='3.2.290')
    proof['source_recovery']['target_version'] = '3.2.291'
    if reported_msi == 'original':
        proof.update(msi_sha256=original.msi_sha256, source_revision=original.msi_source_commit)
        proof['source_recovery']['source_product_code'] = original.product_code
    await db.flush()

    if reported_msi == 'original':
        with pytest.raises(SetupConflict):
            await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
        assert r.job.status == 'recovery_required' and r.job.finished_at is None
        return

    await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
    assert r.job.status == 'failed' and r.job.finished_at == r.when
    assert r.job.last_report['proof']['msi_sha256'] == '2' * 64


@pytest.mark.parametrize('fault', ['reported_exit', 'old_observer', 'old_wss', 'wrong_target',
                                   'wrong_source', 'stale_activity', 'missing_receipt', 'unknown_hold'])
async def test_interrupted_source_keeps_recovery_ownership_without_matching_evidence(db, source_restored, fault):
    r = source_restored
    raw = interrupted_report(r)
    if fault == 'reported_exit': raw['proof']['exit_code'] = 21
    elif fault == 'old_observer': r.presence.client_version = '1.0.8'
    elif fault == 'old_wss': r.wss.created_at = r.job.started_at
    elif fault == 'wrong_target': raw['proof']['source_recovery']['target_setup_sha256'] = 'f' * 64
    elif fault == 'wrong_source': r.catalog.msi_sha256 = 'f' * 64
    elif fault == 'stale_activity': r.activity.last_observed_at = r.job.started_at
    elif fault == 'missing_receipt': del raw['proof']['source_recovery']['restore_receipt_sha256']
    elif fault == 'unknown_hold': r.job.safe_code = 'setup_outcome_unknown'
    await db.flush()
    with pytest.raises((SetupConflict, ValueError)):
        await record_progress(db, r.job.device_id, r.job.id, raw, now=r.when)
    assert r.job.status == 'recovery_required' and r.job.finished_at is None
