"""Independent proof custody for the single authorized Lab517 operation."""
import hashlib
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from tools.recovery import reconcile_lab517_setup205 as tool

NOW = datetime(2026, 11, 28, 13, tzinfo=timezone.utc)


def projection():
    version, revision, msi, _ = tool.TARGET
    return {
        'status': 'verified', 'code': 'LAB_RECOVERY_PROOF_COLLECTED',
        'assignment_id': str(tool.ASSIGNMENT), 'event_id': str(tool.TARGET_EVENT),
        'device_id': str(tool.DEVICE), 'operation_id': str(tool.OPERATION),
        'observed_at': NOW.isoformat(),
        'report': {'attempt_id': str(tool.ATTEMPT), 'phase': 'failed', 'safe_code': tool.TERMINAL,
                   'proof': {'foundation_version': version, 'core_version': version, 'source_revision': revision,
                             'msi_sha256': msi, 'native_phase': 'accepted', 'exit_code': 21,
                             'native_verified': True, 'core_verified': True, 'provenance_verified': True,
                             'pending': False, 'services_verified': True, 'companions_restored': True,
                             'private': dict.fromkeys(('credential', 'identity', 'origin', 'ca'), True),
                             'soak': {'duration_seconds': 180, 'samples': 6, 'sensor_count': 1,
                                      'sensor_cpu_percent_max': 5, 'services_stable': True,
                                      'companions_stable': True, 'connected': True}}},
    }


def encode(value):
    raw = json.dumps(value).encode()
    return raw, hashlib.sha256(raw).hexdigest()


def test_proof_projection_binds_exact_scope_witness_and_actual_exit():
    proof = projection()
    raw, digest = encode(proof)
    assert tool.parse_proof(raw, digest, NOW).report.proof.exit_code == 21
    with pytest.raises(tool.SetupConflict):
        tool.parse_proof(raw, '0' * 64, NOW)
    proof['report']['proof']['exit_code'] = None
    raw, digest = encode(proof)
    with pytest.raises(tool.SetupConflict):
        tool.parse_proof(raw, digest, NOW)


@pytest.mark.parametrize('fault', ['none', 'wrong_ack', 'wrong_predecessor', 'wrong_generation',
                                  'before_assignment', 'revoked_credential', 'removed'])
async def test_ack_requires_real_event_ids_and_current_generation(fault):
    received = NOW.replace(hour=12, minute=53)
    started = NOW.replace(hour=12, minute=46)
    ended = NOW.replace(hour=12, minute=49)
    credential = 'only-verified-credential'
    rows = {}
    for sequence, event_id, package, previous, occurred_at, received_at in (
            (1, tool.SOURCE_EVENT, tool.SOURCE, None, NOW.replace(hour=11), NOW.replace(hour=11, minute=1)),
            (2, tool.TARGET_EVENT, tool.TARGET, tool.SOURCE_EVENT, NOW.replace(hour=12, minute=48), received)):
        version, revision, msi, code = package
        if sequence == 2 and fault == 'before_assignment':
            occurred_at = started.replace(minute=45)
        native = {'version': version, 'source_revision': revision, 'msi_sha256': msi,
                  'product_code': code, 'exit_code': 0}
        scope = {'device_id': str(tool.DEVICE), 'generation_id': str(tool.GENERATION),
                 'sequence': sequence, 'event_id': str(event_id)}
        payload = {**scope, 'schema_version': 'endpoint_installation_event_v1', 'action': 'installed',
                   'occurred_at': occurred_at.isoformat(), 'native': native,
                   'previous_event_id': str(previous) if previous is not None else None,
                   'cleanup': {'support': 'not_applicable', 'browser': 'not_applicable'}}
        ack = {**scope, 'schema_version': 'endpoint_installation_event_ack_v1',
               'state': 'removed' if sequence == 2 and fault == 'wrong_ack' else 'installed',
               'received_at': received_at.isoformat()}
        rows[event_id] = SimpleNamespace(id=event_id, device_id=tool.DEVICE, generation_id=tool.GENERATION,
                                         sequence=sequence, action='installed', occurred_at=occurred_at,
                                         received_at=received_at, payload=payload, acknowledgement=ack,
                                         previous_event_id=None if fault == 'wrong_predecessor' else previous,
                                         source_credential_id=credential)
    state = SimpleNamespace(generation_id=tool.DEVICE if fault == 'wrong_generation' else tool.GENERATION,
                            sequence=2, event_id=tool.TARGET_EVENT, received_at=received,
                            state='removed' if fault == 'removed' else 'installed')
    session = SimpleNamespace(get=AsyncMock(side_effect=lambda model, key: rows.get(key)),
                              scalar=AsyncMock(side_effect=[None if fault == 'revoked_credential' else credential, state]))
    if fault == 'none':
        await tool.require_ack(session, started, ended, NOW)
    else:
        with pytest.raises(tool.SetupConflict):
            await tool.require_ack(session, started, ended, NOW)


@pytest.mark.parametrize('fault', ['none', 'wrong_helper', 'wrong_report', 'wrong_audit', 'missing_ack', 'no_sensor', 'stale_proof'])
async def test_reconciliation_validates_then_updates_same_job_once(monkeypatch, fault):
    version, revision, msi, _ = tool.TARGET
    born = NOW.replace(minute=46, hour=12)
    ended = NOW.replace(minute=49, hour=12)
    original = dict(tool.UNKNOWN)
    if fault == 'wrong_report':
        original['safe_code'] = 'native_exit_requires_recovery'
    job = SimpleNamespace(attempt_id=tool.ATTEMPT, release_id=tool.RELEASE, last_report=original,
                          started_at=born, source_foundation_version='3.2.192',
                          source_core_version='3.2.192', source_client_version='1.0.8',
                          source_msi_sha256=None, status='recovery_required',
                          safe_code=tool.UNKNOWN['safe_code'], finished_at=None)
    release = SimpleNamespace(version=version, source_revision=revision, msi_sha256=msi, sha256=tool.SETUP_SHA)
    hold = SimpleNamespace(actor_kind='operator' if fault == 'wrong_audit' else 'agent',
                           actor_identifier=str(tool.DEVICE), action='setup_updates.recovery_required',
                           object_kind='setup_update_assignment', object_identifier=str(tool.ASSIGNMENT),
                           request_id=str(tool.ATTEMPT), created_at=NOW.replace(minute=51, hour=12),
                           details={'safe_code': tool.UNKNOWN['safe_code'], 'status': tool.UNKNOWN['phase']})
    audit = []
    session = SimpleNamespace(get=AsyncMock(side_effect=lambda model, key: {tool.RELEASE: release,
                                                                            tool.ORIGINAL_HOLD_AUDIT: hold}[key]),
                              flush=AsyncMock(),
                              scalars=AsyncMock(return_value=SimpleNamespace(all=lambda: audit)))

    async def append(_session, **event):
        audit.append(SimpleNamespace(**event))

    monkeypatch.setattr(tool, 'parse_witness', lambda _: (born, ended))
    monkeypatch.setattr(tool, 'verify_protected_exit', lambda *_: None)
    monkeypatch.setattr(tool, 'locked_assignment', AsyncMock(return_value=job))
    monkeypatch.setattr(tool, 'append_audit_event', append)
    for name, matching_fault in [('require_ack', 'missing_ack'), ('require_live_target', 'no_sensor')]:
        mock = AsyncMock()
        if fault == matching_fault:
            mock.side_effect = tool.SetupConflict(fault)
        monkeypatch.setattr(tool, name, mock)
    proof = projection()
    if fault == 'stale_proof':
        proof['observed_at'] = ended.isoformat()
    raw, digest = encode(proof)
    inputs = (session, b'witness', b'capture', raw, digest,
              '0' * 64 if fault == 'wrong_helper' else tool.HELPER_SHA256)
    if fault != 'none':
        with pytest.raises(tool.SetupConflict):
            await tool.reconcile(*inputs, apply=True, now=NOW)
        assert not audit and job.finished_at is None
        assert job.status == 'recovery_required'
        return
    assert await tool.reconcile(*inputs, now=NOW) is job
    assert job.status == 'recovery_required' and not audit and job.finished_at is None
    for _ in range(2):
        assert await tool.reconcile(*inputs, apply=True, now=NOW) is job
    assert job.last_report is original and job.last_report == tool.UNKNOWN
    assert job.status == 'failed' and job.finished_at == NOW and job.safe_code == tool.TERMINAL
    assert len(audit) == 1 and audit[0].actor_kind == 'system' and audit[0].actor_identifier == tool.ACTOR
    proof['observed_at'] = NOW.replace(second=1).isoformat()
    different, different_digest = encode(proof)
    with pytest.raises(tool.SetupConflict):
        await tool.reconcile(session, b'witness', b'capture', different, different_digest,
                             tool.HELPER_SHA256, apply=True, now=NOW)
