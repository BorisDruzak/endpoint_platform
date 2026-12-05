from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest


@pytest.mark.parametrize('defect', [None, 'pid', 'sid', 'path', 'time', 'hash', 'timestamp', 'exited'])
def test_live_setup_binds_owner_and_signed_media(monkeypatch, tmp_path, defect):
    import sys
    from pc_agent.platform.windows import authenticode_timestamp, companion_processes, support_upgrade_ack as worker

    closed = []

    class Handle:
        def __init__(self, name):
            self.name = name

        def Close(self):
            closed.append(self.name)

    image = tmp_path / 'Setup.exe'
    created = datetime.now(UTC)
    job = {'native_pid': -1 if defect == 'pid' else worker.os.getpid(),
           'native_exit': 0 if defect == 'exited' else None,
           'native_created': created.isoformat(), 'release': {'sha256': 'a' * 64}}
    monkeypatch.setitem(sys.modules, 'win32api', SimpleNamespace(OpenProcess=lambda *a: Handle('process')))
    monkeypatch.setitem(sys.modules, 'win32process', SimpleNamespace(
        GetProcessTimes=lambda process: {'CreationTime': created + timedelta(seconds=defect == 'time')}))
    monkeypatch.setitem(sys.modules, 'win32security', SimpleNamespace(
        TOKEN_QUERY=8, OpenProcessToken=lambda *a: Handle('token'),
        TokenUser=1, GetTokenInformation=lambda *a: ('S-1-5-19' if defect == 'sid' else 'S-1-5-18',),
        ConvertSidToStringSid=str))
    monkeypatch.setattr(worker, 'reject_links', lambda _: None)
    monkeypatch.setattr(worker.installer_fence, 'assert_namespace_security', lambda *a, **k: None)
    monkeypatch.setattr(companion_processes, '_process_path',
                        lambda _: str(image.with_name('Other.exe') if defect == 'path' else image))
    monkeypatch.setattr(worker.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    monkeypatch.setattr(worker, '_file_sha256', lambda _: ('b' if defect == 'hash' else 'a') * 64)
    monkeypatch.setattr(authenticode_timestamp, 'has_verified_timestamp', lambda *a, **k: defect != 'timestamp')
    if defect is None:
        worker._verify_live_setup(image, job)
    else:
        expected = 'MEDIA' if defect in {'hash', 'timestamp'} else 'OWNER'
        with pytest.raises(ValueError, match=f'SUPPORT_UPGRADE_WRONG_{expected}'):
            worker._verify_live_setup(image, job)
    assert closed == ([] if defect in {'pid', 'exited'} else ['token', 'process'])


@pytest.mark.parametrize('first_state', [
    'pending', 'acknowledged', 'conflict', 'waiting_for_setup', 'registration_conflict',
])
def test_finish_after_ack_completes_only_passive_registration_once(monkeypatch, tmp_path, first_state):
    from pc_agent.platform.windows import setup_entry, support_access, support_upgrade_ack as worker

    event, assignment, attempt, device, transaction = (str(uuid4()) for _ in range(5))
    paths = SimpleNamespace(pending_path=tmp_path / 'updates' / 'pending_update.json',
                            install_root=tmp_path / 'install' / 'Agent')
    intent = dict(installation_event_id=event, assignment_id=assignment, attempt_id=attempt,
                  device_id=device, transaction_id=transaction, msi_sha256='1' * 64,
                  private_sha256={'device-credential': '2' * 64}, support_preparation={'proof': 'prepared'})
    fact = dict(action='installed', event={'event_id': event}, ack=None, device_id=device,
                transaction_id=transaction, native={'msi_sha256': intent['msi_sha256']})
    intent_path = worker._intent_path(paths, event)
    intent_path.parent.mkdir(parents=True)
    intent_path.touch()
    calls = []
    receipt = tmp_path / 'support-install-result.json'
    pinned = []
    monkeypatch.setattr(worker, '_load_intent', lambda *a: dict(intent))
    state = 'acknowledged' if first_state == 'registration_conflict' else first_state
    monkeypatch.setattr(worker, '_worker_state', lambda *a, **kw: state)
    monkeypatch.setattr(worker, '_private_hashes', lambda _: intent['private_sha256'])
    monkeypatch.setattr(worker.durable_state, '_pinned_copy_source', lambda path: pinned.append(path) or nullcontext())
    def register(actual, prep, binding):
        calls.append((actual, prep, binding))
        if first_state == 'registration_conflict':
            raise support_access.SupportRegistrationConflict()
        return True

    monkeypatch.setattr(support_access, 'complete_deferred_registration', register)
    monkeypatch.setattr(support_access, 'prepare_deferred_upgrade', lambda *a: pytest.fail('late SCM preparation'))
    monkeypatch.setattr(support_access, 'install_support_access', lambda *a: pytest.fail('late Support install'))
    monkeypatch.setattr(setup_entry, '_prepare_diagnostics_root', lambda: tmp_path)

    assert worker.finish_after_ack(paths, fact) is True
    assert intent_path.exists() and not calls and not receipt.exists()
    fact['ack'] = {'event_id': event}
    if first_state in {'pending', 'waiting_for_setup'}:
        assert worker.finish_after_ack(paths, fact) is False
        assert intent_path.exists() and not calls and not receipt.exists()
        monkeypatch.setattr(worker, '_worker_state', lambda *a, **kw: 'acknowledged')
    assert worker.finish_after_ack(paths, fact) is True
    assert not intent_path.exists()
    if first_state == 'conflict':
        assert not calls and not receipt.exists() and not pinned
    else:
        assert calls == [(paths, intent, support_access.AcceptedSupportUpgrade(event, assignment, attempt))]
        record = json.loads(receipt.read_text(encoding='utf-8'))
        installed = first_state != 'registration_conflict'
        assert record['installed'] is installed
        assert record['error_code'] == (None if installed else 'support_registration_conflict')
        assert pinned == [paths.pending_path.parents[1] / 'device-credential']
    saved_receipt = receipt.read_bytes() if receipt.exists() else None
    assert worker.finish_after_ack(paths, fact) is True
    assert (receipt.read_bytes() if receipt.exists() else None) == saved_receipt
    assert len(calls) <= 1


def test_existing_support_activation_waits_for_the_completed_observer(monkeypatch, tmp_path):
    from pc_agent.platform.windows import setup_entry, support_access, support_upgrade_ack as worker

    event, assignment, attempt, device, transaction = (str(uuid4()) for _ in range(5))
    paths = SimpleNamespace(pending_path=tmp_path / 'updates' / 'pending_update.json',
                            install_root=tmp_path / 'install' / 'Agent')
    intent = dict(installation_event_id=event, assignment_id=assignment, attempt_id=attempt,
                  device_id=device, transaction_id=transaction, msi_sha256='1' * 64,
                  private_sha256={'device-credential': '2' * 64},
                  support_preparation={'existing': {'image': '3' * 64}, 'candidate_sha256': '4' * 64})
    fact = dict(action='installed', event={'event_id': event}, ack=None, device_id=device,
                transaction_id=transaction, native={'msi_sha256': intent['msi_sha256']})
    path = worker._intent_path(paths, event)
    path.parent.mkdir(parents=True)
    path.touch()
    calls = []
    monkeypatch.setattr(worker, '_load_intent', lambda *args: intent)
    monkeypatch.setattr(worker, '_worker_state', lambda *args, **kw: 'acknowledged')
    monkeypatch.setattr(worker, '_private_hashes', lambda _: intent['private_sha256'])
    monkeypatch.setattr(worker.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    monkeypatch.setattr(support_access, 'complete_existing_support_upgrade',
                        lambda actual, prepared: calls.append((actual, prepared)) or True)
    monkeypatch.setattr(support_access, 'complete_deferred_registration',
                        lambda *args: pytest.fail('registration changes retained authority'))
    monkeypatch.setattr(setup_entry, '_prepare_diagnostics_root', lambda: tmp_path)

    assert worker.finish_after_ack(paths, fact) is True
    assert path.exists() and not calls
    fact['ack'] = {'event_id': event}
    assert worker.finish_after_ack(paths, fact, verified_live_job={}) is False
    assert path.exists() and not calls
    assert worker.finish_after_ack(paths, fact) is True
    assert not path.exists()
    assert calls == [(paths, intent)]
    assert json.loads((tmp_path / 'support-install-result.json').read_text())['installed'] is True


@pytest.mark.parametrize('defect', [None, 'missing_active', 'missing_job', 'missing_marker',
                                    'wrong_device', 'wrong_msi', 'exited', 'expired_ack'])
def test_existing_delivery_task_waits_only_for_exact_running_setup(monkeypatch, tmp_path, defect):
    from pc_agent.platform.windows import support_upgrade_ack as worker

    event, assignment, attempt, device, transaction = (str(uuid4()) for _ in range(5))
    paths = SimpleNamespace(pending_path=tmp_path / 'data' / 'Endpoint Platform' / 'Agent' / 'updates'
                            / 'pending_update.json', install_root=tmp_path / 'program' / 'Agent')
    job_dir = worker._job_root(paths, assignment)
    job_dir.mkdir(parents=True)
    now = datetime.now(UTC)
    setup_sha, msi_sha = '1' * 64, '2' * 64
    fact = dict(action='installed', device_id=device, transaction_id=transaction, event={'event_id': event},
                native={'msi_sha256': msi_sha}, occurred_at=(now - timedelta(seconds=5)).isoformat(),
                ack={'event_id': event, 'received_at': (
                    now - (worker._GRACE if defect == 'expired_ack' else timedelta(0))).isoformat()})
    job = dict(assignment_id=assignment, attempt_id=attempt,
               device_id=str(uuid4()) if defect == 'wrong_device' else device,
               release={'sha256': setup_sha, 'msi_sha256': '3' * 64 if defect == 'wrong_msi' else msi_sha},
               native_started=True, native_pid=42, phase='installing', native_exit=0 if defect == 'exited' else None,
               native_created=(now - timedelta(seconds=15)).isoformat())
    marker = dict(assignment_id=assignment, attempt_id=attempt, sha256=setup_sha,
                  utc=(now - timedelta(seconds=16)).isoformat())
    for name, path, document in (
            ('active', job_dir.parents[1] / 'active.json', {'assignment_id': assignment}),
            ('job', job_dir / 'job.json', job), ('marker', job_dir / 'native-started.json', marker)):
        if defect != f'missing_{name}':
            path.write_text(json.dumps(document), encoding='utf-8')
    monkeypatch.setattr(worker.installer_fence, 'assert_namespace_security', lambda *a, **kw: None)
    monkeypatch.setattr(worker, '_current_fact', lambda *a, **kw: (None, fact))

    assert worker._setup_finishing(paths, fact) is (defect is None)
    assert worker.finish_after_ack(paths, fact) is (defect is not None)
    assert not worker._intent_path(paths, event).exists()


def test_real_deferred_registration_completes_with_read_only_service_observation(monkeypatch, tmp_path):
    from pc_agent.platform.windows import support_access as support
    from tests.contracts.test_support_access import key

    paths = SimpleNamespace(pending_path=tmp_path / 'data' / 'Agent' / 'updates' / 'pending_update.json',
                            install_root=tmp_path / 'program' / 'Agent')
    root, program = support._deferred_roots(paths)
    root.mkdir(parents=True)
    program.mkdir(parents=True)
    source_image = program / 'EndpointSupportAccess.exe'
    source_image.write_bytes(b'prepared signed image')
    event, assignment, attempt, device, credential = (uuid4() for _ in range(5))
    binding = support.AcceptedSupportUpgrade(str(event), str(assignment), str(attempt))
    intent = dict(device_id=str(device), installation_event_id=str(event), assignment_id=str(assignment),
                  attempt_id=str(attempt))
    origin = 'https://endpoint.invalid'
    dependencies = {'profile': 'test-only'}
    tunnel, host = key(1), key(2)
    for name in support._DEFERRED_FILES:
        (root / name).write_bytes(b'prepared bytes')
    (root / 'tunnel_ed25519.pub').write_text(tunnel, encoding='ascii')
    (root / 'host_ed25519.pub').write_text(host, encoding='ascii')
    (root / support.DEFERRED_MARKER).write_text(json.dumps(dict(
        intent, origin=origin, dependencies=dependencies, version=support.COMPONENT_VERSION)), encoding='ascii')

    observations = []
    ops = SimpleNamespace(private=lambda path: None, protect=lambda path: None, activation_lock=nullcontext,
        deferred_service_identity=lambda target: observations.append(target) or {'pid': 42, 'created_at': 'fixed'})
    intent['support_preparation'] = support._deferred_snapshot(ops, root, source_image)
    observations.clear()
    monkeypatch.setattr(support, '_deferred_enrollment', lambda *a: (paths.pending_path.parents[1], origin, 'bearer'))
    token = f'eps1.{credential.hex}.{"a" * 64}'
    calls = []

    def register(body, actual_binding):
        calls.append((body, actual_binding))
        return dict(device_id=str(device), credential_id=str(credential), support_token=token,
                    policy=dict(device_id=str(device), enabled=False, expires_at=None,
                                operator_public_keys=[], windows_admin_username=None))

    client = SimpleNamespace(register_accepted_upgrade=register)
    assert support.complete_deferred_registration(paths, intent, binding, _ops=ops, _client=client) is True
    assert observations == [source_image, source_image]
    assert calls == [(dict(tunnel_public_key=tunnel, host_public_key=host,
                           component_version=support.COMPONENT_VERSION), binding)]
    assert (root / 'credential').read_text(encoding='ascii') == token
    assert json.loads((root / 'support.json').read_bytes()) == dict(
        device_id=str(device), origin=origin, dependencies=dependencies, credential_id=str(credential),
        component_version=support.COMPONENT_VERSION)
    assert support.complete_deferred_registration(paths, intent, binding, _ops=ops, _client=client) is True
    assert len(calls) == 1


@pytest.mark.parametrize('scenario', ['pending', 'already_acknowledged', 'foreign_image', 'wrong_owner',
                                      'private_changed', 'wrong_msi', 'unfrozen'])
def test_only_original_setup_can_prepare_and_reconcile_an_ack_race(monkeypatch, tmp_path, scenario):
    from pc_agent.platform.windows import support_access, support_upgrade_ack as worker

    event, assignment, attempt, device, transaction = (str(uuid4()) for _ in range(5))
    paths = SimpleNamespace(pending_path=tmp_path / 'data' / 'Endpoint Platform' / 'Agent' / 'updates'
                            / 'pending_update.json', install_root=tmp_path / 'program' / 'Agent')
    image = worker._job_root(paths, assignment) / 'Setup.exe'
    msi_path = tmp_path / 'EndpointAgent.msi'
    msi_sha, setup_sha, private_sha = '1' * 64, '2' * 64, '3' * 64
    now = datetime.now(UTC)
    job = dict(device_id=device, attempt_id=attempt, release={'sha256': setup_sha},
               private_before={'device-credential': 'id|43|' + private_sha + '|acl'})
    fact = dict(action='installed', event={'event_id': event}, transaction_id=transaction,
                occurred_at=(now - timedelta(minutes=1)).isoformat(), native={'msi_sha256': msi_sha},
                ack={'received_at': now.isoformat()} if scenario == 'already_acknowledged' else None)
    calls = []
    monkeypatch.setattr(worker.sys, 'frozen', scenario != 'unfrozen', raising=False)
    monkeypatch.setattr(worker.sys, 'executable', str(image if scenario != 'foreign_image' else image.with_name('Other.exe')))

    def lock_transaction(actual, *, timeout_ms):
        assert actual is paths and timeout_ms == 25000
        return nullcontext()

    monkeypatch.setattr(worker, 'update_transaction', lock_transaction)
    monkeypatch.setattr(worker, '_read_console_attempt', lambda actual, job_id: (
        job, {'utc': (now - timedelta(minutes=2)).isoformat()}))

    def verify(actual_image, actual_job):
        assert actual_image == image and actual_job is job
        if scenario == 'wrong_owner':
            raise ValueError('wrong owner')
        calls.append('live Setup')

    monkeypatch.setattr(worker, '_verify_live_setup', verify)
    monkeypatch.setattr(worker, '_current_fact', lambda *a: (object(), fact))
    monkeypatch.setattr(worker, '_private_hashes', lambda _: {
        'device-credential': '4' * 64 if scenario == 'private_changed' else private_sha})
    monkeypatch.setattr(worker.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    monkeypatch.setattr(worker, '_file_sha256', lambda _: '5' * 64 if scenario == 'wrong_msi' else msi_sha)
    monkeypatch.setattr(support_access, 'prepare_deferred_upgrade', lambda actual, intent:
        calls.append(('prepare', actual, dict(intent))) or {'verified': True})
    monkeypatch.setattr(worker, '_save_intent', lambda actual, intent: calls.append(('save', actual, dict(intent))))
    monkeypatch.setattr(worker, 'finish_after_ack', lambda actual, record, *, verified_live_job:
        calls.append(('finish', actual, record, verified_live_job)))
    worker.arm(paths, msi_path)
    if scenario in {'pending', 'already_acknowledged'}:
        fields = dict(schema_version=worker._SCHEMA, installation_event_id=event, assignment_id=assignment,
                      attempt_id=attempt, transaction_id=transaction, device_id=device, setup_sha256=setup_sha,
                      msi_sha256=msi_sha, private_sha256={'device-credential': private_sha})
        expected = ['live Setup', ('prepare', paths, fields),
                    ('save', paths, dict(fields, support_preparation={'verified': True}))]
        if scenario == 'already_acknowledged':
            expected.append(('finish', paths, fact, job))
        assert calls == expected
    else:
        assert calls == (['live Setup'] if scenario in {'private_changed', 'wrong_msi'} else [])


@pytest.mark.parametrize('defect', [
    None, 'setup_running', 'setup_nonzero', 'explicit_hold', 'replaced_attempt',
    'superseded_event', 'no_ack', 'identity_changed', 'foundation_changed', 'core_changed',
    'expired_ack', 'future_ack', 'clock_lead', 'clock_boundary', 'outside_clock_boundary', 'verified_live_setup',
])
def test_worker_requires_exact_retained_native0_and_current_ack(monkeypatch, tmp_path, defect):
    from pc_agent.platform.windows import installation_provenance, support_upgrade_ack as worker

    now = datetime.now(UTC)
    monkeypatch.setattr(worker, 'datetime', SimpleNamespace(now=lambda _: now, fromisoformat=datetime.fromisoformat))
    event, other_event, assignment, attempt, transaction, device = (str(uuid4()) for _ in range(6))
    msi_hash, setup_hash = '1' * 64, '2' * 64
    private = {'device-credential': '4' * 64}
    paths = SimpleNamespace(install_root=tmp_path / 'Agent')
    intent = {
        'assignment_id': assignment, 'attempt_id': attempt, 'transaction_id': transaction,
        'installation_event_id': event, 'device_id': device, 'msi_sha256': msi_hash,
        'setup_sha256': setup_hash, 'private_sha256': private,
    }
    release = {'sha256': setup_hash, 'msi_sha256': msi_hash, 'version': '3.2.289'}
    job = dict(device_id=device, attempt_id=assignment if defect == 'replaced_attempt' else attempt,
        release=release, phase='installing' if defect == 'verified_live_setup' else 'applied',
        native_exit=None if defect in {'setup_running', 'verified_live_setup'} else
        21 if defect == 'setup_nonzero' else 0, native_exit_hold_preserved=defect == 'explicit_hold',
        native_created=(now - timedelta(hours=3, minutes=4)).isoformat(),
        native_ended=(now - timedelta(hours=3)).isoformat())
    stage = SimpleNamespace(binding=SimpleNamespace(new_release=release, candidate_version='3.2.289',
        candidate_source_revision='a' * 40, candidate_tree_sha256='5' * 64))
    ack_at = now + {'expired_ack': -worker._GRACE, 'future_ack': timedelta(minutes=1),
                    'clock_lead': timedelta(milliseconds=410), 'verified_live_setup': timedelta(milliseconds=410),
                    'clock_boundary': timedelta(seconds=5),
                    'outside_clock_boundary': timedelta(seconds=5, microseconds=1)}.get(defect, timedelta(0))
    fact = dict(event={'event_id': other_event if defect == 'superseded_event' else event},
                ack=None if defect == 'no_ack' else {'event_id': event, 'received_at': ack_at.isoformat()},
                occurred_at=(now - timedelta(hours=3)).isoformat())
    core = SimpleNamespace(identity=SimpleNamespace(version='3.2.288' if defect == 'core_changed' else '3.2.289',
        source_revision='a' * 40, tree_sha256='5' * 64))
    monkeypatch.setattr(worker, '_read_console_attempt', lambda _paths, _assignment: (job, {}))
    monkeypatch.setattr(worker, '_current_fact', lambda _paths, _job, **k: (stage, fact))
    monkeypatch.setattr(worker, '_private_hashes', lambda _: {} if defect == 'identity_changed' else private)
    monkeypatch.setattr(installation_provenance, 'verified_foundation_release',
                        lambda _: {} if defect == 'foundation_changed' else release)
    monkeypatch.setattr(installation_provenance, 'inspect_installed_core',
                        lambda _, **kw: SimpleNamespace(current=core))
    expected = {None: 'acknowledged', 'verified_live_setup': 'acknowledged',
                'setup_running': 'waiting_for_setup', 'no_ack': 'pending',
                'clock_lead': 'acknowledged', 'clock_boundary': 'acknowledged'}
    live_job = job if defect == 'verified_live_setup' else None
    assert worker._worker_state(paths, intent, verified_live_job=live_job) == expected.get(defect, 'conflict')


@pytest.mark.parametrize('terminal_change', [None, 'expired_ack', 'wrong_attempt', 'wrong_stage'])
def test_native0_ack_does_not_discard_preparation_during_observer_recovery(monkeypatch, tmp_path, terminal_change):
    from pc_agent.platform.windows import installation_provenance, setup_entry, support_access, support_upgrade_ack as worker

    now = datetime.now(UTC)
    monkeypatch.setattr(worker, 'datetime', SimpleNamespace(now=lambda _: now, fromisoformat=datetime.fromisoformat))
    event, assignment, attempt, transaction, device = (str(uuid4()) for _ in range(5))
    msi_sha, setup_sha, tree_sha, revision = '1' * 64, '2' * 64, '3' * 64, '4' * 40
    paths = SimpleNamespace(pending_path=tmp_path / 'data' / 'Agent' / 'updates' / 'pending_update.json',
                            install_root=tmp_path / 'program' / 'Agent')
    intent = dict(installation_event_id=event, assignment_id=assignment, attempt_id=attempt,
                  transaction_id=transaction, device_id=device, msi_sha256=msi_sha, setup_sha256=setup_sha,
                  private_sha256={'device-credential': '5' * 64}, support_preparation={'saved': True})
    path = worker._intent_path(paths, event)
    path.parent.mkdir(parents=True)
    path.write_text('protected preparation', encoding='ascii')
    fact = dict(action='installed', event={'event_id': event}, device_id=device, transaction_id=transaction,
                native={'msi_sha256': msi_sha, 'exit_code': 0}, ack={'received_at': (now + timedelta(milliseconds=410)).isoformat()},
                occurred_at=(now - timedelta(minutes=30)).isoformat())
    release = dict(package_sha256=msi_sha, version='3.2.289', source_revision=revision)
    stage = SimpleNamespace(binding=SimpleNamespace(new_release=release, candidate_version='3.2.289',
        candidate_source_revision=revision, candidate_tree_sha256=tree_sha))
    job = dict(device_id=device, attempt_id=attempt, phase='recovery_required', native_exit=0,
               release=dict(sha256=setup_sha, msi_sha256=msi_sha),
               native_created=(now - timedelta(minutes=35)).isoformat(),
               native_ended=(now - timedelta(minutes=29)).isoformat())
    core = SimpleNamespace(identity=SimpleNamespace(version='3.2.289', source_revision=revision,
                           tree_sha256=tree_sha))
    completed = []
    reported = []
    monkeypatch.setattr(worker, '_load_intent', lambda *a: intent)
    monkeypatch.setattr(worker, '_read_console_attempt', lambda *a: (job, {}))
    monkeypatch.setattr(worker, '_current_fact', lambda *a, **kw: (stage, fact))
    monkeypatch.setattr(worker, '_private_hashes', lambda _: intent['private_sha256'])
    monkeypatch.setattr(worker.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    monkeypatch.setattr(installation_provenance, 'verified_foundation_release', lambda _: release)
    monkeypatch.setattr(installation_provenance, 'inspect_installed_core', lambda *a, **kw: SimpleNamespace(current=core))
    monkeypatch.setattr(support_access, 'complete_deferred_registration', lambda *a: completed.append(a) or True)
    monkeypatch.setattr(setup_entry, '_write_support_install_result', lambda *a: reported.append(a))

    for phase in ('recovery_required', 'verifying', 'recovery_required', 'verifying'):
        job['phase'] = phase
        assert worker.finish_after_ack(paths, fact) is False
        assert path.read_text(encoding='ascii') == 'protected preparation'
        assert not completed and not reported

    if terminal_change == 'expired_ack':
        fact['ack']['received_at'] = (now - worker._GRACE).isoformat()
    elif terminal_change == 'wrong_attempt':
        job['attempt_id'] = str(uuid4())
    elif terminal_change == 'wrong_stage':
        monkeypatch.setattr(worker, '_current_fact', lambda *a, **kw: None)
    else:
        job['phase'] = 'applied'
    assert worker.finish_after_ack(paths, fact) is True
    assert not path.exists()
    if terminal_change is None:
        binding = support_access.AcceptedSupportUpgrade(event, assignment, attempt)
        assert completed == [(paths, intent, binding)]
        assert reported == [(True, None)]
        assert worker.finish_after_ack(paths, fact) is True
        assert len(completed) == 1
    else:
        assert not completed and not reported


@pytest.mark.parametrize('defect', [None, 'historical_stage', 'subsequent_removal', 'predecessor_mismatch'])
def test_arming_can_bind_already_delivered_ack_for_only_original_upgrade(monkeypatch, tmp_path, defect):
    from pc_agent.platform.windows import staged_update_state, support_upgrade_ack as worker

    event, old_event, transaction, device = (str(uuid4()) for _ in range(4))
    paths = SimpleNamespace(pending_path=tmp_path / 'Agent' / 'updates' / 'pending_update.json')
    old = dict(version='3.2.288', product_code='old', source_revision='a' * 40, package_sha256='1' * 64)
    new = dict(version='3.2.289', product_code='new', source_revision='b' * 40, package_sha256='2' * 64)
    target = dict(new, msi_sha256=new['package_sha256'])
    job = dict(release=target, device_id=device, before={'foundation': old},
               previous_native_id=transaction if defect == 'historical_stage' else str(uuid4()))
    stage = SimpleNamespace(phase='accepted',
        binding=SimpleNamespace(operation_id=transaction, new_release=new, old_release=old))
    previous = dict(action='installed', device_id=device, event={'event_id': old_event},
                    native=dict(old, msi_sha256=old['package_sha256']))
    fact = dict(action='installed', transaction_id=transaction, device_id=device, event={
        'event_id': event, 'previous_event_id': str(uuid4()) if defect == 'predecessor_mismatch' else old_event},
        ack={'event_id': event}, native=dict(new, msi_sha256=new['package_sha256'], exit_code=0))
    facts = [previous, fact]
    if defect == 'subsequent_removal':
        facts.append(dict(fact, action='removed'))
    monkeypatch.setattr(worker.installer_fence, 'read_fence', lambda _: None)
    monkeypatch.setattr(worker, 'active_update_state', lambda _: None)
    monkeypatch.setattr(worker, '_identity', lambda _: device)
    monkeypatch.setattr(worker, 'outbox_for', lambda _: SimpleNamespace(_load=lambda: ({}, {'facts': facts})))
    monkeypatch.setattr(staged_update_state, 'read_staged_update', lambda _: stage)
    assert worker._current_fact(paths, job) == ((stage, fact) if defect is None else None)


def test_retry_preserves_original_setup_when_the_authenticated_ack_clock_leads(monkeypatch, tmp_path):
    from pc_agent.platform.windows import support_upgrade_ack as worker

    now = datetime.now(UTC)
    monkeypatch.setattr(worker, 'datetime', SimpleNamespace(now=lambda _: now, fromisoformat=datetime.fromisoformat))
    assignment, device = (str(uuid4()) for _ in range(2))
    paths = SimpleNamespace(pending_path=tmp_path / 'data' / 'Endpoint Platform' / 'Agent' / 'updates' / 'pending')
    active = paths.pending_path.parents[3] / 'EndpointPlatformSetupUpdates' / 'active.json'
    job_root = worker._job_root(paths, assignment)
    job_root.mkdir(parents=True)
    for path in (active, job_root / 'job.json', job_root / 'native-started.json'):
        path.write_text('{}', encoding='ascii')
    monkeypatch.setattr(worker, '_protected_json', lambda *args: {'assignment_id': assignment})
    monkeypatch.setattr(worker, '_read_console_attempt', lambda *args: (
        {'device_id': device, 'native_exit': None, 'release': {'msi_sha256': '1' * 64},
         'native_created': (now - timedelta(minutes=2)).isoformat()}, {}))
    fact = {'device_id': device, 'native': {'msi_sha256': '1' * 64},
            'occurred_at': (now - timedelta(minutes=1)).isoformat(),
            'ack': {'received_at': (now + timedelta(milliseconds=410)).isoformat()}}
    assert worker._setup_finishing(paths, fact)
    fact['ack']['received_at'] = (now + timedelta(minutes=1)).isoformat()
    assert not worker._setup_finishing(paths, fact)
