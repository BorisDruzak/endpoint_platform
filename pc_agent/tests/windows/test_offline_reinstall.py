"""Restore Support only after the exact reinstall events are acknowledged."""
from contextlib import nullcontext
from hashlib import sha256
from types import SimpleNamespace
from uuid import uuid4

import pytest


def test_setup_arms_retry_when_events_are_pending(monkeypatch, tmp_path):
    from pc_agent.platform.windows import installation_notification, offline_reinstall, provision, setup_entry

    calls = []
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', lambda _: 'pending')
    monkeypatch.setattr(offline_reinstall, 'schedule_retry', lambda root: calls.append(root))
    monkeypatch.setattr(provision, 'install_enrolled_support', lambda _: pytest.fail('Support before ACK'))
    monkeypatch.setattr(setup_entry, '_write_support_install_result', lambda *args: None)

    setup_entry._install_support_after_native(tmp_path)

    assert calls == [tmp_path]


@pytest.mark.parametrize('case', ['offline', 'unacknowledged', 'complete', 'obsolete', 'superseded', 'activation-fails'])
def test_resume_requires_current_reinstall_and_durable_ack(monkeypatch, tmp_path, case):
    from pc_agent.platform.windows import offline_reinstall as retry

    event_id = str(uuid4())
    calls = []
    fact = {'ack': object() if case in {'complete', 'activation-fails'} else None}
    folder = type('Folder', (), {'DeleteTask': lambda _, name, flags: calls.append('retire')})()
    monkeypatch.setattr(retry, 'update_transaction', lambda *args, **kw: nullcontext())
    monkeypatch.setattr(retry.WindowsUpdatePaths, 'production', classmethod(lambda cls: type('Paths', (), {'pending_path': tmp_path/'data/updates/pending.json'})()))
    monkeypatch.setattr(retry, '_running_setup', lambda _: tmp_path / 'EndpointAgentSetup.exe')
    monkeypatch.setattr(retry, '_folder', lambda: folder)
    monkeypatch.setattr(retry, '_get_task', lambda *args: True)
    def authorize(*_):
        if case == 'obsolete' or (case == 'superseded' and 'send' in calls):
            return None
        return fact

    monkeypatch.setattr(retry, '_authorized_fact', authorize)
    monkeypatch.setattr(retry, '_verify_release', lambda *args: calls.append('MSI verified'))
    monkeypatch.setattr(retry, 'bounded_delivery',
                        lambda: calls.append('send') or ('pending' if case == 'offline' else 'delivered'))
    def activate(root):
        assert root == tmp_path/'data'
        calls.append('activate')
        return case != 'activation-fails'

    result = retry.resume(event_id, activate)

    if case == 'complete':
        assert result == 0 and calls == ['send', 'MSI verified', 'activate', 'retire']
    elif case == 'obsolete':
        assert result == 0 and calls == ['retire']
    elif case == 'superseded':
        assert result == 0 and calls == ['send', 'retire']
    elif case == 'activation-fails':
        assert result == 75 and calls == ['send', 'MSI verified', 'activate']
    else:
        assert result == 75 and calls == ['send']


def test_reinstall_pair_uses_latest_events_for_current_identity(monkeypatch, tmp_path):
    from pc_agent.platform.windows import offline_reinstall as retry

    device, other = str(uuid4()), str(uuid4())
    paths = type('Paths', (), {'pending_path': tmp_path / 'data/updates/pending.json'})()
    removed = {'action': 'removed', 'device_id': device, 'cleanup': {'support': 'complete'}}
    installed = {'action': 'installed', 'device_id': device, 'event': {'event_id': str(uuid4())}}
    facts = [removed, installed, {'action': 'removed', 'device_id': other}]
    monkeypatch.setattr(retry, '_identity', lambda _: device)
    monkeypatch.setattr(retry, 'outbox_for', lambda _: type('Box', (), {
        '_load': lambda self: (None, {'facts': facts})})())

    assert retry._current_reinstall(paths) is installed
    facts.append({**installed, 'event': {'event_id': str(uuid4())}})
    assert retry._current_reinstall(paths) is None



@pytest.mark.parametrize('defect', [None, 'wrong-bytes', 'other-package'])
def test_schedule_authenticates_the_cached_setup_for_the_installed_fact(monkeypatch, tmp_path, defect):
    from types import SimpleNamespace
    from pc_agent.platform.windows import offline_reinstall as retry

    program = tmp_path / 'Endpoint Platform'
    paths = SimpleNamespace(install_root=program / 'Agent',
                            pending_path=tmp_path / 'data/updates/pending.json')
    package = {'msi_sha256': 'a'*64, 'product_code': '{B00DB00D-1111-1111-1111-111111111111}',
               'source_revision': 'b'*40, 'version': '3.2.224'}
    release = {**package, 'package_sha256': package['msi_sha256']}
    fact = {'native': package, 'event': {'event_id': str(uuid4())}}
    current = tmp_path / 'launch.exe'
    cached = retry._cached_setup(paths, fact)
    cached.parent.mkdir(parents=True)
    current.write_bytes(b'authenticated Setup')
    cached.write_bytes(b'other Setup' if defect == 'wrong-bytes' else current.read_bytes())
    if defect == 'other-package':
        release['package_sha256'] = 'c'*64
    monkeypatch.setattr(retry.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(retry.sys, 'executable', str(current))
    monkeypatch.setattr(retry.WindowsUpdatePaths, 'production', classmethod(lambda cls: paths))
    monkeypatch.setattr(retry, 'update_transaction', lambda *args, **kw: nullcontext())
    monkeypatch.setattr(retry, '_current_reinstall', lambda _: fact)
    monkeypatch.setattr(retry, 'verified_foundation_release', lambda _: release)
    monkeypatch.setattr(retry.installer_fence, 'assert_state_security', lambda *args, **kw: None)
    monkeypatch.setattr(retry.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    tasks = []
    monkeypatch.setattr(retry, '_register', lambda *args: tasks.append(args))

    if defect is None:
        retry.schedule_retry(tmp_path / 'data')
        assert tasks == [(fact['event']['event_id'], cached)]
    else:
        with pytest.raises(ValueError, match='INSTALLATION_RETRY_.*_CONFLICT'):
            retry.schedule_retry(tmp_path / 'data')
        assert tasks == []


def test_private_resume_mode_never_enters_native_setup(monkeypatch):
    from pc_agent.platform.windows import offline_reinstall, setup_entry

    event_id = str(uuid4())
    monkeypatch.setattr(setup_entry, '_install_embedded_msi', lambda *args: pytest.fail('MSI replay'))
    monkeypatch.setattr(offline_reinstall, 'resume', lambda event, activate: 75
                        if event == event_id and activate is setup_entry._activate_enrolled_support else 67)
    assert setup_entry.main([offline_reinstall.MODE, event_id]) == 75


def test_setup_arms_retry_when_support_fails_after_ack(monkeypatch, tmp_path):
    from pc_agent.platform.windows import installation_notification, offline_reinstall, setup_entry

    calls = []
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', lambda _: 'delivered')
    monkeypatch.setattr(setup_entry, '_activate_enrolled_support',
                        lambda root: calls.append(('activate', root)) or False)
    monkeypatch.setattr(offline_reinstall, 'schedule_retry', lambda root: calls.append(('schedule', root)))

    setup_entry._install_support_after_native(tmp_path)

    assert calls == [('activate', tmp_path), ('schedule', tmp_path)]


def test_missing_task_from_windows_scheduler_allows_initial_registration(tmp_path):
    from pc_agent.platform.windows import offline_reinstall

    pytest.importorskip('win32com.client')
    event_id = str(uuid4())
    folder = offline_reinstall._folder()
    assert offline_reinstall._get_task(folder, event_id, tmp_path / 'EndpointAgentSetup.exe') is None


@pytest.fixture
def manual_upgrade(monkeypatch, tmp_path):
    from pc_agent.platform.windows import offline_reinstall as retry
    from pc_agent.platform.windows import authenticode_timestamp, installation_provenance, staged_update_state, support_upgrade_ack

    program = tmp_path / 'program'
    paths = SimpleNamespace(install_root=program / 'Agent',
                            pending_path=tmp_path / 'data/Agent/updates/pending.json')
    msi = tmp_path / 'EndpointAgent.msi'
    msi.write_bytes(b'original package')
    release = dict(package_sha256=sha256(msi.read_bytes()).hexdigest(), version='3.2.295',
                   source_revision='b'*40, product_code='{4DE443B3-FFBA-46B9-998B-034372E1C6AE}')
    old = dict(release, package_sha256='a'*64, version='3.2.205')
    old_event, event, device, operation = (str(uuid4()) for _ in range(4))

    def native(record):
        return {key: record[key] for key in ('version', 'source_revision', 'product_code')} | {
            'msi_sha256': record['package_sha256'], 'exit_code': 0}

    facts = [
        dict(action='installed', device_id=device, event={'event_id': old_event}, native=native(old)),
        dict(action='installed', device_id=device, transaction_id=operation, ack=None,
             event={'event_id': event, 'previous_event_id': old_event}, native=native(release)),
    ]
    stage = SimpleNamespace(phase='accepted', binding=SimpleNamespace(
        operation_id=operation, old_release=old, new_release=release, candidate_version='3.2.295',
        candidate_source_revision='b'*40, candidate_tree_sha256='c'*64))
    cached = retry._cached_setup(paths, facts[-1])
    cached.parent.mkdir(parents=True)
    original = tmp_path / 'EndpointAgentSetup-3.2.295-x64.exe'
    original.write_bytes(b'signed Setup bytes')
    cached.write_bytes(original.read_bytes())
    state = SimpleNamespace(stage=stage, facts=facts, private={'device-credential': 'd'*64}, signed=True,
                            busy=None, support_absent=True, installed_core='c'*64)
    monkeypatch.setattr(retry.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(retry.sys, 'executable', str(original))
    monkeypatch.setattr(retry, '_identity', lambda _: device)
    monkeypatch.setattr(retry, 'outbox_for', lambda _: SimpleNamespace(_load=lambda: (None, {'facts': facts})))
    monkeypatch.setattr(staged_update_state, 'read_staged_update', lambda _: stage)
    monkeypatch.setattr(retry, 'active_update_state', lambda _: state.busy, raising=False)
    monkeypatch.setattr(retry.installer_fence, 'read_fence', lambda _: None)
    monkeypatch.setattr(retry.installer_fence, 'assert_state_security', lambda *args, **kw: None)
    monkeypatch.setattr(retry.durable_state, '_pinned_copy_source', lambda _: nullcontext())
    monkeypatch.setattr(retry, 'update_transaction', lambda *args, **kw: nullcontext())
    monkeypatch.setattr(retry.WindowsUpdatePaths, 'production', classmethod(lambda cls: paths))
    monkeypatch.setattr(retry, 'verified_foundation_release', lambda _: release)
    monkeypatch.setattr(installation_provenance, 'inspect_installed_core', lambda *args, **kw:
                        SimpleNamespace(current=SimpleNamespace(identity=SimpleNamespace(
                            version=release['version'], source_revision=release['source_revision'],
                            tree_sha256=state.installed_core))))
    monkeypatch.setattr(support_upgrade_ack, '_private_hashes', lambda _: state.private.copy())
    monkeypatch.setattr(authenticode_timestamp, 'has_verified_timestamp', lambda *args, **kw: state.signed)
    monkeypatch.setattr(retry, '_first_support_missing', lambda _: state.support_absent)
    return SimpleNamespace(retry=retry, paths=paths, msi=msi, facts=facts, state=state,
                           cached=cached, event=event)


@pytest.mark.parametrize('defect', [None, 'wrong-msi', 'wrong-setup', 'unsigned', 'no-stage', 'different-event',
                                    'different-previous', 'existing-support', 'console', 'cached-launch'])
def test_arm_manual_support_retry_only_for_the_exact_native_upgrade(monkeypatch, manual_upgrade, defect):
    setup = manual_upgrade
    tasks = []
    monkeypatch.setattr(setup.retry, '_register', lambda *args: tasks.append(args))
    if defect == 'wrong-msi':
        setup.msi.write_bytes(b'other package')
    elif defect == 'wrong-setup':
        setup.cached.write_bytes(b'other setup')
    elif defect == 'unsigned':
        setup.state.signed = False
    elif defect == 'no-stage':
        setup.state.stage.phase = 'trial'
    elif defect == 'different-event':
        setup.facts[-1]['transaction_id'] = str(uuid4())
    elif defect == 'different-previous':
        setup.facts[-1]['event']['previous_event_id'] = str(uuid4())
    elif defect == 'existing-support':
        setup.state.support_absent = False
    elif defect == 'console':
        path = setup.paths.pending_path.parents[3] / 'EndpointPlatformSetupUpdates/jobs' / str(uuid4()) / 'Setup.exe'
        monkeypatch.setattr(setup.retry.sys, 'executable', str(path))
    elif defect == 'cached-launch':
        monkeypatch.setattr(setup.retry.sys, 'executable', str(setup.cached))

    setup.retry.schedule_manual_retry(setup.paths, setup.msi)

    if defect is None:
        event, media, proof = tasks.pop()
        assert event == setup.event and media == setup.cached and len(proof) == 64
    assert tasks == []


@pytest.mark.parametrize('defect', [None, 'pending', 'private-changed', 'media-changed', 'busy',
                                    'new-core', 'superseded', 'installed-by-operator', 'already-obsolete',
                                    'activation-fails', 'untrusted-media', 'uninstalled'])
def test_manual_support_resume_after_delayed_native_ack(monkeypatch, manual_upgrade, defect):
    setup = manual_upgrade
    tasks, calls = [], []
    monkeypatch.setattr(setup.retry, '_register', lambda *args: tasks.append(args))
    setup.retry.schedule_manual_retry(setup.paths, setup.msi)
    _, _, proof = tasks.pop()
    if defect == 'already-obsolete':
        setup.state.stage.binding.operation_id = str(uuid4())
    elif defect == 'uninstalled':
        setup.facts.append(dict(action='removed', device_id=setup.facts[-1]['device_id']))
    monkeypatch.setattr(setup.retry.sys, 'executable', str(setup.cached))
    monkeypatch.setattr(setup.retry, '_folder', lambda: SimpleNamespace(
        DeleteTask=lambda *args: calls.append('retire')))
    monkeypatch.setattr(setup.retry, '_get_task', lambda folder, event, image, binding:
                        (event, image, binding) == (setup.event, setup.cached, proof))

    def deliver(*, expected_installed_event):
        assert expected_installed_event == setup.event
        calls.append('send')
        if defect == 'pending':
            return 'pending'
        setup.facts[-1]['ack'] = {'event_id': setup.event}
        if defect == 'private-changed':
            setup.state.private['device-credential'] = 'f'*64
        elif defect == 'media-changed':
            setup.cached.write_bytes(b'replaced media')
        elif defect == 'busy':
            setup.state.busy = 'recovery-pending'
        elif defect == 'superseded':
            setup.state.stage.binding.operation_id = str(uuid4())
        elif defect == 'new-core':
            setup.state.installed_core = 'e'*64
        elif defect == 'installed-by-operator':
            setup.state.support_absent = False
        elif defect == 'untrusted-media':
            setup.state.signed = False
        return 'delivered'

    monkeypatch.setattr(setup.retry, 'bounded_delivery', deliver)
    result = setup.retry.resume(setup.event, lambda _: calls.append('activate') or defect != 'activation-fails',
                                manual_proof=proof)

    assert result == (75 if defect in {'pending', 'busy', 'activation-fails'} else 0)
    expected = {
        None: ['send', 'activate', 'retire'],
        'pending': ['send'],
        'busy': ['send'],
        'activation-fails': ['send', 'activate'],
        'already-obsolete': ['retire'],
        'uninstalled': ['retire'],
    }
    assert calls == expected.get(defect, ['send', 'retire'])


@pytest.mark.parametrize('replacement', [None, 'removed', 'installed'])
def test_manual_support_notification_rechecks_installation_after_handoff(monkeypatch, manual_upgrade, replacement):
    from pc_agent.platform.windows import installation_notification as notification, update_transaction

    setup = manual_upgrade
    tasks, calls = [], []
    monkeypatch.setattr(setup.retry, '_register', lambda *args: tasks.append(args))
    setup.retry.schedule_manual_retry(setup.paths, setup.msi)
    _, _, proof = tasks.pop()
    monkeypatch.setattr(setup.retry.sys, 'executable', str(setup.cached))
    monkeypatch.setattr(setup.retry, '_folder', lambda: SimpleNamespace(
        DeleteTask=lambda *args: calls.append('retire')))
    monkeypatch.setattr(setup.retry, '_get_task', lambda *args: True)
    monkeypatch.setattr(update_transaction, 'update_transaction', lambda *args, **kwargs: nullcontext())
    original = setup.facts[-1]

    def deliver(device, send):
        current = setup.facts[-1]
        send(current['event'])
        current['ack'] = {'event_id': current['event']['event_id']}
        return 'delivered'

    box = SimpleNamespace(_load=lambda: (None, {'facts': setup.facts}),
                          pending=lambda _: True, deliver=deliver)
    monkeypatch.setattr(notification, 'outbox_for', lambda _: box)
    monkeypatch.setattr(notification, '_identity', lambda _: original['device_id'])
    monkeypatch.setattr(notification, '_sender', lambda _: lambda event: calls.append(event['event_id']))

    def run_child(command):
        if replacement is not None:
            setup.facts.append(dict(original, action=replacement, transaction_id=str(uuid4()),
                                    event={'event_id': str(uuid4()), 'previous_event_id': setup.event}))
        return 'delivered' if notification.notification_main(command[1:]) == 0 else 'pending'

    monkeypatch.setattr(notification, '_run_notification_process', run_child)
    assert setup.retry.resume(setup.event, lambda _: calls.append('activate') or True,
                              manual_proof=proof) == 0
    assert calls == ([setup.event, 'activate', 'retire'] if replacement is None else ['retire'])


def test_manual_private_resume_never_enters_msi(monkeypatch):
    from pc_agent.platform.windows import offline_reinstall, setup_entry

    event, proof = str(uuid4()), 'f'*64
    monkeypatch.setattr(setup_entry, '_install_embedded_msi', lambda *args: pytest.fail('MSI replay'))
    monkeypatch.setattr(offline_reinstall, 'resume', lambda event_id, activate, *, manual_proof:
                        75 if (event_id, activate, manual_proof) ==
                        (event, setup_entry._activate_enrolled_support, proof) else 67)
    assert setup_entry.main(['--resume-manual-support', event, proof]) == 75


@pytest.mark.parametrize('defect', [None, 'principal', 'arguments', 'working-directory'])
def test_manual_resume_requires_original_system_task(monkeypatch, tmp_path, defect):
    from pc_agent.platform.windows import offline_reinstall as retry

    image = tmp_path / 'EndpointAgentSetup.exe'
    event, proof = str(uuid4()), 'f'*64
    expected_name, arguments = retry._task_invocation(event, proof)
    action = SimpleNamespace(Type=0, Path=str(image), Arguments=arguments,
                             WorkingDirectory=str(image.parent))
    task = SimpleNamespace(Definition=SimpleNamespace(
        Actions=SimpleNamespace(Count=1, Item=lambda _: action),
        Principal=SimpleNamespace(UserId='SYSTEM')))
    if defect == 'principal':
        task.Definition.Principal.UserId = 'LocalService'
    elif defect == 'arguments':
        action.Arguments += ' unexpected'
    elif defect == 'working-directory':
        action.WorkingDirectory = str(tmp_path / 'other')
    monkeypatch.setattr(retry, 'find_task', lambda folder, name: task if name == expected_name else None)

    if defect is None:
        assert retry._get_task(None, event, image, proof) is task
    else:
        with pytest.raises(ValueError, match='INSTALLATION_RETRY_TASK_CONFLICT'):
            retry._get_task(None, event, image, proof)
