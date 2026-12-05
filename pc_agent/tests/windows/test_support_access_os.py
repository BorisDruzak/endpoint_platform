"""FoD preparation is separate from active Support and native MSI ownership."""
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


CLIENT = 'OpenSSH.Client~~~~0.0.1.0'
SERVER = 'OpenSSH.Server~~~~0.0.1.0'


def module():
    try:
        return importlib.import_module('pc_agent.platform.windows.support_access_os')
    except ModuleNotFoundError:
        pytest.fail('in-box OpenSSH provisioning is not implemented')


def test_serviced_os_files_accept_protected_hardlinks_but_reject_reparse(tmp_path, monkeypatch):
    """Windows servicing shares a protected inode with WinSxS by design."""
    import os
    import win32security as security
    from pc_agent.platform.windows import support_access_native as native
    root=tmp_path/'System32/OpenSSH';root.mkdir(parents=True)
    payload=root/'ssh.exe';payload.write_bytes(b'Windows servicing fixture')
    os.link(payload,tmp_path/'winsxs-copy.exe')
    assert payload.stat().st_nlink==2
    monkeypatch.setattr(native,'windows_root',lambda:tmp_path)
    descriptor=security.SECURITY_DESCRIPTOR()
    descriptor.SetSecurityDescriptorOwner(security.ConvertStringSidToSid('S-1-5-18'),False)
    acl=security.ACL();acl.AddAccessAllowedAce(2,0x1f01ff,security.ConvertStringSidToSid('S-1-5-18'))
    descriptor.SetSecurityDescriptorDacl(True,acl,False)
    monkeypatch.setattr(security,'GetNamedSecurityInfo',lambda *args:descriptor)
    module().assert_os_path(payload)
    # An ordinary user write ACE remains forbidden even for a serviced inode.
    acl.AddAccessAllowedAce(2,2,security.ConvertStringSidToSid('S-1-5-32-545'))
    descriptor.SetSecurityDescriptorDacl(True,acl,False)
    with pytest.raises(ValueError):module().assert_os_path(payload)
    acl.DeleteAce(1);descriptor.SetSecurityDescriptorDacl(True,acl,False)
    from types import SimpleNamespace
    original=Path.lstat
    monkeypatch.setattr(Path,'lstat',lambda p:SimpleNamespace(st_mode=0,st_file_attributes=0x400)
                        if p==payload else original(p))
    with pytest.raises(ValueError):module().assert_os_path(payload)


class Servicing:
    def __init__(self, states, *, outcome='complete', previous=None):
        self.states = dict(states)
        self.outcome = outcome
        self.receipt = previous
        self.events = []

    def capabilities(self):
        self.events.append('query')
        return dict(self.states)

    def read_receipt(self):
        return self.receipt

    def write_receipt(self, value):
        self.receipt = value
        self.events.append(('receipt', value['state']))

    def install(self, names):
        assert self.receipt['state'] == 'servicing'
        self.events.append(('install', tuple(names)))
        if self.outcome == 'timeout':
            raise TimeoutError()
        if self.outcome != 'failure':
            self.states.update({name: 'Installed' for name in names})
        return {'completed': self.outcome != 'failure',
                'restart_needed': self.outcome == 'reboot',
                'boundary_preserved': self.outcome != 'foreign-change'}

    def verify(self):
        self.events.append('verify')
        return {'profile': 'windows-openssh-fod-v1', 'hashes': {'sshd': 'a' * 64}}


def test_installed_fod_is_read_only_before_signature_selection():
    ops = Servicing({CLIENT: 'Installed', SERVER: 'Installed'})
    result = module().ensure_inbox_openssh(ops)
    assert result['profile'] == 'windows-openssh-fod-v1'
    assert ops.events == ['query', 'verify']
    assert ops.receipt is None


@pytest.mark.parametrize("previous", [None, {"state": "servicing"}, {"state": "reboot_required"}])
def test_accepted_upgrade_never_starts_or_adopts_windows_servicing(previous):
    ops = Servicing({CLIENT: 'Installed', SERVER: 'NotPresent'}, previous=previous)
    with pytest.raises(ValueError, match='support_dependency_recovery_required'):
        module().ensure_inbox_openssh(ops, allow_servicing=False)
    assert ops.receipt is previous
    assert ops.events == ['query']


def test_only_exact_legacy_capability_placeholders_mean_unavailable():
    fod = module()
    rows = [{"name": None, "state": "NotPresent"} for _ in fod.CAPABILITIES]
    assert fod._capability_rows(rows) == {}
    rows[1] = {"name": CLIENT, "state": "NotPresent"}
    with pytest.raises(ValueError, match="support_dependency_install_failed"):
        fod._capability_rows(rows)


@pytest.mark.parametrize("states", [{CLIENT: "Installed"}, {CLIENT: "Installed", SERVER: "InstallPending"}])
def test_unknown_or_pending_capability_does_not_activate_bundled_fallback(states):
    ops = Servicing(states)
    with pytest.raises(ValueError, match="support_dependency_(install_failed|reboot_required)"):
        module().ensure_inbox_openssh(ops, unavailable_fallback=lambda: pytest.fail("unsafe fallback"))
    assert ops.events == ["query"]


def test_missing_catalog_does_not_replace_in_progress_servicing():
    ops = Servicing({}, previous={"state": "servicing"})
    with pytest.raises(ValueError, match="support_dependency_recovery_required"):
        module().ensure_inbox_openssh(ops, unavailable_fallback=lambda: pytest.fail("unsafe fallback"))


def test_missing_server_uses_only_exact_capability_after_durable_receipt():
    ops = Servicing({CLIENT: 'Installed', SERVER: 'NotPresent'})
    result = module().ensure_inbox_openssh(ops)
    assert ('install', (SERVER,)) in ops.events
    assert ops.events.index(('receipt', 'servicing')) < ops.events.index(('install', (SERVER,)))
    assert result['profile'] == 'windows-openssh-fod-v1'
    assert ops.receipt['state'] == 'complete'


@pytest.mark.parametrize('outcome,code,state', [
    ('failure', 'support_dependency_install_failed', 'failed'),
    ('reboot', 'support_dependency_reboot_required', 'reboot_required'),
    ('foreign-change', 'support_dependency_firewall_conflict', 'conflict'),
])
def test_unsuccessful_fod_never_reaches_new_support_or_verification(outcome, code, state):
    ops = Servicing({CLIENT: 'Installed', SERVER: 'NotPresent'}, outcome=outcome)
    with pytest.raises(ValueError, match=code):
        module().ensure_inbox_openssh(ops)
    assert 'verify' not in ops.events
    assert ops.receipt['state'] == state


@pytest.mark.parametrize('journal_write_fails', [False, True])
def test_definite_worker_creation_failure_settles_only_fresh_receipt(monkeypatch, journal_write_fails):
    import pywintypes
    import win32process

    fod = module()
    ops = Servicing({CLIENT: 'Installed', SERVER: 'NotPresent'})
    write_receipt = ops.write_receipt
    attempts = []

    def create_process(*args):
        attempts.append('rejected')
        raise pywintypes.error(5, 'CreateProcess', 'fixture error text')

    def write(value):
        if journal_write_fails and value['state'] == 'failed':
            raise OSError('journal unavailable')
        write_receipt(value)

    monkeypatch.setattr(win32process, 'CreateProcess', create_process)
    ops.write_receipt = write
    ops.install = lambda names: fod.run_fixed_powershell("throw 'unreachable fixture'", durable=True)
    expected = 'recovery_required' if journal_write_fails else 'install_failed'

    with pytest.raises(ValueError, match='^support_dependency_' + expected + '$'):
        fod.ensure_inbox_openssh(ops)

    assert attempts == ['rejected']
    assert 'verify' not in ops.events
    if journal_write_fails:
        assert ops.receipt['state'] == 'servicing'
        with pytest.raises(ValueError, match='^support_dependency_recovery_required$'):
            fod.ensure_inbox_openssh(ops)
        assert attempts == ['rejected']
    else:
        assert ops.receipt == {'schema_version': 2, 'state': 'failed', 'capabilities': [SERVER],
                               'worker_create_winerror': 5}


def test_worker_failure_after_handle_preserves_servicing(monkeypatch):
    import win32api
    import win32job
    import win32process

    fod = module()
    ops = Servicing({CLIENT: 'Installed', SERVER: 'NotPresent'})
    process, thread = object(), object()
    events = []
    monkeypatch.setattr(win32process, 'CreateProcess', lambda *_: (process, thread, 1, 2))
    monkeypatch.setattr(win32job, 'IsProcessInJob', lambda *_: True)
    monkeypatch.setattr(win32process, 'ResumeThread', lambda _: pytest.fail('worker must remain suspended'))
    monkeypatch.setattr(win32process, 'TerminateProcess', lambda handle, _: events.append(('terminate', handle)))
    monkeypatch.setattr(win32api, 'CloseHandle', lambda handle: events.append(('close', handle)))
    ops.install = lambda names: fod.run_fixed_powershell("throw 'unreachable fixture'", durable=True)

    with pytest.raises(ValueError, match='^support_dependency_recovery_required$'):
        fod.ensure_inbox_openssh(ops)

    assert ops.receipt['state'] == 'servicing'
    assert events == [('terminate', process), ('close', thread), ('close', process)]


def test_unknown_servicing_result_is_not_replayed():
    ops = Servicing({CLIENT: 'NotPresent', SERVER: 'NotPresent'}, outcome='timeout')
    with pytest.raises(ValueError, match='support_dependency_recovery_required'):
        module().ensure_inbox_openssh(ops)
    assert ops.receipt['state'] == 'servicing'
    ops.events.clear()
    with pytest.raises(ValueError, match='support_dependency_recovery_required'):
        module().ensure_inbox_openssh(ops)
    assert not any(isinstance(e, tuple) and e[0] == 'install' for e in ops.events)


@pytest.mark.parametrize('states', [
    {CLIENT: 'Installed'},
    {CLIENT: 'Installed', SERVER: 'InstallPending'},
    {CLIENT: 'Installed', SERVER: 'Installed', 'foreign': 'NotPresent'},
])
def test_ambiguous_capability_state_refuses_before_any_write(states):
    ops = Servicing(states)
    with pytest.raises(ValueError):
        module().ensure_inbox_openssh(ops)
    assert ops.events == ['query']


def test_pending_servicing_is_not_declared_recovered_from_file_presence():
    ops = Servicing({CLIENT: 'Installed', SERVER: 'Installed'}, previous={
        'state': 'servicing', 'capabilities': [SERVER]})
    with pytest.raises(ValueError, match='support_dependency_recovery_required'):
        module().ensure_inbox_openssh(ops)
    assert 'verify' not in ops.events


def test_os_dependency_refresh_reuses_verified_snapshot_without_signature_process():
    calls = []
    current = {'profile': 'windows-openssh-fod-v1', 'hashes': {'sshd': 'a' * 64}}
    monitor = module().OSDependencyMonitor(current, unchanged=lambda value: True,
        validate=lambda: calls.append('signature'))
    assert monitor.refresh() == current
    assert calls == []


def test_os_dependency_refresh_changes_only_after_full_validation():
    before = {'profile': 'windows-openssh-fod-v1', 'hashes': {'sshd': 'a' * 64}}
    after = {'profile': 'windows-openssh-fod-v1', 'hashes': {'sshd': 'b' * 64}}
    persisted = []
    monitor = module().OSDependencyMonitor(before, unchanged=lambda value: False,
        validate=lambda: after, persist=lambda old, new: persisted.append((old, new)))
    assert monitor.refresh() == after
    assert before['hashes']['sshd'] == 'a' * 64
    assert persisted == [(before, after)]


def test_invalid_os_replacement_never_overwrites_last_verified_snapshot():
    before = {'profile': 'windows-openssh-fod-v1', 'hashes': {'sshd': 'a' * 64}}
    def rejected():
        raise ValueError('support_dependency_signature_invalid')
    persisted = []
    monitor = module().OSDependencyMonitor(before, unchanged=lambda _: False,
        validate=rejected, persist=lambda *args: persisted.append(args))
    with pytest.raises(ValueError):
        monitor.refresh()
    assert monitor.dependencies == before and not persisted


@pytest.fixture
def os_snapshot(tmp_path, monkeypatch):
    import hashlib
    from pc_agent.platform.windows import support_access_native as native
    mod = module()
    root = tmp_path/'System32/OpenSSH';root.mkdir(parents=True)
    rows = []
    for name in ('ssh.exe', 'sshd.exe', 'ssh-keygen.exe'):
        (root/name).write_bytes(b'OS fixture')
        rows.append(dict(name=name, size=10, sha256=hashlib.sha256(b'OS fixture').hexdigest(),
                         version='9.5.6.4', publisher_thumbprint='A'*40))
    monkeypatch.setattr(native, 'windows_root', lambda: tmp_path)
    monkeypatch.setattr(mod, 'assert_os_path', lambda path: None)
    value = {'profile': mod.PROFILE, 'capability_version': '0.0.1.0', 'files': rows,
             'moduli_sha256': None, 'hashes': {}, 'versions': {}}
    for role, name in mod.ROLES.items():
        value[role] = str(root/name)
        value['hashes'][role] = rows[0]['sha256']
        value['versions'][role] = '9.5.6.4'
    return mod, root, value


def test_complete_snapshot_rejects_mixed_servicing_versions(os_snapshot):
    mod, root, value = os_snapshot
    value['files'][0]['version'] = '10.0.0.0'
    value['versions']['ssh'] = '10.0.0.0'
    with pytest.raises(ValueError):mod.verify_os_snapshot(value)


def test_snapshot_requires_recorded_microsoft_publisher_fingerprint(os_snapshot):
    mod, root, value = os_snapshot
    value['files'][0]['publisher_thumbprint'] = ''
    with pytest.raises(ValueError):mod.verify_os_snapshot(value)


def test_added_or_changed_helper_invalidates_cached_signature_closure(os_snapshot):
    mod, root, value = os_snapshot
    mod.verify_os_snapshot(value)
    (root/'ssh-shellhost.exe').write_bytes(b'new helper')
    assert not mod.snapshot_unchanged(value)


def test_service_refresh_validation_can_block_without_extending_the_existing_lease():
    from datetime import datetime, timezone
    from threading import Event, Thread
    from pc_agent.tests.windows.test_support_access import DEVICE, Children, policy
    from pc_agent.platform.windows.support_access import SupportSupervisor
    now = datetime.now(timezone.utc);children = Children();state = SupportSupervisor(DEVICE, children)
    state.accept(policy(now), now=now, monotonic_now=100)
    entered, release = Event(), Event()
    def validate():
        entered.set();release.wait(2)
        return {'profile': module().PROFILE}
    monitor = module().OSDependencyMonitor({'profile': module().PROFILE},
        unchanged=lambda _: False, validate=validate)
    worker = Thread(target=monitor.refresh);worker.start()
    assert entered.wait(1)
    try:
        state.tick(monotonic_now=161)
        assert not children.active
    finally:
        release.set();worker.join(2)
    state.tick(monotonic_now=162)
    assert not children.active


def test_unit_suite_blocks_native_operator_servicing_without_an_adapter():
    ops = object.__new__(module().WindowsFOD)
    with pytest.raises(pytest.fail.Exception, match='operator Windows servicing'):
        ops.capabilities()
    with pytest.raises(pytest.fail.Exception, match='operator Windows servicing'):
        ops.install((SERVER,))


@pytest.mark.parametrize(('saved_boot', 'current', 'server', 'expected'), [
    ('2026-11-27T00:00:00.0000000Z', {'boot_id': '2026-11-27T00:00:00.0000000Z', 'pending': False},
     'NotPresent', 'reboot_required'),
    ('2026-11-27T00:00:00.0000000Z', {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': True},
     'Installed', 'reboot_required'),
    (None, {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': True}, 'Installed', 'reboot_required'),
    (None, {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False}, 'Installed', 'recovery_required'),
    ('unknown', {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False}, 'Installed', 'recovery_required'),
    ('2026-11-27T00:00:00.0000000Z', {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False},
     'NotPresent', 'recovery_required'),
    ('2026-11-27T00:00:00.0000000Z', {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': 0},
     'Installed', 'recovery_required'),
    ('2026-11-27T01:00:00.0000000Z', {'boot_id': '2026-11-27T00:00:00.0000000Z', 'pending': False},
     'Installed', 'recovery_required'),
])
def test_known_reboot_receipt_retains_precise_diagnostic_without_reinstall(saved_boot, current, server, expected):
    fod = object.__new__(module().WindowsFOD)
    fod.boot_state = lambda: current
    previous = {'schema_version': 2, 'state': 'reboot_required', 'capabilities': [SERVER]}
    if saved_boot is not None:
        previous['boot_id'] = saved_boot
    ops = Servicing({CLIENT: 'Installed', SERVER: server}, previous=previous)
    ops.reboot_state = fod.reboot_state

    with pytest.raises(ValueError, match='^support_dependency_' + expected + '$'):
        module().ensure_inbox_openssh(ops)
    assert ops.receipt is previous
    assert ops.events == ['query']


def test_known_reboot_completion_can_revalidate_without_replaying_fod():
    ops = Servicing({CLIENT: 'Installed', SERVER: 'Installed'}, previous={
        'schema_version': 1, 'state': 'reboot_required', 'capabilities': [SERVER],
        'boot_id': '2026-11-27T00:00:00.0000000Z'})
    fod = object.__new__(module().WindowsFOD)
    fod.boot_state = lambda: {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False}
    ops.reboot_state = fod.reboot_state
    assert module().ensure_inbox_openssh(ops)['profile'] == module().PROFILE
    assert ops.receipt['state'] == 'complete'
    assert not any(isinstance(e, tuple) and e[0] == 'install' for e in ops.events)


def test_new_support_build_includes_metadata_for_cleanup_without_preview_archive(monkeypatch):
    from tools.canary.support_openssh_payload import resource_datas
    monkeypatch.delenv('ENDPOINT_SUPPORT_OPENSSH_ZIP', raising=False)
    repo = Path(__file__).resolve().parents[3]
    rows = resource_datas(repo, include_archive=False)
    assert {Path(source).name for source, target in rows} == {
        'manifest.json', 'LICENSE.txt', 'NOTICE.txt', 'QUALIFICATION.md'}
    assert all(target == 'support-openssh' for source, target in rows)


def test_completed_fod_with_transient_signature_failure_retries_only_verification():
    ops=Servicing({CLIENT:'Installed',SERVER:'NotPresent'})
    original=ops.verify
    ops.verify=lambda:(_ for _ in ()).throw(ValueError('temporary signature transport'))
    with pytest.raises(ValueError):module().ensure_inbox_openssh(ops)
    assert ops.receipt['state']=='installed_unverified'
    ops.verify=original;ops.events.clear()
    assert module().ensure_inbox_openssh(ops)['profile']==module().PROFILE
    assert ops.receipt['state']=='complete'
    assert not any(isinstance(e,tuple) and e[0]=='install' for e in ops.events)



class DurableServicing(Servicing):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.completion = None
    def completed_operation(self, previous):
        self.events.append('adopt')
        return self.completion


def test_lost_caller_adopts_only_durable_v2_completion_without_add_replay():
    ops = DurableServicing({CLIENT:'Installed', SERVER:'NotPresent'}, outcome='timeout')
    with pytest.raises(ValueError, match='support_dependency_recovery_required'):
        module().ensure_inbox_openssh(ops)
    assert ops.receipt['schema_version'] == 2
    ops.states[SERVER] = 'Installed'
    ops.completion = {'completed':True, 'restart_needed':False, 'boundary_preserved':True}
    ops.events.clear()
    assert module().ensure_inbox_openssh(ops)['profile'] == module().PROFILE
    assert ops.receipt['state'] == 'complete'
    assert 'adopt' in ops.events
    assert not any(isinstance(e,tuple) and e[0]=='install' for e in ops.events)


def test_adopted_completion_after_restart_finishes_on_first_maintenance():
    previous = {'schema_version': 2, 'state': 'servicing', 'capabilities': [SERVER],
                'boot_id': '2026-11-27T00:00:00.0000000Z'}
    ops = DurableServicing({CLIENT: 'Installed', SERVER: 'Installed'}, previous=previous)
    ops.completion = {'completed': True, 'restart_needed': True, 'boundary_preserved': True}
    fod = object.__new__(module().WindowsFOD)
    fod.boot_state = lambda: {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False}
    ops.reboot_state = fod.reboot_state

    assert module().ensure_inbox_openssh(ops)['profile'] == module().PROFILE
    assert ops.events == ['query', 'adopt', ('receipt', 'reboot_required'), 'verify', ('receipt', 'complete')]


def test_adopted_reboot_retries_signature_verification_without_another_install():
    previous = {'schema_version': 2, 'state': 'servicing', 'capabilities': [SERVER],
                'boot_id': '2026-11-27T00:00:00.0000000Z'}
    ops = DurableServicing({CLIENT: 'Installed', SERVER: 'Installed'}, previous=previous)
    ops.completion = {'completed': True, 'restart_needed': True, 'boundary_preserved': True}
    ops.reboot_state = lambda receipt: 'completed'

    def unavailable():
        raise ValueError('support_dependency_signature_invalid')

    verify = ops.verify
    ops.verify = unavailable
    with pytest.raises(ValueError, match='^support_dependency_signature_invalid$'):
        module().ensure_inbox_openssh(ops)
    assert ops.receipt == dict(previous, state='reboot_required')
    ops.verify = verify
    assert module().ensure_inbox_openssh(ops)['profile'] == module().PROFILE
    assert ops.events == ['query', 'adopt', ('receipt', 'reboot_required'),
                          'query', 'adopt', 'verify', ('receipt', 'complete')]


@pytest.mark.parametrize('prior_state', ['servicing', 'reboot_required'])
def test_partial_fod_completion_cannot_be_settled_by_a_later_boot(prior_state):
    previous = {'schema_version': 2, 'state': prior_state, 'capabilities': [CLIENT, SERVER],
                'boot_id': '2026-11-27T00:00:00.0000000Z'}
    ops = DurableServicing({CLIENT: 'Installed', SERVER: 'Installed'}, previous=previous)
    ops.completion = {'completed': False, 'restart_needed': True, 'boundary_preserved': True}
    fod = object.__new__(module().WindowsFOD)
    fod.boot_state = lambda: {'boot_id': '2026-11-27T01:00:00.0000000Z', 'pending': False}
    ops.reboot_state = fod.reboot_state

    for _ in range(2):
        with pytest.raises(ValueError, match='^support_dependency_recovery_required$'):
            module().ensure_inbox_openssh(ops)
    assert ops.receipt == previous
    assert ops.events == ['query', 'adopt', 'query', 'adopt']


@pytest.mark.parametrize('outcome,state,error', [
    ({'completed':False,'restart_needed':False,'boundary_preserved':True}, 'failed','install_failed'),
    ({'completed':True,'restart_needed':True,'boundary_preserved':True}, 'reboot_required','reboot_required'),
    ({'completed':True,'restart_needed':False,'boundary_preserved':False}, 'conflict','firewall_conflict'),
])
def test_adopted_proof_keeps_original_result_classification(outcome,state,error):
    boot = '2026-11-27T00:00:00.0000000Z'
    ops=DurableServicing({CLIENT:'Installed',SERVER:'Installed'}, previous={
        'schema_version':2,'state':'servicing','capabilities':[SERVER],'boot_id':boot})
    ops.completion=outcome
    fod = object.__new__(module().WindowsFOD)
    fod.boot_state = lambda: {'boot_id': boot, 'pending': False}
    ops.reboot_state = fod.reboot_state
    with pytest.raises(ValueError,match='support_dependency_'+error):module().ensure_inbox_openssh(ops)
    assert ops.receipt['state']==state
    assert 'verify' not in ops.events


def test_legacy_v1_unknown_never_adopts_a_new_proof():
    ops=DurableServicing({CLIENT:'Installed',SERVER:'Installed'},previous={
        'schema_version':1,'state':'servicing','capabilities':[SERVER]})
    ops.completion={'completed':True,'restart_needed':False,'boundary_preserved':True}
    with pytest.raises(ValueError,match='support_dependency_recovery_required'):module().ensure_inbox_openssh(ops)
    assert 'adopt' not in ops.events


@pytest.fixture
def durable_files(tmp_path,monkeypatch):
    import hashlib
    from pc_agent.platform.windows import support_access_native as native
    monkeypatch.setattr(native,'assert_private',lambda path:None)
    ops=object.__new__(module().WindowsFOD)
    ops.root=tmp_path;ops.path=tmp_path/'os-servicing.json'
    request={'schema_version':2,'operation_id':'a'*32,'nonce':'b'*32,
             'boot_id':'boot-before','capabilities':[SERVER]}
    ops._metadata=dict(request,state='servicing')
    folder=tmp_path/('os-servicing-'+request['operation_id']);folder.mkdir()
    baseline=dict(request=request,service=None,rule=None)
    raw=json.dumps(baseline).encode();(folder/'baseline.json').write_bytes(raw)
    proof=dict(request=request,baseline_sha256=hashlib.sha256(raw).hexdigest(),
               result={'completed':True,'restart_needed':False,'boundary_preserved':True})
    (folder/'completion.json').write_text(json.dumps(proof))
    (folder/'worker.lock').touch()
    return ops,folder,proof


def test_operation_proof_requires_matching_exact_request_and_baseline(durable_files):
    ops,folder,proof=durable_files
    assert ops.completed_operation(ops._metadata)==proof['result']


@pytest.mark.parametrize('condition', ['empty_operation', 'missing_completion', 'missing_root', 'untrusted_root',
                                       'held_lock'])
def test_install_reports_missing_worker_lock_only_in_verified_operation(durable_files, monkeypatch, capsys, condition):
    import sys
    import win32con, win32file
    from pc_agent.platform.windows import support_access_native, support_access_service

    ops, folder, _ = durable_files
    previous = dict(ops._metadata)
    if condition == 'missing_completion':
        (folder / 'completion.json').unlink()
    elif condition != 'held_lock':
        for leaf in ('worker.lock', 'baseline.json', 'completion.json'):
            (folder / leaf).unlink()
        if condition == 'missing_root':
            folder.rmdir()
        if condition == 'untrusted_root':
            def deny_root(path):
                if path == folder:
                    raise ValueError('unsafe_support_acl')
            monkeypatch.setattr(support_access_native, 'assert_private', deny_root)
    monkeypatch.setattr(ops, 'capabilities', lambda: {CLIENT: 'Installed', SERVER: 'NotPresent'})
    monkeypatch.setattr(ops, 'read_receipt', lambda: previous)
    monkeypatch.setattr(support_access_service, 'install_from_enrollment', lambda: module().ensure_inbox_openssh(ops))
    monkeypatch.setattr(sys, 'argv', ['EndpointSupportAccess', '--install'])

    lock = None
    if condition == 'held_lock':
        lock = win32file.CreateFile(str(folder / 'worker.lock'), win32con.GENERIC_READ, 0, None,
                                    win32con.OPEN_EXISTING, 0, None)
    try:
        assert support_access_service.main() == 1
    finally:
        if lock is not None:
            lock.Close()
    result = json.loads(capsys.readouterr().out)
    expected = {'installed': False, 'error': 'support_dependency_recovery_required'}
    reason = {'empty_operation': 'worker_lock_missing',
              'missing_completion': 'worker_completion_missing', 'held_lock': 'worker_lock_held'}.get(condition)
    if reason:
        expected['prerequisite_reason'] = reason
    assert result == expected
    assert ops._metadata == previous


@pytest.mark.parametrize('damage',['missing','partial','nonce','operation','capabilities','digest','baseline','result'])
def test_invalid_durable_completion_stays_unknown(durable_files,damage):
    ops,folder,proof=durable_files
    if damage=='missing':(folder/'completion.json').unlink()
    elif damage=='partial':(folder/'completion.json').write_text('{')
    else:
        if damage=='digest':proof['baseline_sha256']='0'*64
        elif damage=='baseline':(folder/'baseline.json').write_text('{}')
        elif damage=='result':proof['result']['completed']='true'
        else:proof['request'][{'operation':'operation_id'}.get(damage,damage)]=[] if damage=='capabilities' else 'c'*32
        (folder/'completion.json').write_text(json.dumps(proof))
    with pytest.raises(ValueError,match='support_dependency_recovery_required'):
        ops.completed_operation(ops._metadata)

@pytest.mark.parametrize('state,active',[('servicing',False),('complete',True),('complete',False)])
def test_uninstall_retains_orphan_evidence_and_refuses_active_worker(durable_files,monkeypatch,state,active):
    import win32file,win32con
    from pc_agent.platform.windows import support_access as support,support_access_native as native
    from pc_agent.tests.windows.test_support_access import _PayloadTestOps
    ops,folder,proof=durable_files
    receipt=dict(ops._metadata,state=state);ops.path.write_text(json.dumps(receipt))
    credential=ops.root/'credential';credential.write_text('fixture authority')
    calls=[]
    class Client:
        def unregister(self):calls.append('unregister')
    class Ops(_PayloadTestOps):
        def remove_service(self):calls.append('stop')
        def remove_payload(self,path):return False
    monkeypatch.setattr(native,'production_roots',lambda:(ops.root,ops.root/'program'))
    lock=win32file.CreateFile(str(folder/'worker.lock'),win32con.GENERIC_READ,0,None,win32con.OPEN_EXISTING,0,None) if active else None
    try:
        if state=='servicing' or active:
            with pytest.raises((ValueError,RuntimeError),match='support_dependency_recovery_required'):
                support.uninstall_support_access(_ops=Ops(),_client=Client())
            assert not calls and credential.exists() and ops.path.exists()
        else:
            assert support.uninstall_support_access(_ops=Ops(),_client=Client())['revoked']
            assert calls==['unregister','stop'] and not credential.exists()
        assert (folder/'baseline.json').exists() and (folder/'completion.json').exists()
    finally:
        if lock:lock.Close()


@pytest.mark.parametrize('damage', [None, 'worker', 'missing_directory', 'missing_error', 'extra_field',
                                   'bad_error', 'bad_scope', 'duplicate_key'])
def test_uninstall_and_retry_require_protected_proof_worker_was_not_created(durable_files, monkeypatch, damage):
    from pc_agent.platform.windows import support_access as support, support_access_native as native
    from pc_agent.tests.windows.test_support_access import _PayloadTestOps

    ops, folder, _ = durable_files
    for leaf in folder.iterdir():
        leaf.unlink()
    receipt = dict(ops._metadata, state='failed', boot_id='2026-11-27T00:00:00.0000000Z',
                   firewall_reservation_name='OpenSSH-Server-In-TCP',
                   firewall_reservation_description='Endpoint Support OpenSSH preparation ' + ops._metadata['operation_id'],
                   worker_create_winerror=5)
    if damage == 'worker':
        (folder / 'worker.lock').touch()
    elif damage == 'missing_directory':
        folder.rmdir()
    elif damage == 'missing_error':
        del receipt['worker_create_winerror']
    elif damage == 'extra_field':
        receipt['extra'] = 'unexpected'
    elif damage == 'bad_error':
        receipt['worker_create_winerror'] = True
    elif damage == 'bad_scope':
        receipt['firewall_reservation_description'] += '-other'
    serialized = json.dumps(receipt)
    if damage == 'duplicate_key':
        serialized = serialized[:-1] + ', "worker_create_winerror": 5}'
    ops.path.write_text(serialized)
    credential = ops.root / 'credential'
    credential.write_text('fixture authority')
    monkeypatch.setattr(native, 'production_roots', lambda: (ops.root, ops.root / 'program'))

    calls = []
    class Client:
        def unregister(self):
            calls.append('unregister')

    class Ops(_PayloadTestOps):
        def remove_service(self):
            calls.append('stop')

        def remove_payload(self, path):
            return False

    ops.capabilities = lambda: {CLIENT: 'Installed', SERVER: 'NotPresent'}
    ops.write_receipt = lambda *_: pytest.fail('retry must not replace contradictory receipt')
    ops.install = lambda *_: pytest.fail('retry must not start another worker')
    if damage is not None:
        with pytest.raises((ValueError, RuntimeError), match='support_dependency_recovery_required'):
            module().ensure_inbox_openssh(ops)
        with pytest.raises((ValueError, RuntimeError), match='support_dependency_recovery_required'):
            support.uninstall_support_access(_ops=Ops(), _client=Client())
        assert calls == [] and credential.exists() and ops.path.read_text() == serialized
    else:
        assert ops.read_receipt() == receipt
        launches = []
        next_receipts = []

        def install(names):
            launches.append(tuple(names))
            return {'completed': False, 'restart_needed': False, 'boundary_preserved': True}

        with monkeypatch.context() as retry:
            retry.setattr(ops, 'write_receipt', next_receipts.append)
            retry.setattr(ops, 'install', install)
            with pytest.raises(ValueError, match='support_dependency_install_failed'):
                module().ensure_inbox_openssh(ops)
        assert launches == [(SERVER,)]
        assert [entry['state'] for entry in next_receipts] == ['servicing', 'failed']
        assert all('worker_create_winerror' not in entry for entry in next_receipts)
        assert support.uninstall_support_access(_ops=Ops(), _client=Client())['revoked']
        assert calls == ['unregister', 'stop'] and not ops.path.exists() and not credential.exists()
        assert folder.is_dir() and not list(folder.iterdir())


def test_payload_preflight_leaves_no_rollback_image_during_servicing_and_reentry(tmp_path):
    from pc_agent.tests.windows.test_support_access import _PayloadTestOps
    source=tmp_path/'candidate.exe';source.write_bytes(b'new')
    target=tmp_path/'active.exe';target.write_bytes(b'old')
    class Ops(_PayloadTestOps):
        def protect(self,path):pass
        def stop_for_update(self,path):pass
        def install_service(self,path):pass
    fod=DurableServicing({CLIENT:'Installed',SERVER:'NotPresent'},outcome='timeout')
    with Ops().prepare_payload(source,target):
        assert not target.with_suffix('.previous.exe').exists()
        with pytest.raises(ValueError,match='recovery_required'):module().ensure_inbox_openssh(fod)
        assert not target.with_suffix('.previous.exe').exists() and target.read_bytes()==b'old'
    fod.states[SERVER]='Installed'
    fod.completion={'completed':True,'restart_needed':False,'boundary_preserved':True}
    fod.events.clear()
    with Ops().prepare_payload(source,target) as activation:
        assert module().ensure_inbox_openssh(fod)['profile']==module().PROFILE
        activation.apply(reload=True)
    assert target.read_bytes()==b'new'
    assert not any(isinstance(e,tuple) and e[0]=='install' for e in fod.events)


def test_payload_changed_during_slow_preflight_refuses_before_backup_or_stop(tmp_path):
    from pc_agent.tests.windows.test_support_access import _PayloadTestOps
    source=tmp_path/'candidate.exe';source.write_bytes(b'new')
    target=tmp_path/'active.exe';target.write_bytes(b'old')
    class Ops(_PayloadTestOps):
        def protect(self,path):pass
        def stop_for_update(self,path):pytest.fail('changed active image was stopped')
    with pytest.raises(ValueError,match='support_payload_changed'):
        with Ops().prepare_payload(source,target) as activation:
            target.write_bytes(b'changed during servicing')
            activation.apply(reload=True)
    assert target.read_bytes()==b'changed during servicing'
    assert not target.with_suffix('.previous.exe').exists()

@pytest.mark.parametrize('history', ['missing_lock', 'terminal_failed'])
@pytest.mark.parametrize('condition', ['safe', 'busy', 'boundary_changed', 'server_pending',
                                       'same_boot', 'untrusted_evidence', 'boot_unknown'])
def test_native_setup_bundle_recovery_preserves_servicing_evidence(durable_files, monkeypatch,
                                                                 history, condition):
    from pc_agent.platform.windows import support_access_bundle as bundled
    from pc_agent.platform.windows import support_access_native as native

    os_runtime = module()
    fod, folder, proof = durable_files
    request = dict(proof['request'], boot_id='2026-11-27T00:00:00.0000000Z')
    receipt = dict(request, state='servicing' if history == 'missing_lock' else 'failed',
                   firewall_reservation_name='OpenSSH-Server-In-TCP',
                   firewall_reservation_description='Endpoint Support OpenSSH preparation ' + request['operation_id'])
    fod.path.write_text(json.dumps(receipt))
    if history == 'missing_lock':
        for path in folder.iterdir():
            path.unlink()
        if condition == 'untrusted_evidence':
            (folder / 'baseline.json').touch()
    else:
        import hashlib

        raw = json.dumps(dict(request=request, service=None, rule=None)).encode()
        (folder / 'baseline.json').write_bytes(raw)
        proof = dict(request=request,
                     baseline_sha256=hashlib.sha256(raw).hexdigest(),
                     result={'completed': False, 'restart_needed': False, 'boundary_preserved': True})
        if condition == 'untrusted_evidence':
            proof['result']['boundary_preserved'] = False
        (folder / 'completion.json').write_text(json.dumps(proof))
    evidence = {path: path.read_bytes() for path in [fod.path, *folder.iterdir()]}
    calls = []
    boot = receipt['boot_id'] if condition == 'same_boot' else '2026-11-28T00:00:00.0000000Z'
    pending = condition == 'busy'
    def host_state(*, require_idle):
        calls.append('idle' if require_idle else 'recheck')
        return dict(boot_id=None if condition == 'boot_unknown' else boot,
                    settled=not pending and (require_idle or condition != 'boundary_changed'))
    monkeypatch.setattr(fod, 'isolated_host_state', host_state, raising=False)
    def capabilities():
        calls.append('query')
        return {CLIENT: 'Installed', SERVER: 'InstallPending' if condition == 'server_pending' else 'NotPresent'}
    monkeypatch.setattr(fod, 'capabilities', capabilities)
    monkeypatch.setattr(os_runtime, 'WindowsFOD', lambda _: fod)
    monkeypatch.setattr(native, 'production_roots', lambda: (fod.root, fod.root / 'program'))
    monkeypatch.setattr(native, '_windows_build', lambda: 19045 if history == 'missing_lock' else 26300)
    # This fixture exercises workstation fallback, including on Windows Server CI hosts.
    workstation = SimpleNamespace(product_type=1)
    monkeypatch.setattr(native, 'sys', SimpleNamespace(getwindowsversion=lambda: workstation))
    monkeypatch.setattr(fod, 'write_receipt', lambda *_: pytest.fail('historical receipt rewritten'))
    monkeypatch.setattr(fod, 'install', lambda *_: pytest.fail('historical worker replayed'))
    monkeypatch.setattr(fod, 'verify', lambda: pytest.fail('inbox OpenSSH selected'))
    profile = {'profile': bundled.PROFILE, 'keygen': 'verified-app-local-keygen'}
    monkeypatch.setattr(bundled, 'install', lambda: calls.append('bundle') or profile)
    monkeypatch.setattr(bundled, 'verify_profile', lambda value: value)
    ops = native.WindowsSupportOps()
    allowed = condition == 'safe' or (condition == 'same_boot' and history == 'terminal_failed')
    if allowed:
        assert ops.dependencies() == profile
        assert ops._keygen == profile['keygen']
        assert calls == ['idle', 'query', 'recheck', 'bundle']
        calls.clear()
        assert ops.dependencies(previous=profile, existing=True) == profile
        assert calls == ['idle', 'query', 'recheck', 'bundle']
        from pc_agent.platform.windows import support_access
        from pc_agent.tests.windows.test_support_access import _PayloadTestOps

        (fod.root / 'support.json').write_text(json.dumps({'dependencies': profile}))
        monkeypatch.setattr(bundled, 'profile', lambda _: profile)
        monkeypatch.setattr(native.WindowsSupportOps, 'protect', lambda *_: None)
        class RemovalOps(_PayloadTestOps):
            def remove_service(self):
                calls.append('stop')

            def remove_runtime(self):
                calls.append('remove-runtime')

            def remove_payload(self, _):
                calls.append('remove-payload')
                return False

        class AlreadyRevoked:
            def unregister(self):
                calls.append('unregister')
                raise support_access.SupportHTTPError(403)

        calls.clear()
        assert support_access.uninstall_support_access(_ops=RemovalOps(), _client=AlreadyRevoked())['revoked']
        assert calls == ['unregister', 'stop', 'remove-runtime', 'remove-payload']
        assert not (fod.root / 'support.json').exists()
        calls.clear()
        assert not support_access.uninstall_support_access(_ops=RemovalOps())['installed']
        assert calls == ['stop', 'remove-runtime', 'remove-payload']
    else:
        with pytest.raises(ValueError, match='support_dependency_recovery_required') as error:
            ops.dependencies()
        if history == 'missing_lock':
            assert error.value.reason == {
                'busy': 'servicing_host_not_settled',
                'boundary_changed': 'servicing_host_not_settled',
                'server_pending': 'servicing_capabilities_unexpected',
                'same_boot': 'servicing_reboot_not_observed',
                'untrusted_evidence': 'worker_lock_missing',
                'boot_unknown': 'servicing_boot_unverified',
            }[condition]
            if condition in {'busy', 'same_boot', 'boot_unknown'}:
                assert calls == ['idle']
        assert 'bundle' not in calls
    assert {path: path.read_bytes() for path in [fod.path, *folder.iterdir()]} == evidence


def test_existing_inbox_activation_can_verify_its_prior_external_audit(durable_files, monkeypatch):
    from pc_agent.platform.windows import support_access_bundle as bundled
    from pc_agent.platform.windows import support_access_external_audit as audit
    from pc_agent.platform.windows import support_access_native as native

    fod, _, _ = durable_files
    fod.path.write_text(json.dumps(fod._metadata))
    (fod.root / audit.AUDIT_NAME).touch()
    profile = {'profile': module().PROFILE, 'keygen': 'verified-inbox-keygen'}
    monkeypatch.setattr(module(), 'WindowsFOD', lambda _: fod)
    monkeypatch.setattr(native, 'production_roots', lambda: (fod.root, fod.root / 'program'))
    monkeypatch.setattr(native, '_windows_build', lambda: 19045)
    monkeypatch.setattr(bundled, 'install', lambda: pytest.fail('already provisioned inbox migrated'))
    monkeypatch.setattr(audit, 'verify_prior_activation', lambda root: profile if root == fod.root else None)
    ops = native.WindowsSupportOps()
    assert ops.dependencies(previous=profile, existing=True) == profile
    assert ops._keygen == profile['keygen']


@pytest.mark.parametrize('condition', ['exact', 'wrong_dmi', 'wrong_receipt', 'worker_present'])
def test_remove_audited_inbox_activation_preserves_unknown_servicing(durable_files, monkeypatch, condition):
    import hashlib
    from pc_agent.platform.windows import support_access, support_access_native as native
    from pc_agent.platform.windows import support_access_external_audit as audit
    from pc_agent.tests.windows.test_support_access import _PayloadTestOps

    fod, folder, _ = durable_files
    for leaf in folder.iterdir():
        leaf.unlink()
    boot = '2026-11-27T00:00:00.0000000Z'
    activation_boot = '2026-11-28T00:00:00.0000000Z'
    receipt = dict(fod._metadata, boot_id=boot, firewall_reservation_name='OpenSSH-Server-In-TCP',
                   firewall_reservation_description='Endpoint Support OpenSSH preparation ' + fod._metadata['operation_id'])
    fod.path.write_text(json.dumps(receipt))
    if condition == 'worker_present':
        (folder / 'worker.lock').touch()
    device_id = 'd97f056d-1d33-48c0-ace9-8ed0332e2c36'
    dmi = 'c2c29140-4892-4a23-af23-cc3cdf9c3255'
    (fod.root / 'support.json').write_text(json.dumps({'device_id': device_id, 'dependencies': {'profile': module().PROFILE}}))
    audit_path = fod.root / audit.AUDIT_NAME
    audit_path.write_text(json.dumps(dict(
        schema_version=1, installed=True, device_id=device_id, dmi_uuid=dmi,
        receipt_sha256=hashlib.sha256(fod.path.read_bytes()).hexdigest() if condition != 'wrong_receipt' else 'd'*64,
        payload_sha256='c'*64,
        component_version='1.1.11', historical_servicing='unresolved',
        dependency_source='externally_provisioned_inbox', operation_id=receipt['operation_id'],
        boot_id=activation_boot, recorded_at='2026-11-28T00:01:00+00:00')))
    evidence = {path: path.read_bytes() for path in (fod.path, audit_path)}
    monkeypatch.setattr(native, 'production_roots', lambda: (fod.root, fod.root / 'program'))
    monkeypatch.setattr(native.WindowsSupportOps, 'protect', lambda *_: None)
    monkeypatch.setattr(audit, 'assert_private', native.assert_private)
    monkeypatch.setattr(audit, 'enrolled_device_id', lambda _: device_id)
    monkeypatch.setattr(audit, 'run_fixed_powershell', lambda *_: {
        'dmi_uuid': dmi if condition != 'wrong_dmi' else 'wrong'})
    monkeypatch.setattr(module().WindowsFOD, 'capabilities', lambda _: pytest.fail('uninstall queried FoD'))
    calls = []

    class RemovalOps(_PayloadTestOps):
        def remove_service(self):
            calls.append('stop')

        def remove_runtime(self):
            calls.append('remove-runtime')

        def remove_payload(self, _):
            calls.append('remove-payload')
            if calls.count('remove-payload') == 1:
                raise OSError('payload cleanup interrupted')
            return False

    if condition != 'exact':
        with pytest.raises((RuntimeError, ValueError), match='support_'):
            support_access.uninstall_support_access(_ops=RemovalOps())
        assert not calls
    else:
        with pytest.raises(OSError, match='payload cleanup interrupted'):
            support_access.uninstall_support_access(_ops=RemovalOps())
        assert (fod.root / 'support.json').exists()
        monkeypatch.setattr(audit, 'run_fixed_powershell', lambda *_: pytest.fail('continuation queried host'))
        for _ in range(2):
            assert not support_access.uninstall_support_access(_ops=RemovalOps())['installed']
        assert not (fod.root / 'support.json').exists()
        assert calls == ['stop', 'remove-runtime', 'remove-payload'] * 3
    assert {path: path.read_bytes() for path in evidence} == evidence
