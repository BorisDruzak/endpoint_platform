"""A warm launcher may only start fixed, independently authenticated phases."""
from copy import deepcopy
from types import SimpleNamespace
import ctypes
import os
import sys

import pytest

from pc_agent.platform.windows import installer_launch_broker as broker
from pc_agent.tests.windows.test_installer_fence import native_protected_root


SESSION = '11111111-1111-4111-8111-111111111111'
ORIGINAL = '22222222-2222-4222-8222-222222222222'


@pytest.fixture
def origin():
    return {'transaction_id': ORIGINAL, 'helper_sha256': 'a' * 64,
            'owner': {'pid': 12, 'created': 13, 'hash': 'b' * 64,
                      'sid': 'S-1-5-18', 'elevated': True}}


def test_launch_accepts_only_same_operation_owner_and_helper(origin):
    request = {'sequence': 1, 'action': 'launch', 'phase': 'prepare', 'session': SESSION}
    assert broker.validate_launch_request(request, 1, origin, lambda session: deepcopy(origin)) == ('prepare', SESSION)


@pytest.mark.parametrize('defect', ['sequence', 'unknown-key', 'native-phase', 'arguments', 'bad-session',
                                  'other-operation', 'other-owner', 'other-helper', 'bool-sequence'])
def test_forged_or_arbitrary_launch_is_denied(origin, defect):
    request = {'sequence': 1, 'action': 'launch', 'phase': 'prepare', 'session': SESSION}
    target = deepcopy(origin)
    if defect == 'sequence': request['sequence'] = 2
    elif defect == 'unknown-key': request['executable'] = 'untrusted.exe'
    elif defect == 'native-phase': request['phase'] = 'msi-enter'
    elif defect == 'arguments': request['phase'] = 'inspect --agent-service'
    elif defect == 'bad-session': request['session'] = '../outside'
    elif defect == 'other-operation': target['transaction_id'] = SESSION
    elif defect == 'other-owner': target['owner']['created'] += 1
    elif defect == 'other-helper': target['helper_sha256'] = '0' * 64
    elif defect == 'bool-sequence': request['sequence'] = True
    with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
        broker.validate_launch_request(request, 1, origin, lambda session: target)


def test_close_is_bounded_and_does_not_read_capabilities(origin):
    def forbidden(_): pytest.fail('close read a capability')
    assert broker.validate_launch_request({'sequence': 1, 'action': 'close'}, 1, origin, forbidden) is None
    with pytest.raises(ValueError):
        broker.validate_launch_request({'sequence': 513, 'action': 'close'}, 513, origin, forbidden)
    with pytest.raises(ValueError):
        broker.validate_launch_request({'sequence': 512, 'action': 'launch', 'phase': 'inspect', 'session': SESSION},
                                       512, origin, lambda _: deepcopy(origin))


def test_child_uses_only_the_same_executable_and_fixed_arguments(monkeypatch):
    seen = []
    def start(*args, **kwargs):
        seen.append((args, kwargs));return SimpleNamespace(pid=123)
    monkeypatch.setattr(broker.subprocess, 'Popen', start)
    monkeypatch.setattr(sys, 'frozen', True, raising=False)
    assert broker.spawn_phase('prepare', SESSION).pid == 123
    args, options = seen[0]
    assert args == ([sys.executable, '--installer-phase', 'prepare', '--installer-session', SESSION],)
    assert options['shell'] is False and 'env' not in options
    assert options['creationflags'] & 0x08000000


def test_unfrozen_invocation_never_spawns(monkeypatch):
    monkeypatch.setattr(sys, 'frozen', False, raising=False)
    monkeypatch.setattr(broker.subprocess, 'Popen', lambda *_a, **_k: pytest.fail('unfrozen spawn'))
    with pytest.raises(ValueError): broker.spawn_phase('prepare', SESSION)


def test_owner_loss_after_receive_prevents_process_creation(origin, monkeypatch):
    alive = [True]
    class Owner:
        def assert_alive(self):
            if not alive[0]: raise ValueError('OWNER_AUTH_FAILED')
    class Transport:
        def send(self, _): pass
        def receive(self):
            alive[0] = False
            return {'sequence': 1, 'action': 'launch', 'phase': 'prepare', 'session': SESSION}
    monkeypatch.setattr(broker, 'spawn_phase', lambda *_: pytest.fail('lost owner spawned a child'))
    with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
        broker.serve_launcher(origin, Owner(), Transport(), lambda _: deepcopy(origin))


def test_each_launch_returns_a_new_identity_and_close_waits_for_child(origin, monkeypatch):
    requests = iter([{'sequence': 1, 'action': 'launch', 'phase': 'prepare', 'session': SESSION},
                     {'sequence': 2, 'action': 'close'}])
    replies = []
    child = SimpleNamespace(pid=77, poll=lambda: 0)
    monkeypatch.setattr(broker, 'spawn_phase', lambda *_: child)
    class Identity:
        def __init__(self, pid):
            assert pid == 77
            self.value = {**origin['owner'], 'pid': pid, 'created': 99, 'hash': origin['helper_sha256']}
        def close(self): pass
    monkeypatch.setattr(broker, 'NativeIdentity', Identity)
    owner = SimpleNamespace(assert_alive=lambda: None)
    transport = SimpleNamespace(send=replies.append, receive=lambda: next(requests))
    assert broker.serve_launcher(origin, owner, transport, lambda _: deepcopy(origin)) == 0
    assert replies == [{'ready': True}, {'sequence': 1, 'pid': 77, 'created': 99},
                       {'sequence': 2, 'closed': True}]


def test_service_entry_routes_launcher_without_starting_a_service(monkeypatch):
    from pc_agent.platform.windows import service_launcher
    calls = []
    monkeypatch.setattr(broker, 'run_launch_broker', lambda *args: calls.append(args) or 0)
    assert service_launcher.main(['--installer-launcher', SESSION, '--installer-launch-nonce', 'a' * 32]) == 0
    assert calls == [(SESSION, 'a' * 32)]


def test_launcher_failure_is_bounded_without_windowed_traceback(monkeypatch):
    from pc_agent.platform.windows import service_launcher, installer_phase_diagnostics
    events = []
    def fail(*_): raise RuntimeError('not emitted into diagnostics')
    monkeypatch.setattr(broker, 'run_launch_broker', fail)
    monkeypatch.setattr(installer_phase_diagnostics, 'report_installer_phase_failure', lambda phase, error: events.append(phase))
    assert service_launcher.main(['--installer-launcher', SESSION, '--installer-launch-nonce', 'a' * 32]) == 1
    assert events == ['launcher']


@pytest.mark.skipif(os.name != 'nt', reason='Windows physical-pipe peer binding')
@pytest.mark.parametrize('defect', [None, 'server-creation', 'self-hash', 'self-sid', 'self-elevation'])
def test_launcher_pins_both_physical_peers_and_releases_handles(origin, monkeypatch, defect):
    import win32pipe
    closed = []
    monkeypatch.setattr(sys, 'frozen', True, raising=False)
    monkeypatch.setattr(broker, '_read_capability', lambda *_: deepcopy(origin))
    monkeypatch.setattr(win32pipe, 'GetNamedPipeServerProcessId', lambda _: origin['owner']['pid'])
    class Identity:
        def __init__(self, pid):
            self.pid = pid
            self.value = deepcopy(origin['owner'])
            if pid == os.getpid():
                self.value.update(pid=pid, hash=origin['helper_sha256'])
                if defect == 'self-hash': self.value['hash'] = '0' * 64
                if defect == 'self-sid': self.value['sid'] = 'S-1-5-32-545'
                if defect == 'self-elevation': self.value['elevated'] = False
            elif defect == 'server-creation': self.value['created'] += 1
        def close(self): closed.append(self.pid)
    class Transport:
        def __init__(self, name):
            assert name == 'EndpointInstaller-' + SESSION + '-' + 'a' * 32
            self.handle = 88
        def close(self): closed.append('transport')
    monkeypatch.setattr(broker, 'NativeIdentity', Identity)
    monkeypatch.setattr(broker, '_OwnerBoundTransport', Transport)
    if defect:
        with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
            with broker._verified_launcher(None, SESSION, 'a' * 32): pytest.fail('forged peer admitted')
    else:
        with broker._verified_launcher(None, SESSION, 'a' * 32) as (value, owner, transport):
            assert value == origin and transport.owner is owner
    assert 'transport' in closed and origin['owner']['pid'] in closed


@pytest.mark.skipif(os.name != 'nt', reason='native protected extraction and file pins')
def test_worker_runtime_is_hardened_and_pinned_until_launcher_exit(native_protected_root, monkeypatch):
    from pc_agent.platform.windows import installer_fence as fence
    parent = native_protected_root / 'launcher'
    parent.mkdir();fence.protect_state(parent, secret=True)
    root = parent / '_MEI_runtime'
    root.mkdir();(root / 'nested').mkdir()
    library = root / 'nested' / 'runtime.dll'
    library.write_bytes(b'read-only extracted runtime fixture')
    checks = []
    owner = SimpleNamespace(assert_alive=lambda: checks.append(True))
    with monkeypatch.context() as scoped:
        scoped.chdir(parent)
        scoped.setattr(sys, 'frozen', True, raising=False)
        scoped.setattr(sys, '_MEIPASS', str(root), raising=False)
        with broker.protected_worker_runtime(owner) as verify:
            assert callable(verify)
            verify()
            for path in (root, root / 'nested', library): fence.assert_state_security(path, secret=True)
            for change in (lambda: library.write_bytes(b'changed'), library.unlink,
                           lambda: root.rename(parent / '_MEI_replaced')):
                with pytest.raises(OSError): change()
    library.write_bytes(b'handles released after launcher exit')
    assert checks


def test_owner_is_rechecked_after_runtime_validation(origin, monkeypatch):
    alive = [True]
    def owner_alive():
        if not alive[0]: raise ValueError('OWNER_AUTH_FAILED')
    def runtime_check(): alive[0] = False
    transport = SimpleNamespace(send=lambda _: None, receive=lambda: {
        'sequence': 1, 'action': 'launch', 'phase': 'inspect', 'session': SESSION})
    monkeypatch.setattr(broker, 'spawn_phase', lambda *_: pytest.fail('lost owner spawned after validation'))
    with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
        broker.serve_launcher(origin, SimpleNamespace(assert_alive=owner_alive), transport,
                              lambda _: deepcopy(origin), before_spawn=runtime_check)


@pytest.mark.skipif(os.name != 'nt', reason='native protected extraction namespace')
def test_worker_runtime_refuses_foreign_root_before_acl_changes(native_protected_root, monkeypatch):
    from pc_agent.platform.windows import installer_fence as fence
    parent = native_protected_root / 'launcher'
    parent.mkdir();fence.protect_state(parent, secret=True)
    foreign = native_protected_root / '_MEI_foreign'
    foreign.mkdir();leaf = foreign / 'keep.txt';leaf.write_bytes(b'unchanged')
    with monkeypatch.context() as scoped:
        scoped.chdir(parent)
        scoped.setattr(sys, 'frozen', True, raising=False)
        scoped.setattr(sys, '_MEIPASS', str(foreign), raising=False)
        with pytest.raises(ValueError, match='OWNER_AUTH_FAILED'):
            with broker.protected_worker_runtime(SimpleNamespace(assert_alive=lambda: None)):
                pytest.fail('foreign extraction root admitted')
    assert leaf.read_bytes() == b'unchanged'


@pytest.mark.skipif(os.name != 'nt', reason='native extraction namespace and DACL revalidation')
@pytest.mark.parametrize('change', ['namespace', 'acl'])
def test_worker_runtime_revalidates_between_children(native_protected_root, monkeypatch, change):
    import win32security as security
    from pc_agent.platform.windows import installer_fence as fence
    parent = native_protected_root / 'launcher'
    parent.mkdir();fence.protect_state(parent, secret=True)
    root = parent / '_MEI_runtime';root.mkdir()
    leaf = root / 'runtime.dll';leaf.write_bytes(b'original')
    with monkeypatch.context() as scoped:
        scoped.chdir(parent)
        scoped.setattr(sys, 'frozen', True, raising=False)
        scoped.setattr(sys, '_MEIPASS', str(root), raising=False)
        with broker.protected_worker_runtime(SimpleNamespace(assert_alive=lambda: None)) as verify:
            if change == 'namespace':
                (root / 'unexpected.dll').write_bytes(b'unexpected')
            else:
                descriptor = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                    'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)', 1)
                security.SetNamedSecurityInfo(str(leaf), security.SE_FILE_OBJECT,
                    security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
                    None, None, descriptor.GetSecurityDescriptorDacl(), None)
            with pytest.raises(ValueError): verify()


@pytest.mark.skipif(os.name != 'nt', reason='native handle ownership transfer')
def test_worker_runtime_closes_detached_handle_when_crt_adoption_fails(native_protected_root, monkeypatch):
    import msvcrt
    import pywintypes
    import win32api
    from pc_agent.platform.windows import installer_fence as fence
    parent = native_protected_root / 'launcher'
    parent.mkdir();fence.protect_state(parent, secret=True)
    root = parent / '_MEI_runtime'
    root.mkdir()
    detached = []
    def fail(raw, flags):
        detached.append(raw)
        raise OSError('simulated CRT adoption failure')
    with monkeypatch.context() as scoped:
        scoped.chdir(parent)
        scoped.setattr(sys, 'frozen', True, raising=False)
        scoped.setattr(sys, '_MEIPASS', str(root), raising=False)
        scoped.setattr(msvcrt, 'open_osfhandle', fail)
        with pytest.raises(OSError, match='simulated CRT'):
            with broker.protected_worker_runtime(SimpleNamespace(assert_alive=lambda: None)):
                pytest.fail('failed handle adoption admitted')
        assert detached
        for raw in detached:
            with pytest.raises(pywintypes.error):
                win32api.GetHandleInformation(raw)
        # Do not close the released numeric handle again. Restoring cwd can
        # reuse it for the directory handle, which would corrupt later reads.
        destination = parent / '_MEI_after_failure'
        assert root.resolve().parent == destination.resolve().parent == parent.resolve()
        root.rename(destination)


@pytest.mark.skipif(os.name != 'nt', reason='real overlapped Windows pipe and owner handle')
@pytest.mark.parametrize('owner_loss, pipe_breaks, buffered_read', [
    (False, False, False), (True, False, False), (True, True, False), (True, False, True),
])
def test_launch_transport_reads_or_cancels_on_exact_owner_exit(monkeypatch, owner_loss, pipe_breaks, buffered_read):
    import json
    import struct
    import subprocess
    import threading
    import uuid
    import win32api
    import win32event
    import win32file
    import win32pipe
    name = 'EndpointLaunchTest-' + uuid.uuid4().hex
    server = win32pipe.CreateNamedPipe('\\\\.\\pipe\\' + name, 3, 0, 1, 65536, 65536, 0, None)
    connected, written, release = threading.Event(), threading.Event(), threading.Event()
    failures = []
    def serve():
        try:
            win32pipe.ConnectNamedPipe(server, None)
            connected.set()
            if owner_loss and not buffered_read:
                release.wait(10)
            else:
                data = json.dumps({'ready': True}).encode('ascii')
                win32file.WriteFile(server, struct.pack('<I', len(data)) + data)
                written.set()
                release.wait(10)
        except BaseException as error:
            failures.append(type(error).__name__)
    worker = threading.Thread(target=serve, daemon=True)
    owner = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(1)']) if owner_loss else None
    process = win32api.OpenProcess(0x00101000, False, owner.pid if owner else os.getpid())
    transport = None
    worker.start()
    try:
        transport = broker._OwnerBoundTransport(name)
        transport.owner = SimpleNamespace(process=process)
        transport.owner.assert_alive = lambda: broker.NativeIdentity.assert_alive(transport.owner)
        assert connected.wait(5)
        if buffered_read:
            # Both the prefilled read and the exact process exit will be
            # signalled. Windows selects the first handle, the read event.
            assert written.wait(5)
            assert owner.wait(timeout=5) == 0
        if pipe_breaks:
            read_file = win32file.ReadFile
            cancel_io = win32file.CancelIo
            overlapped = []

            def capture_read(handle, size, operation):
                overlapped.append(operation)
                return read_file(handle, size, operation)

            def close_peer_then_cancel(handle):
                # Order the real completion between owner signal and CancelIo.
                # GetOverlappedResult supplies the actual kernel error.
                server.Close()
                assert win32event.WaitForSingleObject(overlapped[0].hEvent, 5000) == win32event.WAIT_OBJECT_0
                return cancel_io(handle)

            monkeypatch.setattr(win32file, 'ReadFile', capture_read)
            monkeypatch.setattr(win32file, 'CancelIo', close_peer_then_cancel)

        if owner_loss:
            with pytest.raises(ValueError, match='OWNER_AUTH_FAILED') as caught:
                transport.receive()
            owner_error = caught.value.__cause__
            assert owner_error is not None
            assert owner_error.owner_exit_code == 0
            assert owner_error.owner_exit_filetime > 0
            if pipe_breaks:
                assert owner_error.__cause__.winerror == 109
            else:
                assert owner_error.__cause__ is None
        else:
            assert transport.receive() == {'ready': True}
    finally:
        release.set()
        worker.join(10)
        if transport: transport.close()
        server.Close();process.Close()
        if owner:
            if owner.poll() is None: owner.terminate()
            owner.wait(timeout=5)
    assert not worker.is_alive() and failures == []


@pytest.mark.skipif(os.name != 'nt', reason='Windows retained owner handle')
@pytest.mark.parametrize('writing, code', [(False, 109), (True, 232)])
def test_broken_pipe_records_owner_that_finishes_immediately_after_disconnect(monkeypatch, writing, code):
    import subprocess
    import pywintypes
    import win32api
    import win32con
    import win32event
    import win32file
    from pc_agent.platform.windows.installer_phase_diagnostics import _exception_context

    # A normal child still has some cleanup to do after its peer sees EOF.
    child_code = "import sys; print('ready',flush=True); sys.stdin.readline(); sys.exit(37)"
    with subprocess.Popen([sys.executable, '-c', child_code], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as child:
        assert child.stdout.readline().strip() == 'ready'
        handle = win32api.OpenProcess(
            win32con.SYNCHRONIZE | win32con.PROCESS_QUERY_INFORMATION, False, child.pid,
        )
        try:
            transport = object.__new__(broker._OwnerBoundTransport)
            transport.handle = object()
            transport.owner = SimpleNamespace(process=handle)

            real_wait = win32event.WaitForSingleObject

            def observe_exit(process, timeout):
                assert process == handle
                before = real_wait(process, 0)
                assert before == win32event.WAIT_TIMEOUT
                child.stdin.write('\n')
                child.stdin.flush()
                assert 0 <= timeout <= 500
                return real_wait(process, timeout) if timeout else before

            def disconnected(*args, **kwargs):
                raise pywintypes.error(code, 'WriteFile' if writing else 'ReadFile', '')

            monkeypatch.setattr(win32event, 'WaitForSingleObject', observe_exit)
            if writing:
                monkeypatch.setattr(broker.PipeTransport, '_io', disconnected)
            else:
                monkeypatch.setattr(win32file, 'ReadFile', disconnected)
            with pytest.raises(ValueError, match='LAUNCHER_PIPE_OWNER_EXITED') as caught:
                transport._io(b'reply' if writing else 64, writing=writing)
            context = _exception_context(caught.value)
            assert context['owner_exit_code'] == 37
            assert int(context['owner_exit_filetime']) > 0
            assert caught.value.__cause__.winerror == code
        finally:
            handle.Close()


@pytest.mark.skipif(os.name != 'nt', reason='Windows retained owner handle')
@pytest.mark.parametrize('alive', [False, True])
def test_broken_launcher_pipe_records_owner_state_and_original_winerror(monkeypatch, alive):
    import pywintypes
    import win32event
    import win32file
    import win32process
    from pc_agent.platform.windows.installer_phase_diagnostics import _exception_context

    owner_handle = win32event.CreateEvent(None, True, not alive, None)
    try:
        transport = object.__new__(broker._OwnerBoundTransport)
        transport.owner = SimpleNamespace(process=owner_handle)
        transport.handle = None
        def disconnected(*_):
            raise pywintypes.error(109, 'ReadFile', 'private diagnostic text')
        def exit_code_unavailable(_):
            raise pywintypes.error(5, 'GetExitCodeProcess', 'private diagnostic text')
        monkeypatch.setattr(win32file, 'ReadFile', disconnected)
        monkeypatch.setattr(win32process, 'GetExitCodeProcess', exit_code_unavailable)
        expected = 'LAUNCHER_PIPE_OWNER_ALIVE' if alive else 'LAUNCHER_PIPE_OWNER_EXITED'
        with pytest.raises(ValueError, match=expected) as caught:
            transport._io(64, writing=False)
        assert _exception_context(caught.value)['safe_code'] == expected
        assert 'owner_exit_code' not in _exception_context(caught.value)
        assert _exception_context(caught.value.__cause__)['winerror'] == 109
    finally:
        owner_handle.Close()


@pytest.mark.skipif(os.name != 'nt', reason='Windows overlapped read diagnostics')
@pytest.mark.parametrize('cancel_error, read_result', [(None, 109), (None, 995), (109, None), (None, None)])
def test_owner_signal_distinguishes_read_and_cancel_errors(monkeypatch, cancel_error, read_result):
    import pywintypes
    import win32event
    import win32file
    import win32process
    from pc_agent.platform.windows.installer_phase_diagnostics import _exception_context

    transport = object.__new__(broker._OwnerBoundTransport)
    transport.handle = object()
    owner = object()
    transport.owner = SimpleNamespace(process=owner)
    events = []

    def cancel(handle):
        assert handle is transport.handle
        events.append('cancel')
        if cancel_error is not None:
            raise pywintypes.error(cancel_error, 'CancelIo', 'not a read result')

    def finish_read(handle, operation, wait):
        assert handle is transport.handle and wait is True
        events.append('read')
        if read_result is not None:
            raise pywintypes.error(read_result, 'GetOverlappedResult', 'private diagnostic text')
        return 0

    def exit_code(handle):
        assert handle is owner
        return 37

    def exit_time_unavailable(handle):
        assert handle is owner
        raise ctypes.ArgumentError('private diagnostic text')

    monkeypatch.setattr(win32file, 'ReadFile', lambda *_: (997, b''))
    monkeypatch.setattr(win32event, 'WaitForMultipleObjects', lambda *_: win32event.WAIT_OBJECT_0 + 1)
    monkeypatch.setattr(win32file, 'CancelIo', cancel)
    monkeypatch.setattr(win32file, 'GetOverlappedResult', finish_read)
    monkeypatch.setattr(win32process, 'GetExitCodeProcess', exit_code)
    monkeypatch.setattr(broker, '_process_exit_filetime', exit_time_unavailable)

    with pytest.raises(ValueError, match='^OWNER_AUTH_FAILED$') as caught:
        transport._io(64, writing=False)

    owner_error = caught.value.__cause__
    assert _exception_context(owner_error)['safe_code'] == 'LAUNCHER_PIPE_OWNER_EXITED'
    assert _exception_context(owner_error)['owner_exit_code'] == 37
    assert 'owner_exit_filetime' not in _exception_context(owner_error)
    assert _exception_context(owner_error).get('pipe_cancel_winerror') == cancel_error
    assert events == (['cancel'] if cancel_error is not None else ['cancel', 'read'])
    if read_result == 109:
        assert _exception_context(owner_error.__cause__)['winerror'] == 109
    else:
        assert owner_error.__cause__ is None


def _own_test_pipe(pipe_path, ready, finish, exit_code):
    import win32pipe

    # Byte-mode local-only peer, closed by Windows on normal process exit.
    handle = win32pipe.CreateNamedPipe(pipe_path, win32pipe.PIPE_ACCESS_DUPLEX,
                                       0x8, 1, 4096, 4096, 0, None)
    ready.set()
    if not finish.wait(20):
        handle.Close()
        raise RuntimeError('pipe test parent timed out')
    sys.exit(exit_code)


@pytest.mark.skipif(os.name != 'nt', reason='Windows process exit diagnostic')
def test_owner_exit_diagnostic_preserves_high_dword_bit(monkeypatch):
    import win32process
    from pc_agent.platform.windows.installer_phase_diagnostics import _exception_context

    monkeypatch.setattr(win32process, 'GetExitCodeProcess', lambda handle: -1073741819)
    assert _exception_context(broker._exited_owner_error(None))['owner_exit_code'] == 0xc0000005


@pytest.mark.skipif(os.name != 'nt', reason='real Windows pipe and process exit')
@pytest.mark.parametrize('exit_code', [0, 37])
@pytest.mark.parametrize('operation, expected_winerror', [('read', 109), ('write', 232), ('write_109', 109)])
def test_closed_launcher_pipe_reports_exact_owner_exit(monkeypatch, exit_code, operation, expected_winerror):
    from ctypes import wintypes
    from contextlib import ExitStack
    import multiprocessing
    import uuid
    import pywintypes
    import win32api
    import win32file
    from pc_agent.platform.windows.installer_phase_diagnostics import _exception_context

    name = 'EndpointLaunchTest-' + uuid.uuid4().hex
    ctx = multiprocessing.get_context('spawn')
    ready, finish = ctx.Event(), ctx.Event()
    owner = ctx.Process(target=_own_test_pipe,
                        args=(r'\\.\pipe' + '\\' + name, ready, finish, exit_code))
    owner.start()
    try:
        assert ready.wait(10)
        with ExitStack() as stack:
            transport = broker._OwnerBoundTransport(name)
            stack.callback(transport.close)
            process = win32api.OpenProcess(0x00101000, False, owner.pid)
            stack.callback(process.Close)
            transport.owner = SimpleNamespace(process=process)
            finish.set()
            owner.join(10)
            assert owner.exitcode == exit_code
            if operation == 'write_109':
                def broken_write(*_):
                    raise pywintypes.error(109, 'WriteFile', 'private diagnostic text')
                monkeypatch.setattr(win32file, 'WriteFile', broken_write)
            with pytest.raises(ValueError, match='LAUNCHER_PIPE_OWNER_EXITED') as caught:
                if operation == 'read':
                    transport.receive()
                else:
                    transport.send({'ready': True})
            context = _exception_context(caught.value)
            assert context['owner_exit_code'] == exit_code
            assert _exception_context(caught.value.__cause__)['winerror'] == expected_winerror
            get_times = ctypes.WinDLL('kernel32').GetProcessTimes
            get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
            get_times.restype = wintypes.BOOL
            times = [wintypes.FILETIME() for _ in range(4)]
            assert get_times(int(process), *(ctypes.byref(value) for value in times))
            exit_ticks = (times[1].dwHighDateTime << 32) | times[1].dwLowDateTime
            assert context['owner_exit_filetime'] == str(exit_ticks)
    finally:
        finish.set()
        owner.join(2)
        if owner.is_alive():
            owner.terminate()
            owner.join(5)
        owner.close()
