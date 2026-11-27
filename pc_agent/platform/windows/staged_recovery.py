"""Protected recovery inputs and fresh owner admission for staged updates.

Read-only inspection is never native settlement or mutation authority. All
writers are called from a fresh authenticated installer checkpoint scope.
"""
from __future__ import annotations

from dataclasses import replace
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import UUID

from endpoint_contracts.runtime_payload import read_json
from . import durable_state, installer_fence as fence, staged_update_state as state
from . import installation_provenance as provenance

_LIMIT = 32768


def _fail():
    raise ValueError('RECOVERY_REQUIRED')


def _root(paths, operation_id, create=False):
    if not isinstance(operation_id, str) or str(UUID(operation_id)) != operation_id:
        _fail()
    parent = fence.state_root(paths)
    if create:
        parent = provenance._archive_directory(parent, 'staged-recovery')
        return provenance._archive_directory(parent, operation_id)
    return parent / 'staged-recovery' / operation_id


def _read(path):
    fence.assert_state_security(path, secret=True)
    return read_json(provenance._read(path, _LIMIT), _LIMIT)


def _write(root, name, value):
    durable_state.installer_mutation_checkpoint(required=True)
    durable_state.write_json_atomic(root / name, value, trusted_root=root, max_bytes=_LIMIT,
                                    protect=lambda leaf: fence.protect_state(leaf, secret=True))


def _binding_hash(record):
    return hashlib.sha256(state._canonical(state._binding_value(record.binding))).hexdigest()


def _assert_owner_dead(owner):
    """Use a real retained process handle; access failure is not death proof."""
    if os.name != 'nt':
        _fail()
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    kernel.GetProcessTimes.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x00101000, False, owner['pid'])
    if not handle:
        if ctypes.get_last_error() == 87:  # nonexistent PID, not access denied
            return
        _fail()
    try:
        times = [ctypes.c_uint64() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *[ctypes.byref(value) for value in times]):
            _fail()
        if times[0].value != owner['created']:
            return  # PID reuse is a different process; never terminate it.
        if kernel.WaitForSingleObject(handle, 0) != 0:
            _fail()
    finally:
        kernel.CloseHandle(handle)


def read_recoverable_stage(paths, operation_id):
    """Open a protected copy only for the scheduled operation's malformed primary."""
    state._uuid(operation_id)
    try:
        return state.read_staged_update(paths), None
    except state.UnreadableStagedPayload as damaged:
        record = state._read_record_path(state._recovery_path(paths))
        if record is None or record.binding.operation_id != operation_id:
            _fail()
        return record, damaged.raw


def watchdog_cleanup_complete(paths, admitted):
    """Read the retiring owner's receipt without adopting any recovery work."""
    from .native_setup_continuation import pending_continuation
    from .update_transaction import update_transaction

    operation = admitted.binding.operation_id
    leaf = _root(paths, operation) / 'watchdog-cleanup.json'
    try:
        leaf.lstat()
        # Stock artifacts have no receipt and never take this branch. The
        # transaction gate also rejects active native and compound fences.
        # Allow a concurrent post-install notification to release the mutex.
        with update_transaction(paths, timeout_ms=5000):
            current = state.read_staged_update(paths)
            if (current is None or current.binding != admitted.binding or current.owner != admitted.owner
                    or current.phase != 'accepted' or pending_continuation(paths) is not None):
                return False
            receipt = _read(leaf)
            return receipt == {
                'schema_version': 'endpoint_windows_staged_watchdog_cleanup_v1',
                'operation_id': operation,
                'package_sha256': current.binding.new_release['package_sha256'],
                'sequence': current.sequence,
            } and type(receipt['sequence']) is int
    except Exception:
        # A missing, inaccessible or invalid optional receipt leaves the
        # original authenticated recovery path responsible for the attempt.
        return False


def _require_system_recovery():
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        if win32security.ConvertSidToStringSid(sid) != 'S-1-5-18':
            _fail()
    finally:
        token.Close()


def restore_damaged_stage(paths, expected, damaged):
    """Restore the journal after admission, before the native owner is launched."""
    from .update_transaction import _windows_transaction

    _require_system_recovery()
    operation_id = expected.binding.operation_id
    with _windows_transaction(timeout_ms=0):
        record, current_damage = read_recoverable_stage(paths, operation_id)
        if record != expected or current_damage != damaged:
            _fail()
        _assert_owner_dead(record.owner)
        _validate_recovery_inputs(paths, record)
        root = _root(paths, operation_id)
        archive = root / ('damaged-stage-' + hashlib.sha256(damaged).hexdigest() + '.bin')
        with durable_state.installer_mutation_checkpoints(lambda: _assert_owner_dead(record.owner)):
            if archive.exists():
                fence.assert_state_security(archive, secret=True)
                if provenance._read(archive, state._MAX_BYTES) != damaged:
                    _fail()
            else:
                durable_state.write_bytes_atomic(archive, damaged, trusted_root=root, max_bytes=state._MAX_BYTES,
                    protect=lambda leaf: fence.protect_state(leaf, secret=True))
            state._write_record_path(state._path(paths), state._record_value(record))


def owner_authorized(paths, record, owner):
    if owner == record.owner:
        return True
    try:
        receipt = _read(_root(paths, record.binding.operation_id) / 'owner.json')
        return receipt == {'schema_version': 1, 'operation_id': record.binding.operation_id,
            'binding_sha256': _binding_hash(record), 'original_owner': record.owner, 'owner': owner}
    except (OSError, ValueError, TypeError):
        return False


def _validate_task(paths, operation_id, executable, expected_digest):
    import win32com.client
    from xml.etree import ElementTree as ET
    service = win32com.client.Dispatch('Schedule.Service'); service.Connect()
    task = service.GetFolder('\\').GetTask('EndpointStagedRecovery-' + operation_id)
    if hashlib.sha256(str(task.Xml).encode('utf-8')).hexdigest() != expected_digest:
        _fail()
    _validate_task_definition(task.Xml, operation_id, executable, task.Definition.Principal.LogonType)
    # Scheduler's protected DACL must grant no write authority to another user.
    import win32security
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(task.GetSecurityDescriptor(7), 1)
    dacl = descriptor.GetSecurityDescriptorDacl()
    if (descriptor.GetSecurityDescriptorOwner() is None or dacl is None
            or win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) not in {'S-1-5-18','S-1-5-32-544'}):
        _fail()
    for index in range(dacl.GetAceCount()):
        kind, mask, sid = dacl.GetAce(index)
        if (kind[0] != 0 or win32security.ConvertSidToStringSid(sid) not in {'S-1-5-18','S-1-5-32-544'}):
            _fail()


def _validate_task_definition(xml, operation_id, executable, logon_type):
    from xml.etree import ElementTree as ET
    root = ET.fromstring(xml)
    ns = {'t': 'http://schemas.microsoft.com/windows/2004/02/mit/task'}
    actions = root.findall('t:Actions/t:Exec', ns)
    principals = root.findall('t:Principals/t:Principal', ns)
    restarts = root.findall('t:Settings/t:RestartOnFailure', ns)
    if len(root.findall('t:Settings', ns)) > 1 or len(restarts) > 1:
        _fail()
    # Historical captured tasks have no retry block. New tasks bind exactly
    # three one-minute retries in their protected XML digest; never widen it.
    if restarts and (len(restarts[0]) != 2
            or restarts[0].findtext('t:Interval', namespaces=ns) != 'PT1M'
            or restarts[0].findtext('t:Count', namespaces=ns) != '3'):
        _fail()
    xml_logon = principals[0].findtext('t:LogonType', namespaces=ns) if len(principals) == 1 else None
    # Scheduler 1.3 on Windows Server 2012 R2 exports a SYSTEM service-account
    # principal as InteractiveToken. Require the independent COM type below.
    legacy_system_xml = root.get('version') == '1.3' and xml_logon == 'InteractiveToken'
    if (len(actions) != 1 or len(root.findall('t:Actions/*', ns)) != 1
            or len(root.findall('t:Triggers/*', ns)) != 1 or len(principals) != 1
            or actions[0].findtext('t:Command', namespaces=ns) != str(executable)
            or actions[0].findtext('t:Arguments', namespaces=ns) != '--recover-staged-update ' + operation_id
            or principals[0].findtext('t:UserId', namespaces=ns) != 'S-1-5-18'
            or principals[0].findtext('t:RunLevel', namespaces=ns) != 'HighestAvailable'
            or logon_type != 5
            or (xml_logon not in (None, 'ServiceAccount') and not legacy_system_xml)
            or len(root.findall('t:Triggers/t:BootTrigger', ns)) != 1):
        _fail()


def _validate_recovery_inputs(paths, record):
    value = _read(_root(paths, record.binding.operation_id) / 'inputs.json')
    fields = {'schema_version','operation_id','owner','package_sha256','files','service_states','task_sha256','boot'}
    if (not isinstance(value, dict) or set(value) != fields or type(value['schema_version']) is not int
            or value['schema_version'] != 1 or value['operation_id'] != record.binding.operation_id
            or value['owner'] != record.owner or value['package_sha256'] != record.binding.new_release['package_sha256']
            or not isinstance(value['boot'], str) or not 0 < len(value['boot']) <= 128
            or not isinstance(value['files'], dict) or set(value['files']) != {
                'EndpointAgentSetup.exe','EndpointAgent.msi','EndpointAgent.release.json','Install-EndpointAgentCanary.ps1'}
            or not isinstance(value['service_states'], dict) or set(value['service_states']) != {
                'EndpointAgent','EndpointAgentUpdater','EndpointBrowserPolicy'}
            or any(item not in {'Running','Stopped','Absent'} for item in value['service_states'].values())):
        _fail()
    cache = paths.install_root.parent / 'installer-cache' / ('msi-' + value['package_sha256'])
    fence.assert_namespace_security(cache, include_self=True)
    for name, digest in value['files'].items():
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            _fail()
        leaf = cache / name
        fence.assert_state_security(leaf, secret=True)
        if hashlib.sha256(provenance._read(leaf, 768 * 1024 * 1024)).hexdigest() != digest:
            _fail()
    if value['files']['EndpointAgent.msi'] != value['package_sha256']:
        _fail()
    if not isinstance(value['task_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', value['task_sha256']):
        _fail()
    _validate_task(paths, record.binding.operation_id, cache / 'EndpointAgentSetup.exe', value['task_sha256'])
    return value


def _native_settled(paths):
    # The owner additionally performs a real empty MsiBegin/End barrier before
    # granting recover-staged-owner. An idle PID or absent fence is insufficient.
    from .compound_upgrade_plan import has_active_upgrade
    return fence.read_fence(paths) is None and not has_active_upgrade(paths)


def _verify_original_state(paths, record):
    from .staged_foundation_rollback import _verify_original_data, _verify_original_core
    if (provenance.verified_foundation_release(paths) != record.binding.old_release
            or paths.current_path.read_bytes() != record.binding.selected_before
            or (paths.previous_path.read_bytes() if paths.previous_path.exists() else None) != record.binding.previous_before):
        _fail()
    _verify_original_data(paths, record)
    _verify_original_core(paths, record)


def _verify_retained_setup_signature(paths, record):
    from .authenticode_timestamp import has_verified_timestamp
    from .native_setup_observer import _PUBLISHER

    digest = record.binding.new_release['package_sha256']
    setup = paths.install_root.parent / 'installer-cache' / f'msi-{digest}' / 'EndpointAgentSetup.exe'
    return has_verified_timestamp(setup, _PUBLISHER, cache_only=True)


def inspect_interrupted_source(paths, operation_id):
    """Verify the retained source without inferring the original MSI outcome."""
    from . import compound_upgrade_plan as compound, installer_data_security as data, msi_inventory
    from .staged_foundation_rollback import _assert_quiescent, _capture_request, _verify_original_core
    from .update_transaction import active_update_state

    record = state.read_staged_update(paths)
    if (record is None or record.binding.operation_id != operation_id
            or record.phase != 'switching' or record.attempt_id is not None
            or active_update_state(paths) is not None):
        _fail()
    binding = record.binding
    _validate_recovery_inputs(paths, record)
    attempt = _native_attempt(paths, record)
    if (attempt is None or attempt['schema_version'] != 2 or attempt['owner'] != record.owner
            or attempt['native_exit'] is not None):
        _fail()
    _assert_owner_dead(record.owner)

    authority = compound.inspect_recovery_authority(paths, binding.new_release)
    if (authority is None or authority.get('msi_outcome_unconfirmed') is not True
            or authority['parent_upgrade_id'] != authority['original_upgrade_id']
            or authority['transaction_id'] != operation_id
            or authority['old']['package'] != binding.old_release):
        _fail()
    root = fence.state_root(paths)
    compound_id = authority['parent_upgrade_id']
    history = root / 'upgrade-history' / compound_id
    for leaf in (history / 'ready.json', history / 'complete.json', root / 'native-continuation.json',
                 root / 'staged-rollback' / operation_id / 'plan.json'):
        try:
            leaf.lstat()
        except FileNotFoundError:
            continue
        _fail()

    # The ordinary recovery inspector can use a prepared backup for a torn
    # journal. This observation requires the exact live prepared plan itself.
    raw_plan = compound._read_bytes(root / 'upgrades' / compound_id / 'plan.json', secret=True)
    if hashlib.sha256(raw_plan).hexdigest() != authority['original_plan_sha256']:
        _fail()
    plan = read_json(raw_plan, compound._MAX_PLAN)
    if plan['schema_version'] != 1 or plan['phase'] != 'prepared' or plan['sequence'] != 0:
        _fail()

    old = fence.read_fence(paths)
    with fence.child_fence(operation_id):
        child = fence.read_fence(paths)
    if (old is None or old['phase'] not in {'msi-starting', 'msi-executing'} or old['startup_restored']
            or child is None or child['phase'] != 'msi-starting' or child['startup_restored']
            or not compound._unconfirmed_fence(old, plan['old'], 'uninstall', plan, starting_is_ambiguous=True)
            or not compound._unconfirmed_fence(child, plan['new'], 'install', plan, starting_is_ambiguous=True)):
        _fail()
    for helper in (*old['helpers'], *child['helpers']):
        _assert_owner_dead({'pid': helper['pid'], 'created': helper['creation_time']})

    if (not _verify_retained_setup_signature(paths, record)
            or msi_inventory.NativeMsi().product(binding.new_release['product_code']) != -1
            or provenance.verified_foundation_release(paths) != binding.old_release
            or provenance._selector(paths.current_path)[0] != binding.selected_before):
        _fail()
    previous = provenance._selector(paths.previous_path)[0] if provenance._present(paths.previous_path) else None
    if previous != binding.previous_before:
        _fail()
    _assert_quiescent(paths)
    _verify_original_core(paths, record)
    data.before_native(paths, _capture_request(paths, record))
    return {
        'operation_id': operation_id, 'native_attempt_id': attempt['attempt_id'], 'compound_id': compound_id,
        'binding_sha256': _binding_hash(record), 'original_plan_sha256': authority['original_plan_sha256'],
        'source_version': binding.old_release['version'], 'source_msi_sha256': binding.old_release['package_sha256'],
        'source_state': 'verified-retained', 'native_outcome': 'unconfirmed',
    }


def _native_attempt(paths, record):
    from . import staged_boot_marker as marker
    leaf = _root(paths, record.binding.operation_id) / 'reboot.json'
    if not leaf.exists():
        return None
    value = _read(leaf)
    legacy = {'schema_version','binding_sha256','native_exit','boot'}
    fields = legacy | {'attempt_id','owner'}
    if (not isinstance(value, dict) or type(value.get('schema_version')) is not int
            or value.get('binding_sha256') != _binding_hash(record)):
        _fail()
    if value['schema_version'] == 1:
        if (set(value) != legacy or type(value['native_exit']) is not int or value['native_exit'] not in (3010,1641)
                or not isinstance(value['boot'],str) or not 0 < len(value['boot']) <= 128):
            _fail()
        return value
    if (value['schema_version'] != 2 or set(value) != fields or not marker.valid_token(value['boot'])
            or (value['native_exit'] is not None and (type(value['native_exit']) is not int or value['native_exit'] not in (0,3010,1641)))):
        _fail()
    try:
        valid_attempt = isinstance(value['attempt_id'],str) and str(UUID(value['attempt_id'])) == value['attempt_id']
    except (ValueError,TypeError):
        valid_attempt = False
    if not valid_attempt:
        _fail()
    state._owner(value['owner'])
    return value


def begin_native_attempt(paths, operation_id, owner):
    from . import staged_boot_marker as marker
    from .companion_processes import stop_tray_companions
    from uuid import uuid4
    durable_state.installer_mutation_checkpoint(required=True)
    record = state.read_staged_update(paths)
    if record is None or record.binding.operation_id != operation_id or record.phase not in {'switching','native-settled','trial'}:
        _fail()
    _validate_recovery_inputs(paths, record)
    state._owner(owner)
    if owner != record.owner:
        _assert_owner_dead(record.owner)
    prior = _native_attempt(paths, record)
    if prior and prior['schema_version'] == 2 and prior['owner'] != owner:
        _assert_owner_dead(prior['owner'])
    # MSI checks file use before its deferred actions run. A native messaging
    # port can keep the installed Browser Bridge alive after Core has stopped.
    durable_state.installer_mutation_checkpoint(required=True)
    stop_tray_companions(paths, include_browser_bridge=True)
    durable_state.installer_mutation_checkpoint(required=True)
    # Publish unresolved BEFORE any new native attempt. Failed publication
    # leaves the old authoritative record intact and launches no native work.
    token = marker.capture(operation_id)
    value = {'schema_version':2, 'binding_sha256':_binding_hash(record),
             'attempt_id':str(uuid4()), 'owner':owner, 'native_exit':None, 'boot':token}
    _write(_root(paths, operation_id), 'reboot.json', value)
    return value['attempt_id']


def finish_native_attempt(paths, operation_id, native_exit, owner):
    from . import staged_boot_marker as marker
    durable_state.installer_mutation_checkpoint(required=True)
    record = state.read_staged_update(paths)
    if (record is None or record.binding.operation_id != operation_id or record.phase not in {'switching','native-settled','trial'}
            or type(native_exit) is not int or native_exit not in (0,3010,1641)):
        _fail()
    value = _native_attempt(paths, record)
    if (value is None or value['schema_version'] != 2 or value['owner'] != owner
            or value['native_exit'] not in (None,native_exit) or not marker.present(operation_id,value['boot'])):
        _fail()
    if native_exit == 0 and (not _native_settled(paths)
            or provenance.verified_foundation_release(paths) != record.binding.new_release):
        _fail()
    _write(_root(paths, operation_id), 'reboot.json', {**value,'native_exit':native_exit})


def record_reboot_required(paths, operation_id, native_exit, owner=None):
    record = state.read_staged_update(paths)
    if record is None or native_exit not in (3010,1641):
        _fail()
    finish_native_attempt(paths, operation_id, native_exit, owner or record.owner)


def reboot_pending(paths, record):
    from . import staged_boot_marker as marker
    value = _native_attempt(paths, record)
    if value is None:
        return False
    if value['schema_version'] == 1 or value['native_exit'] is None:
        return True
    return value['native_exit'] != 0 and marker.present(record.binding.operation_id,value['boot'])



def recover_staged_update(paths, operation_id, *, capability=None):
    """Admit a fresh owner; return an action, never pretend native work occurred."""
    durable_state.installer_mutation_checkpoint(required=True)
    record = state.read_staged_update(paths)
    if (record is None or record.binding.operation_id != operation_id or capability is None
            or capability['transaction_id'] != operation_id or capability['package'] != record.binding.new_release
            or capability['operation'] != 'install' or capability['recovery'] or capability['uninstall_finalization']):
        _fail()
    inputs = _validate_recovery_inputs(paths, record)
    _assert_owner_dead(record.owner)
    if not _native_settled(paths):
        _fail()
    root = _root(paths, operation_id, create=True)
    prior = root / 'owner.json'
    if prior.exists():
        saved = _read(prior)
        if saved.get('owner') != capability['owner']:
            _assert_owner_dead(saved['owner'])
    receipt = {'schema_version': 1, 'operation_id': operation_id, 'binding_sha256': _binding_hash(record),
               'original_owner': record.owner, 'owner': capability['owner']}
    if prior.exists():
        saved = _read(prior)
        if (not isinstance(saved, dict) or set(saved) != set(receipt)
                or any(saved[key] != receipt[key] for key in receipt if key != 'owner')):
            _fail()
        history = provenance._archive_directory(root, 'owners')
        name = hashlib.sha256(state._canonical(saved)).hexdigest() + '.json'
        leaf = history / name
        if leaf.exists():
            if _read(leaf) != saved:
                _fail()
        else:
            _write(history, name, saved)
    _write(root, 'owner.json', receipt)
    if record.phase in {'accepted', 'rolled-back'}:
        return record.phase
    if record.phase in {'preparing', 'prepared'}:
        _verify_original_state(paths, record)
        from .staged_candidate_payload import cancel_prepared_candidate
        cancel_prepared_candidate(paths, record)
        state.advance_staged_update(paths, operation_id, record.phase, 'rolled-back', safe_code='preparation_cancelled')
        return 'preparation-cancelled'
    attempt = _native_attempt(paths, record)
    if attempt and attempt['schema_version'] == 2 and attempt['native_exit'] is None:
        return 'rollback-required'
    if reboot_pending(paths, record):
        return 'reboot-required'
    from . import staged_boot_marker as marker
    captured_boot = inputs.get('boot')
    post_boot = marker.valid_token(captured_boot) and not marker.present(operation_id,captured_boot)
    if record.phase in {'switching','native-settled','trial'} and not post_boot:
        return 'rollback-required'
    if record.phase == 'trial':
        # A confirmed new boot gets a new request/attempt and a fresh handshake.
        record = state._write(paths, replace(record, phase='native-settled', sequence=record.sequence + 1, attempt_id=None))
    if record.phase in {'switching','native-settled'}:
        return 'trial-required'
    return 'recovery-required'


def companion_restore_decisions(before, sessions):
    if not isinstance(before, list) or len(before) > 64 or not isinstance(sessions, list):
        _fail()
    result = []
    for item in before:
        if (not isinstance(item, dict) or set(item) != {'role','session_id','sid'}
                or item['role'] not in {'sensor','tray'} or type(item['session_id']) is not int
                or item['session_id'] <= 0 or not isinstance(item['sid'], str)):
            _fail()
        if any(session.get('session_id') == item['session_id'] and session.get('sid') == item['sid'] for session in sessions):
            result.append(item)
    return result


def wait_for_original_owner(owner, *, timeout_seconds):
    """The hidden watchdog retains one exact original handle until signalled."""
    import win32api, win32event, win32process
    try:
        handle = win32api.OpenProcess(0x00101000, False, owner['pid'])
    except win32api.error as error:
        if error.winerror == 87:
            return
        raise
    try:
        # GetProcessTimes returns a datetime through pywin32; use the same raw
        # FILETIME representation as the authenticated capability instead.
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
        kernel.GetProcessTimes.restype = wintypes.BOOL
        times = [ctypes.c_uint64() for _ in range(4)]
        if not kernel.GetProcessTimes(int(handle), *[ctypes.byref(value) for value in times]):
            _fail()
        if times[0].value != owner['created']:
            return
        if win32event.WaitForSingleObject(handle, int(timeout_seconds * 1000)) != win32event.WAIT_OBJECT_0:
            _fail()
    finally:
        handle.Close()


def execute_staged_recovery_phase(client, paths):
    cap = client.capability
    record = state.read_staged_update(paths)
    if (record is None or cap['transaction_id'] != record.binding.operation_id
            or cap['package'] != record.binding.new_release or cap['operation'] != 'install'
            or cap['recovery'] or cap['uninstall_finalization'] or 'compound' in cap
            or 'staged_rollback' in cap or 'recovery_parent' in cap):
        _fail()
    if client.phase == 'restore-staged-companions' and record.phase == 'accepted':
        from .native_setup_continuation import execute_native_continuation
        return execute_native_continuation(client, paths)
    if client.phase == 'inspect-staged-recovery':
        inputs = _validate_recovery_inputs(paths, record)
        _assert_owner_dead(record.owner)
        result = {'operation_id': record.binding.operation_id, 'phase': record.phase,
                  'old_release': record.binding.old_release, 'service_states': inputs['service_states']}
    else:
        with durable_state.installer_mutation_checkpoints(client.checkpoint):
            if client.phase == 'recover-staged-owner':
                action = recover_staged_update(paths, record.binding.operation_id, capability=cap)
                result = {'operation_id': record.binding.operation_id, 'action': action}
            elif client.phase == 'restore-staged-companions':
                if not owner_authorized(paths, record, cap['owner']):
                    _fail()
                result = {'operation_id': record.binding.operation_id, **restore_staged_companions(paths, record.binding.operation_id)}
            elif client.phase in {'record-staged-reboot-3010','record-staged-reboot-1641'}:
                record_reboot_required(paths, record.binding.operation_id, int(client.phase.rsplit('-', 1)[1]), cap['owner'])
                result = {'operation_id': record.binding.operation_id, 'result': 'reboot-required'}
            elif client.phase == 'record-staged-native-start':
                attempt = begin_native_attempt(paths, record.binding.operation_id, cap['owner'])
                result = {'operation_id': record.binding.operation_id, 'result': 'native-attempt-unresolved', 'attempt_id': attempt}
            elif client.phase == 'record-staged-native-success':
                finish_native_attempt(paths, record.binding.operation_id, 0, cap['owner'])
                result = {'operation_id': record.binding.operation_id, 'result': 'native-attempt-settled'}
            else:
                _fail()
    client.request('complete', result)
    return result


_COMPANIONS = {'sensor': 'EndpointUserSensor.exe', 'tray': 'EndpointAgentTray.exe'}


def _tray_bootloader_pair(processes):
    """Only one observed parent/child pair is one PyInstaller Tray instance.

    WMI parent PIDs can be reused. Compare complete creation timestamps as well;
    incomplete WMI dates or an ambiguous tree must retain duplicate evidence.
    The caller groups only identical executable, session and owner SID records.
    """
    from datetime import datetime, timedelta
    if (len(processes) != 2 or len({row['pid'] for row in processes}) != 2
            or any(row['pid'] <= 0 or row['parent'] < 0 or row['parent'] == row['pid'] for row in processes)):
        return False
    children = [row for row in processes if any(
        row['parent'] == other['pid'] for other in processes if other is not row)]
    if len(children) != 1:
        return False
    child = children[0]
    parent = next(row for row in processes if row is not child)
    def created(row):
        value = row['created']
        if not isinstance(value, str) or not re.fullmatch(r'[0-9]{14}\.[0-9]{6}[+-][0-9]{3}', value):
            raise ValueError('incomplete WMI birth time')
        local = datetime.strptime(value[:21], '%Y%m%d%H%M%S.%f')
        return local - timedelta(minutes=int(value[21:]))
    try:
        return parent['pid'] > 0 and child['pid'] > 0 and created(parent) <= created(child)
    except (ValueError, OverflowError):
        return False


def _probe_companions(paths):
    import win32com.client
    service = win32com.client.GetObject('winmgmts:root\\cimv2')
    rows = service.ExecQuery("SELECT * FROM Win32_Process WHERE Name='EndpointUserSensor.exe' OR Name='EndpointAgentTray.exe'")
    expected = {os.path.normcase(str(paths.install_root / filename)): role for role, filename in _COMPANIONS.items()}
    result = []
    groups = {}
    for process in rows:
        if not process.ExecutablePath or os.path.normcase(process.ExecutablePath) not in expected:
            continue
        session = int(process.SessionId)
        if session <= 0:
            continue
        output = process.ExecMethod_('GetOwnerSid')
        if int(output.Properties_('ReturnValue').Value) != 0:
            _fail()
        sid = str(output.Properties_('Sid').Value)
        item = {'role': expected[os.path.normcase(process.ExecutablePath)], 'session_id': session, 'sid': sid}
        result.append(item)
        key = item['role'], session, sid
        groups.setdefault(key, []).append({'pid': int(process.ProcessId),
            'parent': int(process.ParentProcessId), 'created': process.CreationDate})
    companion_restore_decisions(result, [])  # validate strict bounded records
    logical = []
    for (role, session, sid), processes in groups.items():
        count = 1 if role == 'tray' and _tray_bootloader_pair(processes) else len(processes)
        logical.extend({'role': role, 'session_id': session, 'sid': sid} for _ in range(count))
    return logical


def prepare_staged_companions(paths, binding):
    """Persist cancellation evidence before publishing the reservation."""
    durable_state.installer_mutation_checkpoint(required=True)
    binding_sha256 = hashlib.sha256(state._canonical(state._binding_value(binding))).hexdigest()
    root = _root(paths, binding.operation_id, create=True)
    path = root / 'companions.json'
    if path.exists():
        value = _read(path)
        if value['binding_sha256'] != binding_sha256:
            _fail()
        return
    value = {'schema_version': 1, 'binding_sha256': binding_sha256, 'before': _probe_companions(paths)}
    _write(root, 'companions.json', value)


def capture_staged_companions(paths, operation_id):
    record = state.read_staged_update(paths)
    if record is None or record.binding.operation_id != operation_id or record.phase != 'preparing':
        _fail()
    prepare_staged_companions(paths, record.binding)


def _active_sessions():
    import win32ts, win32security
    result = []
    for session in win32ts.WTSEnumerateSessions():
        session_id = session['SessionId']
        if session_id <= 0 or session['State'] not in (win32ts.WTSActive, win32ts.WTSDisconnected):
            continue
        user = win32ts.WTSQuerySessionInformation(None, session_id, win32ts.WTSUserName)
        domain = win32ts.WTSQuerySessionInformation(None, session_id, win32ts.WTSDomainName)
        if not user:
            continue
        sid, *_ = win32security.LookupAccountName(None, domain + '\\' + user)
        result.append({'session_id': session_id, 'sid': win32security.ConvertSidToStringSid(sid)})
    return result


def _restore_companion_task(paths, operation_id, item):
    """A password-free existing interactive token; never a SYSTEM GUI process."""
    import win32com.client
    import win32security
    if item not in companion_restore_decisions([item], _active_sessions()):
        return False
    scheduler = win32com.client.Dispatch('Schedule.Service'); scheduler.Connect()
    folder = scheduler.GetFolder('\\')
    name = 'EndpointCompanionRestore-' + operation_id + '-' + item['role'] + '-' + str(item['session_id'])
    definition = scheduler.NewTask(0)
    # ScheduledTasks rejects a literal user SID on supported domain clients.
    # Resolve the account but keep the original SID/session as launch authority.
    name_part, domain, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(item['sid']))
    account = domain + '\\' + name_part if domain else name_part
    resolved, *_ = win32security.LookupAccountName(None, account)
    if win32security.ConvertSidToStringSid(resolved) != item['sid']:
        _fail()
    definition.Principal.UserId = account
    definition.Principal.LogonType = 3  # TASK_LOGON_INTERACTIVE_TOKEN
    definition.Principal.RunLevel = 0  # TASK_RUNLEVEL_LUA
    definition.Settings.Enabled = True
    definition.Settings.DisallowStartIfOnBatteries = False
    definition.Settings.StopIfGoingOnBatteries = False
    definition.Settings.ExecutionTimeLimit = 'PT0S'
    definition.Settings.MultipleInstances = 2  # IgnoreNew also bounds retained launcher retries.
    action = definition.Actions.Create(0)
    action.Path = str(paths.install_root / _COMPANIONS[item['role']])
    action.Arguments = ''
    security = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;' + item['sid'] + ')'
    durable_state.installer_mutation_checkpoint(required=True)
    try:
        # Never replace a task by name. A crash may leave our exact protected
        # registration; only full readback below authorizes its reuse.
        task = folder.RegisterTaskDefinition(name, definition, 2, account, None, 3, security)
    except Exception:
        try:
            task = folder.GetTask(name)
        except Exception:
            return False
    _validate_companion_launcher(task, paths, item)
    try:
        if item not in companion_restore_decisions([item], _active_sessions()):
            return False
        durable_state.installer_mutation_checkpoint(required=True)
        task.RunEx(None, 4, item['session_id'], '')  # TASK_RUN_USE_SESSION_ID
        return True
    finally:
        # Deleting the launcher registration does not stop its interactive process.
        durable_state.installer_mutation_checkpoint(required=True)
        folder.DeleteTask(name, 0)


def _validate_companion_launcher(task, paths, item):
    from xml.etree import ElementTree as ET
    import win32security
    xml = ET.fromstring(task.Xml)
    actions = xml.findall('{*}Actions/{*}Exec')
    principal = task.Definition.Principal
    if (len(xml.findall('{*}Principals/{*}Principal')) != 1
            or principal.LogonType != 3 or principal.RunLevel != 0
            or xml.findall('{*}Triggers/*') or task.Definition.Settings.MultipleInstances != 2
            or len(actions) != 1 or len(xml.findall('{*}Actions/*')) != 1
            or actions[0].findtext('{*}Command') != str(paths.install_root / _COMPANIONS[item['role']])
            or actions[0].findtext('{*}Arguments') not in (None, '')
            or actions[0].findtext('{*}WorkingDirectory') not in (None, '')):
        _fail()
    user_id = xml.findtext('{*}Principals/{*}Principal/{*}UserId', default='')
    if user_id != item['sid']:
        # Server 2012 R2 can export interactive launchers as schema 1.2 with a
        # qualified account name. Resolve it back to the captured session SID.
        domain, _, user = user_id.partition('\\')
        if xml.get('version') != '1.2' or not domain or not user or '\\' in user:
            _fail()
        try:
            sid, _, account_type = win32security.LookupAccountName(None, user_id)
        except win32security.error:
            _fail()
        if account_type != win32security.SidTypeUser or win32security.ConvertSidToStringSid(sid) != item['sid']:
            _fail()
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(task.GetSecurityDescriptor(7), 1)
    owner, acl = descriptor.GetSecurityDescriptorOwner(), descriptor.GetSecurityDescriptorDacl()
    admins = {'S-1-5-18', 'S-1-5-32-544'}
    if owner is None or acl is None or win32security.ConvertSidToStringSid(owner) not in admins:
        _fail()
    for index in range(acl.GetAceCount()):
        kind, mask, sid = acl.GetAce(index)
        sid = win32security.ConvertSidToStringSid(sid)
        # pywin32 returns the DWORD as signed when GENERIC_READ is set.
        mask &= 0xFFFFFFFF
        if kind[0] != 0 or sid not in admins | {item['sid']} or (sid == item['sid'] and mask & ~0xA01200A9):
            _fail()


def restore_expected_companions(paths, operation_id, *, checkpoint, timeout_seconds=20):
    """Accepted native payload needs both roles, including previously absent ones.

    A RunEx request is never running proof. Only the original matching SID and
    session with the installed executable path can satisfy the bounded probe.
    The caller holds verified Foundation bytes throughout this operation.
    """
    import time
    sessions = _active_sessions()
    if len(sessions) > 32:
        _fail()
    expected = [{'role': role, **session} for session in sessions for role in _COMPANIONS]
    companion_restore_decisions(expected, sessions)
    if not expected:
        return 'not-required'
    for item in expected:
        checkpoint()
        if not companion_restore_decisions([item], _active_sessions()):
            continue
        if item not in _probe_companions(paths):
            if not _restore_companion_task(paths, operation_id, item):
                if companion_restore_decisions([item], _active_sessions()):
                    _fail()
    deadline = time.monotonic() + timeout_seconds
    while True:
        checkpoint()
        required = companion_restore_decisions(expected, _active_sessions())
        if not required:
            return 'session-unavailable'
        running = _probe_companions(paths)
        if all(running.count(item) == 1 for item in required):
            return 'running'
        if time.monotonic() >= deadline:
            _fail()
        time.sleep(0.2)


def _service_outcomes(paths, record):
    import win32serviceutil, win32service
    inputs = _read(_root(paths, record.binding.operation_id) / 'inputs.json')
    result = {}
    for name, before in inputs['service_states'].items():
        if before != 'Running':
            result[name] = 'not-required'
            continue
        try:
            result[name] = 'running' if win32serviceutil.QueryServiceStatus(name)[1] == win32service.SERVICE_RUNNING else 'not-running'
        except Exception:
            result[name] = 'unavailable'
    return result


def _verified_companion_files(paths, record):
    from .staged_foundation_rollback import _resolve_media, _read_expected_media
    from .legacy_foundation_upgrade import canonical_release, verified_rollback_foundation_bytes
    from . import msi_inventory
    release = record.binding.new_release if record.phase == 'accepted' else record.binding.old_release
    relative = 'packages/' + release['package_sha256'] + '/EndpointAgent.msi'
    if not (fence.state_root(paths) / relative).exists():
        # Genuine legacy media may live in the original retained archive.
        relative = _resolve_media(paths, record)['old']['relative_path']
    expected = _read_expected_media(paths, {'relative_path': relative, 'release': release})
    if provenance.verified_foundation_release(paths) != release:
        _fail()
    return (verified_rollback_foundation_bytes(paths, expected) if canonical_release(release) is not None
            else msi_inventory.verified_foundation_bytes(expected, paths.install_root))


def restore_staged_companions(paths, operation_id):
    record = state.read_staged_update(paths)
    if record is None or record.binding.operation_id != operation_id or record.phase not in {'accepted','rolled-back'}:
        _fail()
    value = _read(_root(paths, operation_id) / 'companions.json')
    if (not isinstance(value, dict) or set(value) != {'schema_version','binding_sha256','before'}
            or type(value['schema_version']) is not int or value['schema_version'] != 1
            or value['binding_sha256'] != _binding_hash(record)):
        _fail()
    decisions = companion_restore_decisions(value['before'], _active_sessions())
    result = {'services': _service_outcomes(paths, record), 'users': 'not-required'}
    if value['before'] and not decisions:
        result['users'] = 'session-unavailable'
    elif decisions:
        from .msi_inventory import ProvenanceConflict
        body_completed = False
        try:
            with _verified_companion_files(paths, record):
                already = _probe_companions(paths)
                launched = [item in already or _restore_companion_task(paths, operation_id, item) for item in decisions]
                body_completed = True
        except ProvenanceConflict:
            if not body_completed:
                raise
            # A completed launch does not waive the post-use identity guard.
            # Reacquire the complete native/byte/pin proof once, without replaying
            # any launch. Persistent failure still propagates and keeps recovery.
            with _verified_companion_files(paths, record):
                pass
        result['users'] = 'launch-requested' if all(launched) else 'deferred'
    return result
