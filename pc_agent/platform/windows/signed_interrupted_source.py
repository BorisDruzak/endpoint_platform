"""Restore the verified source of a staged switch with an unknown MSI result.

The executable embeds the scope for one machine and one interrupted attempt.
Its separate receipt records source restoration. The MSI outcome stays unknown.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import sys
from uuid import UUID

from endpoint_contracts.runtime_payload import read_json
from . import compound_upgrade_plan as compound, durable_state as durable
from . import installer_data_security as data, installer_fence as fence
from . import installation_provenance as provenance, msi_inventory
from . import staged_candidate_payload as candidate, staged_recovery as recovery
from . import staged_update_state as stage
from .authenticode_timestamp import has_verified_timestamp
from .installer_transaction_bridge import InstallerServices, NativeIdentity, _read_capability
from .native_setup_observer import _PUBLISHER
from .signed_native_recovery import _machine, _witness_msi_settlement
from .staged_foundation_rollback import _capture_request, _verify_original_core
from .update_paths import WindowsUpdatePaths
from .update_transaction import _windows_transaction, active_update_state


_SOURCE_RESTORED = 'interrupted_source_restored'
_LIMIT = 65536


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _read_hashed(path, digest, *, secret=False):
    raw = compound._read_bytes(path, secret=secret, maximum=_LIMIT)
    _require(sha256(raw).hexdigest() == digest, 'RESTORE_RECORD_CHANGED')
    return raw


def _same_record(path, raw):
    return (provenance._present(path)
            and compound._read_bytes(path, maximum=_LIMIT) == raw)


def _copy_record(archive, name, raw):
    path = archive / name
    if provenance._present(path):
        _require(_same_record(path, raw), 'RESTORE_ARCHIVE_CHANGED')
        return
    durable.write_bytes_atomic(path, raw, trusted_root=archive, max_bytes=_LIMIT, protect=fence.protect_state)


def _read_predecessor(paths, scope, package):
    root = fence.state_root(paths)
    plan_root = root / 'upgrades' / scope['compound']
    if 'predecessor_sha256' not in scope:
        _require('predecessor_barrier_sha256' not in scope
                 and not provenance._present(plan_root / 'predecessor.json'), 'RESTORE_PREDECESSOR_INVALID')
        return None
    raw = _read_hashed(plan_root / 'predecessor.json', scope['predecessor_sha256'], secret=True)
    previous = read_json(raw, _LIMIT)
    predecessor_id = previous.get('upgrade_id')
    compound._uuid(predecessor_id)
    _require(predecessor_id != scope['compound'], 'RESTORE_PREDECESSOR_INVALID')
    history = root / 'upgrade-history' / predecessor_id
    barrier = _read_hashed(history / 'barrier.json', scope['predecessor_barrier_sha256'])
    committed = compound.committed_marker(paths, barrier=read_json(barrier, _LIMIT))
    _require(committed == previous
             and previous['new_package_sha256'] == package['package_sha256']
             and previous['successor_product_code'] == package['product_code']
             and previous['source_revision'] == package['source_revision'],
             'RESTORE_PREDECESSOR_INVALID')
    return barrier


def _interrupted_history(root, archive, compound_id, predecessor, *, resumed):
    active = root / 'upgrade-history'
    archived = archive / 'upgrade-history'
    if predecessor is not None:
        _require(not provenance._present(archived), 'RESTORE_HISTORY_CHANGED')
        return active / compound_id
    live = provenance._present(active)
    _require(live != provenance._present(archived) and (live or resumed), 'RESTORE_HISTORY_CHANGED')
    history = active if live else archived
    fence.assert_state_security(history)
    _require({entry.relative_to(history).as_posix() for entry in history.rglob('*')}
             == {compound_id, f'{compound_id}/barrier.json'}, 'RESTORE_HISTORY_CHANGED')
    return history / compound_id


def _barrier_restored(path, predecessor):
    return not provenance._present(path) if predecessor is None else _same_record(path, predecessor)


def _require_no_pending_replacement(paths):
    import winreg

    roots = (str(paths.install_root.parent).casefold(), str(paths.updates_root.parent.parent).casefold())
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Session Manager',
                       access=winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        for name in ('PendingFileRenameOperations', 'PendingFileRenameOperations2'):
            try:
                values, kind = winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            _require(kind == winreg.REG_MULTI_SZ, 'RESTORE_REBOOT_STATE_INVALID')
            for value in values:
                path = value.casefold().replace('/', '\\')
                _require(not any(root in path for root in roots), 'RESTORE_ENDPOINT_REBOOT_PENDING')


def _verify_source(paths, original, scope):
    operation = original.binding.operation_id
    attempt = recovery._native_attempt(paths, original)
    recovery._assert_owner_dead(original.owner)
    _require(attempt is not None and attempt['schema_version'] == 2 and attempt['owner'] == original.owner
             and attempt['attempt_id'] == scope['attempt']
             and attempt['native_exit'] is None and active_update_state(paths) is None
             and recovery._verify_retained_setup_signature(paths, original), 'RESTORE_ATTEMPT_CHANGED')
    binding = original.binding
    _require(provenance.verified_foundation_release(paths) == binding.old_release
             and msi_inventory.NativeMsi().product(binding.new_release['product_code']) == -1,
             'RESTORE_PRODUCTS_CHANGED')
    _verify_original_core(paths, original)
    _require(provenance._selector(paths.current_path)[0] == binding.selected_before
             and (provenance._selector(paths.previous_path)[0] if provenance._present(paths.previous_path)
                  else None) == binding.previous_before, 'RESTORE_SELECTORS_CHANGED')
    data.before_native(paths, _capture_request(paths, original))
    _require_no_pending_replacement(paths)
    _require(not provenance._present(fence.state_root(paths) / 'native-continuation.json')
             and not provenance._present(fence.state_root(paths) / 'staged-rollback' / operation / 'plan.json'),
             'RESTORE_COMPETING_RECOVERY')


def _restore_candidate(paths, original, *, apply):
    directory, private, published, package = candidate._paths(paths, original)
    expected = msi_inventory.read_expected_package(package.with_name('EndpointAgent.msi'),
                                                  original.binding.new_release)
    phase = candidate._journal(directory, original)
    public = provenance._present(published)
    _require(phase in {'published', 'cancelling', 'cancelled'}
             and public != provenance._present(private) and (phase == 'cancelling' or public == (phase == 'published')),
             'RESTORE_CANDIDATE_CHANGED')
    candidate._verify(published if public else private, expected)
    if apply and phase != 'cancelled':
        if public:
            candidate._write(directory, original, 'cancelling')
            durable.durable_rename_directory(published, private, trusted_root=paths.install_root.parent)
        candidate._verify(private, expected)
        candidate._write(directory, original, 'cancelled')


def _verify_service_sids(services, expected):
    actual = services.service_sids()
    if expected is None:
        expected = dict.fromkeys(actual, 1)
    _require(actual == expected, 'RESTORE_SERVICE_SID_CHANGED')


def _restore(paths, scope, owner, *, apply):
    operation = scope['operation']
    root = fence.state_root(paths)
    plan_root = root / 'upgrades' / scope['compound']
    archive = root / 'signed-interrupted-source' / operation
    checkpoint = archive / 'verified-before.json'
    completed_path = archive / 'source-restored.json'
    resumed = provenance._present(checkpoint)
    old_fence = root / 'transaction.json'
    child_fence = root / 'children' / operation / 'transaction.json'
    staged_main = root / 'staged-update.json'
    staged_copy = root / 'staged-update-recovery.json'
    upgrade_path = root / 'upgrade.json'
    plan = read_json(_read_hashed(plan_root / 'plan.json', scope['plan_sha256'], secret=True), _LIMIT)
    capability = _read_capability(paths, plan['new']['session_id'])
    compound.validate_bound_plan(plan, capability)
    barrier = _read_predecessor(paths, scope, plan['old']['package'])
    history = _interrupted_history(root, archive, scope['compound'], barrier, resumed=resumed)
    _require(plan['phase'] == 'prepared' and plan['new']['transaction_id'] == operation
             and plan['upgrade_id'] == scope['compound']
             and not any(provenance._present(history / name) for name in ('ready.json', 'complete.json')),
             'RESTORE_PLAN_CHANGED')
    _require(compound._read(history / 'barrier.json', maximum=4096) == compound._barrier(plan),
             'RESTORE_BARRIER_CHANGED')
    receipt = {'schema_version': 1, 'operation_id': operation, 'compound_id': scope['compound'],
               'native_attempt_id': scope['attempt'], 'source_version': plan['old']['package']['version'],
               'source_msi_sha256': plan['old']['package']['package_sha256'],
               'native_outcome': 'unconfirmed', 'scope_sha256': sha256(stage._canonical(scope)).hexdigest()}
    if resumed:
        _require(compound._read(checkpoint) == receipt, 'RESTORE_CHECKPOINT_CHANGED')
    else:
        evidence = recovery.inspect_interrupted_source(paths, operation)
        _require(evidence['native_attempt_id'] == scope['attempt'] and evidence['compound_id'] == scope['compound']
                 and evidence['original_plan_sha256'] == scope['plan_sha256'], 'RESTORE_ATTEMPT_CHANGED')

    records = {
        'transaction.json': (old_fence, scope['old_fence_sha256']),
        'child-transaction.json': (child_fence, scope['child_fence_sha256']),
        'upgrade.json': (upgrade_path, scope['active_barrier_sha256']),
        'staged-update.json': (staged_main, scope['stage_sha256']),
        'staged-update-recovery.json': (staged_copy, scope['stage_copy_sha256']),
    }
    source_records = {name: _read_hashed(archive / name if resumed else live, digest)
                      for name, (live, digest) in records.items()}
    _require(read_json(source_records['upgrade.json'], _LIMIT) == compound._barrier(plan),
             'RESTORE_BARRIER_CHANGED')
    original = stage._decode_record(read_json(source_records['staged-update.json'], _LIMIT))
    _require(original == stage._decode_record(read_json(source_records['staged-update-recovery.json'], _LIMIT))
             and original.owner == plan['owner'] and original.phase == 'switching'
             and original.binding.operation_id == operation, 'RESTORE_STAGE_CHANGED')
    rolling = replace(original, phase='rolling-back', sequence=original.sequence + 1)
    restored = replace(rolling, phase='rolled-back', sequence=rolling.sequence + 1, safe_code=_SOURCE_RESTORED)
    current, mirror = (stage._read_record_path(path) for path in (staged_main, staged_copy))
    _require((current, mirror) in ((original, original), (original, rolling), (rolling, rolling),
                                   (rolling, restored), (restored, restored)), 'RESTORE_STAGE_CHANGED')
    _require(_same_record(upgrade_path, source_records['upgrade.json'])
             or (resumed and _barrier_restored(upgrade_path, barrier)), 'RESTORE_BARRIER_CHANGED')
    for name, path in (('transaction.json', old_fence), ('child-transaction.json', child_fence)):
        _require(_same_record(path, source_records[name]) or (resumed and not provenance._present(path)),
                 'RESTORE_FENCE_CHANGED')
    inputs = recovery._validate_recovery_inputs(paths, original)
    sid_path = plan_root / 'source-service-sids.json'
    expected_sids = None
    sid_present = provenance._present(sid_path)
    sid_pinned = 'source_service_sids_sha256' in scope
    _require(not sid_pinned or sid_present, 'RESTORE_RECORD_CHANGED')
    if sid_present:
        if sid_pinned:
            raw = _read_hashed(sid_path, scope['source_service_sids_sha256'], secret=True)
            sid_record = read_json(raw, _LIMIT)
        else:
            sid_record = compound._read(sid_path, secret=True)
        _require(isinstance(sid_record, dict) and set(sid_record) == {'barrier', 'services'}
                 and sid_record['barrier'] == compound._barrier(plan)
                 and isinstance(sid_record['services'], dict)
                 and set(sid_record['services']) == {'EndpointAgent', 'EndpointAgentUpdater', 'EndpointBrowserPolicy'}
                 and all(type(value) is int and value in {1, 3} for value in sid_record['services'].values()),
                 'RESTORE_SERVICE_SID_CHANGED')
        expected_sids = sid_record['services']
    if provenance._present(completed_path):
        _require(compound._read(completed_path) == receipt, 'RESTORE_COMPLETION_CHANGED')
        _require(current in (rolling, restored) and _barrier_restored(upgrade_path, barrier)
                 and not provenance._present(child_fence),
                 'RESTORE_STAGE_CHANGED')
        fence.assert_launch_allowed(paths)
        _verify_source(paths, original, scope)
        with InstallerServices(paths, include_browser=True) as services:
            _verify_service_sids(services, expected_sids)
        if current == rolling:
            if not apply:
                return {**receipt, 'source_state': 'verified-retained'}, inputs
            stage._write(paths, restored)
        return {**receipt, 'source_state': 'launchable'}, inputs

    _require(current in (original, rolling) and mirror != restored, 'RESTORE_COMPLETION_MISSING')
    _witness_msi_settlement()
    _verify_source(paths, original, scope)
    _restore_candidate(paths, original, apply=False)
    startup = {**plan['service_startup'], 'EndpointBrowserPolicy': plan['browser_startup']}
    with InstallerServices(paths, include_browser=True, checkpoint=owner.assert_alive) as services:
        actual = services.snapshot()
        _require(all(actual[name] == (None if value is None else {**value, 'start_type': 4})
                     or (resumed and actual[name] == value) for name, value in startup.items()),
                 'RESTORE_STARTUP_CHANGED')
        services.restore_service_sids(expected_sids, apply=False)
        if not apply:
            return {**receipt, 'source_state': 'verified-retained'}, inputs
        provenance._archive_directory(provenance._archive_directory(root, archive.parent.name), operation)
        for name, raw in source_records.items():
            _copy_record(archive, name, raw)
        compound._immutable_json(checkpoint, receipt)
        if current == original:
            stage._write(paths, rolling)
        _restore_candidate(paths, original, apply=True)
        _verify_source(paths, original, scope)
        services.restore_service_sids(expected_sids, apply=True)
        services.restore_original(startup)
        # Verify the final registration after all SCM writes, while the
        # protected fence still prevents the restored source from launching.
        _verify_service_sids(services, expected_sids)
        if barrier is None:
            if history.parent == root / 'upgrade-history':
                durable.durable_rename_directory(history.parent, archive / 'upgrade-history', trusted_root=root)
            durable.durable_unlink(upgrade_path, trusted_root=root, missing_ok=True)
        elif not _same_record(upgrade_path, barrier):
            durable.write_bytes_atomic(upgrade_path, barrier, trusted_root=root, max_bytes=4096,
                                       protect=fence.protect_state)
        for path in (child_fence, old_fence):
            durable.durable_unlink(path, trusted_root=root, missing_ok=True)
        fence.assert_launch_allowed(paths)
        compound._immutable_json(completed_path, receipt)
        stage._write(paths, restored)
    return {**receipt, 'source_state': 'launchable'}, inputs


def _start_source(paths, operation, service_states):
    import win32serviceutil

    for name in ('EndpointBrowserPolicy', 'EndpointAgent', 'EndpointAgentUpdater'):
        if service_states[name] == 'Running':
            if win32serviceutil.QueryServiceStatus(name)[1] == 1:
                win32serviceutil.StartService(name)
            win32serviceutil.WaitForServiceStatus(name, 4, 45)
    return recovery.restore_staged_companions(paths, operation)


def _canonical_dmi_uuid(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = UUID(value)
    except ValueError:
        return None
    canonical = str(parsed)
    if canonical != value.lower() or parsed.int in {0, (1 << 128) - 1}:
        return None
    return canonical


def _verify_dmi_uuid(expected):
    _require(expected is not None and _canonical_dmi_uuid(expected) == expected, 'RESTORE_DMI_SCOPE_INVALID')
    try:
        from pywintypes import com_error
        from win32com.client import GetObject
    except ImportError:
        raise ValueError('RESTORE_DMI_UNAVAILABLE') from None

    try:
        service = GetObject(r'winmgmts:\\.\root\cimv2')
        rows = iter(service.ExecQuery('SELECT UUID FROM Win32_ComputerSystemProduct'))
        row = next(rows, None)
        actual = _canonical_dmi_uuid(row.UUID) if row is not None else None
        end = object()
        ambiguous = next(rows, end) is not end
    except (com_error, AttributeError, OSError, TypeError, ValueError):
        raise ValueError('RESTORE_DMI_UNAVAILABLE') from None
    _require(actual is not None and not ambiguous, 'RESTORE_DMI_UNAVAILABLE')
    _require(actual == expected, 'RESTORE_DMI_CHANGED')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('check', 'restore'))
    mode = parser.parse_args().mode
    _require(getattr(sys, 'frozen', False) and has_verified_timestamp(Path(sys.executable), _PUBLISHER),
             'RESTORE_SIGNED_IMAGE_REQUIRED')
    scope = read_json((Path(sys._MEIPASS) / 'interrupted-source-scope.json').read_bytes(), _LIMIT)
    _require(_machine() == scope['machine'], 'RESTORE_MACHINE_CHANGED')
    if 'dmi_uuid' in scope:
        _verify_dmi_uuid(scope['dmi_uuid'])
    for name in ('operation', 'attempt', 'compound'):
        compound._uuid(scope[name])
    paths = WindowsUpdatePaths.production()
    identity = NativeIdentity(os.getpid())
    try:
        _require(identity.value['sid'] == 'S-1-5-18', 'RESTORE_SYSTEM_REQUIRED')
        with _windows_transaction(0), durable.installer_mutation_checkpoints(identity.assert_alive):
            result, inputs = _restore(paths, scope, identity, apply=mode == 'restore')
        if mode == 'restore':
            with durable.installer_mutation_checkpoints(identity.assert_alive):
                result['runtime'] = _start_source(paths, scope['operation'], inputs['service_states'])
        print(stage._canonical(result).decode('utf-8'), flush=True)
        return 0
    finally:
        identity.close()
