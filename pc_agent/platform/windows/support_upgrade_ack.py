"""Passive registration of Support prepared by the original Console Setup."""
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import re
import sys
from uuid import UUID

from endpoint_contracts.runtime_payload import read_json
from . import durable_state, installer_fence
from .installation_lifecycle import _identity, outbox_for
from .msi_inventory import _file_sha256
from .support_access import AcceptedSupportUpgrade
from .support_bootstrap import assert_bootstrap_file, reject_links
from .update_paths import WindowsUpdatePaths
from .update_transaction import active_update_state, update_transaction


_PREFIX = 'EndpointSupportUpgrade-'
_SCHEMA = 'endpoint_windows_support_upgrade_v1'
_GRACE = timedelta(minutes=20)
_MAX_ACK_CLOCK_LEAD = timedelta(seconds=5)
_MAX_INTENT = 16384
_PRIVATE = ('device-credential', 'enrollment-identity.json', 'endpoint-origin', 'endpoint-ca.crt')
_HASH = re.compile(r'[0-9a-f]{64}')
_INTENT_IDS = ('installation_event_id', 'assignment_id', 'attempt_id', 'transaction_id', 'device_id')
_INTENT_HASHES = ('msi_sha256', 'setup_sha256')


def _canonical_id(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def _instant(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError('SUPPORT_UPGRADE_TIME_INVALID')
    return result.astimezone(UTC)


def _protected_json(path, limit):
    reject_links(path)
    installer_fence.assert_namespace_security(path, include_self=True)
    with path.open('rb') as stream:
        value = read_json(stream.read(limit + 1), limit)
    if not isinstance(value, dict):
        raise ValueError('SUPPORT_UPGRADE_STATE_INVALID')
    return value


def _job_root(paths, assignment):
    if not _canonical_id(assignment):
        raise ValueError('SUPPORT_UPGRADE_STATE_INVALID')
    program_data = paths.pending_path.parents[3]
    return program_data / 'EndpointPlatformSetupUpdates' / 'jobs' / assignment


def _private_hashes(paths):
    data_root = paths.pending_path.parents[1]
    result = {}
    for name in _PRIVATE:
        path = data_root / name
        reject_links(path)
        if name == 'endpoint-origin':
            try:
                path.lstat()
            except FileNotFoundError:
                result[name] = None
                continue
        assert_bootstrap_file(path)
        result[name] = _file_sha256(path)
    return result


def _read_console_attempt(paths, assignment):
    root = _job_root(paths, assignment)
    job = _protected_json(root / 'job.json', 256 * 1024)
    marker = _protected_json(root / 'native-started.json', 4096)
    release = job['release']
    if (job['assignment_id'] != assignment or marker['assignment_id'] != assignment
            or marker['attempt_id'] != job['attempt_id'] or marker['sha256'] != release['sha256']
            or not _canonical_id(job['attempt_id']) or job['native_started'] is not True
            or not _HASH.fullmatch(release['sha256']) or not _HASH.fullmatch(release['msi_sha256'])
            or type(job['native_pid']) is not int or job['native_pid'] <= 0
            or not timedelta(0) <= _instant(job['native_created']) - _instant(marker['utc']) <= timedelta(minutes=1)):
        raise ValueError('SUPPORT_UPGRADE_STATE_INVALID')
    return job, marker


def _verify_live_setup(image, job):
    from .authenticode_timestamp import has_verified_timestamp
    from .companion_processes import _process_path
    from .native_setup_observer import _PUBLISHER
    import win32api
    import win32process
    import win32security

    if job['native_pid'] not in (os.getpid(), os.getppid()) or job['native_exit'] is not None:
        raise ValueError('SUPPORT_UPGRADE_WRONG_OWNER')
    reject_links(image)
    installer_fence.assert_namespace_security(image, include_self=True)
    process = win32api.OpenProcess(0x1000, False, job['native_pid'])
    try:
        token = win32security.OpenProcessToken(process, win32security.TOKEN_QUERY)
        try:
            sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
            if win32security.ConvertSidToStringSid(sid) != 'S-1-5-18':
                raise ValueError('SUPPORT_UPGRADE_WRONG_OWNER')
        finally:
            token.Close()
        created = win32process.GetProcessTimes(process)['CreationTime']
        if (Path(_process_path(process)) != image
                or abs(_instant(job['native_created']) - created) > timedelta(milliseconds=2)):
            raise ValueError('SUPPORT_UPGRADE_WRONG_OWNER')
    finally:
        process.Close()
    with durable_state._pinned_copy_source(image):
        if (_file_sha256(image) != job['release']['sha256']
                or not has_verified_timestamp(image, _PUBLISHER, cache_only=True)):
            raise ValueError('SUPPORT_UPGRADE_WRONG_MEDIA')


def _release_matches(release, native):
    return (release['package_sha256'] == native['msi_sha256']
            and all(release[name] == native[name] for name in ('version', 'source_revision', 'product_code')))


def _current_fact(paths, job, *, transaction=None):
    from .staged_update_state import read_staged_update

    if installer_fence.read_fence(paths) is not None or active_update_state(paths) is not None:
        return None
    stage = read_staged_update(paths)
    if stage is None or stage.phase != 'accepted':
        return None
    binding = stage.binding
    target = job['release']
    release = binding.new_release
    if (binding.operation_id == job['previous_native_id']
            or (transaction is not None and binding.operation_id != transaction)
            or release['package_sha256'] != target['msi_sha256']
            or any(release[key] != target[key] for key in ('version', 'source_revision'))):
        return None
    if any(binding.old_release[key] != job['before']['foundation'][key]
           for key in ('version', 'source_revision', 'package_sha256', 'product_code')):
        return None
    data_root = paths.pending_path.parents[1]
    if _identity(data_root) != job['device_id']:
        return None
    loaded = outbox_for(paths)._load()
    if loaded is None:
        return None
    facts = loaded[1]['facts']
    if len(facts) < 2:
        return None
    previous, fact = facts[-2:]
    if (fact['transaction_id'] != binding.operation_id or fact['action'] != 'installed'
            or previous['action'] != 'installed' or previous['device_id'] != job['device_id']
            or fact['device_id'] != job['device_id'] or fact['event'] is None
            or fact['event']['previous_event_id'] != previous['event']['event_id']
            or not _release_matches(release, fact['native'])
            or not _release_matches(binding.old_release, previous['native'])
            or fact['native']['exit_code'] != 0):
        return None
    return stage, fact


def _intent_path(paths, event_id):
    return installer_fence.state_root(paths) / (_PREFIX + event_id + '.json')


def _save_intent(paths, value):
    path = _intent_path(paths, value['installation_event_id'])
    durable_state.write_json_atomic(path, value, trusted_root=path.parent, max_bytes=_MAX_INTENT,
        protect=lambda leaf: installer_fence.protect_state(leaf, secret=True))


def _load_intent(paths, event_id):
    path = _intent_path(paths, event_id)
    installer_fence.assert_state_security(path, secret=True)
    value = _protected_json(path, _MAX_INTENT)
    fields = {'schema_version', 'support_preparation', 'private_sha256', *_INTENT_IDS, *_INTENT_HASHES}
    if (set(value) != fields or value['schema_version'] != _SCHEMA
            or value['installation_event_id'] != event_id or not isinstance(value['support_preparation'], dict)
            or any(not _canonical_id(value[field]) for field in _INTENT_IDS)
            or any(not _HASH.fullmatch(value[field]) for field in _INTENT_HASHES)):
        raise ValueError('SUPPORT_UPGRADE_STATE_INVALID')
    private = value['private_sha256']
    if (not isinstance(private, dict) or set(private) != set(_PRIVATE)
            or any(not _HASH.fullmatch(digest) for name, digest in private.items()
                   if name != 'endpoint-origin' or digest is not None)):
        raise ValueError('SUPPORT_UPGRADE_STATE_INVALID')
    return value


def _log_preparation(paths, status, phase):
    from .setup_entry import _write_install_log

    try:
        log = paths.pending_path.parents[2] / 'Installer' / 'install.log'
        _write_install_log(log, step='SUPPORT', status=status, code=0 if status == 'PREPARED' else 1,
                           detail=phase)
    except Exception:
        pass


def arm(paths, msi_path):
    """Only an original Console Setup can arm, including if the ACK just arrived."""
    if not getattr(sys, 'frozen', False):
        return
    image = Path(sys.executable)
    phase = 'CONSOLE_OWNER'
    try:
        assignment = image.parent.name
        if not _canonical_id(assignment) or image != _job_root(paths, assignment) / 'Setup.exe':
            return
        # An event-only sender may already hold the transaction until its ACK
        # is durable. Arming must tolerate that bounded notification race.
        with update_transaction(paths, timeout_ms=25000):
            job, marker = _read_console_attempt(paths, assignment)
            _verify_live_setup(image, job)
            phase = 'ACCEPTED_NATIVE_EVENT'
            observed = _current_fact(paths, job)
            if observed is None:
                _log_preparation(paths, 'UNAVAILABLE', phase)
                return
            _, fact = observed
            occurred = _instant(fact['occurred_at'])
            if not _instant(marker['utc']) <= occurred <= datetime.now(UTC):
                return
            phase = 'ENROLLMENT_IDENTITY'
            private = _private_hashes(paths)
            before = job['private_before']
            if any(before[name] is not None and before[name].split('|')[2] != digest
                   or before[name] is None and digest is not None for name, digest in private.items()):
                return
            from .support_access import prepare_deferred_upgrade

            phase = 'ORIGINAL_MSI'
            msi_sha = fact['native']['msi_sha256']
            event_id = fact['event']['event_id']
            path = _intent_path(paths, event_id)
            if os.path.lexists(path):
                return
            with durable_state._pinned_copy_source(msi_path):
                if _file_sha256(msi_path) != msi_sha:
                    return
                intent = dict(schema_version=_SCHEMA, installation_event_id=event_id,
                    assignment_id=assignment, attempt_id=job['attempt_id'], transaction_id=fact['transaction_id'],
                    device_id=job['device_id'], setup_sha256=job['release']['sha256'],
                    msi_sha256=msi_sha, private_sha256=private)
                phase = 'PASSIVE_SERVICE_PREPARATION'
                preparation = prepare_deferred_upgrade(paths, intent)
                if preparation is None:
                    _log_preparation(paths, 'UNAVAILABLE', phase)
                    return
                phase = 'PREPARATION_RECEIPT'
                intent['support_preparation'] = preparation
                _save_intent(paths, intent)
                _log_preparation(paths, 'PREPARED', 'WAITING_FOR_NATIVE_ACK')
            if fact['ack'] is not None:
                # The sender may have drained and retired before the original
                # Setup acquired the lock. Its exact native0 stage is already durable.
                finish_after_ack(paths, fact, verified_live_job=job)
    except Exception:
        # Optional preparation never changes the recorded native result.
        _log_preparation(paths, 'UNAVAILABLE', phase)


def _worker_state(paths, intent, *, verified_live_job=None):
    from .installation_provenance import inspect_installed_core, verified_foundation_release

    if verified_live_job is None:
        job, _ = _read_console_attempt(paths, intent['assignment_id'])
    else:
        job = verified_live_job
    if (job['device_id'] != intent['device_id'] or job['attempt_id'] != intent['attempt_id']
            or job['release']['sha256'] != intent['setup_sha256']
            or job['release']['msi_sha256'] != intent['msi_sha256']):
        return 'conflict'
    if job['native_exit'] is not None and (type(job['native_exit']) is not int or job['native_exit'] != 0
            or job.get('native_exit_hold_preserved')
            or job['phase'] not in {'installing', 'verifying', 'recovery_required', 'applied'}
            or not _instant(job['native_created']) <= _instant(job['native_ended']) <= datetime.now(UTC)):
        return 'conflict'
    observed = _current_fact(paths, job, transaction=intent['transaction_id'])
    if observed is None:
        return 'conflict'
    stage, fact = observed
    if (fact['event']['event_id'] != intent['installation_event_id']
            or _private_hashes(paths) != intent['private_sha256']):
        return 'conflict'
    if fact['ack'] is None:
        return 'pending'
    # The server also verifies the ACK against its own clock before registering Support.
    if not -_MAX_ACK_CLOCK_LEAD <= datetime.now(UTC) - _instant(fact['ack']['received_at']) < _GRACE:
        return 'conflict'
    if verified_live_job is None and job['native_exit'] is None:
        return 'waiting_for_setup'
    # For a completed Setup, native0 and installation delivery can precede
    # the observer's runtime verification. Persist until the same Console
    # assignment acknowledges applied, even if verification needs a retry.
    if verified_live_job is None and job['phase'] != 'applied':
        return 'waiting_for_verification'
    if verified_foundation_release(paths) != stage.binding.new_release:
        return 'conflict'
    core = inspect_installed_core(paths, resulting_foundation=stage.binding.new_release['version']).current
    if core is None or any(getattr(core.identity, field) != getattr(stage.binding, 'candidate_' + field)
                           for field in ('version', 'source_revision', 'tree_sha256')):
        return 'conflict'
    return 'acknowledged'


def _setup_finishing(paths, fact):
    """Keep the existing sender while the exact Setup can still publish its intent."""
    try:
        age = datetime.now(UTC) - _instant(fact['ack']['received_at'])
        if not -_MAX_ACK_CLOCK_LEAD <= age < _GRACE:
            return False
        active = paths.pending_path.parents[3] / 'EndpointPlatformSetupUpdates' / 'active.json'
        if not os.path.lexists(active):
            return False
        assignment = _protected_json(active, 4096)['assignment_id']
        directory = _job_root(paths, assignment)
        if not all(os.path.lexists(directory / name) for name in ('job.json', 'native-started.json')):
            return False
        job, _ = _read_console_attempt(paths, assignment)
        return (job['device_id'] == fact['device_id'] and job['native_exit'] is None
                and job['release']['msi_sha256'] == fact['native']['msi_sha256']
                and _instant(job['native_created']) <= _instant(fact['occurred_at']))
    except (KeyError, TypeError, ValueError, OSError):
        return False


def finish_after_ack(paths, fact, *, verified_live_job=None):
    """Reconcile only a prepared registration. The caller owns the installer mutex.

    False retains notification delivery for a retry. A changed identity, newer
    native state or expired ACK has no authority over the installed service.
    """
    if fact['action'] != 'installed' or fact['ack'] is None:
        return True
    event_id = fact['event']['event_id']
    path = _intent_path(paths, event_id)
    if not os.path.lexists(path):
        return not _setup_finishing(paths, fact)
    intent = _load_intent(paths, event_id)
    if (intent['device_id'] != fact['device_id'] or intent['transaction_id'] != fact['transaction_id']
            or intent['msi_sha256'] != fact['native']['msi_sha256']):
        return True
    result = _worker_state(paths, intent, verified_live_job=verified_live_job)
    if result in {'waiting_for_setup', 'waiting_for_verification', 'pending'}:
        return False
    if result == 'acknowledged':
        from .setup_entry import _write_support_install_result
        from .support_access import (
            SupportRegistrationConflict, complete_deferred_registration, complete_existing_support_upgrade,
        )

        binding = AcceptedSupportUpgrade(event_id, intent['assignment_id'], intent['attempt_id'])
        existing = 'existing' in intent['support_preparation']
        if existing and verified_live_job is not None:
            # Keep the original native response independent of a service restart.
            # The retained worker waits for the observer to finish this attempt.
            return False
        data_root = paths.pending_path.parents[1]
        with ExitStack() as pinned:
            for name, digest in intent['private_sha256'].items():
                if digest is not None:
                    pinned.enter_context(durable_state._pinned_copy_source(data_root / name))
            if _private_hashes(paths) != intent['private_sha256']:
                return True
            try:
                if existing:
                    installed = complete_existing_support_upgrade(paths, intent)
                else:
                    installed = complete_deferred_registration(paths, intent, binding)
            except SupportRegistrationConflict as conflict:
                _write_support_install_result(False, conflict.public_code)
            except ValueError as error:
                if not existing or str(error) != 'support_preparation_changed':
                    raise
                _log_preparation(paths, 'UNAVAILABLE', 'EXISTING_SUPPORT_CHANGED')
            else:
                _write_support_install_result(installed, None if installed else 'support_install_failed')
    else:
        _log_preparation(paths, 'UNAVAILABLE', 'ACK_BINDING_CONFLICT')
    path.unlink(missing_ok=True)
    return True
