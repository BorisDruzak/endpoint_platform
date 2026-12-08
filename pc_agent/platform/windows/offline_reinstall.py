"""Resume Support after an enrolled reinstall or manual upgrade reaches Gateway."""
from contextlib import ExitStack
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from uuid import UUID

from . import durable_state, installer_fence
from .installation_lifecycle import _identity, outbox_for
from .installation_notification import bounded_delivery
from .installation_provenance import verified_foundation_release
from .msi_inventory import _file_sha256
from .scheduled_task import find_task
from .update_paths import WindowsUpdatePaths
from .update_transaction import active_update_state, update_transaction

MODE = '--resume-offline-reinstall'
MANUAL_MODE = '--resume-manual-support'
_TASK_PREFIX = 'EndpointSupportReinstall-'
_MANUAL_TASK_PREFIX = 'EndpointSupportManualUpgrade-'
_TASK_SDDL = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
_PUBLISHER = '4D4C23389F5FF77BC4EB32044761019EAE8FB776'


def _current_reinstall(paths):
    loaded = outbox_for(paths)._load()
    if loaded is None:
        return None
    device = _identity(paths.pending_path.parents[1])
    last = [fact for fact in loaded[1]['facts'] if fact['device_id'] == device][-2:]
    if (len(last) == 2 and last[0]['action'] == 'removed'
            and last[0]['cleanup']['support'] == 'complete' and last[1]['action'] == 'installed'):
        return last[1]
    return None


def _current_manual_upgrade(paths):
    from .staged_update_state import read_staged_update
    from .support_upgrade_ack import _release_matches

    if installer_fence.read_fence(paths) is not None or active_update_state(paths) is not None:
        raise ValueError('INSTALLATION_RETRY_NOT_SETTLED')
    stage = read_staged_update(paths)
    if stage is None or stage.phase != 'accepted':
        return None
    loaded = outbox_for(paths)._load()
    if loaded is None or len(loaded[1]['facts']) < 2:
        return None
    previous, fact = loaded[1]['facts'][-2:]
    device = _identity(paths.pending_path.parents[1])
    binding = stage.binding
    if (previous['action'] != 'installed' or fact['action'] != 'installed'
            or previous['device_id'] != device or fact['device_id'] != device
            or previous['event'] is None or fact['event'] is None
            or fact['event']['previous_event_id'] != previous['event']['event_id']
            or fact['transaction_id'] != binding.operation_id or fact['native']['exit_code'] != 0
            or not _release_matches(binding.old_release, previous['native'])
            or not _release_matches(binding.new_release, fact['native'])):
        return None
    return stage, fact


def _first_support_missing(paths):
    from .support_access_native import WindowsSupportOps, reject_links

    target = paths.install_root.parent / 'Support' / 'EndpointSupportAccess.exe'
    config = paths.pending_path.parents[2] / 'Support' / 'support.json'
    for path in (target, config):
        reject_links(path)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return False
    return not WindowsSupportOps().assert_owned_service(target)


def _manual_binding(executable, fact, private):
    payload = {'setup': _file_sha256(executable), 'event': fact['event']['event_id'],
               'transaction': fact['transaction_id'], 'private': private}
    return sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()


def _manual_core_matches(paths, stage):
    from .installation_provenance import inspect_installed_core

    binding = stage.binding
    core = inspect_installed_core(paths, resulting_foundation=binding.new_release['version']).current
    return core is not None and all(getattr(core.identity, field) == getattr(binding, 'candidate_' + field)
                                    for field in ('version', 'source_revision', 'tree_sha256'))


def _verify_release(paths, fact):
    native = fact['native']
    release = verified_foundation_release(paths)
    if (release is None or release['package_sha256'] != native['msi_sha256']
            or any(release[key] != native[key] for key in ('product_code', 'version', 'source_revision'))):
        raise ValueError('INSTALLATION_RETRY_RELEASE_CONFLICT')


def _cache_root(paths):
    return paths.install_root.parent / 'installer-cache'


def _cached_setup(paths, fact):
    return _cache_root(paths) / ('msi-' + fact['native']['msi_sha256']) / 'EndpointAgentSetup.exe'


def _running_setup(paths):
    executable = Path(sys.executable)
    if (not getattr(sys, 'frozen', False) or executable.name.casefold() != 'endpointagentsetup.exe'
            or executable.parent.parent != _cache_root(paths)
            or not re.fullmatch(r'msi-[0-9a-f]{64}', executable.parent.name)):
        raise ValueError('INSTALLATION_RETRY_MEDIA_CONFLICT')
    installer_fence.assert_state_security(executable, secret=True)
    return executable


def _authorized_fact(paths, event_id, executable):
    fact = _current_reinstall(paths)
    if (fact is not None and fact['event']['event_id'] == event_id
            and _cached_setup(paths, fact) == executable):
        return fact
    return None


def _authorized_manual_upgrade(paths, event_id, executable):
    observed = _current_manual_upgrade(paths)
    if observed is not None:
        _, fact = observed
        if fact['event']['event_id'] == event_id and _cached_setup(paths, fact) == executable:
            return observed
    return None


def _folder():
    from win32com.client import Dispatch
    scheduler = Dispatch('Schedule.Service')
    scheduler.Connect()
    return scheduler.GetFolder('\\')


def _task_invocation(event_id, manual_proof):
    if manual_proof is None:
        return _TASK_PREFIX + event_id, f'{MODE} {event_id}'
    return _MANUAL_TASK_PREFIX + event_id, f'{MANUAL_MODE} {event_id} {manual_proof}'


def _get_task(folder, event_id, executable, manual_proof=None):
    name, arguments = _task_invocation(event_id, manual_proof)
    task = find_task(folder, name)
    if task is None:
        return None
    actions = task.Definition.Actions
    if actions.Count != 1:
        raise ValueError('INSTALLATION_RETRY_TASK_CONFLICT')
    action = actions.Item(1)
    if (action.Type != 0 or Path(action.Path) != executable
            or action.Arguments != arguments):
        raise ValueError('INSTALLATION_RETRY_TASK_CONFLICT')
    if manual_proof is not None and (
            Path(action.WorkingDirectory) != executable.parent
            or task.Definition.Principal.UserId.upper() not in {'SYSTEM', 'NT AUTHORITY\\SYSTEM', 'S-1-5-18'}):
        raise ValueError('INSTALLATION_RETRY_TASK_CONFLICT')
    return task


def schedule_retry(data_root):
    """Only settled, same-device native reinstalls can schedule Support."""
    if not getattr(sys, 'frozen', False):
        return
    paths = WindowsUpdatePaths.production()
    if paths.pending_path.parents[1] != data_root:
        raise ValueError('INSTALLATION_AUTHORITY_UNAVAILABLE')
    with update_transaction(paths, timeout_ms=0):
        fact = _current_reinstall(paths)
        if fact is None:
            return
        _verify_release(paths, fact)
        executable = _cached_setup(paths, fact)
        installer_fence.assert_state_security(executable, secret=True)
        # The wrapper authenticated and copied the signed Setup before native entry.
        # Bind the durable task to that protected copy of this exact executable.
        with durable_state._pinned_copy_source(executable), durable_state._pinned_copy_source(Path(sys.executable)):
            if _file_sha256(executable) != _file_sha256(Path(sys.executable)):
                raise ValueError('INSTALLATION_RETRY_MEDIA_CONFLICT')
            _register(fact['event']['event_id'], executable)


def schedule_manual_retry(paths, msi_path):
    """Keep first Support activation tied to original signed manual Setup."""
    from .authenticode_timestamp import has_verified_timestamp
    from .support_upgrade_ack import _private_hashes

    if not getattr(sys, 'frozen', False):
        return
    image = Path(sys.executable)
    console_jobs = paths.pending_path.parents[3] / 'EndpointPlatformSetupUpdates' / 'jobs'
    if image.is_relative_to(console_jobs) or image.is_relative_to(_cache_root(paths)):
        return
    # The notification-only child can still own the transaction while its ACK arrives.
    with update_transaction(paths, timeout_ms=25000):
        observed = _current_manual_upgrade(paths)
        if observed is None or not _first_support_missing(paths):
            return
        stage, fact = observed
        _verify_release(paths, fact)
        if not _manual_core_matches(paths, stage):
            return
        cached = _cached_setup(paths, fact)
        installer_fence.assert_state_security(cached, secret=True)
        with (durable_state._pinned_copy_source(image), durable_state._pinned_copy_source(cached),
              durable_state._pinned_copy_source(msi_path)):
            if (_file_sha256(msi_path) != fact['native']['msi_sha256']
                    or _file_sha256(cached) != _file_sha256(image)
                    or not has_verified_timestamp(image, _PUBLISHER, cache_only=True)):
                return
            proof = _manual_binding(cached, fact, _private_hashes(paths))
            _register(fact['event']['event_id'], cached, proof)


def _register(event_id, executable, manual_proof=None):
    from win32com.client import Dispatch
    scheduler = Dispatch('Schedule.Service')
    scheduler.Connect()
    folder = scheduler.GetFolder('\\')
    if _get_task(folder, event_id, executable, manual_proof) is not None:
        return
    definition = scheduler.NewTask(0)
    definition.RegistrationInfo.Description = 'Resume Endpoint Support after native installation acknowledgement'
    definition.Principal.UserId = 'SYSTEM'
    definition.Principal.LogonType = 5
    definition.Principal.RunLevel = 1
    settings = definition.Settings
    settings.Enabled = True
    # A native Support dependency can have its own durable Windows servicing witness.
    settings.ExecutionTimeLimit = 'PT0S'
    settings.MultipleInstances = 2
    settings.StartWhenAvailable = True
    settings.DisallowStartIfOnBatteries = False
    settings.StopIfGoingOnBatteries = False
    timer = definition.Triggers.Create(1)
    timer.StartBoundary = (datetime.now().astimezone() + timedelta(seconds=15)).isoformat(timespec='seconds')
    timer.Repetition.Interval = 'PT1M'
    definition.Triggers.Create(8)
    action = definition.Actions.Create(0)
    action.Path = str(executable)
    name, arguments = _task_invocation(event_id, manual_proof)
    action.Arguments = arguments
    action.WorkingDirectory = str(executable.parent)
    folder.RegisterTaskDefinition(name, definition, 2, 'SYSTEM', None, 5, _TASK_SDDL)


def _manual_activation(paths, event_id, executable, manual_proof, activate):
    from .authenticode_timestamp import has_verified_timestamp
    from .support_upgrade_ack import _private_hashes

    observed = _authorized_manual_upgrade(paths, event_id, executable)
    if observed is None:
        return True
    stage, fact = observed
    if fact['ack'] is None:
        return False
    if not _first_support_missing(paths):
        return True
    _verify_release(paths, fact)
    if not _manual_core_matches(paths, stage):
        return True
    data_root = paths.pending_path.parents[1]
    with ExitStack() as pinned:
        pinned.enter_context(durable_state._pinned_copy_source(executable))
        for name, digest in _private_hashes(paths).items():
            if digest is not None:
                pinned.enter_context(durable_state._pinned_copy_source(data_root / name))
        if (_manual_binding(executable, fact, _private_hashes(paths)) != manual_proof
                or not has_verified_timestamp(executable, _PUBLISHER, cache_only=True)):
            return True
        return activate(data_root)


def resume(event_id, activate, *, manual_proof=None):
    """Deliver first, then recheck native authority before invoking Support."""
    try:
        if (str(UUID(event_id)) != event_id or
                manual_proof is not None and not re.fullmatch(r'[0-9a-f]{64}', manual_proof)):
            return 75
        paths = WindowsUpdatePaths.production()
        executable = _running_setup(paths)
        folder = _folder()
        name, _ = _task_invocation(event_id, manual_proof)
        authorize = _authorized_fact if manual_proof is None else _authorized_manual_upgrade
        with update_transaction(paths, timeout_ms=0):
            if _get_task(folder, event_id, executable, manual_proof) is None:
                return 0
            if authorize(paths, event_id, executable) is None:
                folder.DeleteTask(name, 0)
                return 0
        if manual_proof is None:
            delivery = bounded_delivery()
        else:
            delivery = bounded_delivery(expected_installed_event=event_id)
        if delivery != 'delivered':
            return 75
        with update_transaction(paths, timeout_ms=0):
            if _get_task(folder, event_id, executable, manual_proof) is None:
                return 0
            if manual_proof is None:
                fact = _authorized_fact(paths, event_id, executable)
                if fact is not None:
                    if fact['ack'] is None:
                        return 75
                    _verify_release(paths, fact)
                    if not activate(paths.pending_path.parents[1]):
                        return 75
            elif not _manual_activation(paths, event_id, executable, manual_proof, activate):
                return 75
            folder.DeleteTask(name, 0)
            return 0
    except Exception:
        return 75
