"""Explicit, device-bound recovery for the old Windows Server FoD receipt."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import re
from uuid import UUID

from endpoint_contracts.runtime_payload import read_json

from .support_access_external_audit import enrolled_device_id, host_state, verify_legacy_cbs
from .support_access_os import CAPABILITIES, WindowsFOD, _BOOT_ID


REQUEST_NAME = 'legacy-openssh-request.json'
_HASH = re.compile(r'[0-9a-f]{64}')
_REQUEST_HASHES = {'receipt_sha256', 'cbs_sha256', 'dism_sha256', 'msi_sha256',
                   'source_support_sha256', 'staged_support_sha256'}
_RECEIPT_FIELDS = {'schema_version', 'state', 'operation_id', 'boot_id', 'capabilities',
                   'firewall_reservation_name', 'firewall_reservation_description'}


def _request(value):
    if (set(value) != _REQUEST_HASHES | {'schema_version', 'device_id', 'dmi_uuid'}
            or type(value['schema_version']) is not int or value['schema_version'] != 1
            or any(not isinstance(value[k], str) or not _HASH.fullmatch(value[k]) for k in _REQUEST_HASHES)
            or value['source_support_sha256'] == value['staged_support_sha256']):
        raise ValueError('support_legacy_request_invalid')
    for field in ('device_id', 'dmi_uuid'):
        try:
            if str(UUID(value[field])) == value[field] and UUID(value[field]).int:
                continue
        except (ValueError, TypeError, AttributeError):
            pass
        raise ValueError('support_legacy_request_invalid')
    return value


def _verified_receipt(path, request, boot):
    with path.open('rb') as stream:
        raw = stream.read(8193)
    if hashlib.sha256(raw).hexdigest() != request['receipt_sha256']:
        raise ValueError('support_legacy_receipt_mismatch')
    value = read_json(raw, 8192)
    if (set(value) != _RECEIPT_FIELDS or type(value['schema_version']) is not int
            or value['schema_version'] != 1 or value['state'] != 'servicing'
            or value['capabilities'] != [CAPABILITIES[1]]
            or value['firewall_reservation_name'] != 'OpenSSH-Server-In-TCP'
            or not isinstance(value['operation_id'], str) or not re.fullmatch('[0-9a-f]{32}', value['operation_id'])
            or value['firewall_reservation_description'] != 'Endpoint Support OpenSSH preparation ' + value['operation_id']
            or any(not isinstance(item, str) or not _BOOT_ID.fullmatch(item) for item in (value['boot_id'], boot))
            or datetime.fromisoformat(boot) <= datetime.fromisoformat(value['boot_id'])):
        raise ValueError('support_legacy_receipt_mismatch')
    return value


def _log_lines(path, expected_digest):
    digest, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        while raw := stream.readline(65537):
            if len(raw) > 65536 or size + len(raw) > 128 * 1024 * 1024:
                raise ValueError('support_legacy_log_unverified')
            digest.update(raw)
            yield raw.decode('utf-8-sig' if size == 0 else 'utf-8', errors='replace')
            size += len(raw)
    if digest.hexdigest() != expected_digest:
        raise ValueError('support_legacy_log_unverified')


def _require_local_system():
    import win32api
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        if win32security.ConvertSidToStringSid(sid) != 'S-1-5-18':
            raise ValueError('support_legacy_requires_system')
    finally:
        token.Close()


def _accepted_foundation(paths, request):
    from .installation_lifecycle import outbox_for
    from .installation_provenance import verified_foundation_release
    from .support_upgrade_ack import _release_matches
    from .update_transaction import active_update_state

    if active_update_state(paths) is not None:
        raise ValueError('support_legacy_native_unverified')
    loaded = outbox_for(paths)._load()
    if loaded is None or not loaded[1]['facts']:
        raise ValueError('support_legacy_native_unverified')
    latest = loaded[1]['facts'][-1]
    release = verified_foundation_release(paths)
    if (latest['device_id'] != request['device_id'] or latest['action'] != 'installed' or latest['ack'] is None
            or latest['native']['exit_code'] != 0 or release['package_sha256'] != request['msi_sha256']
            or not _release_matches(release, latest['native'])):
        raise ValueError('support_legacy_native_unverified')
    return latest['event']['event_id']


def reconcile_legacy_openssh(*, check_only):
    from .support_access_native import WindowsSupportOps, production_roots
    from .update_paths import WindowsUpdatePaths
    from .update_transaction import update_transaction

    _require_local_system()
    paths = WindowsUpdatePaths.production()
    root, program = production_roots()
    ops = WindowsSupportOps()
    with update_transaction(paths), ops.activation_lock():
        return _reconcile(paths, root, program, ops, check_only=check_only)


def _reconcile(paths, root, program, ops, *, check_only):
    from . import support_access_bundle
    from .support_access import COMPONENT_VERSION, _existing_support_config, _existing_support_snapshot
    from .support_access_native import atomic_write, reject_links
    from .support_access_service import _enrollment_origin
    from .support_upgrade_ack import _private_hashes

    store = root.parent / 'SupportRecovery'
    request_path = store / REQUEST_NAME
    cbs, dism = (store / name for name in ('legacy-openssh-cbs.log', 'legacy-openssh-dism.log'))
    for path in (root, store, request_path, cbs, dism):
        ops.private(path)
    with request_path.open('rb') as stream:
        request = _request(read_json(stream.read(4097), 4096))
    fod = WindowsFOD(root)
    archive = store / f"legacy-openssh-{request['receipt_sha256']}.json"
    audit = archive.with_suffix('.audit.json')
    for path in (fod.path, archive, audit):
        reject_links(path)
    current = host_state()
    if (current['settled'] is not True or current['dmi_uuid'] != request['dmi_uuid']
            or enrolled_device_id(root) != request['device_id']):
        raise ValueError('support_legacy_host_not_settled')
    native_event = _accepted_foundation(paths, request)
    if fod.path.exists() == archive.exists():
        raise ValueError('support_legacy_receipt_mismatch')
    receipt = fod.path if fod.path.exists() else archive
    ops.private(receipt)
    legacy = _verified_receipt(receipt, request, current['boot_id'])
    session = verify_legacy_cbs(_log_lines(cbs, request['cbs_sha256']), _log_lines(dism, request['dism_sha256']),
                                datetime.fromtimestamp(receipt.stat().st_mtime))
    if fod.capabilities() != dict.fromkeys(CAPABILITIES, 'Installed'):
        raise ValueError('support_legacy_host_not_settled')
    dependencies = fod.verify()
    if host_state(require_idle=False) != current:
        raise ValueError('support_legacy_host_not_settled')

    target = program / 'EndpointSupportAccess.exe'
    staged = paths.install_root / target.name
    candidate = ops.inspect_payload(staged)
    if (candidate['sha256'] != request['staged_support_sha256']
            or candidate['version'] != (*map(int, COMPONENT_VERSION.split('.')), 0)):
        raise ValueError('support_legacy_payload_mismatch')
    snapshot = _existing_support_snapshot(ops, root, target, ops.capture_service(target))
    origin = _enrollment_origin(root.parent / 'Agent')
    config = _existing_support_config(root, request['device_id'], origin)
    immutable = {name: digest for name, digest in snapshot['files'].items() if name != 'support.json'}
    private = _private_hashes(paths)
    retained_config = {key: value for key, value in config.items() if key not in {'dependencies', 'component_version'}}
    retained_digest = hashlib.sha256(json.dumps(retained_config, sort_keys=True).encode()).hexdigest()
    binding = {'request': request, 'operation_id': legacy['operation_id'], 'cbs_session': session,
               'cbs_result': 'installed_s_ok', 'historical_helper_result': 'unconfirmed',
               'native_event_id': native_event, 'support_files': immutable, 'agent_files': private,
               'service': snapshot['service'], 'config_sha256': retained_digest}
    prior = None
    if audit.exists():
        ops.private(audit)
        with audit.open('rb') as stream:
            prior = read_json(stream.read(32769), 32768)
        if (set(prior) != {'schema_version', 'state', 'binding'} or prior['schema_version'] != 1
                or prior['state'] not in {'prepared', 'complete'} or prior['binding'] != binding):
            raise ValueError('support_legacy_recovery_changed')

    active = ops.inspect_payload(target)
    if active['sha256'] != snapshot['image']:
        raise ValueError('support_legacy_payload_mismatch')
    upgrade = snapshot['image'] == request['source_support_sha256']
    new_config = dict(config, component_version=COMPONENT_VERSION, dependencies=dependencies)
    if upgrade:
        if (receipt != fod.path or (prior and prior['state'] == 'complete') or active['version'] >= candidate['version']
                or config['dependencies'].get('profile') != support_access_bundle.PROFILE):
            raise ValueError('support_legacy_payload_mismatch')
        support_access_bundle.verify_profile(config['dependencies'])
    elif snapshot['image'] != candidate['sha256'] or prior is None or config != new_config:
        raise ValueError('support_legacy_payload_mismatch')
    if prior and prior['state'] == 'complete' and receipt != archive:
        raise ValueError('support_legacy_recovery_changed')

    def record(state):
        atomic_write(audit, json.dumps({'schema_version': 1, 'state': state, 'binding': binding}), protect=ops.protect)

    result = {'cbs_session': session, 'historical_helper_result': 'unconfirmed', 'installed': not upgrade}
    if check_only:
        return result
    if upgrade:
        record('prepared')
        with ops.prepare_payload(staged, target) as activation:
            if (activation.candidate != candidate or activation.old != active
                    or _existing_support_snapshot(ops, root, target, activation.state) != snapshot):
                raise ValueError('support_legacy_payload_mismatch')
            if host_state(require_idle=False) != current or _verified_receipt(receipt, request, current['boot_id']) != legacy:
                raise ValueError('support_legacy_recovery_changed')
            config_path = root / 'support.json'
            activation.snapshot_configuration(config_path)
            atomic_write(config_path, json.dumps(new_config), protect=ops.protect)
            activation.require_initialized_readiness()
            activation.apply(reload=True)
    else:
        if prior['state'] == 'prepared':
            ops.prepare_readiness(target, candidate, root / 'support.json')
        ops.prove_service_ready(target)

    after = _existing_support_snapshot(ops, root, target, ops.capture_service(target))
    if (after['image'] != candidate['sha256'] or after['service'] != snapshot['service']
            or {k: v for k, v in after['files'].items() if k != 'support.json'} != immutable
            or _private_hashes(paths) != private or _existing_support_config(root, request['device_id'], origin) != new_config
            or host_state(require_idle=False) != current or _verified_receipt(receipt, request, current['boot_id']) != legacy):
        raise ValueError('support_legacy_recovery_changed')
    if receipt == fod.path:
        receipt.rename(archive)
    ops.private(archive)
    if _verified_receipt(archive, request, current['boot_id']) != legacy:
        raise ValueError('support_legacy_recovery_changed')
    if prior is None or prior['state'] != 'complete':
        record('complete')
    return dict(result, installed=True)
