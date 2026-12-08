from datetime import datetime
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from pc_agent.platform.windows import support_access, support_access_bundle, support_access_external_audit, support_access_native
from pc_agent.platform.windows import support_access_legacy_recovery as recovery, support_access_service, support_upgrade_ack


_SESSION = '31289507_3567631198'
_PACKAGE = 'OpenSSH-Server-Package~31bf3856ad364e35~amd64~~10.0.26100.1'
_DISM = ('2026-11-10 04:41:24, Info                  DISM   API: PID=7596 TID=18368 '
         'Input parameters: Session: 2, Feature: OpenSSH.Server~~~~0.0.1.0, '
         'LimitAccess: 0, CancelEvent: 0x0000000000000E74 - DismAddCapabilityInternal')
_CBS = [
    f'2026-11-10 04:41:24, Info                  CBS    Session: {_SESSION} initialized by client DISM Package Manager Provider',
    (f'2026-11-10 04:41:25, Info                  CBS    Exec: Processing started.  Client: DISM Package Manager Provider, '
     f'Session: {_SESSION}, Package: {_PACKAGE}, Identifier: OpenSSH-Server-Package'),
    ('2026-11-10 04:55:58, Info                  CBS    Reporting capability session finalize status: 0x0, '
     f'client id: DISM Package Manager Provider, reboot count: 0, capabilities: OpenSSH.Server~~1.0, '
     f'state: Installed, ID: {_SESSION}, RetryID: (null), retryStatus: 0, torn state reservicing: 0x0, download source: 15'),
    (f'2026-11-10 04:56:01, Info                  CBS    Session: {_SESSION} finalized. Reboot required: no, '
     'RepairNeeded: no [HRESULT = 0x00000000 - S_OK]'),
]


@pytest.mark.parametrize('case', ['exact', 'another_operation', 'query_only', 'duplicate_add',
                                  'other_client', 'mixed_session', 'pending', 'restart', 'ambiguous'])
def test_legacy_cbs_requires_one_completed_dism_server_operation(case):
    created = datetime(2026, 11, 10, 4, 41, 19)
    cbs, dism = _CBS.copy(), [_DISM]
    if case == 'another_operation':
        created = created.replace(minute=31)
    elif case == 'query_only':
        dism[0] = dism[0].replace('DismAddCapabilityInternal', 'DismGetCapabilityInfoInternal')
    elif case == 'duplicate_add':
        dism.append(dism[0])
    elif case == 'other_client':
        cbs[0] = cbs[0].replace('DISM Package Manager Provider', 'Windows Update Agent')
    elif case == 'mixed_session':
        cbs[2] = cbs[2].replace(_SESSION, '31289507_3567631199')
    elif case == 'pending':
        cbs[2] = cbs[2].replace('Installed', 'InstallPending')
    elif case == 'restart':
        cbs[3] = cbs[3].replace('Reboot required: no', 'Reboot required: yes')
    elif case == 'ambiguous':
        cbs.extend(line.replace(_SESSION, '31289507_3567631199') for line in _CBS)

    if case == 'exact':
        assert support_access_external_audit.verify_legacy_cbs(cbs, dism, created) == _SESSION
    else:
        with pytest.raises(ValueError, match='support_legacy_cbs_unverified'):
            support_access_external_audit.verify_legacy_cbs(cbs, dism, created)


@pytest.mark.parametrize('case', ['apply', 'check_only', 'readiness_failed', 'archive_retry',
                                 'changed_log', 'wrong_device', 'same_boot', 'unconfirmed_native'])
def test_legacy_recovery_does_not_change_native_or_private_state(tmp_path, monkeypatch, case):
    receipt_root, recovery_root, agent, program = (tmp_path / name for name in ('Support', 'SupportRecovery', 'Agent', 'bin'))
    for path in (receipt_root, recovery_root, agent, program):
        path.mkdir()
    name = 'EndpointSupportAccess.exe'
    target, staged = program / name, agent / name
    target.write_bytes(b'old signed')
    staged.write_bytes(b'new signed')
    device_id, dmi = '33972913-ee14-4556-9303-dbc7895c9555', 'b244a854-a1d4-492a-be38-4e680fd27807'
    origin = 'https://endpoint.sosnadmin.local'
    legacy_version = '1.0.1'
    capability = recovery.CAPABILITIES[1]
    boot = '2026-11-09T05:23:15.0000000Z'
    operation = 'a' * 32
    old_receipt = receipt_root / 'os-servicing.json'
    old_receipt.write_text(json.dumps({'schema_version': 1, 'state': 'servicing', 'operation_id': operation,
        'boot_id': boot, 'capabilities': [capability], 'firewall_reservation_name': 'OpenSSH-Server-In-TCP',
        'firewall_reservation_description': 'Endpoint Support OpenSSH preparation ' + operation}))
    created = datetime(2026, 11, 10, 4, 41, 19).timestamp()
    os.utime(old_receipt, (created, created))
    original = old_receipt.read_bytes()
    config_path = receipt_root / 'support.json'
    config = {'device_id': device_id, 'origin': origin, 'component_version': legacy_version,
              'dependencies': {'profile': support_access_bundle.PROFILE}, 'credential_id': 'retained'}
    config_path.write_text(json.dumps(config))
    for leaf in support_access._EXISTING_SUPPORT_FILES.keys() - {'support.json'}:
        (receipt_root / leaf).write_text(leaf)

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    cbs, dism = (recovery_root / f'legacy-openssh-{log}.log' for log in ('cbs', 'dism'))
    cbs.write_text('\n'.join(_CBS))
    dism.write_text(_DISM)
    request = {'schema_version': 1, 'device_id': device_id, 'dmi_uuid': dmi, 'msi_sha256': 'd' * 64,
               'receipt_sha256': digest(old_receipt), 'cbs_sha256': digest(cbs), 'dism_sha256': digest(dism),
               'source_support_sha256': digest(target), 'staged_support_sha256': digest(staged)}
    (recovery_root / recovery.REQUEST_NAME).write_text(json.dumps(request))
    if case == 'changed_log':
        cbs.write_text(cbs.read_text() + '\nnew line')
    archive = recovery_root / f"legacy-openssh-{request['receipt_sha256']}.json"
    audit = archive.with_suffix('.audit.json')
    new_dependencies = {'profile': 'windows-openssh-fod-v1'}
    monkeypatch.setattr(recovery, 'host_state', lambda **_: {'settled': True, 'dmi_uuid': dmi,
        'boot_id': boot if case == 'same_boot' else '2026-11-12T05:23:15.0000000Z'})
    monkeypatch.setattr(recovery, 'enrolled_device_id', lambda _: None if case == 'wrong_device' else device_id)
    monkeypatch.setattr(support_access_service, '_enrollment_origin', lambda _: origin)
    monkeypatch.setattr(support_access_bundle, 'verify_profile', lambda _: None)
    monkeypatch.setattr(support_upgrade_ack, '_private_hashes', lambda _: {'device-credential': 'preserved'})

    def accepted(paths, document):
        if case == 'unconfirmed_native':
            raise ValueError('support_legacy_native_unverified')
        assert document == request
        return 'existing-native-event'

    monkeypatch.setattr(recovery, '_accepted_foundation', accepted)
    monkeypatch.setattr(support_access_native, 'assert_private', lambda path: path.stat())
    monkeypatch.setattr(recovery.WindowsFOD, 'capabilities', lambda _: dict.fromkeys(recovery.CAPABILITIES, 'Installed'))
    monkeypatch.setattr(recovery.WindowsFOD, 'verify', lambda _: new_dependencies)
    calls = []

    class Ops:
        @staticmethod
        def private(path):
            assert path.exists()

        protect = private

        @staticmethod
        def capture_service(_):
            return {'running': True, 'config': ['fixed service config']}

        @staticmethod
        def inspect_payload(path):
            value = digest(path)
            version = legacy_version if value == request['source_support_sha256'] else support_access.COMPONENT_VERSION
            return {'sha256': value, 'version': (*map(int, version.split('.')), 0)}

        def prepare_payload(self, source, destination):
            assert (source, destination) == (staged, target)
            calls.append('prepare')
            return Activation()

        def prove_service_ready(self, _):
            calls.append('ready')

        def prepare_readiness(self, destination, candidate, config_file):
            assert (destination, candidate, config_file) == (target, self.inspect_payload(staged), config_path)
            calls.append('new_challenge')

    class Activation:
        candidate = Ops.inspect_payload(staged)
        old = Ops.inspect_payload(target)
        state = Ops.capture_service(target)

        def __enter__(self):
            return self

        def __exit__(self, exception, *_):
            if exception:
                config_path.write_bytes(self.previous_config)

        def snapshot_configuration(self, config_file):
            self.previous_config = config_file.read_bytes()

        def require_initialized_readiness(self):
            calls.append('require_ready')

        def apply(self, *, reload):
            assert reload
            if case == 'readiness_failed':
                raise ValueError('support_service_not_ready')
            calls.append('activate')
            target.write_bytes(staged.read_bytes())

    rename = type(old_receipt).rename
    if case == 'archive_retry':
        def transient_failure(path, destination):
            if path == old_receipt:
                raise OSError('archive write busy')
            return rename(path, destination)

        monkeypatch.setattr(type(old_receipt), 'rename', transient_failure)
    run = lambda: recovery._reconcile(SimpleNamespace(install_root=agent), receipt_root, program, Ops(),
                                      check_only=case == 'check_only')
    errors = {'readiness_failed': 'support_service_not_ready', 'changed_log': 'support_legacy_log_unverified',
              'wrong_device': 'support_legacy_host_not_settled', 'same_boot': 'support_legacy_receipt_mismatch',
              'unconfirmed_native': 'support_legacy_native_unverified'}
    if case in errors:
        with pytest.raises(ValueError, match=errors[case]):
            run()
        assert old_receipt.read_bytes() == original and not archive.exists()
        assert config == json.loads(config_path.read_bytes())
        assert target.read_bytes() == b'old signed'
        assert calls == (['prepare', 'require_ready'] if case == 'readiness_failed' else [])
    elif case == 'check_only':
        assert run()['installed'] is False
        assert old_receipt.read_bytes() == original and not audit.exists() and not calls
    else:
        if case == 'archive_retry':
            with pytest.raises(OSError, match='archive write busy'):
                run()
            assert old_receipt.read_bytes() == original and json.loads(audit.read_bytes())['state'] == 'prepared'
            monkeypatch.setattr(type(old_receipt), 'rename', rename)
        assert run()['installed'] is True
        assert calls.count('activate') == 1
        if case == 'archive_retry':
            assert calls[-2:] == ['new_challenge', 'ready']
        assert not old_receipt.exists() and archive.read_bytes() == original
        record = json.loads(audit.read_bytes())
        assert record['state'] == 'complete'
        assert record['binding']['historical_helper_result'] == 'unconfirmed'
        assert record['binding']['cbs_result'] == 'installed_s_ok'
        assert json.loads(config_path.read_bytes()) == dict(config, dependencies=new_dependencies,
                                                            component_version=support_access.COMPONENT_VERSION)
        assert run()['installed'] is True and calls.count('activate') == 1
