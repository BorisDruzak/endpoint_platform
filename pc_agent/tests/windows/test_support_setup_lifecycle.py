"""Support activation follows accepted native work, never rollback/UNKNOWN."""
from types import SimpleNamespace

import pytest

from pc_agent.platform.windows import provision, setup_entry
from pc_agent.tests.windows.test_setup_entry import _write_public_payload, isolate_setup_machine_paths, literal_msi_costing_boundary
from pc_agent.tests.windows.test_staged_update_state import staged, native_protected_root


@pytest.fixture(autouse=True)
def isolated_browser_registry(monkeypatch):
    from pc_agent.platform.windows import browser_policy
    from pc_agent.tests.windows.test_browser_policy import MemoryRegistry
    registry = MemoryRegistry()
    monkeypatch.setattr(browser_policy, 'WindowsPolicyRegistry', lambda: registry)
    return registry


@pytest.mark.parametrize('native', [67, 3010, 1641, 'unknown'])
def test_failed_or_unaccepted_native_work_never_activates_support(monkeypatch, tmp_path, native):
    _write_public_payload(tmp_path)
    monkeypatch.setattr(setup_entry, '_data_root', lambda: tmp_path / 'data')
    monkeypatch.setattr(setup_entry, '_resource_root', lambda: tmp_path)
    monkeypatch.setattr(setup_entry, '_classify_installation_state', lambda *_a, **_kw: 'valid')
    monkeypatch.setattr(setup_entry, '_installed_msi_version', lambda: '1.0.0')
    monkeypatch.setattr(setup_entry, '_msi_reconciliation_required', lambda _: True)
    events = []
    def wrapper(_):
        events.append('native-owner')
        if native == 'unknown':
            raise setup_entry.SetupInstallError('MSI_EVIDENCE_FAILED')
        return native
    monkeypatch.setattr(setup_entry, '_install_embedded_msi', wrapper)
    monkeypatch.setattr(provision, 'install_enrolled_support', lambda _: pytest.fail('unaccepted native work touched Support'))
    monkeypatch.setattr(setup_entry, '_wait_for_agent_service_running', lambda: pytest.fail('unaccepted candidate reached final health'))
    result = setup_entry.main(['--quiet'])
    assert result == (setup_entry.EXIT_INSTALL_FAILED if native == 'unknown' else native)
    assert events == ['native-owner']


def test_same_version_retry_preserves_active_native_ownership(monkeypatch, tmp_path):
    from contextlib import contextmanager
    @contextmanager
    def busy(*_a, **_kw):
        raise setup_entry.UpdateInProgress('UPDATE_IN_PROGRESS')
        yield
    monkeypatch.setattr(setup_entry, '_data_root', lambda: tmp_path / 'data')
    monkeypatch.setattr(setup_entry, 'update_transaction', busy)
    monkeypatch.setattr(provision, 'install_enrolled_support', lambda _: pytest.fail('busy native ownership touched Support'))
    assert setup_entry.main(['--quiet']) == setup_entry.EXIT_UPDATE_IN_PROGRESS


def test_installer_uses_staged_helper_without_passing_device_credential(monkeypatch, tmp_path):
    from pc_agent.platform.windows import update_paths
    data = tmp_path / 'ProgramData/Endpoint Platform/Agent'
    staged = tmp_path / 'ProgramFiles/Endpoint Platform/Agent/EndpointSupportAccess.exe'
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b'signed staged helper model')
    monkeypatch.setattr(update_paths, '_native_folder', lambda folder: tmp_path / ('ProgramData' if folder == 0x23 else 'ProgramFiles'))
    calls = []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"installed":true}')
    monkeypatch.setattr(provision.subprocess if hasattr(provision, 'subprocess') else __import__('subprocess'), 'run', run)
    assert provision.install_enrolled_support(data) == {'installed': True}
    assert calls[0][0] == [str(staged), '--install']
    assert calls[0][1]['shell'] is False
    assert calls[0][1]['timeout'] is None


@pytest.mark.parametrize('responses,installed,attempts', [
    ([{'installed': False, 'error': 'support_activation_start_restored'},
      {'installed': True}], True, 2),
    ([{'installed': False, 'error': 'support_activation_readiness_restored'}] * 3, False, 2),
    ([{'installed': False, 'error': 'support_payload_recovery_required'}], False, 1),
    ([{'installed': False, 'error': 'support_install_failed'}], False, 1),
])
def test_support_helper_retries_only_after_a_verified_restore(
    monkeypatch, tmp_path, responses, installed, attempts,
):
    import json
    import subprocess

    from pc_agent.platform.windows import update_paths

    data = tmp_path / 'ProgramData/Endpoint Platform/Agent'
    staged = tmp_path / 'ProgramFiles/Endpoint Platform/Agent/EndpointSupportAccess.exe'
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b'signed staged helper model')
    monkeypatch.setattr(update_paths, '_native_folder', lambda folder: tmp_path / ('ProgramData' if folder == 0x23 else 'ProgramFiles'))
    calls = []

    def run(command, **kwargs):
        response = responses[len(calls)]
        calls.append(command)
        return SimpleNamespace(returncode=0 if response['installed'] else 1, stdout=json.dumps(response))

    monkeypatch.setattr(subprocess, 'run', run)
    result = provision.install_enrolled_support(data)

    assert result['installed'] is installed
    assert calls == [[str(staged), '--install']] * attempts
    if attempts == 2:
        assert result['activation_retry'] == responses[0]['error']


@pytest.mark.parametrize('schema,status', [(3, 'incomplete'), (3, 'complete'), (2, 'complete')])
def test_known_native_uninstall_finishes_fence_before_reporting_support_cleanup(staged, monkeypatch, schema, status):
    import json
    from pc_agent.platform.windows import installer_transaction_bridge as bridge, installer_fence as fence, msi_inventory
    from pc_agent.platform.windows import installation_lifecycle as lifecycle, installation_notification, durable_state
    from pc_agent.platform.windows import native_setup_observer
    monkeypatch.setattr(native_setup_observer, 'retire_packaged_observer', lambda _: 'removed')
    _, paths, binding, _ = staged
    package = SimpleNamespace(sha256='a'*64, product_code=binding.new_release['product_code'],
        package_code='{11111111-1111-4111-8111-111111111111}', version='3.2.122')
    expected = SimpleNamespace(package=package, identity=SimpleNamespace(source_revision='b'*40), foundation_schema=schema)
    cap = dict(operation='uninstall', transaction_id=binding.operation_id, selected=None, previous=None,
               service_states={'EndpointAgent': 'stopped', 'EndpointAgentUpdater': 'stopped'})
    events = []
    device='11111111-1111-4111-8111-111111111111'
    monkeypatch.setattr(lifecycle, '_identity', lambda _: device)
    monkeypatch.setattr(installation_notification, '_sender', lambda _: pytest.fail('Network entered authenticated native finish'))
    unlink=durable_state.durable_unlink
    def retire_after_receipt(path, **kwargs):
        if path==fence.fence_path(paths):
            assert fence.read_fence(paths) is not None
            assert lifecycle.outbox_for(paths).pending(device)[0]['action']=='removed'
            events.append('receipt-before-retirement')
        return unlink(path,**kwargs)
    monkeypatch.setattr(durable_state,'durable_unlink',retire_after_receipt)
    monkeypatch.setattr(bridge, '_request_data', lambda *_: {'package_path': paths.install_root / 'known.msi'})
    monkeypatch.setattr(msi_inventory, 'read_expected_package', lambda *_: expected)
    cap['package'] = binding.new_release
    monkeypatch.setattr(msi_inventory, 'verify_uninstalled', lambda *_: events.append('native-absence'))
    def support_absence(*_):
        events.append('support-absence')
        if status == 'incomplete':
            raise ValueError('SUPPORT_CLEANUP_INCOMPLETE')
    monkeypatch.setattr(msi_inventory, 'verify_support_uninstalled', support_absence)
    original = bridge._public_fence(expected, cap)
    original['phase'] = 'reconciling'
    fence.publish_fence(paths, original)
    client = SimpleNamespace(capability=cap, phase='finish', checkpoint=lambda: None,
        identity=SimpleNamespace(value={'pid': 1, 'created': 1, 'hash': 'c'*64}),
        request=lambda *args: events.append(args))
    result = bridge._execute_authorized_phase(client, paths)
    # The real fence transitions, durable completion and unlink all run. Only
    # native product/independent-resource observation is modeled here.
    assert fence.read_fence(paths) is None
    archive = bridge.completion_root(paths, cap)
    completed = json.loads((archive / 'completed.json').read_text())
    assert completed['phase'] == 'complete' and completed['startup_restored'] is True
    pending = lifecycle.outbox_for(paths).pending(device)
    assert len(pending)==1 and pending[0]['action']=='removed'
    assert pending[0]['native']['exit_code']==0
    assert pending[0]['cleanup']['support']==(status if schema==3 else 'not_applicable')
    assert 'receipt-before-retirement' in events
    assert events[-1] == ('complete', result)
    assert events[0] == 'native-absence'
    if schema == 3:
        receipt = json.loads((archive / 'support-cleanup.json').read_text())
        assert receipt['native_result'] == 0 and receipt['native_uninstalled'] is True
        assert receipt['support_cleanup'] == status
        assert result == {'result': 'native-uninstalled', 'support_cleanup': status, 'observer_cleanup': 'removed'}
        assert events[-1] == ('complete', result)
    else:
        assert not (archive / 'support-cleanup.json').exists()
        assert 'support-absence' not in events


@pytest.mark.parametrize("code,component", [(68, "SUPPORT"), (69, "OBSERVER")])
def test_setup_reports_known_native_cleanup_failure_separately(monkeypatch, tmp_path, code, component):
    import json
    _write_public_payload(tmp_path)
    monkeypatch.setattr(setup_entry, '_data_root', lambda: tmp_path / 'data')
    monkeypatch.setattr(setup_entry, '_resource_root', lambda: tmp_path)
    monkeypatch.setattr(setup_entry, '_classify_installation_state', lambda *_a, **_kw: 'valid')
    monkeypatch.setattr(setup_entry, '_installed_msi_version', lambda: '1.0.0')
    monkeypatch.setattr(setup_entry, '_msi_reconciliation_required', lambda _: True)
    monkeypatch.setattr(setup_entry, '_install_embedded_msi', lambda _: code)
    monkeypatch.setattr(provision, 'install_enrolled_support', lambda _: pytest.fail('uninstall cleanup failure attempted activation'))
    assert setup_entry.main(['--quiet']) == code
    result = json.loads((tmp_path / 'diagnostics/install-result.json').read_text())
    assert result['status'] == f'{component}_CLEANUP_INCOMPLETE'
    assert result['detail'] == f'NATIVE_UNINSTALLED_{component}_CLEANUP_INCOMPLETE'


@pytest.mark.skipif(setup_entry.os.name != "nt", reason="Windows result dialog")
def test_observer_cleanup_dialog_reports_completed_product_removal(monkeypatch, tmp_path):
    import ctypes
    messages = []
    monkeypatch.setattr(ctypes.windll.user32, "MessageBoxW", lambda _, message, *_args: messages.append(message))
    monkeypatch.setattr(setup_entry, "_result_path", lambda: tmp_path / "result.json")
    setup_entry._show_result_dialog("OBSERVER_CLEANUP_INCOMPLETE", 69, "NATIVE_UNINSTALLED_OBSERVER_CLEANUP_INCOMPLETE")
    assert "Endpoint Agent удалён" in messages[0]
    assert "EndpointSetupUpdater" in messages[0]

@pytest.mark.skipif(setup_entry.os.name != "nt", reason="Windows result dialog")
@pytest.mark.parametrize("code", [70, 71])
def test_legacy_browser_dialog_explains_next_step(monkeypatch, tmp_path, code):
    import ctypes

    messages = []
    monkeypatch.setattr(ctypes.windll.user32, "MessageBoxW", lambda _, message, *_args: messages.append(message))
    monkeypatch.setattr(setup_entry, "_result_path", lambda: tmp_path / "result.json")
    setup_entry._show_result_dialog("PREFLIGHT_FAILED", code, setup_entry._LEGACY_BROWSER_EXITS[code])
    assert "Chrome" in messages[0]
    assert "во всех сеансах Windows" in messages[0]
    assert ("от имени администратора" in messages[0]) == (code == 71)


@pytest.mark.parametrize('native_exit,setup_exit,support_error', [
    (0, 0, None),
    (0, 0, 'support_dependency_recovery_required'),
    (0, 0, 'support_dependency_reboot_required'),
    (0, 0, 'unexpected_post_native_failure'),
    (67, 67, None),
    (3010, 3010, None),
    (1641, 1641, None),
    (21, setup_entry.EXIT_REPAIR_REQUIRED, None),
])
def test_recovered_native_continuation_reconciles_support_only_after_acceptance(
    monkeypatch, tmp_path, native_exit, setup_exit, support_error,
):
    import json

    from pc_agent.platform.windows import (
        installation_notification, installer_fence, native_setup_continuation,
        offline_reinstall, update_paths,
    )

    operation = '11111111-1111-4111-8111-111111111111'
    digest = 'a' * 64
    paths = update_paths.WindowsUpdatePaths(tmp_path / 'Agent', tmp_path / 'data/updates/pending.json')
    data_root = paths.pending_path.parents[1]
    cache = tmp_path / 'installer-cache' / ('msi-' + digest)
    cache.mkdir(parents=True)
    resources = tmp_path / 'resources'
    resources.mkdir()
    manifest = resources / 'EndpointAgent.release.json'
    wrapper = resources / 'Install-EndpointAgentCanary.ps1'
    for file in (manifest, wrapper):
        file.write_bytes(b'reviewed embedded input')
        (cache / file.name).write_bytes(file.read_bytes())

    monkeypatch.setattr(setup_entry.sys, 'frozen', True, raising=False)
    monkeypatch.setattr(setup_entry.sys, 'executable', str(cache / 'EndpointAgentSetup.exe'))
    monkeypatch.setattr(setup_entry.WindowsUpdatePaths, 'production', lambda: paths)
    monkeypatch.setattr(setup_entry, '_resource_root', lambda: resources)
    monkeypatch.setattr(setup_entry, '_verify_embedded_msi', lambda _: (manifest, wrapper))
    monkeypatch.setattr(setup_entry, '_prepare_diagnostics_root', lambda: tmp_path)
    monkeypatch.setattr(native_setup_continuation, 'pending_continuation', lambda _: {
        'transaction_id': operation, 'package': {'package_sha256': digest},
    })
    monkeypatch.setattr(installer_fence, 'assert_state_security', lambda _path, *, secret: None)
    monkeypatch.setattr(update_paths, '_native_folder', lambda _: tmp_path / 'system32')
    events = []

    def run_native(command, **kwargs):
        assert command[command.index('-Operation') + 1] == 'RecoverNativeContinuation'
        assert command[command.index('-StagedOperationId') + 1] == operation
        assert kwargs['shell'] is False
        events.append('native-settled')
        return SimpleNamespace(returncode=native_exit)

    def deliver(root):
        assert root == data_root
        events.append('installation-delivery')
        return 'delivered'

    def activate(root):
        assert root == data_root
        events.append('support')
        return {'installed': support_error is None, 'error': support_error}

    monkeypatch.setattr(setup_entry.subprocess, 'run', run_native)
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', deliver)
    monkeypatch.setattr(provision, 'install_enrolled_support', activate)
    monkeypatch.setattr(offline_reinstall, 'schedule_retry', lambda root: events.append('retry'))

    receipt = tmp_path / 'support-install-result.json'
    if support_error == 'unexpected_post_native_failure':
        receipt.write_text(json.dumps({
            'schema_version': 'endpoint_support_install_result_v1', 'installed': True,
            'status': 'installed', 'error_code': None, 'updated_at': '2026-01-01T00:00:00+00:00',
        }), encoding='utf-8')

        def fail_before_receipt(root):
            assert root == data_root
            events.append('support')
            raise RuntimeError('private internal error must not appear in a receipt')

        monkeypatch.setattr(setup_entry, '_activate_enrolled_support', fail_before_receipt)
    assert setup_entry.main(['--recover-native-continuation', operation]) == setup_exit
    if native_exit:
        assert events == ['native-settled']
        assert not receipt.exists()
    else:
        assert events == ['native-settled', 'installation-delivery', 'support'] + (['retry'] if support_error else [])
        result = json.loads(receipt.read_text(encoding='utf-8'))
        assert result['installed'] is (support_error is None)
        if support_error == 'unexpected_post_native_failure':
            assert result['error_code'] == 'support_install_failed'
            assert result['updated_at'] != '2026-01-01T00:00:00+00:00'
            assert 'private internal error' not in receipt.read_text(encoding='utf-8')
        else:
            assert result['error_code'] == support_error


def test_support_receipt_sharing_failure_logs_current_prerequisite_without_restamping_stale_result(
    monkeypatch, tmp_path,
):
    from pathlib import Path

    receipt = tmp_path / 'support-install-result.json'
    original = b'{"installed":true,"updated_at":"2026-01-01T00:00:00+00:00"}'
    receipt.write_bytes(original)
    monkeypatch.setattr(setup_entry, '_prepare_diagnostics_root', lambda: tmp_path)
    original_replace = Path.replace

    def replace(path, target):
        if target == receipt:
            raise OSError('old receipt temporarily unavailable for replacement')
        return original_replace(path, target)

    monkeypatch.setattr(Path, 'replace', replace)
    setup_entry._write_support_install_result(False, 'support_dependency_reboot_required')

    assert receipt.read_bytes() == original
    log = (tmp_path / 'install.log').read_text(encoding='utf-8')
    assert 'step=SUPPORT status=RECEIPT_UNAVAILABLE' in log
    assert 'detail=SUPPORT_DEPENDENCY_REBOOT_REQUIRED' in log
