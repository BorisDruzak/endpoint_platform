"""Inspect an intact source under an unresolved staged compound."""
from contextlib import contextmanager
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from pc_agent.platform.windows import compound_upgrade_plan as compound, durable_state
from pc_agent.platform.windows import installer_data_security as data, installer_fence as fence
from pc_agent.platform.windows import msi_inventory, setup_entry, staged_foundation_rollback as rollback
from pc_agent.platform.windows import staged_recovery as recovery_module, update_transaction as transaction
from pc_agent.tests.windows.test_staged_recovery import recovery
from pc_agent.tests.windows.test_staged_update_state import move, native_protected_root, staged


@pytest.fixture
def interrupted(recovery, staged, monkeypatch):
    _, paths, binding, _ = recovery
    move(staged, 'preparing', 'prepared')
    move(staged, 'prepared', 'switching')
    record = recovery_module.state.read_staged_update(paths)
    attempt = {'schema_version': 2, 'attempt_id': str(uuid4()), 'owner': record.owner, 'native_exit': None}
    parent = str(uuid4())
    old_id = str(uuid4())
    plan = {'schema_version': 1, 'upgrade_id': parent, 'phase': 'prepared', 'sequence': 0,
            'old': {'transaction_id': old_id, 'package': binding.old_release},
            'new': {'transaction_id': binding.operation_id, 'package': binding.new_release},
            'selected': None, 'previous': None}
    def live_plan():
        return json.dumps(plan, sort_keys=True).encode()

    authority = {'original_upgrade_id': parent, 'parent_upgrade_id': parent,
                 'transaction_id': binding.operation_id, 'old': plan['old'],
                 'original_plan_sha256': sha256(live_plan()).hexdigest(), 'msi_outcome_unconfirmed': True}

    def make_fence(role, package, transaction_id, phase):
        return {'phase': phase, 'operation': role, 'transaction_id': transaction_id,
                'selected': None, 'previous': None, 'helpers': [], 'startup_restored': False, 'package': {
                    'sha256': package['package_sha256'], 'product_code': package['product_code'],
                    'version': package['version'], 'source_revision': package['source_revision']}}

    old = make_fence('uninstall', binding.old_release, old_id, 'msi-executing')
    child = make_fence('install', binding.new_release, binding.operation_id, 'msi-starting')
    evidence = []
    request = {'transaction_id': binding.operation_id}
    native_product = [-1]
    issuer = [True]
    monkeypatch.setattr(recovery_module, '_native_attempt', lambda *_: attempt)
    monkeypatch.setattr(compound, 'inspect_recovery_authority', lambda *_: authority)
    monkeypatch.setattr(compound, '_read_bytes', lambda _, *, secret: live_plan())
    monkeypatch.setattr(fence, 'read_fence', lambda _: old if fence._CHILD_FENCE.get() is None else child)
    monkeypatch.setattr(transaction, 'active_update_state', lambda _: None)
    monkeypatch.setattr(recovery_module.provenance, 'verified_foundation_release', lambda _: binding.old_release)
    monkeypatch.setattr(rollback, '_assert_quiescent', lambda _: None)
    monkeypatch.setattr(rollback, '_verify_original_core', lambda *_: evidence.append('core'))
    monkeypatch.setattr(rollback, '_capture_request', lambda *_: request)
    monkeypatch.setattr(data, 'before_native', lambda *args: evidence.append(args[1]))
    def product(code):
        assert code == binding.new_release['product_code']
        return native_product[0]

    monkeypatch.setattr(msi_inventory, 'NativeMsi', lambda: SimpleNamespace(product=product))
    monkeypatch.setattr(recovery_module, '_verify_retained_setup_signature', lambda *_: issuer[0])
    return SimpleNamespace(paths=paths, binding=binding, record=record, attempt=attempt, plan=plan,
                           authority=authority, old=old, child=child, evidence=evidence, request=request,
                           native_product=native_product, issuer=issuer, live_plan=live_plan)


@pytest.mark.parametrize('phase', ['msi-starting', 'msi-executing'])
def test_inspects_exact_source_without_grant_or_mutation(interrupted, monkeypatch, phase):
    case = interrupted
    case.old['phase'] = phase

    def no_write(*_args, **_kwargs):
        pytest.fail('source inspection must not mutate installer state')

    monkeypatch.setattr(durable_state, 'write_json_atomic', no_write)
    monkeypatch.setattr(recovery_module, '_write', no_write)
    result = recovery_module.inspect_interrupted_source(case.paths, case.binding.operation_id)
    assert result == {
        'operation_id': case.binding.operation_id, 'native_attempt_id': case.attempt['attempt_id'],
        'compound_id': case.plan['upgrade_id'], 'binding_sha256': recovery_module._binding_hash(case.record),
        'original_plan_sha256': case.authority['original_plan_sha256'],
        'source_version': case.binding.old_release['version'],
        'source_msi_sha256': case.binding.old_release['package_sha256'],
        'source_state': 'verified-retained', 'native_outcome': 'unconfirmed',
    }
    assert case.evidence == ['core', case.request]
    assert recovery_module.state.read_staged_update(case.paths) == case.record
    assert case.attempt['native_exit'] is None


@pytest.mark.parametrize('defect', ['operation', 'old-phase', 'target-entered', 'target-installed', 'resumed-parent',
                                    'plan-phase', 'plan-digest', 'ready', 'completed', 'known-attempt', 'startup',
                                    'setup-signature', 'old-package', 'selector'])
def test_interrupted_source_refuses_competing_or_unbound_state(interrupted, defect):
    case = interrupted
    operation = case.binding.operation_id
    if defect == 'operation':
        operation = str(uuid4())
    elif defect == 'old-phase':
        case.old['phase'] = 'reconciling'
    elif defect == 'target-entered':
        case.child['phase'] = 'msi-executing'
    elif defect == 'target-installed':
        case.native_product[0] = 5
    elif defect == 'resumed-parent':
        case.authority['parent_upgrade_id'] = str(uuid4())
    elif defect == 'plan-phase':
        case.plan['phase'] = 'old-script-returned'
        case.authority['original_plan_sha256'] = sha256(case.live_plan()).hexdigest()
    elif defect == 'plan-digest':
        case.authority['original_plan_sha256'] = 'b' * 64
    elif defect in {'ready', 'completed'}:
        history = fence.state_root(case.paths) / 'upgrade-history' / case.plan['upgrade_id']
        history.mkdir(parents=True)
        (history / ('ready.json' if defect == 'ready' else 'complete.json')).write_text('{}')
    elif defect == 'known-attempt':
        case.attempt['native_exit'] = 3010
    elif defect == 'startup':
        case.old['startup_restored'] = True
    elif defect == 'setup-signature':
        case.issuer[0] = False
    elif defect == 'old-package':
        case.old['package']['sha256'] = '0' * 64
    elif defect == 'selector':
        case.paths.current_path.write_bytes(b'{"version":"3.2.278"}')

    with pytest.raises(ValueError):
        recovery_module.inspect_interrupted_source(case.paths, operation)
    assert case.evidence == []


def test_inspection_cli_keeps_the_native_hold(interrupted, monkeypatch, capsys):
    lock = []

    @contextmanager
    def windows_transaction(timeout_ms):
        assert timeout_ms == 0
        lock.append('acquired')
        try:
            yield
        finally:
            lock.append('released')

    monkeypatch.setattr(transaction, '_windows_transaction', windows_transaction)
    monkeypatch.setattr(setup_entry.WindowsUpdatePaths, 'production', lambda: interrupted.paths)
    assert setup_entry.main(['--inspect-interrupted-source', interrupted.binding.operation_id]) == 0
    result = capsys.readouterr().out
    assert '"native_outcome":"unconfirmed"' in result
    assert lock == ['acquired', 'released']


def test_inspection_cli_fails_closed_without_current_source_proof(interrupted, monkeypatch, capsys):
    @contextmanager
    def windows_transaction(timeout_ms):
        yield

    interrupted.child['phase'] = 'msi-executing'
    monkeypatch.setattr(transaction, '_windows_transaction', windows_transaction)
    monkeypatch.setattr(setup_entry.WindowsUpdatePaths, 'production', lambda: interrupted.paths)
    code = setup_entry.main(['--inspect-interrupted-source', interrupted.binding.operation_id])
    assert code == setup_entry.EXIT_REPAIR_REQUIRED
    assert json.loads(capsys.readouterr().out) == {'error': 'SOURCE_RECOVERY_EVIDENCE_UNAVAILABLE'}
    assert recovery_module.state.read_staged_update(interrupted.paths) == interrupted.record
