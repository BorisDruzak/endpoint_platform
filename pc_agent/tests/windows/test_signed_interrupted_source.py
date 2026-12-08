"""Source restoration preserves an unknown native outcome and original bytes."""
from contextlib import contextmanager
from hashlib import sha256
from types import SimpleNamespace
from uuid import uuid4

import pytest

from pc_agent.platform.windows import signed_interrupted_source as restore
from pc_agent.tests.windows.test_staged_update_state import begin, move, native_protected_root, staged


@pytest.fixture
def source(staged, monkeypatch):
    state, paths, binding, owner = staged
    begin(staged)
    move(staged, 'preparing', 'prepared')
    original = move(staged, 'prepared', 'switching')
    root = restore.fence.state_root(paths)
    archive = root / 'signed-interrupted-source' / binding.operation_id
    compound_id, predecessor_id, attempt_id = (str(uuid4()) for _ in range(3))
    startup = {name: {'start_type': 2, 'delayed_auto': False}
               for name in ('EndpointAgent', 'EndpointAgentUpdater', 'EndpointBrowserPolicy')}
    plan = {'phase': 'prepared', 'upgrade_id': compound_id, 'owner': owner,
            'new': {'transaction_id': binding.operation_id, 'session_id': str(uuid4()), 'package': binding.new_release},
            'old': {'package': binding.old_release},
            'service_startup': {name: item for name, item in startup.items() if name != 'EndpointBrowserPolicy'},
            'browser_startup': startup['EndpointBrowserPolicy']}
    old_barrier = {'schema_version': 1, 'upgrade_id': predecessor_id, 'new_transaction_id': str(uuid4()),
                   'old_package_sha256': 'd' * 64, 'new_package_sha256': binding.old_release['package_sha256']}
    ready = {**old_barrier, 'phase': 'ready', 'successor_product_code': binding.old_release['product_code'],
             'source_revision': binding.old_release['source_revision']}
    previous = {key: value for key, value in ready.items() if key != 'phase'}
    previous['ready_sha256'] = sha256(state._canonical(ready)).hexdigest()
    plan_path = root / 'upgrades' / compound_id / 'plan.json'
    child_path = root / 'children' / binding.operation_id / 'transaction.json'
    history = root / 'upgrade-history'
    prior = history / predecessor_id
    for leaf, value, secret in (
        (plan_path, plan, True), (plan_path.with_name('predecessor.json'), previous, True),
        (prior / 'barrier.json', old_barrier, False), (prior / 'ready.json', ready, False),
        (prior / 'complete.json', previous, False),
        (history / compound_id / 'barrier.json', restore.compound._barrier(plan), False),
        (root / 'upgrade.json', restore.compound._barrier(plan), False),
        (root / 'transaction.json', {'phase': 'msi-executing'}, False),
        (child_path, {'phase': 'msi-starting'}, False),
    ):
        leaf.parent.mkdir(parents=True, exist_ok=True)
        restore.fence.protect_state(leaf.parent, secret=secret)
        leaf.write_bytes(state._canonical(value))
        restore.fence.protect_state(leaf, secret=secret)
    restore.fence.protect_state(history)

    scope = {
        'operation': binding.operation_id, 'attempt': attempt_id, 'compound': compound_id,
        **{name: sha256(leaf.read_bytes()).hexdigest() for name, leaf in {
            'plan_sha256': plan_path, 'predecessor_sha256': plan_path.with_name('predecessor.json'),
            'predecessor_barrier_sha256': prior / 'barrier.json', 'active_barrier_sha256': root / 'upgrade.json',
            'old_fence_sha256': root / 'transaction.json', 'child_fence_sha256': child_path,
            'stage_sha256': root / 'staged-update.json', 'stage_copy_sha256': root / 'staged-update-recovery.json',
        }.items()},
    }
    events = []
    attempt = {'native_exit': None}
    scm = {name: {**item, 'start_type': 4} for name, item in startup.items()}

    def restore_startup(config):
        scm.update(config)
        events.append('startup')

    sid_api = SimpleNamespace(SERVICE_CONFIG_SERVICE_SID_INFO=5)
    sids = dict.fromkeys(scm, 1)
    sid_api.QueryServiceConfig2 = lambda name, level: sids[name]
    sid_api.ChangeServiceConfig2 = lambda name, level, value: sids.update({name: value})
    sid_services = restore.InstallerServices(paths, api=sid_api, flush=lambda _: None)
    sid_services.handles = {name: name for name in scm}

    @contextmanager
    def services(*args, **kwargs):
        yield SimpleNamespace(snapshot=scm.copy, restore_original=restore_startup,
                              service_sids=sid_services.service_sids,
                              restore_service_sids=sid_services.restore_service_sids)

    def gate(_):
        assert not child_path.exists() and not (root / 'transaction.json').exists()
        assert not restore.compound.has_active_upgrade(paths)

    monkeypatch.setattr(restore, '_read_capability', lambda *_: None)
    monkeypatch.setattr(restore.compound, 'validate_bound_plan', lambda *_: None)
    monkeypatch.setattr(restore.recovery, 'inspect_interrupted_source', lambda *_: {
        'native_attempt_id': attempt_id, 'compound_id': compound_id, 'original_plan_sha256': scope['plan_sha256'],
    })
    monkeypatch.setattr(restore.recovery, '_validate_recovery_inputs', lambda *_: {})
    monkeypatch.setattr(restore, '_witness_msi_settlement', lambda: events.append('settlement'))
    monkeypatch.setattr(restore, '_verify_source', lambda *_: events.append('source'))
    monkeypatch.setattr(restore, '_restore_candidate', lambda *_, apply: events.append('candidate') if apply else None)
    monkeypatch.setattr(restore, 'InstallerServices', services)
    monkeypatch.setattr(restore.fence, 'assert_launch_allowed', gate)
    return SimpleNamespace(paths=paths, scope=scope, root=root, archive=archive, prior=prior, child_path=child_path,
                           sids=sids, sid_services=sid_services, original=original,
                           original_bytes=(root / 'staged-update.json').read_bytes(),
                           identity=SimpleNamespace(assert_alive=lambda: None), events=events, attempt=attempt)


def invoke(case, *, apply):
    with restore.durable.installer_mutation_checkpoints(case.identity.assert_alive):
        return restore._restore(case.paths, case.scope, case.identity, apply=apply)[0]


def test_check_requires_native_serialization_and_keeps_gate(source):
    case = source
    outcome = invoke(case, apply=False)
    assert outcome['source_state'] == 'verified-retained'
    assert outcome['native_outcome'] == 'unconfirmed'
    assert not case.archive.exists()
    assert restore.stage.read_staged_update(case.paths) == case.original
    assert case.child_path.exists()
    assert case.events == ['settlement', 'source']


@pytest.mark.parametrize('interrupt', ['before-barrier', 'before-stage-publish'])
def test_recovery_replays_only_source_cleanup_after_interruption(source, monkeypatch, interrupt):
    case = source
    write_bytes = restore.durable.write_bytes_atomic
    write_stage = restore.stage._write

    def bytes_or_interrupt(path, *args, **kwargs):
        if interrupt == 'before-barrier' and path == case.root / 'upgrade.json':
            raise OSError('interrupted')
        return write_bytes(path, *args, **kwargs)

    def stage_or_interrupt(paths, record):
        if interrupt == 'before-stage-publish' and record.phase == 'rolled-back':
            raise OSError('interrupted')
        return write_stage(paths, record)

    with monkeypatch.context() as interrupted:
        interrupted.setattr(restore.durable, 'write_bytes_atomic', bytes_or_interrupt)
        interrupted.setattr(restore.stage, '_write', stage_or_interrupt)
        with pytest.raises(OSError, match='interrupted'):
            invoke(case, apply=True)
    assert restore.stage.read_staged_update(case.paths).phase == 'rolling-back'
    result = invoke(case, apply=True)
    assert result['source_state'] == 'launchable'
    assert result['native_outcome'] == 'unconfirmed'
    assert restore.stage.read_staged_update(case.paths).safe_code == restore._SOURCE_RESTORED
    assert (case.archive / 'staged-update.json').read_bytes() == case.original_bytes
    assert (case.archive / 'child-transaction.json').read_bytes() == b'{"phase":"msi-starting"}'
    assert (case.root / 'upgrade.json').read_bytes() == (case.prior / 'barrier.json').read_bytes()
    assert not case.child_path.exists()
    assert case.attempt['native_exit'] is None
    assert invoke(case, apply=True) == result


def test_predecessor_requires_actual_complete_receipt(source):
    (source.prior / 'complete.json').unlink()
    with pytest.raises(ValueError, match='RESTORE_PREDECESSOR_INVALID'):
        invoke(source, apply=True)
    assert not source.archive.exists()
    assert restore.stage.read_staged_update(source.paths) == source.original


def test_first_compound_restoration_preserves_the_only_history(source):
    case = source
    wave = case.scope['compound']
    del case.scope['predecessor_sha256']
    del case.scope['predecessor_barrier_sha256']
    prior_record = case.root / 'upgrades' / wave / 'predecessor.json'
    prior_record.unlink()
    with pytest.raises(ValueError, match='RESTORE_HISTORY_CHANGED'):
        invoke(case, apply=True)
    for name in ('barrier.json', 'ready.json', 'complete.json'):
        (case.prior / name).unlink()
    case.prior.rmdir()
    wave_history = case.root / 'upgrade-history' / wave / 'barrier.json'
    original_barrier = wave_history.read_bytes()
    result = invoke(case, apply=True)
    assert not (case.root / 'upgrade-history').exists()
    assert not (case.root / 'upgrade.json').exists()
    assert (case.archive / 'upgrade-history' / wave / 'barrier.json').read_bytes() == original_barrier
    assert invoke(case, apply=True) == result


def test_busy_msi_preserves_the_hold(source, monkeypatch):
    def busy():
        raise ValueError('RECOVERY_MSI_BUSY')

    monkeypatch.setattr(restore, '_witness_msi_settlement', busy)
    with pytest.raises(ValueError, match='RECOVERY_MSI_BUSY'):
        invoke(source, apply=True)
    assert not source.archive.exists()
    assert source.child_path.exists()


@pytest.mark.parametrize('proof', ['captured', 'legacy', 'other-operation', 'captured-missing'])
def test_missing_service_sid_needs_matching_source_snapshot_before_gate_release(source, proof):
    case = source
    plan_dir = case.root / 'upgrades' / case.scope['compound']
    if proof != 'legacy':
        plan = restore.compound._read(plan_dir / 'plan.json', secret=True)
        barrier = restore.compound._barrier(plan)
        if proof == 'other-operation':
            barrier['new_transaction_id'] = str(uuid4())
        captured_sids = dict(case.sids)
        if proof == 'captured-missing':
            captured_sids['EndpointAgent'] = 0
        restore.compound._immutable_json(plan_dir / 'source-service-sids.json',
            {'barrier': barrier, 'services': captured_sids}, secret=True)
    case.sids['EndpointAgent'] = 0
    if proof == 'captured':
        assert invoke(case, apply=False)['source_state'] == 'verified-retained'
        assert case.sids['EndpointAgent'] == 0
        assert invoke(case, apply=True)['source_state'] == 'launchable'
        assert case.sids['EndpointAgent'] == 1 and not case.child_path.exists()
    else:
        with pytest.raises(ValueError, match='RESTORE_SERVICE_SID_CHANGED'):
            invoke(case, apply=True)
        assert case.child_path.exists() and not case.archive.exists()
        assert case.sids['EndpointAgent'] == 0
    assert case.attempt['native_exit'] is None


def test_source_recovery_reflushes_partially_restored_sid_after_interruption(source, monkeypatch):
    case = source
    plan_dir = case.root / 'upgrades' / case.scope['compound']
    plan = restore.compound._read(plan_dir / 'plan.json', secret=True)
    expected = {**case.sids, 'EndpointAgentUpdater': 3}
    restore.compound._immutable_json(plan_dir / 'source-service-sids.json',
        {'barrier': restore.compound._barrier(plan), 'services': expected}, secret=True)
    case.sids.update(dict.fromkeys(('EndpointAgent', 'EndpointAgentUpdater'), 0))

    def interrupted_flush(_):
        raise OSError('interrupted SID flush')

    with monkeypatch.context() as interrupted:
        interrupted.setattr(case.sid_services, 'flush', interrupted_flush)
        with pytest.raises(OSError, match='interrupted SID flush'):
            invoke(case, apply=True)

    assert case.sids['EndpointAgent'] == 1 and case.sids['EndpointAgentUpdater'] == 0
    assert case.child_path.exists() and 'startup' not in case.events
    assert restore.stage.read_staged_update(case.paths).phase == 'rolling-back'

    flushed = []
    monkeypatch.setattr(case.sid_services, 'flush', flushed.append)
    assert invoke(case, apply=True)['source_state'] == 'launchable'
    assert case.sids == expected and set(flushed) == set(expected)
    assert not case.child_path.exists() and case.attempt['native_exit'] is None


def test_source_recovery_retains_gate_if_sid_is_lost_during_startup_restore(source, monkeypatch):
    case = source
    plan_dir = case.root / 'upgrades' / case.scope['compound']
    plan = restore.compound._read(plan_dir / 'plan.json', secret=True)
    expected = dict(case.sids)
    restore.compound._immutable_json(plan_dir / 'source-service-sids.json',
        {'barrier': restore.compound._barrier(plan), 'services': expected}, secret=True)
    original_services = restore.InstallerServices

    @contextmanager
    def with_sid_loss(*args, **kwargs):
        with original_services(*args, **kwargs) as scm:
            restore_original = scm.restore_original

            def restore_startup(startup):
                restore_original(startup)
                case.sids['EndpointAgent'] = 0

            scm.restore_original = restore_startup
            yield scm

    with monkeypatch.context() as interrupted:
        interrupted.setattr(restore, 'InstallerServices', with_sid_loss)
        with pytest.raises(ValueError, match='RESTORE_SERVICE_SID_CHANGED'):
            invoke(case, apply=True)

    assert case.sids['EndpointAgent'] == 0
    assert case.child_path.exists() and (case.root / 'transaction.json').exists()
    assert restore.compound.has_active_upgrade(case.paths)
    assert restore.stage.read_staged_update(case.paths).phase == 'rolling-back'

    assert invoke(case, apply=True)['source_state'] == 'launchable'
    assert case.sids == expected
    assert not case.child_path.exists()
    assert case.attempt['native_exit'] is None


@pytest.mark.parametrize("mode", ["check", "restore"])
@pytest.mark.parametrize(
    ("scope_dmi", "reported", "accepted"),
    [
        ("clone", ["match"], True),
        ("clone", ["foreign"], False),
        ("clone", [], False),
        ("clone", ["match", "match"], False),
        ("clone", ["malformed"], False),
        ("clone", ["zero"], False),
        ("clone", ["ff"], False),
        ("clone", ["undelimited"], False),
        ("clone", ["match", "unavailable"], False),
        ("clone", None, False),
        ("zero", ["zero"], False),
        ("ff", ["ff"], False),
        ("invalid", ["match"], False),
        (None, ["match"], False),
        ("legacy", None, True),
    ],
)
def test_signed_source_scope_enforces_clone_dmi_before_msi(
    tmp_path, monkeypatch, mode, scope_dmi, reported, accepted,
):
    import json
    import sys
    from types import ModuleType

    clone = "1244a9b5-1092-41a1-88f4-d3b8b8347035"
    values = {
        "match": clone.upper(),
        "foreign": "7d13eaa2-5797-41aa-aa6e-556e2cfe87bb",
        "malformed": "unknown",
        "undelimited": clone.replace("-", ""),
        "zero": "00000000-0000-0000-0000-000000000000",
        "ff": "ffffffff-ffff-ffff-ffff-ffffffffffff",
    }
    queries = []

    class ComError(Exception):
        pass

    def query(statement):
        assert statement == "SELECT UUID FROM Win32_ComputerSystemProduct"
        queries.append(statement)
        if reported is None:
            raise ComError("WMI unavailable")
        for key in reported:
            if key == "unavailable":
                raise ComError("WMI enumeration unavailable")
            yield SimpleNamespace(UUID=values[key])

    def get_object(moniker):
        assert moniker == r"winmgmts:\\.\root\cimv2"
        return SimpleNamespace(ExecQuery=query)

    client = ModuleType("win32com.client")
    client.GetObject = get_object
    module = ModuleType("win32com")
    module.client = client
    com_types = ModuleType("pywintypes")
    com_types.com_error = ComError
    monkeypatch.setitem(sys.modules, "win32com", module)
    monkeypatch.setitem(sys.modules, "win32com.client", client)
    monkeypatch.setitem(sys.modules, "pywintypes", com_types)

    scope = {name: str(uuid4()) for name in ("operation", "attempt", "compound")}
    scope["machine"] = "a" * 64
    if scope_dmi != "legacy":
        scope["dmi_uuid"] = clone if scope_dmi == "clone" else values.get(scope_dmi, scope_dmi)
    (tmp_path / "interrupted-source-scope.json").write_text(json.dumps(scope), encoding="ascii")
    monkeypatch.setattr(sys, "argv", ["restore-source", mode])
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setattr(restore, "has_verified_timestamp", lambda *_: True)
    monkeypatch.setattr(restore, "_machine", lambda: scope["machine"])
    monkeypatch.setattr(restore.WindowsUpdatePaths, "production", lambda: tmp_path)
    identity = SimpleNamespace(value={"sid": "S-1-5-18"}, assert_alive=lambda: None, close=lambda: None)
    monkeypatch.setattr(restore, "NativeIdentity", lambda *_: identity)
    entered = []

    @contextmanager
    def transaction(_):
        entered.append("mutex")
        yield

    def fake_restore(paths, actual, owner, *, apply):
        assert (paths, actual, owner, apply) == (tmp_path, scope, identity, mode == "restore")
        entered.append("restore")
        return {}, {"service_states": {}}

    monkeypatch.setattr(restore, "_windows_transaction", transaction)
    monkeypatch.setattr(restore, "_restore", fake_restore)
    monkeypatch.setattr(restore, "_start_source", lambda *_: None)
    if accepted:
        assert restore.main() == 0
        assert entered == ["mutex", "restore"]
        assert bool(queries) is (scope_dmi != "legacy")
    else:
        with pytest.raises(ValueError, match="RESTORE_DMI_"):
            restore.main()
        assert entered == []


@pytest.mark.parametrize('record', ['matches', 'differs', 'missing'])
def test_source_service_sid_pin_gates_real_protected_read(source, monkeypatch, record):
    case = source
    plan_dir = case.root / 'upgrades' / case.scope['compound']
    path = plan_dir / 'source-service-sids.json'
    plan = restore.compound._read(plan_dir / 'plan.json', secret=True)
    if record != 'missing':
        restore.compound._immutable_json(path,
            {'barrier': restore.compound._barrier(plan), 'services': dict(case.sids)}, secret=True)
    case.scope['source_service_sids_sha256'] = (
        sha256(path.read_bytes()).hexdigest() if record == 'matches' else 'f' * 64
    )
    sid_reads = []
    read_bytes = restore.compound._read_bytes

    def tracked_read(leaf, **kwargs):
        if leaf == path:
            sid_reads.append(kwargs.get('secret'))
        return read_bytes(leaf, **kwargs)

    monkeypatch.setattr(restore.compound, '_read_bytes', tracked_read)
    if record == 'matches':
        assert invoke(case, apply=True)['source_state'] == 'launchable'
        assert sid_reads == [True]
    else:
        with pytest.raises(ValueError, match='RESTORE_RECORD_CHANGED'):
            invoke(case, apply=True)
        assert sid_reads == ([True] if record == 'differs' else [])
        assert case.child_path.exists() and not case.archive.exists()
    assert case.attempt['native_exit'] is None
