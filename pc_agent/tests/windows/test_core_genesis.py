import json
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest

from pc_agent.platform.windows import core_genesis
from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
from pc_agent.tests.windows.test_installer_fence import native_protected_root


@pytest.fixture
def transaction(tmp_path, monkeypatch):
    paths = WindowsUpdatePaths(tmp_path / "program" / "Agent", tmp_path / "data" / "updates" / "pending.json")
    capability = {
        "operation": "install",
        "recovery": False,
        "selected": None,
        "previous": None,
        "service_states": {"EndpointAgent": "absent", "EndpointAgentUpdater": "absent"},
        "transaction_id": str(uuid4()),
        "session_id": str(uuid4()),
    }
    package = "a" * 64
    selector = b'{"version":"3.2.313"}'
    family = []
    monkeypatch.setattr(core_genesis, "_related_products", lambda: tuple(family))
    checkpoint = SimpleNamespace(paths=paths, capability=capability, package=package, selector=selector)
    return checkpoint, family


def test_observation_excludes_existing_service_or_retained_install(transaction):
    stage, products = transaction
    assert core_genesis.observe_pristine_core(stage.paths, stage.capability)
    products.append("{7f7ff474-152b-45d7-ac6c-cb5e5abc5045}")
    assert not core_genesis.observe_pristine_core(stage.paths, stage.capability)
    products.clear()
    stage.capability["service_states"]["EndpointAgent"] = "stopped"
    assert not core_genesis.observe_pristine_core(stage.paths, stage.capability)
    stage.capability["service_states"]["EndpointAgent"] = "absent"
    stage.paths.install_root.mkdir(parents=True)
    assert not core_genesis.observe_pristine_core(stage.paths, stage.capability)


def test_first_install_proof_is_bound_to_exact_setup_and_selector(transaction, tmp_path, monkeypatch):
    stage, _ = transaction
    marker = tmp_path / "core-genesis.json"
    monkeypatch.setattr(core_genesis, "_marker_path", lambda *_: marker)
    monkeypatch.setattr(core_genesis, "assert_state_security", lambda *_: None)
    monkeypatch.setattr(core_genesis.installation_provenance, "_read", lambda path, _: path.read_bytes())
    monkeypatch.setattr(core_genesis, "write_json_atomic",
                        lambda path, payload, **_: path.write_text(json.dumps(payload), encoding="utf-8"))
    calls = []

    def seed(paths, selector):
        calls.append((paths, selector))
        return True

    monkeypatch.setattr(core_genesis, "seed_first_installed_core", seed)
    assert not core_genesis.establish_pristine_core(stage.paths, stage.capability, stage.package, stage.selector)
    core_genesis.record_pristine_core(stage.paths, stage.capability, stage.package, stage.selector)
    assert not core_genesis.establish_pristine_core(stage.paths, stage.capability, "b" * 64, stage.selector)
    assert not core_genesis.establish_pristine_core(stage.paths, stage.capability, stage.package, b"other selector")
    assert not core_genesis.establish_pristine_core(
        stage.paths, {**stage.capability, "recovery": True}, stage.package, stage.selector,
    )
    assert not core_genesis.establish_pristine_core(
        stage.paths, {**stage.capability, "session_id": str(uuid4())}, stage.package, stage.selector,
    )
    assert not calls
    assert core_genesis.establish_pristine_core(stage.paths, stage.capability, stage.package, stage.selector)
    assert calls == [(stage.paths, stage.selector)]


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows boot and protected paths")
def test_native_first_install_binding_creates_a_consumable_shutdown_proof(
    transaction, native_protected_root, monkeypatch,
):
    from pc_agent.platform.windows import core_shutdown
    from pc_agent.platform.windows.updater_service import PyWin32UpdatePathSecurity

    stage, _ = transaction
    paths = WindowsUpdatePaths(
        native_protected_root / "Agent", native_protected_root / "data" / "updates" / "pending.json",
    )
    assert core_genesis.observe_pristine_core(paths, stage.capability)

    parent = core_genesis._marker_path(paths, stage.capability).parent
    for path in (parent.parent.parent, parent.parent, parent, paths.updates_root.parent):
        path.mkdir()
        core_genesis.protect_state(path)
    monkeypatch.setattr(core_shutdown, "_GATE", "Local\\EndpointCoreGenesisTest-" + uuid4().hex)

    boot = core_shutdown._native_boot_id()
    assert boot is not None
    core_genesis.record_pristine_core(paths, stage.capability, stage.package, stage.selector)
    assert core_genesis.establish_pristine_core(paths, stage.capability, stage.package, stage.selector)
    security = PyWin32UpdatePathSecurity()
    security.assert_update_path(paths.updates_root)
    security.assert_update_path(paths.updates_root / "core-shutdown.json")
    assert not core_genesis.establish_pristine_core(paths, stage.capability, stage.package, stage.selector)
    with core_shutdown.core_shutdown_gate(paths):
        owner = core_shutdown.reserve_core_owner(paths, stage.selector)
    assert owner.boot_id == boot
    core_shutdown.record_core_stopped(paths, owner)
    with core_shutdown.core_shutdown_gate(paths):
        core_shutdown.require_core_stopped(paths, stage.selector, owner)
