"""Executable catalog cannot drift from Gateway, Agent and persistence."""

from __future__ import annotations

import importlib
import ast
import re
from pathlib import Path
from typing import get_args

from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY, ModuleCapabilityNameV1
from endpoint_contracts.commands import AGENT_DIAGNOSTIC_PARAMETERS
from endpoint_contracts.modules import ModuleStepSafeResultV1
from endpoint_server.db.models.operations import MODULE_OPERATION_STEP_CAPABILITIES, _MODULE_STEP_CAPABILITY_CHECK
from endpoint_server.gateway.ws_routes import _SUPPORTED_CAPABILITIES
from pc_agent.runtime.command_executor import BUILTIN_ENDPOINT_CAPABILITIES
from pc_agent.primitives.network.command_execution import _NETWORK_COMMANDS
from pc_agent.primitives.read_only.command_execution import _READ_ONLY_COMMANDS
from pc_agent.transport.protocol import compatibility_agent_hello


def test_executable_registry_matches_runtime_and_model_check() -> None:
    catalog = set(MODULE_CAPABILITY_REGISTRY)
    assert catalog == set(MODULE_OPERATION_STEP_CAPABILITIES)
    assert catalog == set(re.findall(r"'([^']+)'", _MODULE_STEP_CAPABILITY_CHECK))
    assert catalog <= _SUPPORTED_CAPABILITIES
    assert catalog <= set(BUILTIN_ENDPOINT_CAPABILITIES)
    command_bindings = {**_NETWORK_COMMANDS, **_READ_ONLY_COMMANDS}
    agent_diagnostics = set(AGENT_DIAGNOSTIC_PARAMETERS)
    assert not catalog & agent_diagnostics
    assert catalog | agent_diagnostics == set(command_bindings)
    assert agent_diagnostics <= set(BUILTIN_ENDPOINT_CAPABILITIES)
    for capability, descriptor in MODULE_CAPABILITY_REGISTRY.items():
        assert command_bindings[capability][1] is descriptor.parameter_model
    for capability, parameter_binding in AGENT_DIAGNOSTIC_PARAMETERS.items():
        assert command_bindings[capability][:2] == parameter_binding
    for platform in ("linux_amd64", "windows_amd64"):
        default_capabilities = set(compatibility_agent_hello(platform=platform).capabilities)
        assert "network.service_path" not in default_capabilities
        advertised = set(compatibility_agent_hello(platform=platform, service_path_configured=True).capabilities)
        assert advertised == default_capabilities | {"network.service_path"}
        expected = {name for name, descriptor in MODULE_CAPABILITY_REGISTRY.items() if platform in descriptor.metadata.platforms}
        assert expected <= advertised
        assert not (catalog - expected) & advertised
        assert advertised & agent_diagnostics == (agent_diagnostics if platform == "linux_amd64" else set())


def test_latest_migration_installs_every_executable_capability() -> None:
    migration = importlib.import_module("endpoint_server.db.migrations.versions.0058_core_diagnostic_steps")
    assert set(migration.CAPABILITY_NAMES) == set(MODULE_CAPABILITY_REGISTRY)


def test_manual_literal_and_typed_result_union_cover_registry() -> None:
    assert set(get_args(ModuleCapabilityNameV1)) == set(MODULE_CAPABILITY_REGISTRY)
    result_types = set(get_args(get_args(ModuleStepSafeResultV1)[0]))
    assert result_types == {descriptor.result_model for descriptor in MODULE_CAPABILITY_REGISTRY.values()}


def test_new_platform_handlers_contain_no_generic_execution_surface() -> None:
    root = Path(__file__).resolve().parents[2] / "pc_agent" / "primitives"
    for group in ("system_process", "service_printer", "software", "filesystem", "eventlog"):
        source = (root / group / "handlers.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "__import__"}
            if isinstance(node, ast.keyword) and node.arg == "shell":
                assert node.value is not None and isinstance(node.value, ast.Constant) and node.value.value is False
