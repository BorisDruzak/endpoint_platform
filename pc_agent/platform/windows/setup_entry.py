"""Standalone universal Windows Setup entrypoint."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Literal

from ctypes import wintypes

from pc_agent.core.device_fingerprint import collect_windows_inventory_fingerprint
from pc_agent.device_credential import read_device_credential
from pc_agent.enrollment_bootstrap import _derive_hardware_fingerprint
from pc_agent.enrollment_identity import (
    ENROLLMENT_IDENTITY_FILENAME,
    read_enrollment_device_id,
)
from pc_agent.installer_progress import observe_progress, report_progress
from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
from pc_agent.platform.windows.update_transaction import update_transaction, active_update_state, UpdateInProgress
from pc_agent.platform.windows.acl import PyWin32AclAdapter, WindowsAclError
from pc_agent.platform.windows.disk_readiness import (
    DiskInsufficient, MAX_ARTIFACT_BYTES,
    is_disk_full, require_allocation_space,
)
from pc_agent.platform.windows.installer_stdio import write_inherited_pipe as _write_inherited_stdout
from pc_agent.platform.windows.inventory_setup import (
    STAGING_ORIGIN,
    read_assignment,
    require_native_claim_window,
    valid_fingerprint,
    valid_installation_id,
)
from pc_agent.windows_setup import (
    HttpsSetupTransport,
    SetupClaimError,
    SetupConfig,
    SetupProvisionError,
    SetupTransportError,
    UniversalWindowsSetup,
)


EXIT_SUCCESS = 0
EXIT_ALREADY_INSTALLED = 10
EXIT_PREFLIGHT_FAILED = 20
EXIT_INSTALL_FAILED = 21
EXIT_ENROLLMENT_DENIED = 30
EXIT_APPROVAL_TIMEOUT = 31
EXIT_REVIEW_REQUIRED = 32
EXIT_REQUEST_EXPIRED = 33
EXIT_CLAIM_FAILED = 40
EXIT_PROVISIONING_FAILED = 41
EXIT_SERVICE_FAILED = 50
EXIT_WSS_TIMEOUT = 51
EXIT_CONTEXT_TIMEOUT = 52
EXIT_REPAIR_REQUIRED = 60
EXIT_UPDATE_IN_PROGRESS = 61
EXIT_SUPPORT_CLEANUP_INCOMPLETE = 68
EXIT_OBSERVER_CLEANUP_INCOMPLETE = 69
EXIT_OBSERVER_DESTINATION_CONFLICT = 72
_LEGACY_BROWSER_EXITS = {70: "LEGACY_BROWSER_ACTIVE", 71: "LEGACY_BROWSER_STATE_UNKNOWN"}
_UNINSTALL_CLEANUP_COMPONENTS = {
    EXIT_SUPPORT_CLEANUP_INCOMPLETE: "SUPPORT",
    EXIT_OBSERVER_CLEANUP_INCOMPLETE: "OBSERVER",
}
_SAFE_LOG_DETAIL = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_INSTALL_RESULT_FILENAME = "install-result.json"
_PROVISIONER_ERROR = re.compile(
    r"^Windows provisioning failed: ([A-Za-z][A-Za-z0-9_]{0,63})$"
)
_SEMVER = re.compile(
    r"^(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\."
    r"(?P<patch>0|[1-9][0-9]*)(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


class SetupInstallError(RuntimeError):
    """A bounded MSI-installation failure safe for local diagnostics."""

    def __init__(self, detail: str) -> None:
        super().__init__("Windows Setup MSI installation failed")
        self.detail = detail


class _NativeSetupCompleted(SetupProvisionError):
    """Carry a terminal native result through the enrollment callback."""

    def __init__(self, code: int) -> None:
        super().__init__("Native Setup returned a terminal result")
        self.code = code


def _canonical_operation(value):
    from uuid import UUID
    if str(UUID(value)) != value:
        raise argparse.ArgumentTypeError('canonical operation UUID required')
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="EndpointAgentSetup.exe")
    parser.add_argument("--quiet", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--recover-failed-core", action="store_true")
    mode.add_argument("--recover-staged-update", type=_canonical_operation)
    mode.add_argument("--recover-native-continuation", type=_canonical_operation)
    mode.add_argument("--recover-staged-restoration", type=_canonical_operation)
    mode.add_argument("--inspect-legacy-openssh", action="store_true")
    mode.add_argument("--reconcile-legacy-openssh", action="store_true")
    mode.add_argument("--inspect-interrupted-source", type=_canonical_operation)
    mode.add_argument("--inventory-fingerprint", action="store_true")
    mode.add_argument("--inventory-assignment-file", type=Path)
    return parser


def _resource_root() -> Path:
    """Locate one-file PyInstaller resources without accepting caller paths."""
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "payload"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parents[3] / "setup-payload"


def _read_public_setup_config(path: Path) -> dict[str, str]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ValueError("Windows Setup configuration is unavailable") from error
    if not raw or len(raw) > 4096:
        raise ValueError("Windows Setup configuration is invalid")
    try:
        payload: Any = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Windows Setup configuration is invalid") from error
    required = {
        "schema_version",
        "endpoint_origin",
        "installer_version",
        "installer_release_id",
    }
    if not isinstance(payload, dict) or not required <= payload.keys() <= required | {"retained_setup_sha256"}:
        raise ValueError("Windows Setup configuration is invalid")
    if payload.get("schema_version") != "endpoint_windows_setup_config_v1":
        raise ValueError("Windows Setup configuration is invalid")
    values = {name: payload[name] for name in required if name != "schema_version"}
    if not all(isinstance(value, str) and value for value in values.values()):
        raise ValueError("Windows Setup configuration is invalid")
    if "retained_setup_sha256" in payload:
        retained = payload["retained_setup_sha256"]
        if (not isinstance(retained, str) or re.fullmatch(r"[0-9a-f]{64}", retained) is None
                or not re.fullmatch(re.escape(values["installer_version"]) + r"-setup\.[1-9][0-9]{0,4}",
                                    values["installer_release_id"])):
            raise ValueError("Windows Setup configuration is invalid")
        values["retained_setup_sha256"] = retained
    return values


def _verify_embedded_msi(msi_path: Path) -> tuple[Path, Path]:
    """Bind the extracted MSI to its embedded canonical release evidence."""
    if not msi_path.is_file():
        raise SetupInstallError("MSI_UNAVAILABLE")
    manifest_path = msi_path.with_name("EndpointAgent.release.json")
    wrapper_path = msi_path.with_name("Install-EndpointAgentCanary.ps1")
    if not manifest_path.is_file() or not wrapper_path.is_file():
        raise SetupInstallError("MSI_RELEASE_UNAVAILABLE")
    try:
        manifest_bytes = manifest_path.read_bytes()
        if not manifest_bytes or len(manifest_bytes) > 4096:
            raise ValueError("invalid manifest length")
        manifest = json.loads(manifest_bytes)
        config = _read_public_setup_config(msi_path.with_name("setup-config.json"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise SetupInstallError("MSI_RELEASE_INVALID") from error
    if not isinstance(manifest, dict) or set(manifest) != {
        "initial_runtime_tree_sha256", "package_sha256", "product_code",
        "schema_version", "source_revision", "version",
    } or manifest.get("schema_version") != "endpoint_windows_release_v1":
        raise SetupInstallError("MSI_RELEASE_INVALID")
    if (
        not isinstance(manifest["version"], str)
        or manifest["version"] != config["installer_version"]
        or not isinstance(manifest["product_code"], str)
        or re.fullmatch(r"\{[0-9A-F-]{36}\}", manifest["product_code"]) is None
        or not isinstance(manifest["source_revision"], str)
        or re.fullmatch(r"[0-9a-f]{40}", manifest["source_revision"]) is None
        or not isinstance(manifest["initial_runtime_tree_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", manifest["initial_runtime_tree_sha256"]) is None
        or not isinstance(manifest["package_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", manifest["package_sha256"]) is None
    ):
        raise SetupInstallError("MSI_RELEASE_INVALID")
    digest = hashlib.sha256()
    try:
        with msi_path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise SetupInstallError("MSI_UNAVAILABLE") from error
    if digest.hexdigest() != manifest["package_sha256"]:
        raise SetupInstallError("MSI_HASH_MISMATCH")
    return manifest_path, wrapper_path


def _embedded_recovery_operation(msi_path: Path) -> str | None:
    manifest_path, _ = _verify_embedded_msi(msi_path)
    from pc_agent.platform.windows.installer_fence import read_fence
    paths=WindowsUpdatePaths.production()
    from pc_agent.platform.windows.compound_upgrade_plan import inspect_recovery_authority
    release=json.loads(manifest_path.read_text(encoding='utf-8'))
    try:
        parent=inspect_recovery_authority(paths,release)
    except (OSError,ValueError,KeyError,TypeError) as error:
        raise SetupInstallError('PROVENANCE_CONFLICT') from error
    if parent is not None:
        if parent.get('msi_outcome_unconfirmed'):
            raise SetupInstallError('MSI_OUTCOME_UNCONFIRMED')
        return 'install'
    fence = read_fence(paths)
    if fence is not None:
        if any(fence['package'][name] != release[key] for name,key in (
            ('sha256','package_sha256'),('product_code','product_code'),('version','version'),('source_revision','source_revision'))):
            raise SetupInstallError('PROVENANCE_CONFLICT')
        from pc_agent.platform.windows.installation_provenance import ProvenanceConflict, interrupted_same_version_repair
        try:
            interrupted_repair = interrupted_same_version_repair(paths, fence)
        except ProvenanceConflict as error:
            raise SetupInstallError("PROVENANCE_CONFLICT") from error
        if interrupted_repair:
            raise SetupInstallError('MSI_OUTCOME_UNCONFIRMED')
        return fence['operation']
    return None


@contextmanager
def _recovery_setup_image(msi_path: Path, manifest_path: Path, *, recover_failed_core: bool):
    """Keep the original pinned recovery EXE when a revised wrapper reuses its MSI."""
    from pc_agent.platform.windows import durable_state, installer_fence

    image = Path(sys.executable).absolute()
    if recover_failed_core:
        yield image
        return
    expected = _read_public_setup_config(msi_path.with_name("setup-config.json")).get("retained_setup_sha256")
    if expected is not None:
        digest = json.loads(manifest_path.read_bytes())["package_sha256"]
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise SetupInstallError("MSI_RELEASE_INVALID")
        paths = WindowsUpdatePaths.production()
        retained = paths.install_root.parent / "installer-cache" / ("msi-" + digest) / "EndpointAgentSetup.exe"
        if os.path.lexists(retained):
            try:
                installer_fence.assert_state_security(retained, secret=True)
            except (OSError, ValueError) as error:
                raise SetupInstallError("PROVENANCE_CONFLICT") from error
            with durable_state._pinned_copy_source(retained) as descriptor:
                size = os.fstat(descriptor).st_size
                if 0 < size <= MAX_ARTIFACT_BYTES:
                    try:
                        durable_state._verify_copy_bytes(descriptor, size, expected)
                    except ValueError:
                        pass  # The native cache still requires the live wrapper's exact bytes.
                    else:
                        from pc_agent.platform.windows.authenticode_timestamp import has_verified_timestamp
                        from pc_agent.platform.windows.native_setup_observer import _PUBLISHER

                        try:
                            durable_state._checked_path(image, image.parent)
                        except ValueError as error:
                            raise SetupInstallError("SETUP_PUBLISHER_UNTRUSTED") from error
                        with durable_state._pinned_copy_source(image):
                            if not has_verified_timestamp(image, _PUBLISHER, cache_only=True):
                                raise SetupInstallError("SETUP_PUBLISHER_UNTRUSTED")
                            yield retained
                            return
    yield image


def _install_embedded_msi(
    msi_path: Path, *, inventory_fresh_only: bool = False, recover_failed_core: bool = False,
) -> int:
    report_progress("PACKAGE", "STARTED")
    manifest_path, wrapper_path = _verify_embedded_msi(msi_path)
    interrupted = _embedded_recovery_operation(msi_path) is not None
    operation = ['-Operation','RecoverInterruptedInstall'] if interrupted else []
    if recover_failed_core:
        if inventory_fresh_only or operation:
            raise SetupInstallError("FAILED_CORE_RECOVERY_INELIGIBLE")
        operation.append("-RecoverFailedCore")
    if inventory_fresh_only:
        if operation:
            raise SetupInstallError("INVENTORY_ASSIGNMENT_INELIGIBLE")
        operation.append("-InventoryFreshOnly")
    core_archive = msi_path.with_name('EndpointCore.zip')
    if core_archive.is_file():
        operation += ['-CoreArchivePath', str(core_archive)]
    windows_powershell = (
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32" / "WindowsPowerShell" / "v1.0"
    )
    powershell = windows_powershell / "powershell.exe"
    environment = os.environ.copy()
    # A frozen Python process can inherit PowerShell 7's module path. Windows
    # PowerShell 5.1 then cannot autoload its own Get-FileHash/JSON modules.
    environment["PSModulePath"] = str(windows_powershell / "Modules")
    setup_image = (
        _recovery_setup_image(msi_path, manifest_path, recover_failed_core=recover_failed_core)
        if getattr(sys, "frozen", False) else nullcontext()
    )
    try:
        with setup_image as image:
            if image is not None:
                operation += ["-SetupImagePath", str(image)]
            completed = subprocess.run(
                [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File",
                 str(wrapper_path), "-MsiPath", str(msi_path),
                 "-ReleaseManifest", str(manifest_path), *operation],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                shell=False,
                env=environment,
                creationflags=_windowless_creation_flags(),
            )
    except OSError as error:
        raise SetupInstallError("MSI_EVIDENCE_FAILED") from error
    report_progress("PACKAGE", "FINISHED", completed.returncode, "NATIVE_WRAPPER_EXIT")
    if completed.returncode == EXIT_REPAIR_REQUIRED:
        raise SetupInstallError('RECOVERY_REQUIRED')
    if completed.returncode == 61:
        raise SetupInstallError("UPDATE_IN_PROGRESS")
    if completed.returncode == 62:
        raise SetupInstallError("UPDATE_STATE_INVALID")
    if completed.returncode == 63:
        raise SetupInstallError("PROVENANCE_CONFLICT")
    if completed.returncode == 64:
        raise SetupInstallError("SETUP_PUBLISHER_UNTRUSTED")
    if completed.returncode == 65 and recover_failed_core:
        raise SetupInstallError("FAILED_CORE_RECOVERY_INELIGIBLE")
    if completed.returncode == EXIT_OBSERVER_DESTINATION_CONFLICT and not (
        recover_failed_core or inventory_fresh_only or interrupted
    ):
        raise SetupInstallError("OBSERVER_DESTINATION_CONFLICT")
    if completed.returncode in _LEGACY_BROWSER_EXITS:
        raise SetupInstallError(_LEGACY_BROWSER_EXITS[completed.returncode])
    if completed.returncode == EXIT_PREFLIGHT_FAILED and inventory_fresh_only:
        raise SetupInstallError("INVENTORY_ASSIGNMENT_INELIGIBLE")
    if completed.returncode not in (0,67,3010,1641) and completed.returncode not in _UNINSTALL_CLEANUP_COMPONENTS:
        raise SetupInstallError("MSI_EVIDENCE_FAILED")
    return completed.returncode


def _run_staged_recovery(operation_id):
    try:
        if not getattr(sys, 'frozen', False):
            raise SetupInstallError('RECOVERY_REQUIRED')
        from pc_agent.platform.windows import staged_recovery as recovery
        paths = WindowsUpdatePaths.production()
        record, damaged = recovery.read_recoverable_stage(paths, operation_id)
        deadline = time.monotonic() + 60
        while record is None and time.monotonic() < deadline:
            time.sleep(0.5)
            record, damaged = recovery.read_recoverable_stage(paths, operation_id)
        if record is None or record.binding.operation_id != operation_id:
            raise SetupInstallError('RECOVERY_REQUIRED')
        inputs = recovery._validate_recovery_inputs(paths, record)
        cache = paths.install_root.parent / 'installer-cache' / ('msi-' + inputs['package_sha256'])
        if Path(sys.executable).resolve() != (cache / 'EndpointAgentSetup.exe').resolve():
            raise SetupInstallError('RECOVERY_REQUIRED')
        recovery.wait_for_original_owner(record.owner, timeout_seconds=4 * 60 * 60)
        recovery._assert_owner_dead(record.owner)
        if damaged is None and recovery.watchdog_cleanup_complete(paths, record):
            return EXIT_SUCCESS
        manifest, wrapper = _verify_embedded_msi(_resource_root() / 'EndpointAgent.msi')
        # The exact signed Setup contains the authoritative owner program.
        for embedded, cached in ((manifest, cache / manifest.name), (wrapper, cache / wrapper.name)):
            if embedded.read_bytes() != cached.read_bytes():
                raise SetupInstallError('RECOVERY_REQUIRED')
        if damaged is not None:
            recovery.restore_damaged_stage(paths, record, damaged)
        from pc_agent.platform.windows.update_paths import _native_folder
        powershell = str(_native_folder(0x25) / "WindowsPowerShell/v1.0/powershell.exe")
        result = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden',
            '-ExecutionPolicy', 'Bypass', '-File', str(cache / wrapper.name),
            '-MsiPath', str(cache / 'EndpointAgent.msi'), '-ReleaseManifest', str(cache / manifest.name),
            '-Operation', 'RecoverStagedUpdate', '-StagedOperationId', operation_id,
            '-SetupImagePath', str(cache / 'EndpointAgentSetup.exe')],
            check=False, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=_windowless_creation_flags())
        if result.returncode in (EXIT_INSTALL_FAILED, 3010, 1641):
            return result.returncode
        if result.returncode not in (0, 67):
            return EXIT_REPAIR_REQUIRED
        phase = 'accepted' if result.returncode == 0 else 'rolled-back'
        data_root = paths.pending_path.parents[1]
        with update_transaction(paths, timeout_ms=0):
            terminal = recovery.state.read_staged_update(paths)
            if terminal is None or terminal.binding != record.binding or terminal.phase != phase:
                return EXIT_REPAIR_REQUIRED
            if phase == 'accepted':
                _finish(data_root, status='UPDATED', code=EXIT_SUCCESS,
                        stage='SERVICE', detail='SERVICE_RUNNING')
            else:
                _finish(data_root, status='ROLLED_BACK', code=67,
                        stage='MSI', detail='CANDIDATE_ROLLED_BACK')
        # Delivery and Support acquire their own lock and can do bounded I/O.
        if phase == 'accepted':
            _install_support_after_native(data_root)
        return result.returncode
    except Exception:
        return EXIT_REPAIR_REQUIRED


def _run_native_continuation_recovery(operation_id):
    """Only the retained signed Setup may request scoped continuation recovery."""
    try:
        if not getattr(sys, 'frozen', False):
            raise SetupInstallError('RECOVERY_REQUIRED')
        from pc_agent.platform.windows import native_setup_continuation as continuation
        from pc_agent.platform.windows import installer_fence
        from pc_agent.platform.windows.update_paths import _native_folder
        paths = WindowsUpdatePaths.production()
        hold = continuation.pending_continuation(paths)
        if hold is None:
            grant = continuation.recovery._read(continuation._grant_path(paths, operation_id))
            continuation.state._release(grant['package'])
            if grant['transaction_id'] != operation_id:
                raise SetupInstallError('RECOVERY_REQUIRED')
            hold = {'transaction_id': operation_id, 'package': grant['package']}
        if hold is None or hold['transaction_id'] != operation_id:
            raise SetupInstallError('RECOVERY_REQUIRED')
        cache = paths.install_root.parent / 'installer-cache' / ('msi-' + hold['package']['package_sha256'])
        if Path(sys.executable).resolve() != (cache / 'EndpointAgentSetup.exe').resolve():
            raise SetupInstallError('RECOVERY_REQUIRED')
        grant_path = continuation._grant_path(paths, operation_id)
        installer_fence.assert_state_security(grant_path, secret=True)
        # The authenticated helper reopens and validates the complete grant,
        # capture, native inventory, current payload and original owner death.
        manifest, wrapper = _verify_embedded_msi(_resource_root() / 'EndpointAgent.msi')
        for embedded, cached in ((manifest, cache / manifest.name), (wrapper, cache / wrapper.name)):
            if embedded.read_bytes() != cached.read_bytes():
                raise SetupInstallError('RECOVERY_REQUIRED')
        powershell = str(_native_folder(0x25) / 'WindowsPowerShell/v1.0/powershell.exe')
        result = subprocess.run([powershell, '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden',
            '-ExecutionPolicy', 'Bypass', '-File', str(cache / wrapper.name),
            '-MsiPath', str(cache / 'EndpointAgent.msi'), '-ReleaseManifest', str(cache / manifest.name),
            '-Operation', 'RecoverNativeContinuation', '-StagedOperationId', operation_id,
            '-SetupImagePath', str(cache / 'EndpointAgentSetup.exe')],
            check=False, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=_windowless_creation_flags())
    except Exception:
        return EXIT_REPAIR_REQUIRED
    if result.returncode == EXIT_SUCCESS:
        # The authenticated owner has accepted the native work and released its
        # lock. Support has independent prerequisites and its own receipt.
        _install_support_after_native(paths.pending_path.parents[1])
    return result.returncode if result.returncode in (0, 67, 3010, 1641) else EXIT_REPAIR_REQUIRED


def _run_staged_restoration_recovery(operation_id):
    """New signed SYSTEM media supplies code, never replacement native authority."""
    try:
        if not getattr(sys,'frozen',False):raise SetupInstallError('RECOVERY_REQUIRED')
        import win32api,win32security
        token=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32security.TOKEN_QUERY)
        try:
            sid=win32security.GetTokenInformation(token,win32security.TokenUser)[0]
            if win32security.ConvertSidToStringSid(sid)!='S-1-5-18':raise SetupInstallError('RECOVERY_REQUIRED')
        finally:token.Close()
        from pc_agent.platform.windows.update_paths import _native_folder
        msi=_resource_root()/'EndpointAgent.msi'
        manifest,wrapper=_verify_embedded_msi(msi)
        powershell=str(_native_folder(0x25)/'WindowsPowerShell/v1.0/powershell.exe')
        result=subprocess.run([powershell,'-NoProfile','-NonInteractive','-WindowStyle','Hidden',
            '-ExecutionPolicy','Bypass','-File',str(wrapper),'-MsiPath',str(msi),
            '-ReleaseManifest',str(manifest),'-Operation','RecoverStagedRestoration',
            '-StagedOperationId',operation_id,'-SetupImagePath',str(Path(sys.executable).resolve())],
            check=False,shell=False,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,creationflags=_windowless_creation_flags())
        return EXIT_SUCCESS if result.returncode==0 else EXIT_REPAIR_REQUIRED
    except Exception:return EXIT_REPAIR_REQUIRED


def _run_interrupted_source_inspection(operation_id):
    from pc_agent.platform.windows.staged_recovery import inspect_interrupted_source
    from pc_agent.platform.windows.update_transaction import _windows_transaction

    try:
        with _windows_transaction(timeout_ms=0):
            evidence = inspect_interrupted_source(WindowsUpdatePaths.production(), operation_id)
        _emit_preflight(evidence)
        return EXIT_SUCCESS
    except Exception:
        try:
            _emit_preflight({'error': 'SOURCE_RECOVERY_EVIDENCE_UNAVAILABLE'})
        except (OSError, ValueError):
            pass
        return EXIT_REPAIR_REQUIRED


def _msi_disk_costs(msi_path: Path, *, recovery_context=None) -> list[tuple[Path, int]]:
    from pc_agent.platform.windows.msi_disk_costing import MsiCostError, msi_disk_allocations
    try:
        return msi_disk_allocations(msi_path) if recovery_context is None else msi_disk_allocations(msi_path,recovery_context=recovery_context)
    except MsiCostError as error:
        if is_disk_full(error):
            raise DiskInsufficient() from error
        raise SetupInstallError("MSI_COST_UNAVAILABLE") from error


def _setup_disk_allocations(
    msi_path: Path, paths: WindowsUpdatePaths
) -> list[tuple[Path, int]]:
    """One package-bound read-only plan for native, wrapper and retained copies."""
    from pc_agent.platform.windows import installation_provenance as provenance, msi_inventory
    from endpoint_contracts.runtime_payload import read_json

    manifest_path, wrapper_path = _verify_embedded_msi(msi_path)
    release = read_json(manifest_path.read_bytes(), 4096)
    expected = msi_inventory.read_expected_package(msi_path, release)
    authority = provenance.recovery_cost_authority(paths, msi_path, release)
    size = msi_path.stat().st_size
    if not 0 < size <= MAX_ARTIFACT_BYTES:
        raise SetupInstallError("MSI_COST_INVALID")
    predecessor_media = None
    predecessor_needs_helper = True
    # PyInstaller's extracted MSI already exists. Cost only new Windows
    # Installer components/cache/temp plus our additional protected MSI copy.
    if authority is None:
        inspected = provenance.inspect_installed_core(
            paths, resulting_foundation=expected.package.version
        )
        allocations = _msi_disk_costs(msi_path)
        preparation, _jobs = provenance.preparation_allocations(
            paths, inspected, expected, msi_path
        )
        from pc_agent.platform.windows.installer_fence import state_root
        from pc_agent.platform.windows import legacy_foundation_upgrade as legacy

        foundation = provenance.verified_foundation_release(paths)
        if (foundation is not None
                and foundation["package_sha256"] != release["package_sha256"]
                and foundation["product_code"] != release["product_code"]
                and _is_strictly_newer_version(release["version"], foundation["version"])):
            if legacy.canonical_release(foundation) is None:
                predecessor_media = (state_root(paths) / "packages"
                                     / foundation["package_sha256"] / "EndpointAgent.msi")
            elif inspected.current is not None:
                # Staged rollback copies the exact legacy MSI to Program Files,
                # including when its rollback source is a retained capture.
                # The registered original authenticates that same package SHA.
                predecessor = legacy._registered_foundation(paths)
                if predecessor is None or predecessor.release != foundation:
                    raise provenance.ProvenanceConflict()
                predecessor_media = predecessor.media
                predecessor_needs_helper = False
    else:
        from pc_agent.platform.windows.msi_disk_costing import RecoveryCostContext

        allocations = _msi_disk_costs(
            msi_path, recovery_context=RecoveryCostContext(paths, release)
        )
        preparation = authority.allocations
        predecessor_media = authority.predecessor_media
    cache_root = paths.install_root.parent / "installer-cache"
    # The provenance wrapper allocates an execution copy in ProgramFiles and
    # a protected cache copy in ProgramData. Both coexist with input.
    allocations.extend(
        [
            (cache_root, size),
            (paths.updates_root.parent, size + 16 * 1024),
        ]
    )
    allocations.extend(preparation)
    media = [msi_path]
    if predecessor_media is not None and predecessor_needs_helper:
        media.append(predecessor_media)
    for package in media:
        helper_size = msi_inventory.binary_size(
            package, "EndpointInstallerHost", maximum=128 * 1024 * 1024,
        )
        allocations.append((cache_root, helper_size))
    # Both the offline wrapper and the online staged-recovery task copy
    # the frozen Setup and its recovery inputs. Source mode passes no Setup image.
    cache_inputs = []
    if predecessor_media is not None:
        cache_inputs.append((predecessor_media, MAX_ARTIFACT_BYTES))
    if getattr(sys, "frozen", False):
        cache_inputs.extend([
            (Path(sys.executable), MAX_ARTIFACT_BYTES),
            (wrapper_path, MAX_ARTIFACT_BYTES),
            (manifest_path, 4096),
        ])
    core_archive = msi_path.with_name("EndpointCore.zip")
    if core_archive.is_file():
        cache_inputs.append((core_archive, MAX_ARTIFACT_BYTES))
    # Only the wrapper can authenticate an existing cache entry. Budget each
    # copy without credit for the presence of an unverified destination.
    for source, limit in cache_inputs:
        source_size = source.stat().st_size
        if not 0 < source_size <= limit:
            raise SetupInstallError("MSI_COST_INVALID")
        allocations.append((cache_root, source_size))
    return allocations


def _require_setup_disk(msi_path: Path) -> None:
    paths = WindowsUpdatePaths.production()
    try:
        allocations = _setup_disk_allocations(msi_path, paths)
    except ValueError as error:
        raise SetupInstallError("PROVENANCE_CONFLICT") from error
    require_allocation_space(allocations)


def _stop_tray_before_msi_update() -> None:
    """Remove the running companion before MSI invokes the old installed helper."""
    if os.name != "nt":
        return
    try:
        from pc_agent.platform.windows.companion_processes import stop_tray_companions

        stop_tray_companions()
    except Exception as error:
        raise SetupInstallError("TRAY_SHUTDOWN_FAILED") from error


def _installed_provisioner() -> Path:
    program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
    if not program_files:
        raise RuntimeError("Windows Setup Program Files location is unavailable")
    executable = (
        Path(program_files)
        / "Endpoint Platform"
        / "Agent"
        / "endpoint-agent-provision.exe"
    )
    if not executable.is_file():
        raise RuntimeError("Windows Setup provisioner is unavailable")
    return executable


def _installed_tray_companion() -> Path:
    """Return only the tray executable installed in the fixed product directory."""
    program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
    if not program_files:
        raise RuntimeError("Windows Setup Program Files location is unavailable")
    executable = (
        Path(program_files) / "Endpoint Platform" / "Agent" / "EndpointAgentTray.exe"
    )
    if not executable.is_file():
        raise RuntimeError("Windows Setup tray companion is unavailable")
    return executable


def _installed_user_sensor_companion() -> Path:
    program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
    if not program_files:
        raise RuntimeError("Windows Setup Program Files location is unavailable")
    executable = (
        Path(program_files) / "Endpoint Platform" / "Agent" / "EndpointUserSensor.exe"
    )
    if not executable.is_file():
        raise RuntimeError("Windows Setup user sensor companion is unavailable")
    return executable


def _current_process_session_id() -> int | None:
    """Return this process's Windows session identifier when it is available."""
    if os.name != "nt":
        return None
    try:
        session_id = wintypes.DWORD()
        process_id_to_session_id = ctypes.WinDLL(
            "kernel32", use_last_error=True
        ).ProcessIdToSessionId
        process_id_to_session_id.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        process_id_to_session_id.restype = wintypes.BOOL
        if not process_id_to_session_id(os.getpid(), ctypes.byref(session_id)):
            return None
    except (AttributeError, OSError):
        return None
    return int(session_id.value)


def _is_interactive_windows_session() -> bool:
    """Avoid creating a session-0 tray process during service/SYSTEM deployments."""
    if os.name != "nt":
        return False
    session_name = os.environ.get("SESSIONNAME", "")
    username = os.environ.get("USERNAME", "")
    if session_name.casefold() == "services" or username.casefold() == "system":
        return False
    session_id = _current_process_session_id()
    if session_id is not None:
        return session_id != 0
    return bool(session_name)


def _start_installed_user_companion(executable: Callable[[], Path]) -> bool:
    if not _is_interactive_windows_session():
        return False
    try:
        subprocess.Popen(  # noqa: S603 - fixed, installed executable only
            [str(executable())],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            creationflags=_windowless_creation_flags(),
        )
    except (OSError, RuntimeError):
        return False
    return True


def _restart_tray_companion() -> bool:
    """Restore the user-visible tray after MSI stopped it for an update."""
    return _start_installed_user_companion(_installed_tray_companion)


def _restart_user_sensor_companion() -> bool:
    """Restore Activity sampling in this interactive session after MSI update."""
    return _start_installed_user_companion(_installed_user_sensor_companion)


def _service_ready_detail() -> str:
    """Report whether both user companions resumed after an interactive update."""
    if not _is_interactive_windows_session():
        return "SERVICE_RUNNING"
    tray_started = _restart_tray_companion()
    sensor_started = _restart_user_sensor_companion()
    if tray_started and sensor_started:
        return "SERVICE_RUNNING"
    if not tray_started and not sensor_started:
        return "SERVICE_RUNNING_USER_COMPANIONS_START_FAILED"
    if not tray_started:
        return "SERVICE_RUNNING_TRAY_START_FAILED"
    return "SERVICE_RUNNING_USER_SENSOR_START_FAILED"


def _data_root() -> Path:
    program_data = os.environ.get("ProgramData", r"C:\ProgramData")
    return Path(program_data) / "Endpoint Platform" / "Agent"


def _installed_product_version(product_code: str) -> str | None:
    """Read Windows Installer's installed product identity, independent of ZIP selection."""
    if os.name != "nt":
        return None
    try:
        installer = ctypes.WinDLL("msi", use_last_error=True)
        query_state = installer.MsiQueryProductStateW
        query_state.argtypes = [wintypes.LPCWSTR]
        query_state.restype = ctypes.c_int
        if query_state(product_code) != 5:
            return None
        product_info = installer.MsiGetProductInfoW
        product_info.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        product_info.restype = wintypes.UINT
        value = ctypes.create_unicode_buffer(64)
        length = wintypes.DWORD(len(value))
        if product_info(product_code, "VersionString", value, ctypes.byref(length)) != 0:
            return None
    except (AttributeError, OSError):
        return None
    return value.value


def _installed_msi_version() -> str | None:
    """Trust an installed MSI version only with matching protected cache and product."""
    from pc_agent.platform.windows.installer_fence import state_root,assert_state_security
    from pc_agent.platform.windows.installation_provenance import _read
    from pc_agent.platform.windows.msi_inventory import read_expected_package, verify_foundation
    from endpoint_contracts.runtime_payload import read_json
    paths = WindowsUpdatePaths.production()
    foundation = state_root(paths) / 'foundation.json'
    if foundation.exists():
        try:
            assert_state_security(foundation)
            authority = read_json(_read(foundation,4096),4096)
            if (set(authority) != {'schema_version','release'} or type(authority['schema_version']) is not int
                or authority['schema_version'] != 1 or not isinstance(authority['release'],dict)
                or not isinstance(authority['release'].get('package_sha256'),str)
                or re.fullmatch('[0-9a-f]{64}',authority['release']['package_sha256']) is None):
                return None
            release = authority['release']
            package_path=state_root(paths)/'packages'/release['package_sha256']/'EndpointAgent.msi'
            assert_state_security(package_path)
            package = read_expected_package(package_path,release)
            verify_foundation(package.package,paths.install_root,expected=package)
            return package.package.version
        except (OSError,ValueError,KeyError,TypeError):
            return None
    cache_root = _data_root() / "installer-cache"
    provenance_path = cache_root / "installer-provenance.json"
    try:
        raw = provenance_path.read_bytes()
        if not raw or len(raw) > 4096:
            return None
        provenance = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(provenance, dict) or set(provenance) != {
        "cache_file", "initial_runtime_tree_sha256", "package_sha256", "product_code",
        "release_manifest_schema_version", "schema_version", "source_revision", "version",
    }:
        return None
    version = provenance["version"]
    package_hash = provenance["package_sha256"]
    product_code = provenance["product_code"]
    if (
        provenance["schema_version"] != "endpoint_windows_installer_provenance_v1"
        or provenance["release_manifest_schema_version"] != "endpoint_windows_release_v1"
        or not isinstance(version, str)
        or re.fullmatch(r"\d+\.\d+\.\d+", version) is None
        or not isinstance(package_hash, str)
        or re.fullmatch(r"[0-9a-f]{64}", package_hash) is None
        or provenance["cache_file"] != f"msi-{package_hash}/EndpointAgent.msi"
        or not isinstance(product_code, str)
        or re.fullmatch(r"\{[0-9A-F-]{36}\}", product_code) is None
        or not isinstance(provenance["source_revision"], str)
        or re.fullmatch(r"[0-9a-f]{40}", provenance["source_revision"]) is None
        or not isinstance(provenance["initial_runtime_tree_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", provenance["initial_runtime_tree_sha256"]) is None
    ):
        return None
    cache_path = cache_root / f"msi-{package_hash}" / "EndpointAgent.msi"
    if not cache_path.is_file() or cache_path.is_symlink() or provenance_path.is_symlink():
        return None
    try:
        acl = PyWin32AclAdapter()
        acl.assert_protected_file(provenance_path)
        acl.assert_protected_file(cache_path)
        digest = hashlib.sha256()
        with cache_path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    except (OSError, WindowsAclError):
        return None
    if digest.hexdigest() != package_hash:
        return None
    return version if _installed_product_version(product_code) == version else None


def _msi_reconciliation_required(msi_path: Path, *, paths=None) -> bool:
    """Version equality cannot prove the optional runtime feature or ownership."""
    from pc_agent.platform.windows import installation_provenance as provenance, msi_inventory
    from pc_agent.platform.windows.installer_fence import state_root
    from endpoint_contracts.runtime_payload import read_json
    paths = WindowsUpdatePaths.production() if paths is None else paths
    try:
        release=json.loads(msi_path.with_name('EndpointAgent.release.json').read_text(encoding='utf-8'))
        expected=msi_inventory.read_expected_package(msi_path,release)
        if msi_inventory.installed_feature_state(expected.package)!='complete':
            return True
        authority=read_json(provenance._read(state_root(paths)/'foundation.json',4096),4096)
        if authority!={'schema_version':1,'release':release}:
            return True
        inspected=provenance.inspect_installed_core(paths,resulting_foundation=expected.package.version)
        if inspected.current is None:
            return True
        selector={'schema_version':1,'version':expected.identity.version,'source_revision':expected.identity.source_revision}
        candidate=provenance._inspect_core_value(paths,provenance._selector_bytes(expected.identity),selector,expected.package.version)
        if candidate.origin!='msi' or candidate.identity!=expected.identity:
            return True
        selected = inspected.current
        if selected.identity.version != expected.identity.version:
            # A complete158 payload can exist while an older ZIP Core is the
            # active selector. Reconcile that selection, retaining the existing
            # rule that a newer compatible Core is never downgraded by Setup.
            return _is_strictly_newer_version(expected.identity.version, selected.identity.version)
        return selected.origin!='msi' or selected.identity!=expected.identity
    except (OSError,ValueError,KeyError,TypeError):
        # The locked wrapper performs authoritative conflict/repair selection;
        # this read-only decision never authorizes an overwrite on its own.
        return True


def _setup_msi_required(
    target_version: str,
    installed_version: str | None,
    *,
    installation_valid: bool,
    interrupted_setup: bool = False,
    recovery_operation=None,
    msi_path: Path | None = None,
    paths=None,
) -> bool:
    """Share Setup's no-downgrade and strict equal-package operation decision."""
    if interrupted_setup or recovery_operation is not None or not installation_valid:
        return True
    if installed_version is None or _is_strictly_newer_version(
        target_version, installed_version
    ):
        return True
    if installed_version == target_version:
        # A target version alone supplies no package-bound reconciliation proof.
        if msi_path is None:
            return True
        return (
            _msi_reconciliation_required(msi_path)
            if paths is None
            else _msi_reconciliation_required(msi_path, paths=paths)
        )
    return False


def _resume_unenrolled_installation(msi_path: Path, paths: WindowsUpdatePaths) -> str | None:
    """Prove a settled, exact native installation before resuming enrollment."""
    from endpoint_contracts.runtime_payload import read_json
    from pc_agent.platform.windows import installation_provenance as provenance, installer_fence, msi_inventory
    from pc_agent.platform.windows.installation_lifecycle import outbox_for

    try:
        with update_transaction(paths, timeout_ms=0), msi_inventory.package_read_scope():
            if active_update_state(paths) is not None:
                raise UpdateInProgress('UPDATE_IN_PROGRESS')
            state = installer_fence.state_root(paths)
            try:
                state.lstat()
            except FileNotFoundError:
                return None
            installer_fence.assert_state_security(state)
            fact = outbox_for(paths).awaiting_enrollment()
            if fact is None:
                return None
            release = read_json(msi_path.with_name('EndpointAgent.release.json').read_bytes(), 4096)
            if fact['native']['msi_sha256'] != release['package_sha256']:
                return None  # A genuinely different candidate follows its own MSI path.
            expected = msi_inventory.read_expected_package(msi_path, release)
            package = expected.package
            native = {
                'msi_sha256': package.sha256, 'product_code': package.product_code,
                'version': package.version, 'source_revision': expected.identity.source_revision,
                'exit_code': 0,
            }
            transaction = fact['transaction_id']
            receipt_path = state / 'transactions' / transaction / 'completed.json'
            installer_fence.assert_state_security(receipt_path)
            receipt = installer_fence.validate_fence(
                read_json(provenance._read(receipt_path, installer_fence.MAX_FENCE_BYTES),
                          installer_fence.MAX_FENCE_BYTES))
            if (fact['native'] != native or receipt['transaction_id'] != transaction
                    or receipt['phase'] != 'complete' or receipt['operation'] != 'install'
                    or not receipt['startup_restored']
                    or receipt['package'] != {
                        'sha256': package.sha256, 'product_code': package.product_code,
                        'package_code': package.package_code, 'version': package.version,
                        'source_revision': expected.identity.source_revision,
                    }):
                raise provenance.ProvenanceConflict()
            if provenance.verified_foundation_release(paths) != release:
                raise provenance.ProvenanceConflict()
            msi_inventory.verify_installed(package, paths.install_root)
            msi_inventory.verify_registered_cache(msi_path, package)
            installed = provenance.inspect_installed_core(paths, resulting_foundation=package.version)
            if (installed.current is None or installed.current.origin != 'msi'
                    or installed.current.identity != expected.identity):
                raise provenance.ProvenanceConflict()
            return transaction
    except (ValueError, OSError, KeyError, TypeError) as error:
        raise SetupInstallError('PROVENANCE_CONFLICT') from error


def _is_strictly_newer_version(candidate: str, installed: str) -> bool:
    """Compare public SemVer installer releases without accepting malformed input."""
    candidate_match = _SEMVER.fullmatch(candidate)
    installed_match = _SEMVER.fullmatch(installed)
    if candidate_match is None or installed_match is None:
        return False
    candidate_core = tuple(
        int(candidate_match.group(name)) for name in ("major", "minor", "patch")
    )
    installed_core = tuple(
        int(installed_match.group(name)) for name in ("major", "minor", "patch")
    )
    if candidate_core != installed_core:
        return candidate_core > installed_core
    return (
        _compare_prerelease(candidate_match.group("pre"), installed_match.group("pre"))
        > 0
    )


def _compare_prerelease(candidate: str | None, installed: str | None) -> int:
    if candidate is None:
        return 0 if installed is None else 1
    if installed is None:
        return -1
    for left, right in zip(candidate.split("."), installed.split(".")):
        if left == right:
            continue
        if left.isdigit() and right.isdigit():
            return 1 if int(left) > int(right) else -1
        if left.isdigit():
            return -1
        if right.isdigit():
            return 1
        return 1 if left > right else -1
    return (len(candidate.split(".")) > len(installed.split("."))) - (
        len(candidate.split(".")) < len(installed.split("."))
    )


def _diagnostics_root() -> Path:
    """Keep installer results outside the agent's credential-protected directory."""
    program_data = os.environ.get("ProgramData", r"C:\ProgramData")
    return Path(program_data) / "Endpoint Platform" / "Installer"


def _classify_installation_state(
    data_root: Path, *, service_installed: bool = True
) -> Literal["clean", "valid", "repairable", "conflicted"]:
    """Fail closed before a rerun can overwrite enrollment-owned local state."""
    credential = data_root / "device-credential"
    identity = data_root / ENROLLMENT_IDENTITY_FILENAME
    if not credential.exists() and not identity.exists():
        return "clean"
    if not credential.is_file() or not identity.is_file():
        return "conflicted"
    try:
        read_device_credential(credential)
        read_enrollment_device_id(identity)
    except ValueError:
        return "conflicted"
    return "valid" if service_installed else "repairable"


def _agent_service_installed() -> bool:
    """Read the fixed service state without accepting a caller-controlled service name."""
    if os.name != "nt":
        return True
    executable = (
        Path(os.environ.get("SystemRoot", r"C:\\Windows")) / "System32" / "sc.exe"
    )
    try:
        completed = subprocess.run(
            [str(executable), "query", "EndpointAgent"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            shell=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _agent_service_running() -> bool:
    """Prove the fixed service has reached the Windows running state."""
    if os.name != "nt":
        return True
    try:
        import win32service  # type: ignore[import-not-found]
        import win32serviceutil  # type: ignore[import-not-found]
    except ImportError:
        return False
    try:
        status = win32serviceutil.QueryServiceStatus("EndpointAgent")
    except Exception:
        return False
    return status[1] == win32service.SERVICE_RUNNING


def _wait_for_agent_service_running(
    *, timeout_seconds: float = 30.0, poll_seconds: float = 0.5
) -> bool:
    report_progress("SERVICE", "STARTED")
    deadline = time.monotonic() + timeout_seconds
    while True:
        if _agent_service_running():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll_seconds)


def _windowless_creation_flags() -> int:
    if os.name != "nt":
        return 0
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _write_install_log(
    path: Path, *, step: str, status: str, code: int, detail: str | None = None
) -> None:
    """Append bounded setup telemetry without accepting raw server or secret material."""
    if not (
        _SAFE_LOG_DETAIL.fullmatch(step)
        and _SAFE_LOG_DETAIL.fullmatch(status)
        and isinstance(code, int)
    ):
        raise ValueError("Windows Setup log fields are invalid")
    safe_detail = (
        detail if detail and _SAFE_LOG_DETAIL.fullmatch(detail) else "REDACTED"
    )
    line = (
        f"{datetime.now(UTC).isoformat()} step={step} status={status} "
        f"code={code} detail={safe_detail}\n"
    )
    # The separately protected Installer directory is prepared with the public
    # result. Diagnostics must never populate an authenticated fresh Agent root.
    if not path.parent.is_dir():
        return
    payload = line.encode("utf-8")
    if os.name == "nt":
        import ntsecuritycon
        import win32con
        import win32file
        import win32security

        try:
            handle = win32file.CreateFile(str(path),
                ntsecuritycon.FILE_APPEND_DATA | ntsecuritycon.READ_CONTROL | ntsecuritycon.WRITE_DAC,
                win32con.FILE_SHARE_READ, None, win32con.OPEN_ALWAYS,
                win32file.FILE_FLAG_OPEN_REPARSE_POINT, None)
            try:
                details = win32file.GetFileInformationByHandle(handle)
                if details[0] & (0x400 | win32con.FILE_ATTRIBUTE_DIRECTORY) or details[7] != 1:
                    raise OSError("installer log is not a regular single-link file")
                descriptor = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                    win32security.OWNER_SECURITY_INFORMATION)
                if win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) not in {
                    "S-1-5-18", "S-1-5-32-544"
                }:
                    raise OSError("installer log owner is untrusted")
                policy = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                    "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", 1)
                win32security.SetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                    win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                    None, None, policy.GetSecurityDescriptorDacl(), None)
                win32file.WriteFile(handle, payload)
            finally:
                handle.Close()
        except Exception as error:
            raise OSError("installer log append failed") from error
    else:
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
                raise OSError("installer log is not a regular single-link file")
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)


def _result_path() -> Path:
    return _diagnostics_root() / _INSTALL_RESULT_FILENAME


def _prepare_diagnostics_root() -> Path:
    """Create a result directory that users may read but cannot modify."""
    root = _diagnostics_root()
    try:
        PyWin32AclAdapter().protect_operator_diagnostics(root)
    except WindowsAclError as error:
        raise OSError("installer diagnostics directory is unavailable") from error
    return root


def _write_install_result(
    *, status: str, code: int, stage: str, detail: str | None = None
) -> None:
    """Atomically persist an operator-readable, secret-free install outcome."""
    if not (
        _SAFE_LOG_DETAIL.fullmatch(status)
        and _SAFE_LOG_DETAIL.fullmatch(stage)
        and isinstance(code, int)
    ):
        raise ValueError("Windows Setup result fields are invalid")
    safe_detail = (
        detail if detail and _SAFE_LOG_DETAIL.fullmatch(detail) else "REDACTED"
    )
    path = _prepare_diagnostics_root() / _INSTALL_RESULT_FILENAME
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {
                "schema_version": "endpoint_windows_install_result_v1",
                "status": status,
                "exit_code": code,
                "stage": stage,
                "detail": safe_detail,
                "updated_at": datetime.now(UTC).isoformat(),
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    temporary.replace(path)


def _finish(
    data_root: Path,
    *,
    status: str,
    code: int,
    stage: str = "SETUP",
    detail: str | None = None,
) -> int:
    try:
        _write_install_result(status=status, code=code, stage=stage, detail=detail)
    except OSError:
        # A result-write failure must not hide the actual installer process result.
        pass
    try:
        diagnostics_root = _prepare_diagnostics_root()
        _write_install_log(
            diagnostics_root / "install.log",
            step="SETUP",
            status=status,
            code=code,
            detail=detail,
        )
    except OSError:
        # A logging failure must not change an otherwise bounded installer result.
        pass
    return code


def _record_in_progress() -> None:
    try:
        _write_install_result(
            status="IN_PROGRESS", code=EXIT_SUCCESS, stage="SETUP", detail="STARTED"
        )
    except OSError:
        pass


def _show_result_dialog(status: str, code: int, detail: str) -> None:
    """Show a normal Windows result dialog without opening a console window."""
    if os.name != "nt":
        return
    if status in {"COMPLETED", "REPAIRED", "UPDATED", "ALREADY_INSTALLED"}:
        message = "Endpoint Agent установлен и служба EndpointAgent запущена."
        icon = 0x40  # MB_ICONINFORMATION
    elif status in {"WAITING_APPROVAL", "REVIEW_REQUIRED"}:
        message = "Установка ожидает решения администратора."
        icon = 0x30  # MB_ICONWARNING
    elif status == "PREFLIGHT_FAILED" and detail == _LEGACY_BROWSER_EXITS.get(code):
        if code == 70:
            message = "Закройте Chrome и Яндекс Браузер во всех сеансах Windows и повторите запуск Setup."
        else:
            message = "Не удалось проверить, закрыты ли браузеры. Закройте Chrome и Яндекс Браузер во всех сеансах Windows и повторите запуск Setup от имени администратора."
        icon = 0x30  # MB_ICONWARNING
    elif status == "PREFLIGHT_FAILED" and code == EXIT_OBSERVER_DESTINATION_CONFLICT:
        message = "Windows Setup обнаружил конфликт в каталоге установки или данных EndpointSetupUpdater. Обратитесь к администратору."
        icon = 0x30  # MB_ICONWARNING
    elif status == "OBSERVER_CLEANUP_INCOMPLETE":
        message = "Endpoint Agent удалён. Требуется завершить очистку задачи EndpointSetupUpdater."
        icon = 0x30  # MB_ICONWARNING
    else:
        message = "Установка Endpoint Agent не завершена."
        icon = 0x10  # MB_ICONERROR
    message += f"\n\nКод: {code}\nПричина: {detail}\nРезультат: {_result_path()}"
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, "Endpoint Agent Setup", icon)
    except Exception:
        # The persisted result and exit code remain the authoritative diagnostics.
        pass


def _complete(
    args: argparse.Namespace,
    data_root: Path,
    *,
    status: str,
    code: int,
    stage: str = "SETUP",
    detail: str | None = None,
) -> int:
    safe_detail = (
        detail if detail and _SAFE_LOG_DETAIL.fullmatch(detail) else "REDACTED"
    )
    result = _finish(
        data_root, status=status, code=code, stage=stage, detail=safe_detail
    )
    if code == EXIT_APPROVAL_TIMEOUT and status == "TIMED_OUT":
        ui_detail = "APPROVAL_TIMEOUT"
    else:
        ui_detail = safe_detail
    report_progress("PACKAGE" if stage == "MSI" else stage, status, code, ui_detail, terminal=True)
    if not args.quiet:
        _show_result_dialog(status, code, safe_detail)
    return result


def _inventory() -> dict[str, object]:
    return {"hostname": socket.gethostname(), "macs": []}


def _report_uninstall_cleanup(args, data_root, code):
    component = _UNINSTALL_CLEANUP_COMPONENTS[code]
    status = f"{component}_CLEANUP_INCOMPLETE"
    return _complete(args, data_root, code=code, status=status, stage=component,
                     detail=f"NATIVE_UNINSTALLED_{status}")


def _provisioner_command(
    executable: Path, config: SetupConfig, data_dir: Path, installation_id: str
) -> list[str]:
    command = [
        str(executable),
        "--endpoint-origin",
        config.endpoint_origin,
        "--ca-file",
        str(config.ca_file),
        "--data-dir",
        str(data_dir),
    ]
    if valid_installation_id(installation_id):
        return command + ["--inventory-stdin"]
    return command + ["--installation-id", installation_id]


def _provisioner_failure_detail(stdout: str, stderr: str) -> str:
    """Return a bounded child failure class, never its untrusted output."""
    for line in (stderr + "\n" + stdout).splitlines():
        match = _PROVISIONER_ERROR.fullmatch(line.strip())
        if match:
            return f"PROVISIONER_{match.group(1).upper()}"
    return "PROVISIONER_EXIT_NONZERO"


def _run_provisioner(
    executable: Path,
    config: SetupConfig,
    data_dir: Path,
    installation_id: str,
    claim: str,
    *,
    native_transaction_id: str | None = None,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    material = claim
    if valid_installation_id(installation_id):
        material = json.dumps({"installation_id": installation_id, "claim": claim})
    command = _provisioner_command(executable, config, data_dir, installation_id)
    if native_transaction_id is not None:
        command += ['--native-transaction-id', native_transaction_id]
    try:
        completed = run(
            command,
            input=material + "\n",
            text=True,
            capture_output=True,
            check=False,
            shell=False,
            creationflags=_windowless_creation_flags(),
        )
    except OSError as error:
        raise SetupProvisionError(
            "Windows provisioning failed", detail="PROVISIONER_START_FAILED"
        ) from error
    if completed.returncode != 0:
        raise SetupProvisionError(
            "Windows provisioning failed",
            detail=_provisioner_failure_detail(
                str(completed.stdout or ""), str(completed.stderr or "")
            ),
        )
    support_details = {}
    try:
        support_result=json.loads(str(completed.stdout or ''))
        installed=support_result['support_access_status']=='installed'
        support_error=support_result.get('support_access_error')
        if support_result['support_access_status'] == 'unavailable' and 'support_access_prerequisite_reason' in support_result:
            support_details['prerequisite_reason'] = support_result['support_access_prerequisite_reason']
    except (ValueError,KeyError,TypeError):
        installed=False
        support_error=None
    _write_support_install_result(installed,support_error,**support_details)


def _emit_preflight(value: dict[str, object]) -> None:
    from pc_agent.platform.windows.fleet_preflight import MAX_PREFLIGHT_BYTES

    record = json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n"
    encoded = record.encode("utf-8")
    if len(encoded) > MAX_PREFLIGHT_BYTES:
        raise ValueError("PREFLIGHT_BOUND_EXCEEDED")
    if sys.stdout is None:
        _write_inherited_stdout(encoded)
    else:
        sys.stdout.write(record)
        sys.stdout.flush()


def _inventory_slot_clean(data_root: Path) -> bool:
    from pc_agent.platform.windows.msi_inventory import NativeMsi, UPGRADE_CODE

    install_root = WindowsUpdatePaths.production().install_root
    slots = (install_root, data_root / "device-credential", data_root / ENROLLMENT_IDENTITY_FILENAME,
             data_root / "enrollment-claim", data_root / "endpoint-origin")
    return (
        not _agent_service_installed()
        and not any(os.path.lexists(path) for path in slots)
        and not NativeMsi().related_products(UPGRADE_CODE)
    )


def _install_support_after_native(data_root: Path) -> bool:
    report_progress("SUPPORT", "STARTED")
    pending = False
    try:
        from pc_agent.platform.windows.installation_notification import sync_enrolled_installation

        delivery = sync_enrolled_installation(data_root)
        if delivery in {'delivered', 'not_applicable'}:
            if _activate_enrolled_support(data_root):
                return False
        else:
            pending = delivery == 'pending'
            _write_support_install_result(False, 'support_install_failed')
    except Exception:
        # Unexpected optional-component failures must replace a previous
        # success receipt without altering the accepted native outcome.
        _write_support_install_result(False, 'support_install_failed')
    try:
        from pc_agent.platform.windows.offline_reinstall import schedule_retry

        schedule_retry(data_root)
    except Exception:
        pass
    return pending


def _activate_enrolled_support(data_root: Path) -> bool:
    report_progress("SUPPORT", "STARTED")
    support_details = {}
    try:
        from pc_agent.platform.windows.provision import install_enrolled_support

        result=install_enrolled_support(data_root)
        installed = result.get('installed') is True
        support_error=result.get('error')
        if result.get('activation_retry') is not None:
            support_details['activation_retry'] = result['activation_retry']
        if result.get('installed') is False and 'prerequisite_reason' in result:
            support_details['prerequisite_reason'] = result['prerequisite_reason']
    except Exception:
        installed = False
        support_error=None
    _write_support_install_result(installed,support_error,**support_details)
    return installed


def _write_support_install_result(installed: bool, error_code=None, *, activation_retry=None,
                                  prerequisite_reason=None) -> None:
    from pc_agent.platform.windows.provision import safe_support_error_code, safe_support_prerequisite_reason

    code = None if installed else 'support_install_failed'
    if not installed and isinstance(error_code, str) and error_code != code:
        code = safe_support_error_code(error_code)
    root = None
    try:
        root = _prepare_diagnostics_root()
        path = root / 'support-install-result.json'
        temporary = path.with_suffix('.tmp')
        record={'schema_version':'endpoint_support_install_result_v1',
            'installed':installed,'status':'installed' if installed else 'unavailable',
            'error_code':code,'updated_at':datetime.now(UTC).isoformat()}
        reason = safe_support_prerequisite_reason(prerequisite_reason, installed=installed, error_code=code)
        if reason is not None:
            record['prerequisite_reason'] = reason
        if isinstance(activation_retry, str):
            from pc_agent.platform.windows.support_access import RESTORED_ACTIVATION_CODES

            if activation_retry in RESTORED_ACTIVATION_CODES:
                record['activation_retry'] = activation_retry
        temporary.write_text(json.dumps(record),encoding='utf-8')
        temporary.replace(path)
    except Exception:
        if root is not None:
            try:
                # A locked receipt can leave an older result in place. Record
                # the current bounded evidence through the independent log.
                _write_install_log(root / 'install.log', step='SUPPORT',
                                   status='RECEIPT_UNAVAILABLE', code=1,
                                   detail=(code or 'support_installed').upper())
            except Exception:
                pass


def _install_fresh(
    args: argparse.Namespace, data_root: Path, msi_path: Path, installation_state: str, recovery_operation: str | None
) -> Path | int:
    _finish(
        data_root, status="STARTED", code=EXIT_SUCCESS, stage="MSI", detail="STARTED"
    )
    try:
        if args.inventory_assignment_file is not None:
            native_result = _install_embedded_msi(msi_path, inventory_fresh_only=True)
        else:
            native_result = _install_embedded_msi(msi_path)
        if native_result in _UNINSTALL_CLEANUP_COMPONENTS:
            return _report_uninstall_cleanup(args, data_root, native_result)
        if native_result == 67:
            return _complete(args,data_root,status="ROLLED_BACK",code=67,stage="MSI",detail="CANDIDATE_ROLLED_BACK")
        if native_result in (3010,1641):
            return _complete(args,data_root,status='REBOOT_REQUIRED',code=native_result,stage='MSI',detail='REBOOT_REQUIRED')
        if recovery_operation == 'uninstall':
            return _complete(args,data_root,status='UNINSTALLED',code=EXIT_SUCCESS,stage='MSI',detail='UNINSTALLED')
        if installation_state == "repairable":
            _install_support_after_native(data_root)
            if not _wait_for_agent_service_running():
                return _complete(
                    args,
                    data_root,
                    status="SERVICE_FAILED",
                    code=EXIT_SERVICE_FAILED,
                    stage="SERVICE",
                    detail="SERVICE_NOT_RUNNING",
                )
            detail = _service_ready_detail()
            return _complete(
                args,
                data_root,
                status="REPAIRED",
                code=EXIT_ALREADY_INSTALLED,
                stage="SERVICE",
                detail=detail,
            )
        return _installed_provisioner()
    except SetupInstallError as error:
        if error.detail in {"INVENTORY_ASSIGNMENT_INELIGIBLE", "OBSERVER_DESTINATION_CONFLICT"}:
            code = (EXIT_OBSERVER_DESTINATION_CONFLICT if error.detail == "OBSERVER_DESTINATION_CONFLICT"
                    else EXIT_PREFLIGHT_FAILED)
            return _complete(args, data_root, status="PREFLIGHT_FAILED", code=code,
                             stage="PREFLIGHT", detail=error.detail)
        return _complete(
            args,
            data_root,
            status=("UPDATE_IN_PROGRESS" if error.detail == "UPDATE_IN_PROGRESS" else "REPAIR_REQUIRED" if error.detail == "UPDATE_STATE_INVALID" else "INSTALL_FAILED"),
            code=(EXIT_UPDATE_IN_PROGRESS if error.detail == "UPDATE_IN_PROGRESS" else EXIT_REPAIR_REQUIRED if error.detail == "UPDATE_STATE_INVALID" else EXIT_INSTALL_FAILED),
            stage="MSI",
            detail=error.detail,
        )
    except Exception:
        return _complete(
            args,
            data_root,
            status="INSTALL_FAILED",
            code=EXIT_INSTALL_FAILED,
            stage="MSI",
            detail="MSI_INSTALL_FAILED",
        )



def _has_interrupted_staged_msi(paths: WindowsUpdatePaths) -> bool:
    """Classify a held operation without granting recovery or mutation authority."""
    from pc_agent.platform.windows import compound_upgrade_plan, installer_fence, staged_recovery
    from pc_agent.platform.windows.staged_update_state import read_staged_update
    from pc_agent.platform.windows.update_transaction import _windows_transaction

    inspection_errors = (OSError, ValueError, KeyError, TypeError, SetupInstallError, UpdateInProgress)
    if os.name == "nt":
        try:
            from pywintypes import error as Win32Error
        except ImportError:
            return False
        inspection_errors += (Win32Error,)
    try:
        with _windows_transaction(timeout_ms=0):
            staged = read_staged_update(paths)
            if staged is None or staged.phase != "switching":
                return False
            # The validated staged schema already requires an inter-version upgrade.
            binding = staged.binding
            staged_recovery._assert_owner_dead(staged.owner)
            attempt = staged_recovery._native_attempt(paths, staged)
            if attempt is None or attempt["schema_version"] != 2 or attempt["native_exit"] is not None:
                return False
            staged_recovery._assert_owner_dead(attempt["owner"])
            if active_update_state(paths) is not None:
                return False
            manifest, _ = _verify_embedded_msi(_resource_root() / "EndpointAgent.msi")
            release = json.loads(manifest.read_bytes())
            if release != binding.new_release:
                return False
            authority = compound_upgrade_plan.inspect_recovery_authority(paths, release)
            if (
                authority is None
                or authority["transaction_id"] != binding.operation_id
                or authority["parent_upgrade_id"] != authority["original_upgrade_id"]
                or authority["old"]["package"] != binding.old_release
                or not authority.get("msi_outcome_unconfirmed")
            ):
                return False
            old_fence = installer_fence.read_fence(paths)
            with installer_fence.child_fence(binding.operation_id):
                child = installer_fence.read_fence(paths)
            if (
                (old_fence is not None and old_fence["transaction_id"] != authority["old"]["transaction_id"])
                or (child is not None and child["transaction_id"] != binding.operation_id)
            ):
                return False
            target = {"transaction_id": binding.operation_id, "package": release}
            old_entered = compound_upgrade_plan._unconfirmed_fence(
                old_fence, authority["old"], "uninstall", authority, starting_is_ambiguous=False,
            )
            target_entered = compound_upgrade_plan._unconfirmed_fence(
                child, target, "install", authority, starting_is_ambiguous=False,
            )
            return old_entered or target_entered
    except inspection_errors:
        # An unreadable owner, lock or journal is still excluded from Setup.
        return False


def _run_legacy_openssh_recovery(*, check_only: bool) -> int:
    from pc_agent.platform.windows.authenticode_timestamp import has_verified_timestamp
    from pc_agent.platform.windows.native_setup_observer import _PUBLISHER
    from pc_agent.platform.windows.support_access import RESTORED_ACTIVATION_CODES
    from pc_agent.platform.windows.support_access_legacy_recovery import reconcile_legacy_openssh

    try:
        if not getattr(sys, 'frozen', False) or not has_verified_timestamp(Path(sys.executable), _PUBLISHER, cache_only=True):
            raise ValueError('support_legacy_setup_unverified')
        result = reconcile_legacy_openssh(check_only=check_only)
    except Exception as error:
        known = {'support_legacy_request_invalid', 'support_legacy_receipt_mismatch',
                 'support_legacy_log_unverified', 'support_legacy_cbs_unverified',
                 'support_legacy_requires_system', 'support_legacy_native_unverified',
                 'support_legacy_payload_mismatch', 'support_legacy_host_not_settled',
                 'support_legacy_recovery_changed', 'support_legacy_setup_unverified'}
        code = str(error) if str(error) in known | RESTORED_ACTIVATION_CODES else 'support_dependency_recovery_required'
        _emit_preflight({'error': code})
        return EXIT_PREFLIGHT_FAILED
    if not check_only:
        _write_support_install_result(True)
    _emit_preflight(result)
    return EXIT_SUCCESS


def _show_setup_window() -> int:
    from pc_agent.platform.windows.setup_progress_ui import SetupProgressWindow

    window = SetupProgressWindow(_diagnostics_root() / "install.log")
    try:
        window.start()
    except OSError:
        return main([])
    with observe_progress(window.update):
        try:
            code = main(["--quiet"])
        except Exception:
            code = _complete(argparse.Namespace(quiet=True), _data_root(), status="INSTALL_FAILED",
                             code=EXIT_INSTALL_FAILED, detail="UNEXPECTED_SETUP_ERROR")
    event = window.finish(code)
    try:
        window.wait_closed()
    except OSError:
        _show_result_dialog(event.status, code, event.detail or event.status)
    return code


def main(argv: Sequence[str] | None = None) -> int:
    from pc_agent.platform.windows.installation_notification import notification_main
    notification = notification_main(argv)
    if notification is not None:
        return notification
    arguments = list(sys.argv[1:] if argv is None else argv)
    if argv is None and not arguments and getattr(sys, "frozen", False) and _is_interactive_windows_session():
        return _show_setup_window()
    if len(arguments) == 2 and arguments[0] == '--resume-offline-reinstall':
        from pc_agent.platform.windows.offline_reinstall import resume
        return resume(arguments[1], _activate_enrolled_support)
    if len(arguments) == 3 and arguments[0] == '--resume-manual-support':
        from pc_agent.platform.windows.offline_reinstall import resume
        return resume(arguments[1], _activate_enrolled_support, manual_proof=arguments[2])
    args = _parser().parse_args(arguments)
    if args.inspect_legacy_openssh or args.reconcile_legacy_openssh:
        return _run_legacy_openssh_recovery(check_only=args.inspect_legacy_openssh)
    if args.inspect_interrupted_source:
        return _run_interrupted_source_inspection(args.inspect_interrupted_source)
    if args.recover_staged_restoration:
        return _run_staged_restoration_recovery(args.recover_staged_restoration)
    if args.recover_native_continuation:
        return _run_native_continuation_recovery(args.recover_native_continuation)
    if args.recover_staged_update:
        return _run_staged_recovery(args.recover_staged_update)
    if args.inventory_fingerprint:
        try:
            config = _read_public_setup_config(_resource_root() / "setup-config.json")
            if config["endpoint_origin"] != STAGING_ORIGIN:
                return EXIT_PREFLIGHT_FAILED
            fingerprint = _derive_hardware_fingerprint(collect_windows_inventory_fingerprint)
            if not valid_fingerprint(fingerprint):
                return EXIT_PREFLIGHT_FAILED
            _emit_preflight({"hardware_fingerprint": fingerprint})
            return EXIT_SUCCESS
        except Exception:
            return EXIT_PREFLIGHT_FAILED
    if args.preflight:
        from pc_agent.platform.windows.fleet_preflight import collect_fleet_preflight

        try:
            resources = _resource_root()
            config = _read_public_setup_config(resources / "setup-config.json")
            paths = WindowsUpdatePaths.production()
            result = collect_fleet_preflight(
                paths, config["installer_version"], setup_package=resources / "EndpointAgent.msi"
            )
            if result["eligibility"] == "READY_FOR_SETUP_UPGRADE":
                from pc_agent.platform.windows.companion_processes import legacy_browser_upgrade_block

                # Processes can appear while native allocation checks are running.
                blocked = legacy_browser_upgrade_block(paths, result.get("foundation"), config["installer_version"])
                if blocked:
                    result["eligibility"] = blocked
            if getattr(sys, "frozen", False) and result["eligibility"] == "READY_FOR_SETUP_UPGRADE":
                from pc_agent.platform.windows.native_setup_observer import (
                    ObserverArchiveFormatError, ObserverDestinationConflict, preflight_core_archive_observer,
                )

                try:
                    preflight_core_archive_observer(paths, resources / "EndpointCore.zip")
                except ObserverArchiveFormatError:
                    result["eligibility"] = "OBSERVER_ARCHIVE_INVALID"
                except ObserverDestinationConflict:
                    result["eligibility"] = "OBSERVER_DESTINATION_CONFLICT"
            _emit_preflight(result)
            return EXIT_SUCCESS
        except Exception:
            try:
                _emit_preflight({"error": "PREFLIGHT_UNAVAILABLE"})
            except (OSError, ValueError):
                pass
            return EXIT_PREFLIGHT_FAILED
    report_progress("PREFLIGHT", "STARTED")
    data_root = _data_root()
    interrupted_setup = False
    try:
        paths = WindowsUpdatePaths(
            pending_path=data_root / "updates" / "pending_update.json"
        )
        with update_transaction(paths, timeout_ms=0):
            if active_update_state(paths) is not None:
                raise UpdateInProgress("UPDATE_IN_PROGRESS")
    except UpdateInProgress as error:
        if str(error) == 'INSTALLER_RECOVERY_REQUIRED':
            # This only permits reading the embedded package and dispatching
            # its owner wrapper. It grants no mutation/fence-bypass scope.
            interrupted_setup = True
        else:
            if str(error) == "STAGED_UPDATE_IN_PROGRESS" and _has_interrupted_staged_msi(paths):
                return _complete(args, data_root, status="INSTALL_FAILED", code=EXIT_INSTALL_FAILED,
                    stage="MSI", detail="MSI_OUTCOME_UNCONFIRMED")
            return _complete(args, data_root, status="UPDATE_IN_PROGRESS", code=EXIT_UPDATE_IN_PROGRESS,
                stage="PREFLIGHT", detail="UPDATE_IN_PROGRESS")
    except (OSError, ValueError):
        return _complete(args, data_root, status="REPAIR_REQUIRED", code=EXIT_REPAIR_REQUIRED,
            stage="PREFLIGHT", detail="UPDATE_STATE_INVALID")
    _record_in_progress()
    installation_state = _classify_installation_state(
        data_root, service_installed=_agent_service_installed()
    )
    if installation_state == "conflicted":
        return _complete(
            args,
            data_root,
            status="REPAIR_REQUIRED",
            code=EXIT_REPAIR_REQUIRED,
            stage="SETUP",
            detail="LOCAL_STATE_CONFLICT",
        )
    resources = _resource_root()
    try:
        public_config = _read_public_setup_config(resources / "setup-config.json")
        config = SetupConfig(
            endpoint_origin=public_config["endpoint_origin"],
            ca_file=resources / "endpoint-ca.crt",
            installer_version=public_config["installer_version"],
            installer_release_id=public_config["installer_release_id"],
        )
        config.validate()
    except Exception:
        return _complete(
            args,
            data_root,
            status="PREFLIGHT_FAILED",
            code=EXIT_PREFLIGHT_FAILED,
            stage="PREFLIGHT",
            detail="PREFLIGHT_INVALID",
        )
    assignment = None
    if args.inventory_assignment_file is not None:
        try:
            if (
                config.endpoint_origin != STAGING_ORIGIN
                or installation_state != "clean"
                or interrupted_setup
                or not _inventory_slot_clean(data_root)
            ):
                raise ValueError("directed inventory install is ineligible")
            assignment = read_assignment(args.inventory_assignment_file)
            if _derive_hardware_fingerprint(collect_windows_inventory_fingerprint) != assignment[1]:
                raise ValueError("inventory fingerprint differs")
        except Exception:
            return _complete(
                args, data_root, status="PREFLIGHT_FAILED", code=EXIT_PREFLIGHT_FAILED,
                stage="PREFLIGHT", detail="INVENTORY_ASSIGNMENT_INELIGIBLE",
            )
    native_transaction = None
    provisioner = None
    try:
        _verify_embedded_msi(resources / "EndpointAgent.msi")
        recovery_operation = _embedded_recovery_operation(resources / "EndpointAgent.msi")
        if assignment is not None and recovery_operation is not None:
            raise SetupInstallError("INVENTORY_ASSIGNMENT_INELIGIBLE")
        if args.recover_failed_core and (
            installation_state != "valid" or interrupted_setup or recovery_operation is not None
        ):
            raise SetupInstallError("FAILED_CORE_RECOVERY_INELIGIBLE")
        if (installation_state == 'clean' and assignment is None
                and not interrupted_setup and recovery_operation is None):
            native_transaction = _resume_unenrolled_installation(resources / 'EndpointAgent.msi', paths)
            if native_transaction is not None:
                try:
                    provisioner = _installed_provisioner()
                except (OSError, RuntimeError) as error:
                    raise SetupInstallError('PROVENANCE_CONFLICT') from error
        installed_version = _installed_msi_version() if installation_state == "valid" else None
        if args.recover_failed_core and (
            installed_version is None or not _is_strictly_newer_version(config.installer_version, installed_version)
        ):
            raise SetupInstallError("FAILED_CORE_RECOVERY_INELIGIBLE")
        needs_msi = native_transaction is None and _setup_msi_required(
            config.installer_version,
            installed_version,
            installation_valid=installation_state == "valid",
            interrupted_setup=interrupted_setup,
            recovery_operation=recovery_operation,
            msi_path=resources / "EndpointAgent.msi",
        )
        if (needs_msi and installed_version and not interrupted_setup and recovery_operation is None
                and not args.recover_failed_core
                and _is_strictly_newer_version(config.installer_version, installed_version)):
            from pc_agent.platform.windows.companion_processes import (
                LEGACY_BROWSER_UPGRADE_MSIS, legacy_browser_upgrade_block,
            )

            if installed_version in LEGACY_BROWSER_UPGRADE_MSIS:
                from pc_agent.platform.windows.installation_provenance import verified_foundation_release

                blocked = legacy_browser_upgrade_block(paths, verified_foundation_release(paths), config.installer_version)
                for exit_code, detail in _LEGACY_BROWSER_EXITS.items():
                    if blocked == detail:
                        return _complete(args, data_root, status="PREFLIGHT_FAILED", code=exit_code,
                                         stage="PREFLIGHT", detail=detail)
        if needs_msi:
            _require_setup_disk(resources / "EndpointAgent.msi")
    except UpdateInProgress:
        return _complete(args, data_root, status="UPDATE_IN_PROGRESS", code=EXIT_UPDATE_IN_PROGRESS,
            stage="PREFLIGHT", detail="UPDATE_IN_PROGRESS")
    except DiskInsufficient:
        return _complete(args, data_root, status="DISK_INSUFFICIENT", code=EXIT_PREFLIGHT_FAILED,
            stage="PREFLIGHT", detail="DISK_INSUFFICIENT")
    except SetupInstallError as error:
        if error.detail == "MSI_OUTCOME_UNCONFIRMED":
            return _complete(args, data_root, status="INSTALL_FAILED", code=EXIT_INSTALL_FAILED,
                             stage="MSI", detail=error.detail)
        return _complete(
            args, data_root, status="PREFLIGHT_FAILED", code=EXIT_PREFLIGHT_FAILED,
            stage="PREFLIGHT", detail=error.detail,
        )
    except OSError as error:
        detail = "DISK_INSUFFICIENT" if is_disk_full(error) else "DISK_UNAVAILABLE"
        return _complete(
            args, data_root, status=detail if is_disk_full(error) else "PREFLIGHT_FAILED",
            code=EXIT_PREFLIGHT_FAILED, stage="PREFLIGHT", detail=detail,
        )
    if installation_state == "valid":
        if needs_msi:
            _finish(
                data_root,
                status="STARTED",
                code=EXIT_SUCCESS,
                stage="MSI",
                detail="STARTED",
            )
            try:
                msi_path = resources / "EndpointAgent.msi"
                if args.recover_failed_core:
                    native_result = _install_embedded_msi(msi_path, recover_failed_core=True)
                else:
                    native_result = _install_embedded_msi(msi_path)
                if native_result in _UNINSTALL_CLEANUP_COMPONENTS:
                    return _report_uninstall_cleanup(args, data_root, native_result)
                if native_result == 67:
                    return _complete(args,data_root,status='ROLLED_BACK',code=67,stage='MSI',detail='CANDIDATE_ROLLED_BACK')
                if native_result in (3010,1641):
                    return _complete(args,data_root,status='REBOOT_REQUIRED',code=native_result,stage='MSI',detail='REBOOT_REQUIRED')
                if recovery_operation == 'uninstall':
                    return _complete(args,data_root,status='UNINSTALLED',code=EXIT_SUCCESS,stage='MSI',detail='UNINSTALLED')
            except SetupInstallError as error:
                if error.detail == "OBSERVER_DESTINATION_CONFLICT":
                    return _complete(
                        args, data_root, status="PREFLIGHT_FAILED", code=EXIT_OBSERVER_DESTINATION_CONFLICT,
                        stage="PREFLIGHT", detail=error.detail,
                    )
                for exit_code, detail in _LEGACY_BROWSER_EXITS.items():
                    if error.detail == detail:
                        return _complete(args, data_root, status="PREFLIGHT_FAILED", code=exit_code,
                                         stage="PREFLIGHT", detail=detail)
                if args.recover_failed_core and error.detail == "FAILED_CORE_RECOVERY_INELIGIBLE":
                    return _complete(args, data_root, status="PREFLIGHT_FAILED", code=EXIT_PREFLIGHT_FAILED,
                                     stage="PREFLIGHT", detail=error.detail)
                return _complete(
                    args,
                    data_root,
                    status=("UPDATE_IN_PROGRESS" if error.detail == "UPDATE_IN_PROGRESS" else "REPAIR_REQUIRED" if error.detail in {"UPDATE_STATE_INVALID", "RECOVERY_REQUIRED"} else "INSTALL_FAILED"),
                    code=(EXIT_UPDATE_IN_PROGRESS if error.detail == "UPDATE_IN_PROGRESS" else EXIT_REPAIR_REQUIRED if error.detail in {"UPDATE_STATE_INVALID", "RECOVERY_REQUIRED"} else EXIT_INSTALL_FAILED),
                    stage="MSI",
                    detail=error.detail,
                )
            except Exception:
                return _complete(
                    args,
                    data_root,
                    status="INSTALL_FAILED",
                    code=EXIT_INSTALL_FAILED,
                    stage="MSI",
                    detail="MSI_INSTALL_FAILED",
                )
            support_pending = _install_support_after_native(data_root)
            core_running = _wait_for_agent_service_running()
            if support_pending and not args.recover_failed_core and recovery_operation is None:
                from pc_agent.platform.windows.offline_reinstall import schedule_manual_retry
                from pc_agent.platform.windows.support_upgrade_ack import _log_preparation, arm

                if core_running:
                    arm(paths, msi_path)
                try:
                    schedule_manual_retry(paths, msi_path)
                except Exception:
                    _log_preparation(paths, 'UNAVAILABLE', 'MANUAL_ACK_RETRY')
            if not core_running:
                return _complete(
                    args,
                    data_root,
                    status="SERVICE_FAILED",
                    code=EXIT_SERVICE_FAILED,
                    stage="SERVICE",
                    detail="SERVICE_NOT_RUNNING",
                )
            detail = _service_ready_detail()
            return _complete(
                args,
                data_root,
                status="UPDATED",
                code=EXIT_SUCCESS,
                stage="SERVICE",
                detail=detail,
            )
        _install_support_after_native(data_root)
        if not _wait_for_agent_service_running():
            return _complete(
                args,
                data_root,
                status="SERVICE_FAILED",
                code=EXIT_SERVICE_FAILED,
                stage="SERVICE",
                detail="SERVICE_NOT_RUNNING",
            )
        return _complete(
            args,
            data_root,
            status="ALREADY_INSTALLED",
            code=EXIT_ALREADY_INSTALLED,
            stage="SERVICE",
            detail="SERVICE_RUNNING",
        )
    if assignment is None and provisioner is None:
        result = _install_fresh(args, data_root, resources / "EndpointAgent.msi", installation_state, recovery_operation)
        if isinstance(result, int):
            return result
        provisioner = result

    try:
        transport = (
            HttpsSetupTransport(config.endpoint_origin, config.ca_file, allow_redirects=False)
            if assignment is not None else HttpsSetupTransport(config.endpoint_origin, config.ca_file)
        )
    except (OSError, ValueError):
        return _complete(
            args, data_root, status="PREFLIGHT_FAILED", code=EXIT_PREFLIGHT_FAILED,
            stage="PREFLIGHT", detail="PREFLIGHT_INVALID",
        )
    installation_id: str | None = None
    claim_deadline: datetime | None = None
    enrollment_wait_reported = False

    def validate_claim_expiry(expires_at: object) -> None:
        nonlocal claim_deadline
        claim_deadline = require_native_claim_window(expires_at, datetime.now(UTC))

    def run_provisioner(claim: str) -> None:
        nonlocal enrollment_wait_reported
        report_progress("PROVISIONING", "STARTED")
        if installation_id is None:
            raise RuntimeError("installation identity unavailable")
        installed = provisioner
        if assignment is not None:
            if not _inventory_slot_clean(data_root):
                raise SetupProvisionError(
                    "Directed inventory install is ineligible", detail="INVENTORY_ASSIGNMENT_INELIGIBLE"
                )
            result = _install_fresh(args, data_root, resources / "EndpointAgent.msi", installation_state, recovery_operation)
            if isinstance(result, int):
                raise _NativeSetupCompleted(result)
            if claim_deadline is None or datetime.now(UTC) >= claim_deadline:
                raise _NativeSetupCompleted(_complete(
                    args, data_root, status="EXPIRED", code=EXIT_REQUEST_EXPIRED,
                    stage="ENROLLMENT", detail="INVENTORY_CLAIM_EXPIRED_AFTER_MSI",
                ))
            installed = result
        if installed is None:
            raise SetupProvisionError("Windows provisioner is unavailable")
        options = {'native_transaction_id': native_transaction} if native_transaction is not None else {}
        _run_provisioner(installed, config, _data_root(), installation_id, claim, **options)
        report_progress("VERIFICATION", "WAITING_WSS")
        enrollment_wait_reported = True

    def wait_for_enrollment(seconds: float) -> None:
        nonlocal enrollment_wait_reported
        if not enrollment_wait_reported:
            report_progress("ENROLLMENT", "WAITING_APPROVAL")
            enrollment_wait_reported = True
        time.sleep(seconds)

    def probe_enrollment_fingerprint() -> str:
        try:
            return _derive_hardware_fingerprint(collect_windows_inventory_fingerprint)
        except RuntimeError as error:
            if assignment is not None:
                raise
            raise SetupProvisionError(
                "Windows enrollment fingerprint unavailable",
                detail="PROVISIONER_ENROLLMENTTEMPORARYFAILURE",
            ) from error

    setup = UniversalWindowsSetup(
        config,
        transport=transport,
        provision_claim=run_provisioner,
        fingerprint_probe=probe_enrollment_fingerprint,
        inventory_probe=_inventory,
        clock=lambda: datetime.now(UTC),
        sleep=wait_for_enrollment,
    )
    original_installation_factory = setup.installation_id_factory

    def capture_installation_id() -> str:
        nonlocal installation_id
        installation_id = assignment[0] if assignment is not None else original_installation_factory()
        return installation_id

    setup.installation_id_factory = capture_installation_id
    if assignment is not None:
        setup.validate_claim_expiry = validate_claim_expiry
    try:
        report_progress("ENROLLMENT", "STARTED")
        outcome = setup.run()
    except _NativeSetupCompleted as error:
        return error.code
    except SetupClaimError:
        return _complete(
            args,
            data_root,
            status="CLAIM_FAILED",
            code=EXIT_CLAIM_FAILED,
            stage="ENROLLMENT",
            detail="CLAIM_FAILED",
        )
    except SetupProvisionError as error:
        return _complete(
            args,
            data_root,
            status="PROVISIONING_FAILED",
            code=EXIT_PROVISIONING_FAILED,
            stage="PROVISIONING",
            detail=error.detail,
        )
    except Exception as error:
        if assignment is not None and isinstance(error, SetupTransportError):
            return _complete(
                args, data_root, status="PREFLIGHT_FAILED", code=EXIT_PREFLIGHT_FAILED,
                stage="ENROLLMENT", detail="INVENTORY_ASSIGNMENT_UNAVAILABLE",
            )
        return _complete(
            args,
            data_root,
            status="PROVISIONING_FAILED",
            code=EXIT_PROVISIONING_FAILED,
            stage="PROVISIONING",
            detail="PROVISIONING_UNEXPECTED",
        )
    if outcome.status == "provisioned":
        if not _wait_for_agent_service_running():
            return _complete(
                args,
                data_root,
                status="SERVICE_FAILED",
                code=EXIT_SERVICE_FAILED,
                stage="SERVICE",
                detail="SERVICE_NOT_RUNNING",
            )
        detail = _service_ready_detail()
        return _complete(
            args,
            data_root,
            status="COMPLETED",
            code=EXIT_SUCCESS,
            stage="SERVICE",
            detail=detail,
        )
    exit_code = {
        "denied": EXIT_ENROLLMENT_DENIED,
        "timed_out": (
            EXIT_WSS_TIMEOUT
            if outcome.reason == "WAITING_WSS"
            else EXIT_CONTEXT_TIMEOUT
            if outcome.reason == "WAITING_CONTEXT"
            else EXIT_APPROVAL_TIMEOUT
        ),
        "waiting_approval": EXIT_APPROVAL_TIMEOUT,
        "review_required": EXIT_REVIEW_REQUIRED,
        "expired": EXIT_REQUEST_EXPIRED,
    }[outcome.status]
    return _complete(
        args,
        data_root,
        status=outcome.status.upper(),
        code=exit_code,
        stage="ENROLLMENT",
        detail=outcome.reason,
    )


if __name__ == "__main__":
    raise SystemExit(main())
