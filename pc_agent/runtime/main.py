"""Command-line entrypoint for the neutral headless Endpoint Agent."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import re
import select
import sys
from pathlib import Path
from typing import Sequence

if __package__ in {None, ""} and not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pc_agent.version import AGENT_VERSION

# The installer only needs the embedded version from this invocation. Leave
# Gateway, enrollment and service imports to ordinary CLI modes and the trial.
if __name__ == "__main__" and sys.argv[1:] == ["--print-version"]:
    print(AGENT_VERSION)
    sys.exit(0)

from pc_agent.core import runtime_paths
from pc_agent.linux_enrollment_runtime import (
    configured_endpoint_origin,
    derive_linux_hardware_fingerprint,
    run_linux_enrollment_gate,
    systemd_runtime_paths,
)
from pc_agent.runtime.application import RuntimeSettings, run_runtime
from pc_agent.runtime.verification import run_verify

__all__ = ["RuntimeSettings", "run_runtime", "run_verify"]

_SERVICE_CHILD_STOP_SECONDS = 5.0


def _log_enrollment_refusal(reason: str) -> None:
    """Emit only a bounded, credential-free first-boot refusal reason."""
    print(f"endpoint-agent enrollment refused: reason={reason}", file=sys.stderr)


def _configuration_exit_code() -> int:
    # The ALT systemd unit reserves EX_CONFIG to stop deterministic setup loops.
    return 78 if os.name == 'posix' and os.environ.get('ENDPOINT_AGENT_ALT_UPDATE_MODE') == '1' else 75


async def _run_runtime_after_first_boot_enrollment(settings: RuntimeSettings) -> int:
    """Exchange the fixed systemd claim before starting the Gateway runtime."""
    enrollment_only = os.environ.get("ENDPOINT_AGENT_ENROLLMENT_ONLY") == "1"
    if enrollment_only and (
        sys.platform != "linux"
        or not settings.package_managed_updates
        or os.environ.get("ENDPOINT_AGENT_ENROLLMENT_REQUIRED") != "1"
    ):
        _log_enrollment_refusal("invalid_enrollment_only_mode")
        return _configuration_exit_code()
    if os.environ.get("ENDPOINT_AGENT_ENROLLMENT_REQUIRED", "") != "1":
        return await run_runtime(settings)
    try:
        paths = systemd_runtime_paths()
    except ValueError:
        _log_enrollment_refusal("invalid_runtime_paths")
        return _configuration_exit_code()
    if paths is None:
        _log_enrollment_refusal("credentials_missing")
        return _configuration_exit_code()
    config_path, ca_file, claim_file = paths
    try:
        outcome = await run_linux_enrollment_gate(
            config_path=config_path,
            ca_file=ca_file,
            claim_file=claim_file,
        )
    except ValueError:
        _log_enrollment_refusal("runtime_input_error")
        return _configuration_exit_code()
    except OSError:
        _log_enrollment_refusal("runtime_input_error")
        return 75
    if outcome.status not in {"enrolled", "already_enrolled", "handoff_pending"}:
        _log_enrollment_refusal(outcome.status)
        return _configuration_exit_code() if outcome.status in {'credential_invalid','denied'} else 75
    if enrollment_only:
        if outcome.status == "handoff_pending":
            _log_enrollment_refusal(outcome.status)
            return 75
        return 0
    return await run_runtime(settings)


def _service_endpoint_origin(value: str) -> str:
    """Validate the runtime origin whenever the ALT service contract is active."""
    if not (
        os.environ.get("ENDPOINT_AGENT_ENROLLMENT_REQUIRED", "") == "1"
        or os.environ.get("ENDPOINT_AGENT_GATEWAY_READY", "") == "1"
    ):
        return value
    expected = configured_endpoint_origin()
    if value != expected:
        raise ValueError("Endpoint agent service origin does not match deployment allowlist")
    return expected


def _network_probe_values(
    cli_values: list[str] | None,
    environment_name: str,
) -> tuple[str, ...]:
    """Use repeated CLI entries or one comma-delimited protected-service value."""
    if cli_values is not None:
        return tuple(cli_values)
    raw_value = os.environ.get(environment_name, "")
    return tuple(raw_value.split(",")) if raw_value else ()


async def _wait_for_service_host_pipe() -> bytes:
    """Poll the fixed host pipe without a reader thread or blocking executor."""
    descriptor = sys.stdin.buffer.fileno()
    while True:
        signal = _poll_service_host_pipe(descriptor)
        if signal is not None:
            return signal
        await asyncio.sleep(0.05)


def _poll_service_host_pipe(descriptor: int) -> bytes | None:
    """Return pipe data/EOF when available, otherwise ``None`` without blocking."""
    if os.name != "nt":
        readable, _writeable, _errors = select.select([descriptor], [], [], 0)
        return os.read(descriptor, 1) if readable else None
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.PeekNamedPipe.argtypes = (
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.PeekNamedPipe.restype = wintypes.BOOL
    available = wintypes.DWORD()
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    if kernel32.PeekNamedPipe(
        handle, None, 0, None, ctypes.byref(available), None
    ):
        if not available.value:
            return None
        return os.read(descriptor, 1)
    error = ctypes.get_last_error()
    if error in {109, 232}:  # ERROR_BROKEN_PIPE / ERROR_NO_DATA
        return b""
    raise OSError(error, "could not poll EndpointAgent service control pipe")


async def _run_service_child(settings: RuntimeSettings) -> int:
    runtime = asyncio.create_task(run_runtime(settings))
    control = asyncio.create_task(_wait_for_service_host_pipe())
    done, _pending = await asyncio.wait(
        {runtime, control}, return_when=asyncio.FIRST_COMPLETED
    )
    if runtime in done:
        control.cancel()
        return await runtime
    if await control == b"S":
        try:
            async with asyncio.timeout(2):
                await _record_service_shutdown(settings)
        except Exception:  # noqa: BLE001 - optional evidence must not replace SCM stop
            # Power recording cannot replace SCM stop or update semantics.
            logging.getLogger(__name__).warning("SCM power evidence persistence unavailable")
    if runtime.done():
        return await runtime
    runtime.cancel()
    stopped, _ = await asyncio.wait({runtime}, timeout=_SERVICE_CHILD_STOP_SECONDS)
    if not stopped:
        # asyncio.run would wait indefinitely for a task that ignores
        # cancellation. The fixed service host owns and reaps our Job.
        os._exit(0)
    try:
        return runtime.result()
    except asyncio.CancelledError:
        return 0


async def _record_service_shutdown(settings: RuntimeSettings) -> None:
    from datetime import UTC, datetime

    from pc_agent.platform.windows.power_events import read_system_page
    from pc_agent.power.native import native_event, opaque_id
    from pc_agent.power.spool import PowerEventSpool

    now = datetime.now(UTC)
    _rows, _state, _reset, boot_id = await read_system_page(None, now)
    if boot_id is None:
        return
    spool = PowerEventSpool(settings.data_root)
    await spool.open()
    await spool.record(native_event(source="windows.scm", boot_id=boot_id,
        native_record_id=opaque_id(f"shutdown:{now.isoformat()}"),
        event_kind="OS_SHUTDOWN_STARTED", evidence="transition", occurred_at=now,
        observed_at=now), now=now)


def _launcher_version(value: str) -> str:
    """Accept only the fixed host's canonical version triplet."""
    if re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", value) is None:
        raise argparse.ArgumentTypeError("launcher version must be a canonical version triplet")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Endpoint Agent headless runtime")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--install-root", default=None)
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--launcher-version", type=_launcher_version, default=None)
    parser.add_argument(
        "--endpoint-origin",
        default=os.environ.get(
            "ENDPOINT_AGENT_ORIGIN", "https://endpoint.sosnadmin.local"
        ),
    )
    parser.add_argument(
        "--fallback-endpoint-origin",
        default=os.environ.get("ENDPOINT_AGENT_FALLBACK_ORIGIN", "").strip() or None,
        help="use this trusted HTTPS Endpoint origin when the primary WSS route is unavailable",
    )
    parser.add_argument(
        "--transport-mode",
        choices=("gateway_http_pull", "gateway_wss"),
        default=os.environ.get(
            "ENDPOINT_AGENT_TRANSPORT_MODE", "gateway_http_pull"
        ),
    )
    parser.add_argument(
        "--migration-http-pull-fallback",
        action=argparse.BooleanOptionalAction,
        default=os.environ.get(
            "ENDPOINT_AGENT_MIGRATION_HTTP_PULL_FALLBACK", "false"
        ).strip().lower()
        in {"1", "true", "yes"},
        help="temporarily use same-origin HTTP pull only when WSS is unavailable",
    )
    parser.add_argument(
        "--package-managed-updates",
        action="store_true",
        help="leave binary updates to the Linux system package manager",
    )
    parser.add_argument(
        "--network-probe-allowed-cidr",
        action="append",
        dest="network_probe_allowed_cidrs",
        help="allow one exact CIDR for typed network probes; repeat as needed",
    )
    parser.add_argument(
        "--network-probe-allowed-suffix",
        action="append",
        dest="network_probe_allowed_suffixes",
        help="allow one dotted DNS suffix for typed network probes; repeat as needed",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--windows-service", action="store_true")
    modes.add_argument("--windows-service-child", action="store_true")
    modes.add_argument("--windows-updater-service", action="store_true")
    modes.add_argument("--linux-user-sensor", action="store_true")
    modes.add_argument("--linux-browser-bridge", action="store_true")
    modes.add_argument("--verify", action="store_true")
    modes.add_argument("--print-safe-status", action="store_true")
    modes.add_argument("--diagnostic-preflight", action="store_true")
    modes.add_argument("--print-version", action="store_true")
    modes.add_argument("--print-build-identity", action="store_true")
    modes.add_argument("--print-server-health", action="store_true")
    modes.add_argument("--print-hardware-fingerprint", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--certificate-store-worker"]:
        from pc_agent.certificates.providers_worker import worker_main

        if sys.platform == "linux":
            from pc_agent.platform.linux.user_sensor_runtime import own_session

            return worker_main(machine=False, user_session=own_session)
        return worker_main(machine=True) if os.name == "nt" else 1
    if arguments == ["--gateway-command-worker"]:
        from pc_agent.runtime.command_worker import worker_main

        return worker_main()
    if arguments == ["--windows-power-read"]:
        from pc_agent.platform.windows.power_events import read_worker_main

        return read_worker_main()
    if arguments and arguments[0] == '--linux-browser-bridge':
        if sys.platform != 'linux':
            return 1
        from pc_agent.platform.linux.browser_bridge_entry import main as run_browser_bridge

        return run_browser_bridge(arguments[1:])
    parser = _parser()
    args = parser.parse_args(arguments)
    if args.linux_browser_bridge:
        # Native host mode must be first; never mix it with service settings.
        return 2
    if args.linux_user_sensor:
        if sys.platform != 'linux':
            return 1
        from pc_agent.platform.linux.user_sensor_runtime import main as run_user_sensor

        return run_user_sensor()
    if args.windows_service_child and args.launcher_version is None:
        parser.error("--windows-service-child requires --launcher-version from the fixed host")
    if args.print_version:
        print(AGENT_VERSION)
        return 0
    if args.diagnostic_preflight:
        from pc_agent.runtime.diagnostic_preflight import collect_preflight

        if os.name == "nt":
            from pc_agent.platform.windows.update_paths import WindowsUpdatePaths

            native_paths = WindowsUpdatePaths.production()
            default_data = native_paths.updates_root.parent
            default_install = native_paths.install_root
        else:
            default_data = Path("/var/lib/endpoint-agent")
            default_install = Path("/opt/endpoint-agent")
        report = collect_preflight(
            runtime_paths.resolve_data_root(cli_value=args.data_dir or str(default_data)),
            runtime_paths.resolve_install_root(cli_value=args.install_root or str(default_install)),
        )
        print(report.model_dump_json())
        return 0
    if args.print_build_identity:
        import json

        if sys.platform != "linux" or not getattr(sys, "frozen", False):
            return 2
        try:
            identity_path = Path(sys._MEIPASS) / "endpoint-core-build.json"
            with identity_path.open("rb") as source:
                raw = source.read(257)
                identity = json.loads(raw.decode("ascii")) if len(raw) <= 256 else None
        except (OSError, ValueError):
            return 2
        if not isinstance(identity, dict) or set(identity) != {"source_revision", "pyinstaller_version"}:
            return 2
        revision, pyinstaller = identity["source_revision"], identity["pyinstaller_version"]
        if (
            not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision)
            or not isinstance(pyinstaller, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pyinstaller)
        ):
            return 2
        print(json.dumps({
            "schema_version": "endpoint_linux_core_build_v2",
            "version": AGENT_VERSION,
            "source_revision": revision,
            "python_version": ".".join(map(str, sys.version_info[:3])),
            "pyinstaller_version": pyinstaller,
        }))
        return 0
    if args.print_server_health:
        from pc_agent.context_profiles.probe import SystemProbe
        from pc_agent.context_profiles.server_health import collect_server_health

        server = collect_server_health(SystemProbe())
        if server is None:
            return 2
        print(server.model_dump_json())
        return 0
    if args.print_hardware_fingerprint:
        print(derive_linux_hardware_fingerprint())
        return 0
    ca_value = args.ca_file or os.environ.get("ENDPOINT_AGENT_CA_FILE", "")
    if not str(ca_value).strip() and not (
        args.print_safe_status
        or args.windows_updater_service
    ):
        return _configuration_exit_code()
    if args.windows_updater_service:
        from pc_agent.platform.windows.updater_service import run_windows_updater_service

        return run_windows_updater_service()
    try:
        endpoint_origin = _service_endpoint_origin(args.endpoint_origin)
    except ValueError:
        _log_enrollment_refusal("invalid_service_origin")
        return _configuration_exit_code()
    settings = RuntimeSettings(
        data_root=runtime_paths.resolve_data_root(cli_value=args.data_dir),
        install_root=runtime_paths.resolve_install_root(cli_value=args.install_root),
        ca_file=Path(ca_value),
        endpoint_origin=endpoint_origin,
        transport_mode=args.transport_mode,
        migration_http_pull_fallback=args.migration_http_pull_fallback,
        package_managed_updates=args.package_managed_updates,
        fallback_endpoint_origin=args.fallback_endpoint_origin,
        launcher_version=args.launcher_version,
        network_probe_allowed_cidrs=_network_probe_values(
            args.network_probe_allowed_cidrs,
            "ENDPOINT_AGENT_NETWORK_PROBE_ALLOWED_CIDRS",
        ),
        network_probe_allowed_suffixes=_network_probe_values(
            args.network_probe_allowed_suffixes,
            "ENDPOINT_AGENT_NETWORK_PROBE_ALLOWED_SUFFIXES",
        ),
        network_probe_service_destinations=os.environ.get("ENDPOINT_AGENT_NETWORK_PROBE_SERVICE_DESTINATIONS") or None,
    )
    if args.windows_service:
        from pc_agent.platform.windows.service import run_windows_service

        return run_windows_service(settings)
    if args.windows_service_child:
        return asyncio.run(_run_service_child(settings))
    if args.verify:
        verified = run_verify(settings)
        if verified:
            return verified
        from pc_agent.platform.windows.setup_update_bootstrap import bootstrap_setup_client
        return bootstrap_setup_client(settings)
    if args.print_safe_status:
        from pc_agent.platform.windows.service import print_safe_status

        return print_safe_status(settings)
    return asyncio.run(_run_runtime_after_first_boot_enrollment(settings))


if __name__ == "__main__":
    raise SystemExit(main())
