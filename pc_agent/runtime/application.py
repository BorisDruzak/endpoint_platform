"""Composition root for the neutral headless Endpoint Agent."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import ssl
import stat
import threading
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

import aiohttp
from endpoint_contracts.certificates import CAPABILITY as CERTIFICATE_CAPABILITY
from endpoint_contracts.gateway_ws import COMMAND_JOURNAL_FEATURE, EndpointPolicyAckV1, EndpointPolicyDeliveryV1

if TYPE_CHECKING:
    from pc_agent.platform.windows.online_update_runtime import WindowsOnlineUpdateResult

from pc_agent import endpoint_gateway
from pc_agent.device_credential import DeviceCredentialError, read_device_credential
from pc_agent.enrollment_identity import (
    ENROLLMENT_IDENTITY_FILENAME,
    read_enrollment_device_id,
)
from pc_agent.gateway_update_runtime import startup_window_remaining
from pc_agent.primitives.network.destinations import parse_service_destinations
from pc_agent.primitives.network.policy import AgentNetworkProbePolicy
from pc_agent.policy.cache import AppliedPolicyCache
from pc_agent.policy.runtime import PolicyApplicator, PolicyRuntime
from pc_agent.policy.windows_sensors import apply_windows_policy_sensors
from pc_agent.policy.linux_sensors import apply_linux_policy_sensors
from pc_agent.activity_dispatch import ActivityDispatch
from pc_agent.security.runtime import SecurityEventRuntime
from pc_agent.security.spool import SecurityEventSpool
from pc_agent.power.runtime import PowerEventRuntime
from pc_agent.power.spool import PowerEventSpool
from pc_agent.sensor_health import SensorHealthFacts, SensorHealthRuntime
from pc_agent.transport.base import GatewayTerminalError, GatewayTransport
from pc_agent.transport.http_pull import ClassifiedGatewayTransport
from pc_agent.transport.protocol import (
    AgentHelloV1,
    compatibility_agent_hello,
)
from pc_agent.transport.websocket import (
    MigrationFallbackGatewayTransport,
    WebSocketGatewayTransport,
)
from pc_agent.version import AGENT_VERSION

from .command_executor import CommandExecutor
from .diagnostic_preflight import LocalDiagnosticEvidence
from .lifecycle import (
    CredentialRejected,
    RuntimeDependencies,
    RuntimeExecutor,
    RuntimeLifecycle,
)
from .status import RuntimeStatus


_SOURCE_REVISION = re.compile(r"^[0-9a-f]{40}$")
_AGENT_SEMVER = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$")
_MIN_POLICY_AGENT_VERSION = (3, 2, 68)
_MIN_SECURITY_EVENTS_AGENT_VERSION = (3, 2, 70)
_MIN_LINUX_POLICY_AGENT_VERSION = (3, 2, 122)
_MIN_LINUX_SECURITY_AGENT_VERSION = (3, 2, 123)
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RuntimeSettings:
    data_root: Path
    install_root: Path
    ca_file: Path
    endpoint_origin: str
    transport_mode: Literal["gateway_wss", "gateway_http_pull"]
    migration_http_pull_fallback: bool = False
    network_probe_allowed_cidrs: tuple[str, ...] = ()
    network_probe_allowed_suffixes: tuple[str, ...] = ()
    network_probe_service_destinations: str | None = None
    launcher_version: str | None = None
    package_managed_updates: bool = False
    fallback_endpoint_origin: str | None = None

    def validate(self) -> None:
        for name in ("data_root", "install_root", "ca_file"):
            if not isinstance(getattr(self, name), Path):
                raise ValueError(f"{name} must be a pathlib.Path")
        parsed = urlsplit(self.endpoint_origin)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Endpoint origin must be an absolute HTTPS origin")
        if self.transport_mode not in {"gateway_wss", "gateway_http_pull"}:
            raise ValueError("unsupported Endpoint transport mode")
        if not isinstance(self.migration_http_pull_fallback, bool):
            raise ValueError("migration HTTP pull fallback must be boolean")
        if self.fallback_endpoint_origin is not None:
            from pc_agent.transport.websocket import gateway_websocket_url

            if self.transport_mode != "gateway_wss" or self.migration_http_pull_fallback:
                raise ValueError("reserve Endpoint origin requires WSS without HTTP fallback")
            gateway_websocket_url(self.fallback_endpoint_origin)
            primary, reserve = urlsplit(self.endpoint_origin), urlsplit(self.fallback_endpoint_origin)
            if (primary.hostname, primary.port or 443) == (reserve.hostname, reserve.port or 443):
                raise ValueError("reserve Endpoint origin must be distinct from the primary")
        if self.package_managed_updates and (
            os.name != "posix" or self.transport_mode != "gateway_wss" or self.migration_http_pull_fallback
        ):
            raise ValueError("package-managed updates require Linux WSS without HTTP fallback")
        for name in (
            "network_probe_allowed_cidrs",
            "network_probe_allowed_suffixes",
        ):
            values = getattr(self, name)
            if not isinstance(values, tuple) or not all(
                isinstance(value, str) for value in values
            ):
                raise ValueError(f"{name} must be a tuple of strings")
        self.network_probe_policy(report_invalid_catalog=True)
        if not self.ca_file.is_file():
            raise ValueError("Endpoint CA file is missing")

    def network_probe_policy(self, *, report_invalid_catalog: bool = False) -> AgentNetworkProbePolicy:
        """Build the local fail-closed allowlist for typed network commands."""
        policy = AgentNetworkProbePolicy.from_values(
            allowed_cidrs=self.network_probe_allowed_cidrs,
            allowed_suffixes=self.network_probe_allowed_suffixes,
            service_ca_file=self.ca_file,
        )
        if self.network_probe_service_destinations is None:
            return policy
        try:
            destinations = parse_service_destinations(self.network_probe_service_destinations)
        except ValueError:
            if report_invalid_catalog:
                logger.warning("network_service_path_catalog_invalid")
            return policy
        return replace(policy, service_destinations=destinations)


class RuntimeApplication:
    def __init__(
        self,
        settings: RuntimeSettings,
        dependencies: RuntimeDependencies | None = None,
    ) -> None:
        self.settings = settings
        self.dependencies = dependencies or _default_dependencies(settings)
        evidence = _strict_wss_diagnostic_evidence(settings)
        self.status = RuntimeStatus(gateway_failure_sink=evidence.record_gateway_failure if evidence else None)

    async def run(self) -> int:
        return await RuntimeLifecycle(
            self.settings, self.dependencies, self.status
        ).run()


async def run_runtime(settings: RuntimeSettings) -> int:
    try:
        settings.validate()
    except ValueError:
        return 1
    return await RuntimeApplication(settings).run()


def _strict_wss_diagnostic_evidence(settings: RuntimeSettings | None) -> LocalDiagnosticEvidence | None:
    if settings is not None and settings.transport_mode == "gateway_wss" and not settings.migration_http_pull_fallback:
        return LocalDiagnosticEvidence(settings.data_root)
    return None


def _default_dependencies(
    settings: RuntimeSettings | None = None,
) -> RuntimeDependencies:
    report_unexpected_failure = None
    if os.name == "nt":
        from pc_agent.platform.windows.runtime_failure import report_unexpected_failure

    from .local_state import CommandJournal

    staged_writer = None
    if os.name == 'nt' and settings is not None and settings.transport_mode == 'gateway_wss':
        from pc_agent.platform.windows.staged_trial_proof import StagedTrialProofWriter
        from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
        staged_writer = StagedTrialProofWriter(WindowsUpdatePaths(
            settings.install_root, settings.data_root / 'updates' / 'pending_update.json'))

    async def after_handshake(actual_settings):
        await _startup_proof_hook(actual_settings)

    diagnostic_evidence = _strict_wss_diagnostic_evidence(settings)

    certificate_session = None

    async def after_gateway_hello(hello):
        nonlocal certificate_session
        certificate_session = (
            hello.session_id if CERTIFICATE_CAPABILITY in getattr(hello, "effective_capabilities", ()) else None
        )
        if diagnostic_evidence is not None:
            await asyncio.to_thread(diagnostic_evidence.record_gateway_ready)
        if staged_writer is not None:
            staged_writer.record_handshake(hello)

    async def after_policy_delivery():
        if staged_writer is not None:
            staged_writer.record_policy_delivery()

    async def after_heartbeat():
        if staged_writer is not None:
            staged_writer.record_heartbeat()

    async def after_policy_ack(ack):
        if staged_writer is not None:
            staged_writer.record_policy_ack(ack)

    async def after_disconnected():
        if staged_writer is not None:
            staged_writer.record_disconnected()

    transport_state = _EndpointHttpPullState()
    from pc_agent.worktime_companion import CoreCompanionBridge
    worktime_companion = CoreCompanionBridge()
    policy_runtime = None
    usb_notifications = None
    print_notifications = None
    browser_status_runtime = None
    sensor_health_runtime = None
    activity_ingress = None
    activity_listener = None
    activity_listener_ready = False
    browser_bridge_ready = False
    browser_probe = None
    if settings is not None:
        cache = AppliedPolicyCache(settings.data_root)
        applicator = _policy_applicator_for(os.name)
        if applicator is not None:
            platform_applicator = applicator

            async def apply_available_sensors(policy):
                spool_ready = security_runtime is not None and await security_runtime.available()
                listener_available = (
                    activity_listener_ready and activity_listener is not None
                    and activity_listener.available
                )
                await platform_applicator(
                    policy,
                    activity_available=listener_available,
                    browser_audit_available=(
                        listener_available and spool_ready
                        and (await asyncio.to_thread(browser_probe.bridge_available)
                             if browser_probe is not None else browser_bridge_ready)
                    ),
                    usb_available=(
                        spool_ready
                        and usb_notifications is not None
                        and usb_notifications.available
                    ),
                    print_available=(
                        spool_ready
                        and print_notifications is not None
                        and print_notifications.available
                    ),
                )

            applicator = apply_available_sensors
        policy_runtime = (
            PolicyRuntime(cache, apply_sensors=applicator)
            if applicator is not None else PolicyRuntime(cache)
        )
    activity_dispatch = ActivityDispatch()
    security_runtime = None
    power_runtime = None
    if settings is not None and os.name in {"nt", "posix"}:
        if os.name == "nt":
            from pc_agent.platform.windows.power_events import WindowsPowerSource
            power_source = WindowsPowerSource()
        else:
            from pc_agent.platform.linux.power_events import LinuxPowerSource
            power_source = LinuxPowerSource()
        power_runtime = PowerEventRuntime(PowerEventSpool(settings.data_root), power_source)
    policy_features = (
        _policy_protocol_features(
            AGENT_VERSION, "windows_amd64" if os.name == "nt" else "linux_amd64",
            settings.transport_mode, settings.migration_http_pull_fallback,
        ) if settings is not None else []
    )
    browser_status_enabled = "endpoint.browser-status.v1" in policy_features
    sensor_health_enabled = "endpoint.sensor-health.v1" in policy_features
    if (
        settings is not None
        and os.name in {"nt", "posix"}
        and "endpoint.security-events.v1" in policy_features
    ):
        security_runtime = SecurityEventRuntime(SecurityEventSpool(settings.data_root))

    if sensor_health_enabled and policy_runtime is not None:
        async def collect_sensor_health(policy):
            listener_ready = (
                activity_listener_ready
                and activity_listener is not None
                and activity_listener.available
            )
            spool_ready = (
                security_runtime is not None
                and await security_runtime.available()
            )
            return SensorHealthFacts(
                activity_listener_state="READY" if listener_ready else "UNAVAILABLE",
                user_sensor_last_seen_at=(
                    activity_ingress.latest_user_sample_at(policy)
                    if activity_ingress is not None else None
                ),
                security_spool_state="READY" if spool_ready else "UNAVAILABLE",
                usb_source_state=(
                    "READY" if usb_notifications is not None and usb_notifications.available
                    else "UNAVAILABLE"
                ),
                print_source_state=(
                    "READY" if print_notifications is not None and print_notifications.available
                    else "UNAVAILABLE"
                ),
            )

        sensor_health_runtime = SensorHealthRuntime(
            policy_provider=lambda: policy_runtime.report_policy,
            fact_provider=collect_sensor_health,
        )

    async def restore_policy(_settings: object) -> None:
        if security_runtime is not None:
            try:
                await security_runtime.open()
            except Exception:
                logger.warning('SecurityEvent spool is unavailable; Core remains available')
        if policy_runtime is not None:
            await policy_runtime.restore_offline()

    async def apply_policy_delivery(delivery: EndpointPolicyDeliveryV1) -> EndpointPolicyAckV1:
        # A replacement policy must also stop Activity while its ACK is pending.
        activity_dispatch.begin_connection()
        for gated_runtime in (security_runtime, browser_status_runtime, sensor_health_runtime):
            if gated_runtime is not None:
                gated_runtime.begin_connection()
        if policy_runtime is None:
            raise GatewayTerminalError("Endpoint Policy runtime is unavailable")
        return await policy_runtime.apply_delivery(delivery)

    def start_local_sensor(current_settings: object):
        nonlocal usb_notifications, print_notifications, browser_status_runtime
        nonlocal activity_ingress, activity_listener
        nonlocal activity_listener_ready, browser_bridge_ready
        nonlocal browser_probe
        if not (
            isinstance(current_settings, RuntimeSettings)
            and current_settings.transport_mode == "gateway_wss"
            and policy_runtime is not None
        ):
            return None
        if os.name == 'posix':
            if 'endpoint.policy.v1' not in policy_features:
                return None
            from pc_agent.activity_ingress import ActivityIngress
            from pc_agent.platform.linux.sensor_listener import create_activity_listener
            from pc_agent.browser_identity import load_packaged_extension_id
            from pc_agent.browser_status import BrowserStatusRuntime
            from pc_agent.platform.linux.browser_status import LinuxBrowserProbe
            from pc_agent.platform.linux.usb_sensor import UsbNotifications, project_usb_change
            from pc_agent.platform.linux.print_sensor import PrintNotifications, project_print_job

            sources = []
            extension_id = None
            on_security_event = None
            if security_runtime is not None:
                try:
                    extension_id = load_packaged_extension_id()
                    browser_probe = LinuxBrowserProbe(extension_id=extension_id)
                    browser_bridge_ready = browser_probe.bridge_available()
                except Exception:
                    logger.warning('Linux browser bridge is unavailable')
                on_security_event = _security_persistence_callback(security_runtime)
            ingress = ActivityIngress(expected_extension_id=extension_id)
            listener = create_activity_listener(
                ingress=ingress, policy_provider=lambda: policy_runtime.current_policy,
                on_observation=activity_dispatch.enqueue,
                on_security_event=on_security_event,
                companion_handler=worktime_companion.handle,
            )
            try:
                listener.start()
            except Exception:
                logger.warning('Linux local sensor listener is unavailable')
            else:
                activity_ingress = ingress
                activity_listener = listener
                activity_listener_ready = True
                sources.append(listener)
            if extension_id is not None and browser_status_enabled and browser_probe is not None:
                browser_status_runtime = BrowserStatusRuntime(
                    policy_provider=lambda: policy_runtime.report_policy, ingress=ingress, probe=browser_probe,
                )
            if on_security_event is not None:
                pending_usb_delivery = None
                def handle_usb(change):
                    nonlocal pending_usb_delivery
                    if pending_usb_delivery is None:
                        event = project_usb_change(change, policy_runtime.current_policy, occurred_at=datetime.now(UTC))
                        if event is None:
                            return
                        pending_usb_delivery = (change.event_identifier, event)
                    identifier, event = pending_usb_delivery
                    if identifier != change.event_identifier:
                        raise RuntimeError('USB delivery must finish before another event')
                    if event is not None and not on_security_event(event):
                        raise RuntimeError('USB SecurityEvent persistence unavailable')
                    pending_usb_delivery = None

                pending_print_delivery = None
                def handle_print(facts):
                    nonlocal pending_print_delivery
                    if pending_print_delivery is None:
                        event = project_print_job(facts, policy_runtime.current_policy)
                        if event is None:
                            return
                        pending_print_delivery = (facts, event)
                    pending_facts, event = pending_print_delivery
                    if facts != pending_facts:
                        raise RuntimeError('print delivery must finish before another job')
                    if not on_security_event(event):
                        raise RuntimeError('print SecurityEvent persistence unavailable')
                    pending_print_delivery = None

                usb_source = UsbNotifications(handle_usb)
                try:
                    usb_source.start()
                except Exception:
                    logger.warning('Linux USB source is unavailable')
                else:
                    usb_notifications = usb_source
                    sources.append(usb_source)
                print_source = PrintNotifications(handle_print)
                try:
                    print_source.start()
                except Exception:
                    logger.warning('Linux print source is unavailable')
                else:
                    print_notifications = print_source
                    sources.append(print_source)

            class LinuxSensors:
                @property
                def available(self):
                    return activity_listener_ready and listener.available

                def stop(self):
                    nonlocal usb_notifications, print_notifications, activity_ingress, activity_listener
                    nonlocal activity_listener_ready, browser_bridge_ready, browser_probe
                    for source in reversed(sources):
                        try:
                            source.stop()
                        except Exception:
                            logger.warning('Linux local sensor failed to stop')
                    usb_notifications = print_notifications = activity_ingress = activity_listener = browser_probe = None
                    activity_listener_ready = browser_bridge_ready = False

            return LinuxSensors()
        if os.name != 'nt':
            return None
        from pc_agent.platform.windows.activity_api import (
            ActivityIngress, create_activity_pipe_listener,
        )
        from pc_agent.platform.windows.browser_bridge_entry import _extension_id
        from pc_agent.platform.windows.browser_policy import WindowsPolicyRegistry
        from pc_agent.platform.windows.browser_status import (
            BrowserStatusRuntime, WindowsBrowserProbe,
        )
        from pc_agent.platform.windows.usb_sensor import (
            UsbInterfaceNotifications, project_usb_change,
        )
        from pc_agent.platform.windows.print_sensor import (
            PrintJobNotifications, project_print_job,
        )

        on_security_event = None
        extension_id = None
        if security_runtime is not None:
            extension_id = _extension_id()
            on_security_event = _security_persistence_callback(security_runtime)

        ingress = ActivityIngress(expected_extension_id=extension_id)
        listener = create_activity_pipe_listener(
            ingress=ingress,
            policy_provider=lambda: policy_runtime.current_policy,
            on_observation=activity_dispatch.enqueue,
            on_security_event=on_security_event,
            companion_handler=worktime_companion.handle,
        )
        listener.start()
        activity_ingress = ingress
        activity_listener = listener
        activity_listener_ready = True
        browser_bridge_ready = extension_id is not None
        if extension_id is not None and browser_status_enabled:
            browser_status_runtime = BrowserStatusRuntime(
                policy_provider=lambda: policy_runtime.report_policy,
                ingress=ingress,
                probe=WindowsBrowserProbe(
                    registry=WindowsPolicyRegistry(),
                    install_root=current_settings.install_root,
                    extension_id=extension_id,
                ),
            )
        sources = []
        if security_runtime is not None:
            def handle_usb_change(action: str, path: str) -> None:
                event = project_usb_change(
                    action, path, policy_runtime.current_policy,
                    occurred_at=datetime.now(UTC),
                )
                if event is not None and on_security_event is not None:
                    if not on_security_event(event):
                        raise RuntimeError("USB SecurityEvent persistence unavailable")

            source = UsbInterfaceNotifications(handle_usb_change)
            try:
                source.start()
            except Exception:
                logger.warning("USB notification source is unavailable")
            else:
                usb_notifications = source
                sources.append(source)

            def handle_print_job(facts) -> None:
                event = project_print_job(
                    facts, policy_runtime.current_policy,
                    occurred_at=datetime.now(UTC),
                )
                if event is not None and on_security_event is not None:
                    if not on_security_event(event):
                        raise RuntimeError("print SecurityEvent persistence unavailable")

            print_source = PrintJobNotifications(handle_print_job)
            try:
                print_source.start()
            except Exception:
                logger.warning("print notification source is unavailable")
            else:
                print_notifications = print_source
                sources.append(print_source)

        class LocalSensors:
            def stop(self) -> None:
                nonlocal usb_notifications, print_notifications
                nonlocal activity_ingress, activity_listener
                nonlocal activity_listener_ready, browser_bridge_ready
                try:
                    for active_source in reversed(sources):
                        try:
                            active_source.stop()
                        except Exception:
                            logger.warning("local security sensor failed to stop")
                finally:
                    usb_notifications = None
                    print_notifications = None
                    activity_listener_ready = False
                    browser_bridge_ready = False
                    listener.stop()
                    activity_ingress = None
                    activity_listener = None

        return LocalSensors()

    def create_transport(
        settings: object, credential: str, executor: RuntimeExecutor
    ) -> GatewayTransport:
        return _create_transport(
            settings,
            credential,
            executor,
            state=transport_state,
        )

    def create_connected_tasks(
        settings: object, credential: str, transport: GatewayTransport
    ):
        if (
            isinstance(settings, RuntimeSettings)
            and settings.transport_mode == "gateway_wss"
            and isinstance(transport, WebSocketGatewayTransport)
        ):
            tasks = []
            if certificate_session is not None and not settings.migration_http_pull_fallback:
                from pc_agent.certificates.client import serve
                tasks.append(serve(settings, credential, certificate_session))
            if os.name == "nt" or 'endpoint.policy.v1' in policy_features:
                activity_dispatch.begin_connection()
                tasks.append(worktime_companion.serve(settings, credential))
                if os.name == "nt":
                    tasks.append(_serve_windows_device_binding(settings, credential))
                elif not settings.package_managed_updates:
                    tasks.append(_periodic_https_update_checks(settings, credential, _EndpointHttpPullState()))
                tasks.append(activity_dispatch.send_forever(transport))
                if power_runtime is not None:
                    tasks.append(power_runtime.send_forever(transport))
                if security_runtime is not None:
                    security_runtime.begin_connection()
                    tasks.append(security_runtime.send_forever(transport))
                if browser_status_runtime is not None:
                    browser_status_runtime.begin_connection()
                    tasks.append(browser_status_runtime.send_forever(transport))
                if sensor_health_runtime is not None:
                    sensor_health_runtime.begin_connection()
                    tasks.append(sensor_health_runtime.send_forever(transport))
                return tuple(tasks)
            if not settings.package_managed_updates:
                tasks.append(_periodic_https_update_checks(settings, credential, _EndpointHttpPullState()))
            if power_runtime is not None:
                tasks.append(power_runtime.send_forever(transport))
            return tuple(tasks)
        return ()

    create_executor = CommandExecutor
    if settings is not None:
        def create_configured_executor() -> CommandExecutor:
            return CommandExecutor(
                network_probe_policy=settings.network_probe_policy(),
                cups_journal=settings.data_root / "cups-actions.sqlite3",
            )

        create_executor = create_configured_executor

    def on_policy_ack_sent() -> None:
        if security_runtime is not None:
            security_runtime.policy_ack_sent()
        if browser_status_runtime is not None:
            browser_status_runtime.policy_ack_sent()
        if sensor_health_runtime is not None:
            sensor_health_runtime.policy_ack_sent()

    def create_service_tasks(settings, credential, hello, publish):
        tasks = list(_create_service_tasks(settings, credential, hello, publish))
        if power_runtime is not None:
            tasks.extend((power_runtime.collect_forever(), power_runtime.notifications_forever()))
        return tuple(tasks)

    return RuntimeDependencies(
        load_credential=_load_credential,
        create_executor=create_executor,
        create_transport=create_transport,
        load_hello=_load_hello,
        after_server_handshake=after_handshake,
        after_gateway_hello=after_gateway_hello,
        after_policy_delivery=after_policy_delivery,
        after_heartbeat_sent=after_heartbeat,
        after_policy_ack_sent=after_policy_ack,
        after_server_disconnected=after_disconnected,
        restore_policy=restore_policy,
        start_local_sensor=start_local_sensor,
        policy_handler=apply_policy_delivery if policy_runtime is not None else None,
        activity_policy_ack_sent=activity_dispatch.policy_ack_sent,
        security_ack_handler=(
            security_runtime.receive_ack if security_runtime is not None else None
        ),
        power_ack_handler=power_runtime.receive_ack if power_runtime is not None else None,
        telemetry_result_handler=(
            security_runtime.receive_result if security_runtime is not None else None
        ),
        security_policy_ack_sent=(
            on_policy_ack_sent
            if security_runtime is not None or browser_status_enabled or sensor_health_enabled
            else None
        ),
        create_connected_tasks=create_connected_tasks,
        create_service_tasks=create_service_tasks,
        report_unexpected_failure=report_unexpected_failure,
        command_journal=(
            CommandJournal(settings.data_root / "storage.db")
            if settings is not None and settings.transport_mode == "gateway_wss"
            and not settings.migration_http_pull_fallback else None
        ),
        recover_protocol_errors=(os.name == "nt" and settings is not None
            and settings.transport_mode == "gateway_wss"
            and not settings.migration_http_pull_fallback),
        create_completion_sink=_create_completion_sink,
        create_canary_status_writer=_create_canary_status_writer,
        create_tray_status_writer=_create_tray_status_writer,
    )


def _security_persistence_callback(security_runtime):
    """One durable handoff for OS callbacks and local browser IPC on either OS."""
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()

    def persist(event):
        if threading.get_ident() == loop_thread:
            return False
        future = asyncio.run_coroutine_threadsafe(security_runtime.record(event), loop)
        try:
            return future.result(timeout=2)
        except Exception:
            future.cancel()
            return False

    return persist


def _policy_applicator_for(platform_name: str) -> PolicyApplicator | None:
    if platform_name == 'nt':
        return apply_windows_policy_sensors
    return apply_linux_policy_sensors if platform_name == 'posix' else None


def _create_canary_status_writer(settings: object):
    """Enable strict canary evidence only for the no-fallback Windows WSS runtime."""
    if (
        os.name != "nt"
        or not isinstance(settings, RuntimeSettings)
        or settings.transport_mode != "gateway_wss"
        or settings.migration_http_pull_fallback
    ):
        return None
    from pc_agent.platform.windows.canary_status import CanaryStatusWriter

    selector = settings.install_root / "current.json"
    try:
        details = selector.lstat()
        if selector.is_symlink() or getattr(details, "st_file_attributes", 0) & 0x400:
            raise ValueError("current selector is unsafe")
        if not stat.S_ISREG(details.st_mode):
            raise ValueError("current selector is unsafe")
        payload = json.loads(selector.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if (
        not isinstance(payload, dict)
        or set(payload) != {"schema_version", "source_revision", "version"}
        or payload.get("schema_version") != 1
        or not isinstance(payload.get("source_revision"), str)
        or not _SOURCE_REVISION.fullmatch(payload["source_revision"])
        or payload.get("version") != AGENT_VERSION
    ):
        return None
    return CanaryStatusWriter(
        settings.data_root,
        {"version": AGENT_VERSION, "source_revision": payload["source_revision"]},
        urlsplit(settings.endpoint_origin).hostname or "",
    )


def _create_tray_status_writer(settings: object):
    """The unprivileged tray receives only a local, fixed Windows projection."""
    if os.name != "nt" or not isinstance(settings, RuntimeSettings):
        return None
    from pc_agent.platform.windows.tray_status import TrayStatusWriter

    return TrayStatusWriter(settings.data_root, AGENT_VERSION)


def _create_completion_sink(settings: object):
    """Keep a redacted diagnostic marker alongside existing Windows canary proofs."""
    if not isinstance(settings, RuntimeSettings):
        return None
    diagnostic_evidence = LocalDiagnosticEvidence(settings.data_root)
    if os.name != "nt":
        return diagnostic_evidence.record_completion
    from pc_agent.platform.windows.completion_proof import WindowsCompletionProofWriter

    writer = WindowsCompletionProofWriter(settings.data_root)
    canary_status_writer = _create_canary_status_writer(settings)

    def append(marker: dict[str, object]) -> None:
        diagnostic_evidence.record_completion(marker)
        writer.append_marker(marker)
        if canary_status_writer is not None:
            canary_status_writer.with_completion(str(marker["command_id"]))

    return append


async def _startup_proof_hook(settings: object) -> None:
    """Only the connected agent, never the privileged updater, proves startup."""
    if not isinstance(settings, RuntimeSettings):
        return
    if os.name == "nt":
        from pc_agent.platform.windows.acl import WindowsAclError
        from pc_agent.platform.windows.startup_confirmation import StartupProofWriter
        from pc_agent.platform.windows.update_paths import WindowsUpdatePaths

        try:
            StartupProofWriter(
                WindowsUpdatePaths(settings.install_root, settings.data_root / "updates" / "pending_update.json")
            ).record_after_server_handshake()
        except (OSError, ValueError, TypeError, WindowsAclError):
            # A missing proof causes candidate rollback; it must not kill WSS.
            logger.warning("recovery_update_startup_proof_failed")


def _load_credential(settings: object) -> str:
    if not isinstance(settings, RuntimeSettings):
        raise CredentialRejected("invalid runtime settings")
    try:
        return read_device_credential(settings.data_root / "device-credential")
    except DeviceCredentialError as error:
        raise CredentialRejected(str(error)) from error


def _load_hello(settings: object) -> AgentHelloV1:
    from endpoint_contracts.cups_actions import CUPS_ACTION_PARAMETERS
    from pc_agent.primitives.service_printer.cups_actions import cups_actions_available

    if not isinstance(settings, RuntimeSettings):
        raise ValueError("invalid runtime settings")
    device_id = read_enrollment_device_id(
        settings.data_root / ENROLLMENT_IDENTITY_FILENAME
    )
    platform = "windows_amd64" if os.name == "nt" else "linux_amd64"
    values: dict[str, object] = {
        "device_id": device_id,
        "platform": platform,
    }
    if settings.transport_mode == "gateway_wss":
        values.update(
            agent_version=AGENT_VERSION,
            # The protected fixed host owns this value; direct development and
            # Linux entrypoints retain their compiled compatibility fallback.
            launcher_version=settings.launcher_version or AGENT_VERSION,
        )
        features = _policy_protocol_features(
            AGENT_VERSION, platform, settings.transport_mode,
            settings.migration_http_pull_fallback,
        )
        if platform == "windows_amd64" and not settings.migration_http_pull_fallback:
            features.append("endpoint.recovery-update.v2")
        if not settings.migration_http_pull_fallback:
            features.append(COMMAND_JOURNAL_FEATURE)
        features.append("endpoint.telemetry-results.v1")
        features.append("endpoint.power-events.v1")
        features.append("endpoint.policy-readiness.v1")
        if features:
            values["protocol_features"] = features
    hello = compatibility_agent_hello(
        platform=platform,
        service_path_configured=(
            settings.transport_mode == "gateway_wss" and settings.network_probe_policy().service_path_configured
        ),
    )
    if settings.transport_mode == "gateway_wss" and cups_actions_available():
        values["capabilities"] = [*hello.capabilities, *CUPS_ACTION_PARAMETERS]
    if settings.transport_mode == 'gateway_wss' and not settings.migration_http_pull_fallback:
        values['capabilities'] = [*values.get('capabilities', hello.capabilities), CERTIFICATE_CAPABILITY]
    return hello.model_copy(update=values)


def _policy_protocol_features(
    agent_version: str,
    platform: str,
    transport_mode: str,
    migration_http_pull_fallback: bool,
) -> list[str]:
    match = _AGENT_SEMVER.fullmatch(agent_version)
    if (
        platform not in {"windows_amd64", "linux_amd64"}
        or transport_mode != "gateway_wss"
        or migration_http_pull_fallback
        or match is None
        or tuple(int(part) for part in match.groups()) < _MIN_POLICY_AGENT_VERSION
    ):
        return []
    if platform == 'linux_amd64':
        if tuple(int(part) for part in match.groups()) < _MIN_LINUX_POLICY_AGENT_VERSION:
            return []
        features = ['endpoint.policy.v1', 'endpoint.activity.v1', 'endpoint.sensor-health.v1']
        if tuple(int(part) for part in match.groups()) >= _MIN_LINUX_SECURITY_AGENT_VERSION:
            features.extend(['endpoint.security-events.v1', 'endpoint.browser-status.v1'])
        return features
    features = ["endpoint.policy.v1"]
    if tuple(int(part) for part in match.groups()) >= _MIN_SECURITY_EVENTS_AGENT_VERSION:
        features.append("endpoint.activity.v1")
        features.append("endpoint.security-events.v1")
        features.append("endpoint.browser-status.v1")
        features.append("endpoint.sensor-health.v1")
    return features


def _create_transport(
    settings: object,
    credential: str,
    executor: RuntimeExecutor,
    *,
    state: "_EndpointHttpPullState | None" = None,
) -> GatewayTransport:
    if not isinstance(settings, RuntimeSettings):
        raise GatewayTerminalError("invalid runtime settings")
    if settings.transport_mode == "gateway_wss":
        runtime_state = state or _EndpointHttpPullState()
        primary = WebSocketGatewayTransport(
            ca_file=settings.ca_file,
            credential=credential,
            endpoint_origin=settings.endpoint_origin,
            fallback_endpoint_origin=settings.fallback_endpoint_origin,
        )
        if not settings.migration_http_pull_fallback:
            return primary
        fallback = ClassifiedGatewayTransport(
            _create_http_pull_transport(
                settings,
                credential,
                state=runtime_state,
            )
        )
        return MigrationFallbackGatewayTransport(
            primary=primary,
            fallback=fallback,
            enabled=True,
            endpoint_origin=settings.endpoint_origin,
            fallback_origin=settings.endpoint_origin,
        )
    if settings.transport_mode != "gateway_http_pull":
        raise GatewayTerminalError("unsupported Endpoint transport mode")
    return ClassifiedGatewayTransport(
        _create_http_pull_transport(
            settings,
            credential,
            state=state or _EndpointHttpPullState(),
        )
    )


async def _periodic_https_update_checks(
    settings: RuntimeSettings,
    credential: str,
    state: "_EndpointHttpPullState",
    *,
    sleep=asyncio.sleep,
) -> None:
    """Check immutable HTTPS updates while one WSS control session is alive."""
    while True:
        retry_after_startup = (
            os.environ.get("ENDPOINT_AGENT_ALT_UPDATE_MODE") == "1"
            and startup_window_remaining() > 0.0
        )
        transport = ClassifiedGatewayTransport(
            _create_http_pull_transport(settings, credential, state=state)
        )
        try:
            await transport.connect(compatibility_agent_hello())
        finally:
            await transport.close()
        await sleep(
            startup_window_remaining()
            if retry_after_startup
            else endpoint_gateway.GATEWAY_UPDATE_POLL_INTERVAL_SEC
        )


def _create_service_tasks(settings, credential, hello, publish):
    if (
        os.name != "nt" or not isinstance(settings, RuntimeSettings)
        or settings.transport_mode != "gateway_wss"
        or settings.migration_http_pull_fallback
    ):
        return ()
    from pc_agent.platform.windows.update_supervisor import WindowsRecoveryUpdateSupervisor
    from pc_agent.platform.windows.service_control import trigger_pending_updater

    supervisor = WindowsRecoveryUpdateSupervisor(
        device_id=str(hello.device_id),
        check=lambda: _run_windows_update_check(settings, credential),
        report=lambda: _run_windows_startup_report(settings, credential),
        trigger=trigger_pending_updater,
        publish=publish,
    )
    return (supervisor.run(),)


async def _serve_windows_device_binding(settings: RuntimeSettings, credential: str) -> None:
    """Keep protected device credentials in the service; publish only ephemeral IPC replies."""
    from pc_agent.platform.windows.device_binding import BindingPipeHandler, BindingUnavailable, PIPE_NAME
    from pc_agent.platform.windows.sensor_pipe_listener import LocalSensorPipeListener
    from pc_agent.platform.windows.local_ipc import publish_agent_identity_acl
    from pc_agent.transport.http_pull import reject_endpoint_redirect
    from pc_agent.update_adapter import EndpointUpdateAdapter

    context = ssl.create_default_context(cafile=str(settings.ca_file))
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(reject_endpoint_redirect)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=2),
        connector=aiohttp.TCPConnector(ssl=context), trace_configs=[trace]) as session:
        adapter = EndpointUpdateAdapter(api_url=settings.endpoint_origin,
            bearer_token=lambda:credential, session=session)
        loop = asyncio.get_running_loop()

        def issue():
            pending = asyncio.run_coroutine_threadsafe(adapter.create_device_binding_challenge(), loop)
            try:
                return pending.result(timeout=2.5).model_dump(mode="json")
            except Exception:
                pending.cancel()
                raise BindingUnavailable() from None

        listener = LocalSensorPipeListener(BindingPipeHandler(issue).handle,
            pipe_name=PIPE_NAME, frame_timeout_seconds=5)
        try:
            publish_agent_identity_acl()
            listener.start()
        except Exception:
            # Binding availability must not disconnect the authenticated Agent.
            await asyncio.Future()
        try:
            await asyncio.Future()
        finally:
            await asyncio.to_thread(listener.stop)


async def _run_windows_startup_report(
    settings: RuntimeSettings, credential: str
) -> bool:
    """Deliver a post-WSS applied result without granting the updater network access."""
    from pc_agent.platform.windows.acl import PyWin32AclAdapter
    from pc_agent.platform.windows.online_update_runtime import WindowsOnlineUpdateRuntime
    from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
    from pc_agent.transport.http_pull import reject_endpoint_redirect
    from pc_agent.update_adapter import EndpointUpdateAdapter

    context = ssl.create_default_context(cafile=str(settings.ca_file))
    connector = aiohttp.TCPConnector(ssl=context)
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(reject_endpoint_redirect)
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=20),
        connector=connector,
        trace_configs=[trace],
    ) as session:
        adapter = EndpointUpdateAdapter(
            api_url=settings.endpoint_origin,
            bearer_token=lambda: credential,
            session=session,
            data_root=settings.data_root,
            strict_recovery=True,
        )
        runtime = WindowsOnlineUpdateRuntime(
            adapter=adapter,
            paths=WindowsUpdatePaths(
                settings.install_root, settings.data_root / "updates" / "pending_update.json"
            ),
            acl=PyWin32AclAdapter(),
            download=lambda *_args: _unexpected_windows_startup_download(),
        )
        return await runtime.report_startup_outcome()


async def _unexpected_windows_startup_download() -> tuple[str, int]:
    raise RuntimeError("startup report must not download an update artifact")


async def _run_windows_update_check(
    settings: RuntimeSettings, credential: str
) -> "WindowsOnlineUpdateResult":
    """Use the configured CA and Endpoint origin for the unprivileged update stager."""
    from pc_agent.endpoint_gateway import _download_gateway_artifact
    from pc_agent.platform.windows.acl import PyWin32AclAdapter
    from pc_agent.platform.windows.online_update_runtime import WindowsOnlineUpdateRuntime
    from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
    from pc_agent.transport.http_pull import reject_endpoint_redirect
    from pc_agent.update_adapter import EndpointUpdateAdapter

    context = ssl.create_default_context(cafile=str(settings.ca_file))
    connector = aiohttp.TCPConnector(ssl=context)
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(reject_endpoint_redirect)
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=20),
        connector=connector,
        trace_configs=[trace],
    ) as session:
        adapter = EndpointUpdateAdapter(
            api_url=settings.endpoint_origin,
            bearer_token=lambda: credential,
            session=session,
            data_root=settings.data_root,
            strict_recovery=True,
        )
        runtime = WindowsOnlineUpdateRuntime(
            adapter=adapter,
            paths=WindowsUpdatePaths(
                settings.install_root, settings.data_root / "updates" / "pending_update.json"
            ),
            acl=PyWin32AclAdapter(),
            download=lambda item, destination: _download_gateway_artifact(
                session,
                item,
                destination,
                endpoint_origin=settings.endpoint_origin,
                credential_source=lambda: credential,
            ),
        )
        return await runtime.run_once()


def _create_http_pull_transport(
    settings: RuntimeSettings,
    credential: str,
    *,
    state: "_EndpointHttpPullState",
) -> GatewayTransport:
    loop = asyncio.get_running_loop()
    poll_updates = loop.time() >= state.next_update_poll_at

    def update_poll_completed() -> None:
        state.next_update_poll_at = (
            loop.time() + endpoint_gateway.GATEWAY_UPDATE_POLL_INTERVAL_SEC
        )

    return endpoint_gateway.create_http_pull_transport(
        ca_file=settings.ca_file,
        credential=credential,
        endpoint_origin=settings.endpoint_origin,
        data_root=settings.data_root,
        current_selector=settings.install_root / "current.json",
        poll_updates=poll_updates,
        on_update_poll_complete=update_poll_completed,
    )


@dataclass(slots=True)
class _EndpointHttpPullState:
    next_update_poll_at: float = 0.0
