"""Lifecycle primitives shared by the neutral runtime application."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic_ns
from typing import Protocol, TypeVar
from uuid import UUID

from endpoint_contracts import (
    AgentCommandAckV1,
    AgentCommandV1,
    AgentHeartbeatV1,
    AgentHelloV1,
    AgentResultV1,
    GatewayHelloV1,
)
from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY
from endpoint_contracts.commands import MAX_COLLECTION_ELAPSED_MS
from endpoint_contracts.gateway_ws import (
    COMMAND_JOURNAL_FEATURE,
    EndpointPolicyAckV1,
    EndpointPolicyDeliveryV1,
    ResultAckV1,
)
from endpoint_contracts.security_events import SecurityEventAckV1
from endpoint_contracts.power_events import PowerEventAckV1
from endpoint_contracts.telemetry_results import TelemetryResultV1
from pc_agent.transport.base import (
    GatewayCredentialRejected,
    GatewayIdle,
    GatewayRetryableError,
    GatewayTerminalError,
    GatewayProtocolIncompatible,
    GatewayTransport,
)
from pc_agent.transport.protocol import GatewayInboundV1, compatibility_agent_hello
from pc_agent.version import EXIT_UPDATE_PENDING

from .status import RuntimePhase, RuntimeStatus
from .local_state import CommandJournal, LocalStateError, migrate_local_state


logger = logging.getLogger(__name__)
_TRAY_STATUS_HEARTBEAT_SECONDS = 60.0
_MAX_QUEUED_COMMANDS = 8
_RESULT_ACK_TIMEOUT_SECONDS = 15.0


CredentialRejected = GatewayCredentialRejected
RetryableTransportError = GatewayRetryableError
TerminalTransportError = GatewayTerminalError


_T = TypeVar("_T")


async def _journal_write(operation: Awaitable[_T], failure: str) -> _T:
    try:
        return await operation
    except sqlite3.OperationalError as error:
        if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY:
            raise
        # Reopen the session using the durable reservation or result. Retrying
        # the command in place could execute work twice.
        raise GatewayRetryableError(failure) from error


class UpdatePending(Exception):
    """A service-owned update supervisor requests controlled root shutdown."""


def _no_service_tasks(_settings, _credential, _hello, _publish):
    return ()


@dataclass(frozen=True, slots=True)
class ContinueAfter:
    """A completed transport attempt requests another attempt after a delay."""

    delay: float = 0.0

    def __post_init__(self) -> None:
        if self.delay < 0:
            raise ValueError("transport retry delay must not be negative")


class RuntimeExecutor(Protocol):
    async def start(self) -> None: ...
    async def stop(self) -> None: ...
    async def execute(self, command: AgentCommandV1) -> AgentResultV1: ...


class CanaryStatusWriter(Protocol):
    """Minimal runtime boundary for redacted Windows canary transport facts."""

    def write_not_ready(self) -> None: ...
    def write_wss_ready(self) -> None: ...


class TrayStatusWriter(Protocol):
    """Bounded, local-only Windows status projection for the user tray."""

    def publish(
        self,
        *,
        agent_state: str,
        endpoint_state: str,
        update_state: str,
        reason_code: str | None = None,
    ) -> None: ...


def _compatibility_hello(_settings: object) -> AgentHelloV1:
    return compatibility_agent_hello()


async def _noop_after_handshake(_settings: object) -> None:
    return None


async def _noop_after_event() -> None:
    return None


async def _noop_after_policy(_ack: EndpointPolicyAckV1) -> None:
    return None


async def _noop_restore_policy(_settings: object) -> None:
    return None


def _no_connected_tasks(
    _settings: object, _credential: str, _transport: GatewayTransport
) -> Iterable[Awaitable[None]]:
    return ()


class LocalSensorService(Protocol):
    def stop(self) -> None: ...


def _no_local_sensor(_settings: object) -> LocalSensorService | None:
    return None


def _no_completion_sink(_settings: object) -> Callable[[dict[str, object]], None] | None:
    return None


def _no_canary_status_writer(_settings: object) -> CanaryStatusWriter | None:
    return None


def _no_tray_status_writer(_settings: object) -> TrayStatusWriter | None:
    return None


@dataclass(frozen=True, slots=True)
class RuntimeDependencies:
    load_credential: Callable[[object], str]
    create_executor: Callable[[], RuntimeExecutor]
    create_transport: Callable[[object, str, RuntimeExecutor], GatewayTransport]
    load_hello: Callable[[object], AgentHelloV1] = _compatibility_hello
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    heartbeat_sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    after_server_handshake: Callable[[object], Awaitable[None]] = _noop_after_handshake
    after_gateway_hello: Callable[[GatewayHelloV1], Awaitable[None]] = _noop_after_handshake
    after_policy_delivery: Callable[[], Awaitable[None]] = _noop_after_event
    after_heartbeat_sent: Callable[[], Awaitable[None]] = _noop_after_event
    after_policy_ack_sent: Callable[[EndpointPolicyAckV1], Awaitable[None]] = _noop_after_policy
    after_server_disconnected: Callable[[], Awaitable[None]] = _noop_after_event
    restore_policy: Callable[[object], Awaitable[object]] = _noop_restore_policy
    start_local_sensor: Callable[[object], LocalSensorService | None] = _no_local_sensor
    policy_handler: Callable[[EndpointPolicyDeliveryV1], Awaitable[EndpointPolicyAckV1]] | None = None
    security_ack_handler: Callable[[SecurityEventAckV1], Awaitable[bool]] | None = None
    power_ack_handler: Callable[[PowerEventAckV1], Awaitable[bool]] | None = None
    telemetry_result_handler: Callable[[TelemetryResultV1], Awaitable[bool]] | None = None
    security_policy_ack_sent: Callable[[], None] | None = None
    activity_policy_ack_sent: Callable[[], None] | None = None
    create_connected_tasks: Callable[
        [object, str, GatewayTransport], Iterable[Awaitable[None]]
    ] = _no_connected_tasks
    create_completion_sink: Callable[
        [object], Callable[[dict[str, object]], None] | None
    ] = _no_completion_sink
    create_canary_status_writer: Callable[[object], CanaryStatusWriter | None] = (
        _no_canary_status_writer
    )
    create_tray_status_writer: Callable[[object], TrayStatusWriter | None] = (
        _no_tray_status_writer
    )
    reconnect_delay: float = 5.0
    recover_protocol_errors: bool = False
    command_journal: CommandJournal | None = None
    create_service_tasks: Callable[
        [object, str, AgentHelloV1, Callable[[str], None]], Iterable[Awaitable[None]]
    ] = _no_service_tasks
    report_unexpected_failure: Callable[[str, Exception], None] | None = None


class RuntimeLifecycle:
    """Start, reconnect, and stop neutral runtime components in one place."""

    def __init__(
        self,
        settings: object,
        dependencies: RuntimeDependencies,
        status: RuntimeStatus,
    ) -> None:
        self._settings = settings
        self._dependencies = dependencies
        self._status = status
        self._update_state = "unknown"
        self._endpoint_state = "connecting"

    def _report_unexpected_failure(self, stage: str, error: Exception) -> None:
        report = self._dependencies.report_unexpected_failure
        if report is not None:
            try:
                report(stage, error)
            except Exception:
                # A diagnostic sink cannot replace the original failure.
                pass

    async def run(self) -> int:
        self._status.transition(RuntimePhase.STARTING)
        try:
            credential = self._dependencies.load_credential(self._settings)
            hello = self._dependencies.load_hello(self._settings)
        except CredentialRejected as error:
            self._status.transition(RuntimePhase.CREDENTIAL_REJECTED, error=error)
            return 75
        except Exception as error:
            self._status.transition(RuntimePhase.FAILED, error=error)
            self._report_unexpected_failure("startup", error)
            return 1

        try:
            executor = self._dependencies.create_executor()
        except Exception as error:
            self._status.transition(RuntimePhase.FAILED, error=error)
            self._report_unexpected_failure("startup", error)
            return 1
        executor_started = False
        local_sensor: LocalSensorService | None = None
        terminal_phase: RuntimePhase | None = None
        tray_status_writer: TrayStatusWriter | None = None
        service_tasks: set[asyncio.Task] = set()
        stage = "startup"
        try:
            journal = self._dependencies.command_journal
            if journal is not None:
                await migrate_local_state(journal.path)
            await executor.start()
            executor_started = True
            local_sensor = self._dependencies.start_local_sensor(self._settings)
            await self._dependencies.restore_policy(self._settings)
            completion_sink = self._dependencies.create_completion_sink(self._settings)
            canary_status_writer = self._dependencies.create_canary_status_writer(
                self._settings
            )
            try:
                tray_status_writer = self._dependencies.create_tray_status_writer(
                    self._settings
                )
            except Exception:
                tray_status_writer = None
            _publish_tray_status(
                tray_status_writer,
                agent_state="starting",
                endpoint_state="connecting",
                update_state="unknown",
            )
            def publish_update(state: str) -> None:
                self._update_state = state
                _publish_tray_status(
                    tray_status_writer, agent_state="running",
                    endpoint_state=self._endpoint_state, update_state=state,
                )

            service_tasks = {
                asyncio.ensure_future(task)
                for task in self._dependencies.create_service_tasks(
                    self._settings, credential, hello, publish_update
                )
            }
            if tray_status_writer is not None:
                service_tasks.add(asyncio.create_task(_tray_status_heartbeat(
                    tray_status_writer, self._dependencies.heartbeat_sleep,
                    update_state=lambda: self._update_state,
                    endpoint_state=lambda: self._endpoint_state,
                )))
            while True:
                stage = "gateway_connect"
                transport = self._dependencies.create_transport(
                    self._settings, credential, executor
                )
                next_delay: float | None = None
                try:
                    if canary_status_writer is not None:
                        canary_status_writer.write_not_ready()
                    self._status.transition(RuntimePhase.CONNECTING)
                    self._endpoint_state = "connecting"
                    gateway_hello = await _await_with_services(transport.connect(hello), service_tasks)
                    stage = "gateway_session"
                    self._status.transition(RuntimePhase.RUNNING)
                    self._endpoint_state = "connected"
                    if canary_status_writer is not None:
                        canary_status_writer.write_wss_ready()
                    _publish_tray_status(
                        tray_status_writer,
                        agent_state="running",
                        endpoint_state="connected",
                        update_state=self._update_state,
                    )
                    await self._dependencies.after_gateway_hello(gateway_hello)
                    await self._dependencies.after_server_handshake(self._settings)
                    # Defer session workers until command journal recovery succeeds.
                    def connected_tasks() -> Iterable[Awaitable[None]]:
                        yield from self._dependencies.create_connected_tasks(
                            self._settings, credential, transport
                        )

                    await _await_with_services(_run_connected(
                        transport,
                        executor,
                        hello,
                        gateway_hello,
                        self._dependencies.heartbeat_sleep,
                        connected_tasks=connected_tasks(),
                        completion_sink=completion_sink,
                        policy_handler=self._dependencies.policy_handler,
                        security_ack_handler=self._dependencies.security_ack_handler,
                        power_ack_handler=self._dependencies.power_ack_handler,
                        telemetry_result_handler=self._dependencies.telemetry_result_handler,
                        security_policy_ack_sent=self._dependencies.security_policy_ack_sent,
                        activity_policy_ack_sent=self._dependencies.activity_policy_ack_sent,
                        after_heartbeat_sent=self._dependencies.after_heartbeat_sent,
                        after_policy_ack_sent=self._dependencies.after_policy_ack_sent,
                        after_policy_delivery=self._dependencies.after_policy_delivery,
                        after_server_disconnected=self._dependencies.after_server_disconnected,
                        journal=journal,
                    ), service_tasks)
                    raise GatewayTerminalError(
                        "Gateway connected loops stopped unexpectedly"
                    )
                except SystemExit as error:
                    code = error.code if isinstance(error.code, int) else 1
                    if code == EXIT_UPDATE_PENDING:
                        terminal_phase = RuntimePhase.UPDATE_PENDING
                        _publish_tray_status(
                            tray_status_writer,
                            agent_state="running",
                            endpoint_state="connected",
                            update_state="pending",
                        )
                        return code
                    terminal_phase = RuntimePhase.FAILED
                    _publish_tray_status(
                        tray_status_writer,
                        agent_state="error",
                        endpoint_state="unknown",
                        update_state="unknown",
                        reason_code="RUNTIME_EXIT",
                    )
                    return code
                except CredentialRejected as error:
                    terminal_phase = RuntimePhase.CREDENTIAL_REJECTED
                    self._status.transition(terminal_phase, error=error)
                    _publish_tray_status(
                        tray_status_writer,
                        agent_state="error",
                        endpoint_state="unknown",
                        update_state="unknown",
                        reason_code="CREDENTIAL_REJECTED",
                    )
                    return 75
                except RetryableTransportError as error:
                    if canary_status_writer is not None:
                        canary_status_writer.write_not_ready()
                    self._status.record_reconnect(error)
                    self._endpoint_state = "disconnected"
                    _publish_tray_status(
                        tray_status_writer,
                        agent_state="running",
                        endpoint_state="disconnected",
                        update_state=self._update_state,
                    )
                    next_delay = self._dependencies.reconnect_delay
                except TerminalTransportError as error:
                    if self._dependencies.recover_protocol_errors and isinstance(error, GatewayProtocolIncompatible):
                        self._endpoint_state = "disconnected"
                        self._status.record_reconnect(error)
                        logger.warning("control_channel_recoverable_failure")
                        _publish_tray_status(
                            tray_status_writer, agent_state="running",
                            endpoint_state="disconnected", update_state=self._update_state,
                        )
                        next_delay = self._dependencies.reconnect_delay
                    else:
                        terminal_phase = RuntimePhase.FAILED
                        self._status.transition(terminal_phase, error=error)
                        self._report_unexpected_failure(stage, error)
                        _publish_tray_status(
                            tray_status_writer,
                            agent_state="error",
                            endpoint_state="unknown",
                            update_state="unknown",
                            reason_code="TRANSPORT_TERMINAL",
                        )
                        return 1
                except asyncio.CancelledError:
                    terminal_phase = RuntimePhase.STOPPED
                    self._status.transition(RuntimePhase.STOPPING)
                    _publish_tray_status(
                        tray_status_writer,
                        agent_state="stopped",
                        endpoint_state="unknown",
                        update_state=self._update_state,
                    )
                    if asyncio.current_task().cancelling():
                        raise
                    return 0
                except GatewayIdle as idle:
                    if canary_status_writer is not None:
                        canary_status_writer.write_not_ready()
                    self._status.transition(RuntimePhase.RUNNING)
                    next_delay = idle.delay
                finally:
                    await _cleanup(self._dependencies.after_server_disconnected)
                    await _cleanup(transport.close)

                if next_delay:
                    stage = "gateway_reconnect_wait"
                    await _await_with_services(self._dependencies.sleep(next_delay), service_tasks)
        except UpdatePending:
            terminal_phase = RuntimePhase.UPDATE_PENDING
            _publish_tray_status(
                tray_status_writer, agent_state="running",
                endpoint_state=self._endpoint_state, update_state="pending",
            )
            return EXIT_UPDATE_PENDING
        except CredentialRejected as error:
            terminal_phase = RuntimePhase.CREDENTIAL_REJECTED
            self._status.transition(terminal_phase, error=error)
            return 75
        except asyncio.CancelledError:
            terminal_phase = RuntimePhase.STOPPED
            self._status.transition(RuntimePhase.STOPPING)
            raise
        except Exception as error:
            terminal_phase = RuntimePhase.FAILED
            self._status.transition(terminal_phase, error=error)
            self._report_unexpected_failure(stage, error)
            _publish_tray_status(
                tray_status_writer,
                agent_state="error",
                endpoint_state="unknown",
                update_state="unknown",
                reason_code="RUNTIME_FAILURE",
            )
            return 1
        finally:
            for task in service_tasks:
                task.cancel()
            await asyncio.gather(*service_tasks, return_exceptions=True)
            if local_sensor is not None:
                await _cleanup(lambda: asyncio.to_thread(local_sensor.stop))
            if executor_started:
                await _cleanup(executor.stop)
            if terminal_phase is not None:
                self._status.transition(terminal_phase)


def _publish_tray_status(
    writer: TrayStatusWriter | None,
    *,
    agent_state: str,
    endpoint_state: str,
    update_state: str,
    reason_code: str | None = None,
) -> None:
    """A user-facing projection must never affect the headless agent lifecycle."""
    if writer is None:
        return
    try:
        writer.publish(
            agent_state=agent_state,
            endpoint_state=endpoint_state,
            update_state=update_state,
            reason_code=reason_code,
        )
    except Exception:
        logger.warning("could not publish Windows tray status")


async def _tray_status_heartbeat(
    writer: TrayStatusWriter,
    sleep: Callable[[float], Awaitable[None]],
    *, update_state: Callable[[], str] = lambda: "unknown",
    endpoint_state: Callable[[], str] = lambda: "connected",
) -> None:
    """Keep a healthy, quiet WSS session visible to the local tray."""
    while True:
        await sleep(_TRAY_STATUS_HEARTBEAT_SECONDS)
        _publish_tray_status(
            writer,
            agent_state="running",
            endpoint_state=endpoint_state(),
            update_state=update_state(),
        )


async def _await_with_services(awaitable, service_tasks):
    """Race one control operation against persistent service tasks; own all cleanup."""
    if not service_tasks:
        return await awaitable
    operation = asyncio.ensure_future(awaitable)
    try:
        done, _ = await asyncio.wait(
            {operation, *service_tasks}, return_when=asyncio.FIRST_COMPLETED,
        )
        # Authentication/trust failure wins over a simultaneous update signal.
        failures = [task.exception() for task in done if not task.cancelled()]
        for failure in failures:
            if isinstance(failure, (CredentialRejected, TerminalTransportError, RetryableTransportError)):
                raise failure
        for task in service_tasks & done:
            await task
            raise RuntimeError("service task stopped unexpectedly")
        return await operation
    finally:
        operation.cancel()
        await asyncio.gather(operation, return_exceptions=True)


async def _cleanup(action: Callable[[], Awaitable[None]]) -> None:
    """Keep a teardown failure from replacing an already-selected exit result."""
    try:
        await action()
    except Exception:
        pass


async def _run_connected(
    transport: GatewayTransport,
    executor: RuntimeExecutor,
    hello: AgentHelloV1,
    gateway_hello: GatewayHelloV1,
    sleep: Callable[[float], Awaitable[None]],
    *,
    connected_tasks: Iterable[Awaitable[None]] = (),
    completion_sink: Callable[[dict[str, object]], None] | None = None,
    policy_handler: Callable[[EndpointPolicyDeliveryV1], Awaitable[EndpointPolicyAckV1]] | None = None,
    security_ack_handler: Callable[[SecurityEventAckV1], Awaitable[bool]] | None = None,
    power_ack_handler: Callable[[PowerEventAckV1], Awaitable[bool]] | None = None,
    telemetry_result_handler: Callable[[TelemetryResultV1], Awaitable[bool]] | None = None,
    security_policy_ack_sent: Callable[[], None] | None = None,
    activity_policy_ack_sent: Callable[[], None] | None = None,
    after_heartbeat_sent: Callable[[], Awaitable[None]] = _noop_after_event,
    after_policy_ack_sent: Callable[[EndpointPolicyAckV1], Awaitable[None]] = _noop_after_policy,
    after_policy_delivery: Callable[[], Awaitable[None]] = _noop_after_event,
    after_server_disconnected: Callable[[], Awaitable[None]] = _noop_after_event,
    journal: CommandJournal | None = None,
) -> None:
    """Run protocol I/O with one bounded FIFO for in-session commands."""
    commands: asyncio.Queue[AgentCommandV1] = asyncio.Queue(_MAX_QUEUED_COMMANDS)
    command_state = None
    if journal is not None and COMMAND_JOURNAL_FEATURE in hello.protocol_features and (
        COMMAND_JOURNAL_FEATURE in gateway_hello.protocol_features
    ):
        await _journal_write(
            journal.recover_interrupted(now=datetime.now(UTC)),
            "command journal recovery could not be persisted",
        )
        command_state = ConnectedCommands(journal, transport, hello.device_id)
    tasks = {
        asyncio.create_task(_command_loop(transport, executor, commands, completion_sink, command_state)),
        asyncio.create_task(_receive_loop(
            transport, executor, completion_sink, policy_handler,
            security_ack_handler, security_policy_ack_sent,
            activity_policy_ack_sent,
            after_policy_ack_sent,
            after_policy_delivery,
            telemetry_result_handler,
            power_ack_handler,
            commands=commands,
            command_state=command_state,
        )),
        asyncio.create_task(
            _heartbeat_loop(
                transport,
                hello,
                gateway_hello.heartbeat_interval_seconds,
                sleep,
                after_heartbeat_sent=after_heartbeat_sent,
            )
        ),
    }
    try:
        if command_state is not None:
            tasks.add(asyncio.create_task(command_state.deliver_forever()))
        tasks.update(asyncio.ensure_future(task) for task in connected_tasks)
        done, _pending = await asyncio.wait(
            tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            if not task.cancelled() and isinstance(task.exception(), (CredentialRejected, TerminalTransportError, RetryableTransportError)):
                raise task.exception()
        for task in done:
            if task.cancelled():
                continue
            error = task.exception()
            if error is not None:
                raise error
        raise asyncio.CancelledError()
    finally:
        # Revoke this connection before a cancelled telemetry task can stall its
        # cleanup. Later heartbeat/policy callbacks cannot revive a closed proof.
        await _cleanup(after_server_disconnected)
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except BaseException:
                pass


async def _receive_loop(
    transport: GatewayTransport,
    executor: RuntimeExecutor,
    completion_sink: Callable[[dict[str, object]], None] | None,
    policy_handler: Callable[[EndpointPolicyDeliveryV1], Awaitable[EndpointPolicyAckV1]] | None,
    security_ack_handler: Callable[[SecurityEventAckV1], Awaitable[bool]] | None,
    security_policy_ack_sent: Callable[[], None] | None,
    activity_policy_ack_sent: Callable[[], None] | None,
    after_policy_ack_sent: Callable[[EndpointPolicyAckV1], Awaitable[None]] = _noop_after_policy,
    after_policy_delivery: Callable[[], Awaitable[None]] = _noop_after_event,
    telemetry_result_handler: Callable[[TelemetryResultV1], Awaitable[bool]] | None = None,
    power_ack_handler: Callable[[PowerEventAckV1], Awaitable[bool]] | None = None,
    *,
    commands: asyncio.Queue[AgentCommandV1],
    command_state: ConnectedCommands | None = None,
) -> None:
    while True:
        inbound = await transport.receive()
        if inbound.root.kind == "command":
            command = inbound.root.payload
            if command_state is None and command.deadline_at <= datetime.now(UTC):
                continue
            if getattr(transport, "sequential_command_polling", False):
                if command_state is None:
                    await _execute_command(transport, executor, command, completion_sink)
                else:
                    await command_state.execute(executor, command, completion_sink)
                continue
            try:
                commands.put_nowait(command)
            except asyncio.QueueFull:
                if command_state is not None:
                    await command_state.execute(executor, command, completion_sink, busy=True)
                    continue
                if command.deadline_at <= datetime.now(UTC):
                    continue
                await _ack_command(transport, command)
                await transport.send_result(AgentResultV1(
                    schema_version="agent_result_v1",
                    command_id=command.command_id,
                    device_id=command.device_id,
                    status="failed",
                    message="AGENT_COMMAND_QUEUE_FULL",
                    completed_at=datetime.now(UTC),
                ))
            continue
        if command_state is not None and inbound.root.kind == "command_cancel":
            await command_state.cancel(inbound.root.payload.command_id)
            continue
        if command_state is not None and inbound.root.kind == "command_start":
            permission = inbound.root.payload
            if permission.device_id != command_state.device_id or permission.status != "running":
                raise GatewayTerminalError("invalid command start permission")
            command_state.authorize_start(permission.command_id)
            continue
        if command_state is not None and inbound.root.kind == "result_ack":
            await command_state.acknowledge(inbound.root.payload)
            continue
        await _handle_inbound(
            transport, executor, inbound, completion_sink,
            policy_handler=policy_handler,
            security_ack_handler=security_ack_handler,
            telemetry_result_handler=telemetry_result_handler,
            power_ack_handler=power_ack_handler,
            security_policy_ack_sent=security_policy_ack_sent,
            activity_policy_ack_sent=activity_policy_ack_sent,
            after_policy_ack_sent=after_policy_ack_sent,
            after_policy_delivery=after_policy_delivery,
        )


async def _command_loop(
    transport: GatewayTransport,
    executor: RuntimeExecutor,
    commands: asyncio.Queue[AgentCommandV1],
    completion_sink: Callable[[dict[str, object]], None] | None,
    command_state: ConnectedCommands | None = None,
) -> None:
    while True:
        command = await commands.get()
        try:
            if command_state is not None:
                await command_state.execute(executor, command, completion_sink)
            elif command.deadline_at > datetime.now(UTC):
                await _execute_command(transport, executor, command, completion_sink)
        finally:
            commands.task_done()


async def _heartbeat_loop(
    transport: GatewayTransport,
    hello: AgentHelloV1,
    interval: float,
    sleep: Callable[[float], Awaitable[None]],
    *, after_heartbeat_sent: Callable[[], Awaitable[None]] = _noop_after_event,
) -> None:
    platform = "linux" if hello.platform == "linux_amd64" else "windows"
    while True:
        await sleep(interval)
        await transport.send_heartbeat(
            AgentHeartbeatV1(
                schema_version="agent_heartbeat_v1",
                device_id=hello.device_id,
                platform=platform,
                agent_version=hello.agent_version,
                reported_at=datetime.now(UTC),
            )
        )
        await after_heartbeat_sent()


async def _handle_inbound(
    transport: GatewayTransport,
    executor: RuntimeExecutor,
    inbound: GatewayInboundV1,
    completion_sink: Callable[[dict[str, object]], None] | None = None,
    *,
    policy_handler: Callable[[EndpointPolicyDeliveryV1], Awaitable[EndpointPolicyAckV1]] | None = None,
    security_ack_handler: Callable[[SecurityEventAckV1], Awaitable[bool]] | None = None,
    telemetry_result_handler: Callable[[TelemetryResultV1], Awaitable[bool]] | None = None,
    power_ack_handler: Callable[[PowerEventAckV1], Awaitable[bool]] | None = None,
    security_policy_ack_sent: Callable[[], None] | None = None,
    activity_policy_ack_sent: Callable[[], None] | None = None,
    after_policy_ack_sent: Callable[[EndpointPolicyAckV1], Awaitable[None]] = _noop_after_policy,
    after_policy_delivery: Callable[[], Awaitable[None]] = _noop_after_event,
) -> None:
    """Handle the bounded server-to-agent messages owned by the common runtime."""
    if inbound.root.kind == "result_ack":
        return
    if inbound.root.kind == "policy_update":
        return
    if inbound.root.kind == "endpoint_policy_delivery":
        send_ack = getattr(transport, "send_policy_ack", None)
        if policy_handler is None or not callable(send_ack):
            raise GatewayTerminalError("Endpoint Policy runtime is unavailable")
        await after_policy_delivery()
        ack = await policy_handler(inbound.root.payload)
        await send_ack(ack)
        await after_policy_ack_sent(ack)
        if security_policy_ack_sent is not None:
            security_policy_ack_sent()
        if activity_policy_ack_sent is not None and ack.status == "APPLIED":
            activity_policy_ack_sent()
        return
    if inbound.root.kind == "security_event_ack":
        if security_ack_handler is None:
            raise GatewayTerminalError("SecurityEvent ACK runtime is unavailable")
        await security_ack_handler(inbound.root.payload)
        return
    if inbound.root.kind == "power_event_ack":
        if power_ack_handler is not None:
            await power_ack_handler(inbound.root.payload)
        return
    if inbound.root.kind == "telemetry_result":
        if inbound.root.payload.report_kind == "security_event_batch" and telemetry_result_handler is not None:
            await telemetry_result_handler(inbound.root.payload)
        return
    if inbound.root.kind == "command_cancel":
        return
    if inbound.root.kind == "server_shutdown_notice":
        notice = inbound.root.payload
        if notice.reason == "session_replaced":
            raise GatewayTerminalError("Gateway session was replaced")
        raise GatewayIdle(float(notice.retry_after_seconds or 0))
    if inbound.root.kind == "error":
        error = inbound.root.payload
        if error.code == "agent_upgrade_required":
            raise GatewayProtocolIncompatible(error.code)
        if error.retryable:
            raise GatewayRetryableError(error.code)
        raise GatewayTerminalError(error.code)
    if inbound.root.kind != "command":
        raise GatewayTerminalError("unsupported Gateway inbound message")
    await _execute_command(transport, executor, inbound.root.payload, completion_sink)


async def _ack_command(transport: GatewayTransport, command: AgentCommandV1, *, running: bool = False) -> None:
    ack = AgentCommandAckV1(
        schema_version="agent_command_ack_v1",
        command_id=command.command_id,
        device_id=command.device_id,
        status="running" if running else "acknowledged",
        acknowledged_at=datetime.now(UTC),
    )
    await transport.send_ack(ack)


class ConnectedCommands:
    """Map durable results to this connection's outbound sequences."""

    def __init__(self, journal: CommandJournal, transport: GatewayTransport, device_id: UUID):
        self.journal = journal
        self.transport = transport
        self.device_id = device_id
        self._in_flight: dict[UUID, tuple[int, AgentResultV1, float]] = {}
        self._send_lock = asyncio.Lock()
        self._starts: dict[UUID, asyncio.Future[bool]] = {}

    def authorize_start(self, command_id: UUID) -> None:
        request = self._starts.get(command_id)
        if request is not None and not request.done():
            request.set_result(True)

    async def _request_start(self, command: AgentCommandV1) -> bool:
        decision = asyncio.get_running_loop().create_future()
        self._starts[command.command_id] = decision
        try:
            async with asyncio.timeout(_RESULT_ACK_TIMEOUT_SECONDS):
                await _ack_command(self.transport, command, running=True)
                return await decision
        except TimeoutError as error:
            raise GatewayRetryableError("command start permission timed out") from error
        finally:
            del self._starts[command.command_id]

    async def execute(self, executor, command, completion_sink, *, busy=False) -> None:
        if command.device_id != self.device_id:
            raise GatewayTerminalError("command device does not match session")
        try:
            decision = await _journal_write(
                self.journal.begin(command, now=datetime.now(UTC)), "command journal admission failed",
            )
        except LocalStateError as error:
            raise GatewayRetryableError("command journal admission failed") from error
        if decision == "completed":
            result = await self._pending_result(command.command_id)
            if result is not None:
                await self._send_result(result)
            return
        if decision != "execute":
            return

        started_at = time.monotonic()
        status, message = "expired", "AGENT_COMMAND_DEADLINE_EXPIRED"
        result = None
        if command.deadline_at > datetime.now(UTC):
            if busy:
                await _ack_command(self.transport, command)
                status, message = "failed", "AGENT_COMMAND_QUEUE_FULL"
            elif not await self._request_start(command):
                await _journal_write(self.journal.reject_start(command), "command denial could not be persisted")
                return
            elif command.deadline_at > datetime.now(UTC):
                try:
                    await _journal_write(
                        self.journal.mark_execution_started(command), "command start could not be persisted",
                    )
                except LocalStateError as error:
                    raise GatewayRetryableError("command start could not be persisted") from error
                if command.deadline_at > datetime.now(UTC):
                    collection_started_at = monotonic_ns()
                    result = await executor.execute(command)
                    if result is not None and command.capability in MODULE_CAPABILITY_REGISTRY:
                        elapsed_ms = (monotonic_ns() - collection_started_at) // 1_000_000
                        if 0 <= elapsed_ms <= MAX_COLLECTION_ELAPSED_MS:
                            result = result.model_copy(update={"collection_elapsed_ms": elapsed_ms})
        executed = result is not None
        if result is None:
            result = AgentResultV1(
                schema_version="agent_result_v1", command_id=command.command_id,
                device_id=command.device_id, status=status, message=message,
                completed_at=datetime.now(UTC),
            )
        await _journal_write(self.journal.complete(command, result), "command result could not be persisted")
        if executed:
            emit_command_completed_marker(
                command, result,
                duration_ms=max(0, int((time.monotonic() - started_at) * 1000)),
                completion_sink=completion_sink,
            )
        await self._send_result(result)

    async def cancel(self, command_id: UUID) -> None:
        try:
            await _journal_write(
                self.journal.cancel(self.device_id, command_id), "command cancel could not be persisted",
            )
        except LocalStateError as error:
            raise GatewayRetryableError("command cancel could not be persisted") from error
        request = self._starts.get(command_id)
        if request is not None and not request.done():
            request.set_result(False)

    async def _pending_result(self, command_id: UUID) -> AgentResultV1 | None:
        try:
            return await self.journal.pending_result(self.device_id, command_id)
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY:
                raise
            # Revalidation may race with a writer after the outbox scan.
            # The next poll can retry the durable row without sending stale data.
            return None

    async def _send_result(self, result: AgentResultV1) -> None:
        async with self._send_lock:
            if result.command_id in self._in_flight or len(self._in_flight) >= 32:
                return
            current = await self._pending_result(result.command_id)
            if current != result:
                return
            try:
                async with asyncio.timeout(_RESULT_ACK_TIMEOUT_SECONDS):
                    sequence = await self.transport.send_result(result)
            except TimeoutError as error:
                raise GatewayRetryableError("command result send timed out") from error
            if sequence is None:
                await self._acknowledge_result(result)
            else:
                self._in_flight[result.command_id] = (
                    sequence, result, time.monotonic() + _RESULT_ACK_TIMEOUT_SECONDS
                )

    async def _acknowledge_result(self, result: AgentResultV1) -> None:
        await _journal_write(self.journal.acknowledge(result), "command result acknowledgement could not be persisted")

    async def acknowledge(self, acknowledgement: ResultAckV1) -> None:
        async with self._send_lock:
            sent = self._in_flight.get(acknowledgement.command_id)
            if sent is not None and sent[0] == acknowledgement.result_sequence:
                await self._acknowledge_result(sent[1])
                del self._in_flight[acknowledgement.command_id]

    async def deliver_forever(self) -> None:
        while True:
            async with self._send_lock:
                now = time.monotonic()
                if any(deadline <= now for _, _, deadline in self._in_flight.values()):
                    raise GatewayRetryableError("command result acknowledgement timed out")
            try:
                pending = await self.journal.pending(self.device_id)
            except sqlite3.OperationalError as error:
                if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY:
                    raise
                # This read cannot change command authority or acknowledge a result.
                # Leave the outbox intact and wait for the next normal poll.
                pending = []
            for result in pending:
                await self._send_result(result)
            await asyncio.sleep(1)


async def _execute_command(
    transport: GatewayTransport,
    executor: RuntimeExecutor,
    command: AgentCommandV1,
    completion_sink: Callable[[dict[str, object]], None] | None,
) -> None:
    await _ack_command(transport, command)
    started_at = time.monotonic()
    result = await executor.execute(command)
    emit_command_completed_marker(
        command,
        result,
        duration_ms=max(0, int((time.monotonic() - started_at) * 1000)),
        completion_sink=completion_sink,
    )
    # The Gateway expires operations itself and rejects late result frames.
    if result.status != "expired" and command.deadline_at > datetime.now(UTC):
        await transport.send_result(result)


def emit_command_completed_marker(
    command: AgentCommandV1,
    result: AgentResultV1,
    *,
    duration_ms: int,
    completion_sink: Callable[[dict[str, object]], None] | None = None,
) -> None:
    """Emit the bounded local proof required for a real agent canary.

    The marker deliberately excludes command parameters and result content.  It
    is emitted before transport delivery, so a later network failure cannot
    erase the fact that the installed runtime executed the typed capability.
    """
    marker = {
        "command_id": str(command.command_id),
        "capability": command.capability,
        "status": result.status,
        "duration_ms": duration_ms,
        "result_item_count": len(result.result_items),
        "timestamp": result.completed_at.isoformat(),
    }
    logger.info(
        "endpoint_agent_command_completed",
        extra=marker,
    )
    if completion_sink is not None:
        try:
            completion_sink(marker)
        except Exception:
            logger.warning("endpoint_agent_completion_sink_failed")
