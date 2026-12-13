"""Authenticated neutral Gateway WebSocket endpoint."""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Literal, Mapping

from fastapi import APIRouter, HTTPException, WebSocket
from starlette.websockets import WebSocketDisconnect

from endpoint_contracts import AgentHelloV1, GatewayErrorV1, GatewayHelloV1
from endpoint_contracts.cups_actions import CUPS_ACTION_PARAMETERS
from endpoint_contracts.gateway_ws import (
    COMMAND_JOURNAL_FEATURE,
    COLLECTION_ELAPSED_HEADER,
    COMMAND_JOURNAL_HEADER,
    ActivityObservationEnvelopeV1,
    BrowserStatusReportEnvelopeV1,
    PolicySensorHealthReportEnvelopeV1,
    AgentHelloEnvelopeV1,
    CommandAckEnvelopeV1,
    CommandResultEnvelopeV1,
    CommandStartEnvelopeV1,
    EndpointPolicyAckEnvelopeV1,
    ErrorEnvelopeV1,
    GatewayHelloEnvelopeV1,
    HeartbeatEnvelopeV1,
    SecurityEventBatchEnvelopeV1,
    PowerEventBatchEnvelopeV1,
    POLICY_READINESS_FEATURE,
)
from endpoint_server.network import observed_client_address
from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY
from endpoint_contracts.telemetry_results import TELEMETRY_RESULTS_FEATURE
from endpoint_contracts.power_events import POWER_EVENTS_FEATURE
from endpoint_server.power.ingestion import commit_and_ack_power_events
from endpoint_server.operations.capabilities import module_capability_is_compatible
from endpoint_server.updates.agent_routes import DevicePrincipal, _authenticate_device
from endpoint_server.context.connect_refresh import queue_connect_refreshes
from endpoint_server.activity.ingestion import ingest_gateway_activity
from endpoint_server.policy.browser_status import BrowserStatusRejected, ingest_browser_status
from endpoint_server.policy.sensor_health import SensorHealthRejected, ingest_sensor_health
from endpoint_server.security.ingestion import (
    SecurityEventRejected,
    commit_and_ack_security_events,
)
from endpoint_server.context.service import ContextValidationError
from endpoint_server.policy.delivery import (
    PolicyAcknowledgementRejected,
    prepare_policy_delivery,
    record_policy_ack,
    supports_endpoint_policy,
    supports_endpoint_audit,
)
from endpoint_server.policy.service import resolve_effective_policy

from .telemetry import ingest_optional_report

from .command_service import CommandService, CommandStateRejected, wss_work_available
from .connection_registry import (
    GatewayConnection,
    RegistryCapacityExceeded,
)
from .presence_service import GatewayPresence, PresenceRejected, PresenceService
from .protocol import (
    AgentEnvelope,
    GatewayProtocolError,
    receive_agent_envelope,
    send_envelope,
)


router = APIRouter(tags=["agent-gateway-wss"])
logger = logging.getLogger(__name__)
HEARTBEAT_INTERVAL_SECONDS = 30
MAXIMUM_MESSAGE_BYTES = 64 * 1024
_HEARTBEAT_TIMEOUT_SECONDS = HEARTBEAT_INTERVAL_SECONDS * 3
_SUPPORTED_CAPABILITIES = frozenset(
    {
        "agent.status.read",
        "gateway.echo",
        "context.baseline.collect",
        "context.health.collect",
        "context.network.collect",
        "context.diagnostic.collect",
        "context.inventory.collect",
        "context.session.collect",
        "context.certificates.collect",
        *MODULE_CAPABILITY_REGISTRY,
        *CUPS_ACTION_PARAMETERS,
    }
)


class GatewayHandshakeRejected(ValueError):
    def __init__(self, close_code: int) -> None:
        super().__init__("gateway handshake rejected")
        self.close_code = close_code


@dataclass(frozen=True, slots=True)
class GatewayAuthentication:
    principal: DevicePrincipal
    source_address: IPv4Address | IPv6Address


def assert_single_gateway_worker(
    environment: Mapping[str, str] | None = None,
) -> None:
    """Fail startup when a known launcher requests process-local fan-out."""
    values = os.environ if environment is None else environment
    for name in ("ENDPOINT_API_WORKERS", "WEB_CONCURRENCY", "UVICORN_WORKERS"):
        raw = values.get(name)
        if raw is None or not raw.strip():
            continue
        try:
            workers = int(raw)
        except ValueError as error:
            raise RuntimeError("Gateway WSS requires exactly one API worker") from error
        if workers != 1:
            raise RuntimeError("Gateway WSS requires exactly one API worker")


def _require_secure_transport(websocket: WebSocket) -> None:
    if websocket.client is None:
        raise GatewayHandshakeRejected(4401)
    try:
        peer = ip_address(websocket.client.host)
    except ValueError as error:
        raise GatewayHandshakeRejected(4401) from error
    trusted_proxy = any(
        peer in network for network in websocket.app.state.settings.trusted_proxy_cidrs
    )
    if trusted_proxy:
        forwarded = websocket.headers.getlist("x-forwarded-proto")
        if len(forwarded) != 1 or forwarded[0].lower() != "https":
            raise GatewayHandshakeRejected(4401)
    elif websocket.scope.get("scheme") != "wss":
        raise GatewayHandshakeRejected(4401)


async def authenticate_gateway_websocket(
    websocket: WebSocket,
) -> GatewayAuthentication:
    """Reuse the HTTPS device bearer verifier after enforcing WSS metadata."""
    _require_secure_transport(websocket)
    try:
        source_address = observed_client_address(websocket)
        async with websocket.app.state.session_provider() as session:
            principal = await _authenticate_device(session, websocket)
    except (HTTPException, ValueError) as error:
        raise GatewayHandshakeRejected(4401) from error
    return GatewayAuthentication(
        principal=principal,
        source_address=source_address,
    )


def validate_agent_hello(
    authenticated: GatewayAuthentication,
    hello: AgentHelloV1,
) -> None:
    if hello.device_id != authenticated.principal.device.id:
        raise GatewayHandshakeRejected(4403)


async def _send_safe_error(websocket: WebSocket, code: str) -> None:
    envelope = ErrorEnvelopeV1(
        schema_version="gateway_ws_envelope_v1",
        kind="error",
        sequence=0,
        payload=GatewayErrorV1(
            schema_version="gateway_error_v1",
            code=code,
            message="Gateway message rejected",
            retryable=False,
        ),
    )
    try:
        await send_envelope(websocket, envelope)
    except Exception:
        pass


@router.websocket("/agent/v1/connect")
async def connect_agent(websocket: WebSocket) -> None:
    registry = websocket.app.state.gateway_connection_registry
    db_slots = registry.handshake_db_slots
    try:
        async with db_slots:
            authenticated = await authenticate_gateway_websocket(websocket)
    except GatewayHandshakeRejected as rejection:
        await websocket.close(code=rejection.close_code)
        return

    collection_elapsed_negotiated = websocket.headers.get(COLLECTION_ELAPSED_HEADER) == "1"
    accepted_headers = [
        (name.encode("ascii"), b"1")
        for name in (COMMAND_JOURNAL_HEADER, COLLECTION_ELAPSED_HEADER)
        if websocket.headers.get(name) == "1"
    ]
    if accepted_headers:
        await websocket.accept(headers=accepted_headers)
    else:
        await websocket.accept()
    presence: GatewayPresence | None = None
    connection: GatewayConnection | None = None
    published = False
    prefetched: asyncio.Task[AgentEnvelope] | None = None
    replaced_socket_cleanup: asyncio.Task[None] | None = None
    close_reason = "disconnected"
    device_id = authenticated.principal.device.id
    presence_service = PresenceService(websocket.app.state.session_provider)
    command_service = CommandService(websocket.app.state.session_provider)
    receive = partial(
        receive_agent_envelope, websocket, maximum_message_bytes=MAXIMUM_MESSAGE_BYTES,
    )
    try:
        first = await asyncio.wait_for(receive(), timeout=_HEARTBEAT_TIMEOUT_SECONDS)
        if not isinstance(first, AgentHelloEnvelopeV1):
            raise GatewayProtocolError(1008, "agent_hello_required")
        validate_agent_hello(authenticated, first.payload)
        minimum_version = dict(websocket.app.state.settings.gateway_minimum_agent_versions).get(str(device_id))
        if minimum_version is not None:
            try:
                actual = tuple(int(part) for part in first.payload.agent_version.split("."))
                required = tuple(int(part) for part in minimum_version.split("."))
                below_minimum = len(actual) != 3 or actual < required
            except ValueError:
                below_minimum = True
            if below_minimum:
                if "endpoint.recovery-update.v2" in first.payload.protocol_features:
                    await _send_safe_error(websocket, "agent_upgrade_required")
                await websocket.close(code=1002)
                return
        effective_capabilities = [
            capability
            for capability in first.payload.capabilities
            if capability in _SUPPORTED_CAPABILITIES
            and (capability not in CUPS_ACTION_PARAMETERS or first.payload.platform == "linux_amd64")
            and (
                capability not in MODULE_CAPABILITY_REGISTRY
                or module_capability_is_compatible(
                    websocket.app.state.settings,
                    MODULE_CAPABILITY_REGISTRY[capability],
                    agent_version=first.payload.agent_version,
                    platform=first.payload.platform,
                )
            )
        ]
        async with registry.handshake_lock(device_id):
            await registry.require_capacity(device_id)
            async with db_slots:
                presence = await presence_service.open_session(
                    device_id=device_id,
                    hello=first.payload,
                    source_address=str(authenticated.source_address),
                    effective_capabilities=effective_capabilities,
                )
            connection = GatewayConnection(
                device_id=device_id,
                session_id=presence.session_id,
                websocket=websocket,
                agent_version=first.payload.agent_version,
                platform=first.payload.platform,
                effective_capabilities=frozenset(effective_capabilities),
                protocol_features=frozenset(first.payload.protocol_features),
            )
            previous = await registry.publish(connection)
            if previous is not None and previous.session_id in presence.replaced_session_ids:
                previous.session_closed_by_replacement.set()
            published = True
        if previous is not None:
            replaced_socket_cleanup = asyncio.create_task(registry.close_replaced(previous))
        if await registry.get(device_id) is not connection:
            return
        async with db_slots, websocket.app.state.session_provider() as session:
            await queue_connect_refreshes(
                session,
                device_id,
                frozenset(effective_capabilities),
            )
            await session.commit()
        policy_readiness: Literal["required", "not_required"] | None = None
        if POLICY_READINESS_FEATURE in connection.protocol_features:
            if not websocket.app.state.settings.endpoint_policy_enabled:
                policy_readiness = "not_required"
            else:
                async with db_slots, websocket.app.state.session_provider() as session:
                    effective_policy = await resolve_effective_policy(session, device_id)
                policy_readiness = (
                    "not_required" if effective_policy is None else "required"
                )
        if await registry.get(device_id) is not connection:
            return
        await connection.send(
            GatewayHelloEnvelopeV1(
                schema_version="gateway_ws_envelope_v1",
                kind="gateway_hello",
                sequence=0,
                payload=GatewayHelloV1(
                    schema_version="gateway_hello_v1",
                    session_id=presence.session_id,
                    heartbeat_interval_seconds=HEARTBEAT_INTERVAL_SECONDS,
                    maximum_message_bytes=MAXIMUM_MESSAGE_BYTES,
                    policy_revision=0,
                    effective_capabilities=effective_capabilities,
                    server_time=datetime.now(UTC),
                    protocol_features=[
                        feature for feature in (
                            TELEMETRY_RESULTS_FEATURE, POWER_EVENTS_FEATURE,
                            POLICY_READINESS_FEATURE, COMMAND_JOURNAL_FEATURE,
                        ) if feature in connection.protocol_features
                    ],
                    policy_readiness=policy_readiness,
                ),
            ),
        )
        if websocket.app.state.settings.endpoint_policy_enabled:
            async with db_slots, websocket.app.state.session_provider() as session:
                policy_delivery = await prepare_policy_delivery(session, first.payload)
                await session.commit()
            if policy_delivery is not None:
                await connection.send(policy_delivery)
        if await registry.get(device_id) is not connection:
            return
        await command_service.deliver_next(
            device_id,
            presence.session_id,
            partial(connection.send, owner_registry=registry),
            allowed_capabilities=frozenset(effective_capabilities),
            agent_platform=first.payload.platform,
        )
        connection.ready_for_dispatch.set()

        while True:
            envelope = await asyncio.wait_for(
                prefetched if prefetched is not None else receive(),
                timeout=_HEARTBEAT_TIMEOUT_SECONDS,
            )
            prefetched = None
            if await registry.get(device_id) is not connection:
                return
            if isinstance(envelope, HeartbeatEnvelopeV1):
                has_work = await presence_service.record_heartbeat(
                    device_id=device_id,
                    session_id=presence.session_id,
                    heartbeat=envelope.payload,
                    work_available=wss_work_available(device_id, connection.effective_capabilities),
                )
                if websocket.app.state.settings.endpoint_policy_enabled:
                    async with websocket.app.state.session_provider() as session:
                        changed_policy = await prepare_policy_delivery(
                            session,
                            first.payload,
                            only_if_changed=True,
                        )
                        await session.commit()
                    if changed_policy is not None:
                        await connection.send(changed_policy)
                if not has_work:
                    continue
            elif isinstance(envelope, CommandAckEnvelopeV1):
                decision = await command_service.record_ack(
                    device_id=device_id,
                    session_id=presence.session_id,
                    acknowledgement=envelope.payload,
                    start_permission=COMMAND_JOURNAL_FEATURE in connection.protocol_features,
                )
                if decision is not None:
                    await connection.send(decision)
                    if isinstance(decision, CommandStartEnvelopeV1):
                        # Read the running command's next frame before probing
                        # for another command. Results and heartbeats still dispatch.
                        continue
            elif isinstance(envelope, CommandResultEnvelopeV1):
                if envelope.payload.collection_elapsed_ms is not None and not collection_elapsed_negotiated:
                    raise GatewayProtocolError(1008, "collection_elapsed_not_negotiated")
                acknowledgement, has_work = await command_service.record_result_with_work_hint(
                    device_id=device_id,
                    device_instance_id=presence.device_instance_id,
                    session_id=presence.session_id,
                    result_sequence=envelope.sequence,
                    result=envelope.payload,
                    durable_replay=COMMAND_JOURNAL_FEATURE in connection.protocol_features,
                    allowed_capabilities=connection.effective_capabilities,
                )
                await connection.send(acknowledgement)
                if not has_work:
                    # The periodic scan will find work committed after the lookup.
                    continue
            elif isinstance(envelope, EndpointPolicyAckEnvelopeV1):
                if not websocket.app.state.settings.endpoint_policy_enabled:
                    raise GatewayProtocolError(1008, "policy_disabled")
                async with websocket.app.state.session_provider() as session:
                    await record_policy_ack(session, device_id, envelope.payload)
                    await session.commit()
            elif isinstance(envelope, ActivityObservationEnvelopeV1):
                if (
                    not websocket.app.state.settings.endpoint_policy_enabled
                    or "endpoint.activity.v1" not in connection.protocol_features
                    or not supports_endpoint_policy(first.payload)
                ):
                    raise GatewayProtocolError(1008, "activity_disabled")
                await ingest_optional_report(
                    connection, envelope, websocket.app.state.session_provider,
                    partial(ingest_gateway_activity, analytics_policy=websocket.app.state.settings.activity_analytics),
                    ContextValidationError,
                )
            elif isinstance(envelope, BrowserStatusReportEnvelopeV1):
                if (
                    not websocket.app.state.settings.endpoint_policy_enabled
                    or "endpoint.browser-status.v1" not in connection.protocol_features
                    or not supports_endpoint_audit(first.payload)
                ):
                    raise GatewayProtocolError(1008, "browser_status_disabled")
                await ingest_optional_report(
                    connection, envelope, websocket.app.state.session_provider,
                    ingest_browser_status, BrowserStatusRejected,
                )
            elif isinstance(envelope, PolicySensorHealthReportEnvelopeV1):
                if (
                    not websocket.app.state.settings.endpoint_policy_enabled
                    or "endpoint.sensor-health.v1" not in connection.protocol_features
                    or not supports_endpoint_policy(first.payload)
                ):
                    raise GatewayProtocolError(1008, "sensor_health_disabled")
                await ingest_optional_report(
                    connection, envelope, websocket.app.state.session_provider,
                    ingest_sensor_health, SensorHealthRejected,
                )
            elif isinstance(envelope, PowerEventBatchEnvelopeV1):
                if POWER_EVENTS_FEATURE not in connection.protocol_features:
                    raise GatewayProtocolError(1008, 'power_events_disabled')
                if COMMAND_JOURNAL_FEATURE in connection.protocol_features:
                    prefetched = asyncio.create_task(receive())
                has_work = await commit_and_ack_power_events(
                    websocket.app.state.session_provider,
                    device_id, envelope.payload, sequence=envelope.sequence, send=connection.send,
                    work_available=wss_work_available(
                        device_id, connection.effective_capabilities, current_session_id=connection.session_id,
                    ),
                )
                # A waiting start request owns the next receive turn. Power
                # ACK stays after commit and all frames are handled in order.
                if (
                    prefetched is not None and prefetched.done()
                    and not prefetched.cancelled() and prefetched.exception() is None
                ):
                    waiting = prefetched.result()
                    if isinstance(waiting, CommandAckEnvelopeV1) and waiting.payload.status == "running":
                        continue
                if not has_work:
                    continue
            elif isinstance(envelope, SecurityEventBatchEnvelopeV1):
                if (
                    not websocket.app.state.settings.endpoint_policy_enabled
                    or "endpoint.security-events.v1" not in connection.protocol_features
                    or not supports_endpoint_audit(first.payload)
                ):
                    raise GatewayProtocolError(1008, "security_events_disabled")
                try:
                    await commit_and_ack_security_events(
                        websocket.app.state.session_provider,
                        device_id, envelope.payload, sequence=envelope.sequence,
                        send=connection.send,
                        telemetry_results=TELEMETRY_RESULTS_FEATURE in connection.protocol_features,
                    )
                except SecurityEventRejected:
                    # Legacy batches remain atomic and receive no new frame.
                    pass
            else:
                raise GatewayProtocolError(1008, "unexpected_message")
            await registry.request_dispatch(connection)
    except WebSocketDisconnect:
        pass
    except TimeoutError:
        close_reason = "heartbeat_timeout"
        await websocket.close(code=4000)
    except GatewayHandshakeRejected as rejection:
        close_reason = "identity_mismatch"
        await websocket.close(code=rejection.close_code)
    except GatewayProtocolError as error:
        close_reason = error.code
        await _send_safe_error(websocket, error.code)
        await websocket.close(code=error.close_code)
    except RegistryCapacityExceeded:
        close_reason = "registry_capacity"
        await websocket.close(code=1013)
    except (
        CommandStateRejected,
        PresenceRejected,
        PolicyAcknowledgementRejected,
        ContextValidationError,
        BrowserStatusRejected,
        SensorHealthRejected,
        SecurityEventRejected,
    ) as error:
        if published and await registry.get(device_id) is not connection:
            return
        logger.warning("Gateway state rejected: %s: %s", type(error).__name__, error)
        close_reason = "state_rejected"
        await _send_safe_error(websocket, "state_rejected")
        await websocket.close(code=1008)
    except Exception:
        if published and await registry.get(device_id) is not connection:
            return
        close_reason = "internal_error"
        await websocket.close(code=1011)
    finally:
        try:
            if prefetched is not None:
                prefetched.cancel()
                await asyncio.gather(prefetched, return_exceptions=True)
            if presence is not None:
                await registry.unregister(
                    device_id,
                    presence.session_id,
                )
                if connection is None or not connection.session_closed_by_replacement.is_set():
                    await presence_service.close_session(
                        device_id=device_id,
                        session_id=presence.session_id,
                        reason=close_reason,
                    )
        finally:
            if replaced_socket_cleanup is not None:
                await asyncio.shield(replaced_socket_cleanup)


__all__ = [
    "GatewayAuthentication",
    "GatewayHandshakeRejected",
    "assert_single_gateway_worker",
    "authenticate_gateway_websocket",
    "connect_agent",
    "router",
    "validate_agent_hello",
]
