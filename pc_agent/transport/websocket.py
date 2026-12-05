"""TLS-only Endpoint Gateway WebSocket transport."""

from __future__ import annotations

import asyncio
import inspect
import random
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from pydantic import ValidationError

from endpoint_contracts.activity import ActivityObservationV1
from endpoint_contracts.browser_status import BrowserStatusReportV1
from endpoint_contracts.security_events import AgentSecurityEventBatchV1
from endpoint_contracts.power_events import POWER_EVENTS_FEATURE, PowerEventBatchV1
from endpoint_contracts.sensor_health import PolicySensorHealthReportV1
from endpoint_contracts.telemetry_results import TELEMETRY_RESULTS_FEATURE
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
    EndpointPolicyAckEnvelopeV1,
    EndpointPolicyAckV1,
    GatewayHelloEnvelopeV1,
    GatewayWsEnvelopeV1,
    HeartbeatEnvelopeV1,
    SecurityEventBatchEnvelopeV1,
    TelemetryResultEnvelopeV1,
    PowerEventBatchEnvelopeV1,
    PowerEventAckEnvelopeV1,
)

from .backoff import bounded_exponential_backoff
from .base import (
    gateway_wire_size,
    GatewayCredentialRejected,
    GatewayRetryableError,
    GatewayTerminalError,
    GatewayProtocolIncompatible,
    GatewayTransport,
)
from .http_pull import (
    DEFAULT_ENDPOINT_ORIGIN,
    reject_endpoint_redirect,
    validate_endpoint_origin,
)
from .protocol import (
    AgentCommandAckV1,
    AgentHeartbeatV1,
    AgentHelloV1,
    AgentResultV1,
    GatewayHelloV1,
    GatewayInboundV1,
)


GATEWAY_CONNECT_PATH = "/agent/v1/connect"
INITIAL_MAXIMUM_MESSAGE_BYTES = 1024 * 1024
OnConnected = Callable[[GatewayHelloV1], Awaitable[None] | None]


class GatewayTransportUnavailable(GatewayRetryableError):
    """The WSS channel was unavailable at the network/upgrade boundary."""


@dataclass(frozen=True, slots=True)
class WebSocketReconnectPolicy:
    """Bound and jitter the attempts made by one WSS transport instance."""

    maximum_attempts: int = 3
    base_delay: float = 1.0
    maximum_delay: float = 8.0
    jitter_ratio: float = 0.2

    def __post_init__(self) -> None:
        if self.maximum_attempts < 1:
            raise ValueError("maximum_attempts must be positive")
        if self.base_delay <= 0 or self.maximum_delay <= 0:
            raise ValueError("reconnect delays must be positive")
        if self.base_delay > self.maximum_delay:
            raise ValueError("reconnect base delay must not exceed the maximum")
        if not 0 <= self.jitter_ratio <= 1:
            raise ValueError("jitter_ratio must be between zero and one")

    def delay_after_failure(
        self,
        failure_index: int,
        *,
        random_value: float,
    ) -> float:
        exponential = bounded_exponential_backoff(
            failure_index,
            base_seconds=self.base_delay,
            maximum_seconds=self.maximum_delay,
        )
        factor = 1.0 + self.jitter_ratio * ((2.0 * random_value) - 1.0)
        return min(self.maximum_delay, exponential * factor)


def gateway_websocket_url(endpoint_origin: str) -> str:
    """Derive the one WSS route from a DNS-based HTTPS Endpoint origin."""
    _scheme, netloc = validate_endpoint_origin(endpoint_origin)
    host = urlsplit(endpoint_origin).hostname
    if host is None:
        raise ValueError("Gateway Endpoint origin must include a hostname")
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Gateway Endpoint origin must use its configured hostname")
    return f"wss://{netloc}{GATEWAY_CONNECT_PATH}"


class WebSocketGatewayTransport:
    """Exchange canonical Gateway envelopes over the configured WSS origin."""

    def __init__(
        self,
        *,
        ca_file: Path,
        credential: str,
        endpoint_origin: str = DEFAULT_ENDPOINT_ORIGIN,
        fallback_endpoint_origin: str | None = None,
        reconnect_policy: WebSocketReconnectPolicy | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        random_value: Callable[[], float] = random.random,
        on_connected: OnConnected | None = None,
    ) -> None:
        self._ca_file = Path(ca_file)
        self._credential = credential
        self._endpoint_origin = endpoint_origin
        self._fallback_endpoint_origin = fallback_endpoint_origin
        self._reconnect_policy = reconnect_policy or WebSocketReconnectPolicy()
        self._sleep = sleep
        self._random_value = random_value
        self._on_connected = on_connected
        self._session = None
        self._socket = None
        self._maximum_message_bytes = INITIAL_MAXIMUM_MESSAGE_BYTES
        self._outgoing_sequence = 0
        self._protocol_features: frozenset[str] = frozenset()
        self._collection_elapsed_negotiated = False

    async def connect(self, hello: AgentHelloV1) -> GatewayHelloV1:
        origins = (self._endpoint_origin,)
        if self._fallback_endpoint_origin is not None:
            origins += (self._fallback_endpoint_origin,)
        for attempt in range(self._reconnect_policy.maximum_attempts):
            for origin in origins:
                try:
                    return await self._connect_classified(hello, origin)
                except GatewayTransportUnavailable as error:
                    unavailable = error
            await self._retry_unavailable(attempt, unavailable)
        raise AssertionError("unreachable WSS reconnect state")

    async def _connect_classified(self, hello: AgentHelloV1, origin: str) -> GatewayHelloV1:
        try:
            return await self._connect_once(hello, origin)
        except (GatewayCredentialRejected, GatewayTerminalError):
            raise
        except (aiohttp.ClientConnectorCertificateError, aiohttp.ClientConnectorSSLError, ssl.SSLError) as error:
            raise GatewayTerminalError(type(error).__name__) from error
        except aiohttp.WSServerHandshakeError as error:
            if error.status in {401, 403}:
                raise GatewayCredentialRejected("Endpoint Gateway rejected device credential") from error
            if error.status in {404, 500, 501, 502, 503, 504}:
                raise GatewayTransportUnavailable(type(error).__name__) from error
            if error.status in {400, 426}:
                raise GatewayProtocolIncompatible("Gateway WSS upgrade incompatible") from error
            raise GatewayTerminalError(type(error).__name__) from error
        except (aiohttp.ClientConnectionError, asyncio.TimeoutError) as error:
            raise GatewayTransportUnavailable(type(error).__name__) from error
        except OSError as error:
            raise GatewayTerminalError(type(error).__name__) from error

    async def _retry_unavailable(self, attempt: int, error: Exception) -> None:
        if attempt + 1 == self._reconnect_policy.maximum_attempts:
            raise error
        delay = self._reconnect_policy.delay_after_failure(
            attempt,
            random_value=self._random_value(),
        )
        await self._sleep(delay)

    async def _connect_once(self, hello: AgentHelloV1, origin: str) -> GatewayHelloV1:
        websocket_url = gateway_websocket_url(origin)
        context = ssl.create_default_context(cafile=str(self._ca_file))
        connector = aiohttp.TCPConnector(ssl=context)
        trace = aiohttp.TraceConfig()
        trace.on_request_redirect.append(reject_endpoint_redirect)
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=20),
            connector=connector,
            trace_configs=[trace],
        )
        try:
            headers = {
                "Authorization": f"Bearer {self._credential}",
                COLLECTION_ELAPSED_HEADER: "1",
            }
            if COMMAND_JOURNAL_FEATURE in hello.protocol_features:
                headers[COMMAND_JOURNAL_HEADER] = "1"
            self._socket = await self._session.ws_connect(
                websocket_url,
                headers=headers,
                ssl=context,
                max_msg_size=INITIAL_MAXIMUM_MESSAGE_BYTES,
            )
            response = getattr(self._socket, "_response", None)
            if (
                response is None
                or tuple(getattr(response, "history", ()))
                or str(getattr(response, "url", "")) != websocket_url
            ):
                raise GatewayTerminalError(
                    "Gateway connection did not use the exact Endpoint URL"
                )
            if (COMMAND_JOURNAL_FEATURE in hello.protocol_features
                and getattr(response, "headers", {}).get(COMMAND_JOURNAL_HEADER) != "1"):
                # Older servers validate hello against a closed feature list.
                hello = hello.model_copy(update={"protocol_features": [
                    feature for feature in hello.protocol_features if feature != COMMAND_JOURNAL_FEATURE
                ]})
            envelope = AgentHelloEnvelopeV1(
                schema_version="gateway_ws_envelope_v1",
                sequence=0,
                kind="agent_hello",
                payload=hello,
            )
            await self._socket.send_json(
                envelope.model_dump(mode="json", exclude_defaults=True)
            )
            self._maximum_message_bytes = INITIAL_MAXIMUM_MESSAGE_BYTES
            parsed = await self._receive_envelope()
            if not isinstance(parsed, GatewayHelloEnvelopeV1) or parsed.sequence != 0:
                raise GatewayProtocolIncompatible("expected Gateway hello")
            self._maximum_message_bytes = parsed.payload.maximum_message_bytes
            self._outgoing_sequence = 0
            self._protocol_features = frozenset(parsed.payload.protocol_features) & frozenset(hello.protocol_features)
            self._collection_elapsed_negotiated = getattr(response, "headers", {}).get(COLLECTION_ELAPSED_HEADER) == "1"
            if self._on_connected is not None:
                outcome = self._on_connected(parsed.payload)
                if inspect.isawaitable(outcome):
                    await outcome
            return parsed.payload
        except BaseException:
            await self.close()
            raise

    async def receive(self) -> GatewayInboundV1:
        parsed = await self._receive_envelope()
        if (
            isinstance(parsed, TelemetryResultEnvelopeV1)
            and TELEMETRY_RESULTS_FEATURE not in self._protocol_features
        ):
            raise GatewayProtocolIncompatible("telemetry results were not negotiated")
        if isinstance(parsed, PowerEventAckEnvelopeV1) and POWER_EVENTS_FEATURE not in self._protocol_features:
            raise GatewayProtocolIncompatible("power events were not negotiated")
        try:
            return GatewayInboundV1(root=parsed)
        except (ValidationError, ValueError) as error:
            raise GatewayProtocolIncompatible("invalid Gateway inbound message") from error

    @property
    def protocol_features(self) -> frozenset[str]:
        return self._protocol_features

    async def send_power_event_batch(self, batch: PowerEventBatchV1) -> int:
        if POWER_EVENTS_FEATURE not in self._protocol_features:
            raise GatewayProtocolIncompatible("power events were not negotiated")
        return await self._send(PowerEventBatchEnvelopeV1, kind="power_event_batch", payload=batch)

    async def send_ack(self, ack: AgentCommandAckV1) -> None:
        await self._send(
            CommandAckEnvelopeV1,
            kind="command_ack",
            payload=ack,
        )

    async def send_result(self, result: AgentResultV1) -> int:
        if result.collection_elapsed_ms is not None and not self._collection_elapsed_negotiated:
            result = result.model_copy(update={"collection_elapsed_ms": None})
        return await self._send(
            CommandResultEnvelopeV1,
            kind="command_result",
            payload=result,
        )

    async def send_heartbeat(self, heartbeat: AgentHeartbeatV1) -> None:
        await self._send(
            HeartbeatEnvelopeV1,
            kind="heartbeat",
            payload=heartbeat,
        )

    async def send_policy_ack(self, ack: EndpointPolicyAckV1) -> None:
        await self._send(
            EndpointPolicyAckEnvelopeV1,
            kind="endpoint_policy_ack",
            payload=ack,
        )

    async def send_activity_observation(self, observation: ActivityObservationV1) -> None:
        await self._send(
            ActivityObservationEnvelopeV1,
            kind="activity_observation",
            payload=observation,
        )

    async def send_browser_status_report(self, report: BrowserStatusReportV1) -> None:
        await self._send(
            BrowserStatusReportEnvelopeV1,
            kind="browser_status_report",
            payload=report,
        )

    async def send_sensor_health_report(self, report: PolicySensorHealthReportV1) -> None:
        await self._send(
            PolicySensorHealthReportEnvelopeV1,
            kind="policy_sensor_health_report",
            payload=report,
        )

    async def send_security_event_batch(
        self, batch: AgentSecurityEventBatchV1
    ) -> int:
        return await self._send(
            SecurityEventBatchEnvelopeV1,
            kind="security_event_batch",
            payload=batch,
        )

    async def _receive_envelope(self):
        socket = self._require_socket()
        try:
            response = await socket.receive()
        except (
            aiohttp.ClientConnectorCertificateError,
            aiohttp.ClientConnectorSSLError,
            ssl.SSLError,
        ) as error:
            raise GatewayTerminalError(type(error).__name__) from error
        except (
            aiohttp.ClientConnectionError,
            asyncio.TimeoutError,
        ) as error:
            raise GatewayTransportUnavailable(type(error).__name__) from error
        except OSError as error:
            raise GatewayTerminalError(type(error).__name__) from error
        if response.type in {
            aiohttp.WSMsgType.CLOSE,
            aiohttp.WSMsgType.CLOSED,
            aiohttp.WSMsgType.CLOSING,
        }:
            # aiohttp returns CLOSED/CLOSING sentinels without frame data after
            # EOF. Preserve a real policy/auth close reported on the socket,
            # but do not turn an ordinary TCP loss into a permanent service exit.
            socket_error = getattr(socket, "exception", lambda: None)()
            if isinstance(socket_error, ssl.SSLError):
                raise GatewayTerminalError(type(socket_error).__name__) from socket_error
            close_code = (
                response.data if isinstance(response.data, int)
                else getattr(socket, "close_code", None)
            )
            if close_code in {4401, 4403}:
                raise GatewayCredentialRejected("Endpoint Gateway rejected device")
            if close_code in {None, 0, 1000, 1001, 1005, 1006, 1011, 1012, 1013, 4000, 4001}:
                raise GatewayTransportUnavailable("Gateway WSS connection closed")
            if close_code in {1002, 1003, 1007, 1009}:
                raise GatewayProtocolIncompatible("Gateway WSS protocol close")
            raise GatewayTerminalError("Gateway WSS policy or protocol close")
        if response.type is not aiohttp.WSMsgType.TEXT:
            raise GatewayProtocolIncompatible("Gateway messages must use text frames")
        encoded = response.data.encode("utf-8")
        if len(encoded) > self._maximum_message_bytes:
            raise GatewayProtocolIncompatible("Gateway message exceeds the negotiated limit")
        try:
            return GatewayWsEnvelopeV1.model_validate_json(encoded).root
        except (ValidationError, ValueError) as error:
            raise GatewayProtocolIncompatible("invalid Gateway message") from error

    async def _send(self, envelope_type, *, kind: str, payload: object) -> int:
        socket = self._require_socket()
        envelope = envelope_type(
            schema_version="gateway_ws_envelope_v1",
            sequence=self._outgoing_sequence + 1,
            kind=kind,
            payload=payload,
        )
        body = envelope.model_dump(mode="json")
        if gateway_wire_size(body) > self._maximum_message_bytes:
            raise GatewayTerminalError(
                "Gateway message exceeds the negotiated limit"
            )
        self._outgoing_sequence += 1
        sent_sequence = self._outgoing_sequence
        try:
            await socket.send_json(body)
        except (
            aiohttp.ClientConnectorCertificateError,
            aiohttp.ClientConnectorSSLError,
            ssl.SSLError,
        ) as error:
            raise GatewayTerminalError(type(error).__name__) from error
        except (
            aiohttp.ClientConnectionError,
            asyncio.TimeoutError,
        ) as error:
            raise GatewayTransportUnavailable(type(error).__name__) from error
        except OSError as error:
            raise GatewayTerminalError(type(error).__name__) from error

        return sent_sequence

    def _require_socket(self):
        if self._socket is None:
            raise GatewayTerminalError("Gateway WSS is not connected")
        return self._socket

    async def close(self) -> None:
        self._collection_elapsed_negotiated = False
        if self._socket is not None:
            socket = self._socket
            self._socket = None
            await socket.close()
        if self._session is not None:
            session = self._session
            self._session = None
            await session.close()


class MigrationFallbackGatewayTransport:
    """Select HTTP pull only for an explicit, same-origin WSS migration gap."""

    def __init__(
        self,
        *,
        primary: GatewayTransport,
        fallback: GatewayTransport,
        enabled: bool,
        endpoint_origin: str,
        fallback_origin: str,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("migration fallback flag must be boolean")
        if enabled and (
            validate_endpoint_origin(endpoint_origin)
            != validate_endpoint_origin(fallback_origin)
        ):
            raise ValueError("migration fallback must use the same Endpoint origin")
        self._primary = primary
        self._fallback = fallback
        self._enabled = enabled
        self._active: GatewayTransport = primary
        self._hello: AgentHelloV1 | None = None
        self._fallback_transition: asyncio.Task[GatewayHelloV1] | None = None

    async def connect(self, hello: AgentHelloV1) -> GatewayHelloV1:
        self._active = self._primary
        self._hello = hello
        self._fallback_transition = None
        try:
            return await self._primary.connect(hello)
        except GatewayTransportUnavailable as error:
            return await self._switch_to_fallback(error, failed=self._primary)

    @property
    def sequential_command_polling(self) -> bool:
        return getattr(self._active, "sequential_command_polling", False)

    async def receive(self) -> GatewayInboundV1:
        active = self._active
        try:
            return await active.receive()
        except GatewayTransportUnavailable as error:
            await self._switch_to_fallback(error, failed=active)
            return await self._active.receive()

    async def send_ack(self, ack: AgentCommandAckV1) -> None:
        active = self._active
        try:
            await active.send_ack(ack)
        except GatewayTransportUnavailable as error:
            await self._switch_to_fallback(error, failed=active)
            await self._active.send_ack(ack)

    async def send_result(self, result: AgentResultV1) -> int | None:
        active = self._active
        try:
            return await active.send_result(result)
        except GatewayTransportUnavailable as error:
            await self._switch_to_fallback(error, failed=active)
            return await self._active.send_result(result)

    async def send_heartbeat(self, heartbeat: AgentHeartbeatV1) -> None:
        active = self._active
        try:
            await active.send_heartbeat(heartbeat)
        except GatewayTransportUnavailable as error:
            await self._switch_to_fallback(error, failed=active)
            await self._active.send_heartbeat(heartbeat)

    async def send_policy_ack(self, ack: EndpointPolicyAckV1) -> None:
        if self._active is not self._primary:
            raise GatewayTerminalError("Endpoint Policy requires Gateway WSS")
        sender = getattr(self._primary, "send_policy_ack", None)
        if not callable(sender):
            raise GatewayTerminalError("Endpoint Policy ACK transport is unavailable")
        await sender(ack)

    async def close(self) -> None:
        transition = self._fallback_transition
        if transition is not None:
            try:
                await asyncio.shield(transition)
            except Exception:
                pass
        await self._active.close()

    async def _switch_to_fallback(
        self,
        error: GatewayTransportUnavailable,
        *,
        failed: GatewayTransport,
    ) -> GatewayHelloV1:
        hello = self._hello
        if not self._enabled or failed is not self._primary or hello is None:
            raise error
        transition = self._fallback_transition
        if transition is None:
            transition = asyncio.create_task(self._activate_fallback(hello))
            self._fallback_transition = transition
        return await asyncio.shield(transition)

    async def _activate_fallback(self, hello: AgentHelloV1) -> GatewayHelloV1:
        try:
            await self._primary.close()
        except Exception:
            pass
        gateway_hello = await self._fallback.connect(hello)
        self._active = self._fallback
        return gateway_hello
