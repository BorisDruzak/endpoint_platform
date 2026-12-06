"""Transport contract shared by HTTP-pull and future Gateway WSS adapters."""

from __future__ import annotations

import json
import ssl
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .protocol import (
    AgentCommandAckV1,
    AgentHeartbeatV1,
    AgentHelloV1,
    AgentResultV1,
    GatewayHelloV1,
    GatewayInboundV1,
)


def gateway_wire_size(body: dict) -> int:
    """UTF-8 bytes with aiohttp send_json's default JSON serialization."""
    return len(json.dumps(body).encode("utf-8"))


class GatewayCredentialRejected(RuntimeError):
    """A device credential was denied and must not retry in-process."""


class GatewayRetryableError(RuntimeError):
    """A transient transport failure that permits a lifecycle reconnect."""


class GatewayTerminalError(RuntimeError):
    """A transport failure that must stop the runtime."""


class GatewayProtocolIncompatible(GatewayTerminalError):
    """Authenticated control frames cannot be understood by this Agent version."""


def is_gateway_tls_failure(error: BaseException) -> bool:
    """Recognize TLS rejection even when transport adapters wrap the failure."""
    cause = error
    for _ in range(4):
        if isinstance(cause, ssl.SSLError):
            return True
        if cause.__cause__ is None:
            break
        cause = cause.__cause__
    return False


@dataclass(frozen=True, slots=True)
class GatewayIdle(RuntimeError):
    """A successful transport attempt has no inbound work until a later poll."""

    delay: float

    def __post_init__(self) -> None:
        if self.delay < 0:
            raise ValueError("gateway idle delay must not be negative")


@runtime_checkable
class GatewayTransport(Protocol):
    """A connected Endpoint Gateway message transport."""

    async def connect(self, hello: AgentHelloV1) -> GatewayHelloV1: ...

    async def receive(self) -> GatewayInboundV1: ...

    async def send_ack(self, ack: AgentCommandAckV1) -> None: ...

    async def send_result(self, result: AgentResultV1) -> int | None: ...

    async def send_heartbeat(self, heartbeat: AgentHeartbeatV1) -> None: ...

    async def close(self) -> None: ...
