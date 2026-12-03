"""Observe a fixed HTTPS response from the agent's network and trust store."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
import ipaddress
import re
import socket
import ssl
import time

from endpoint_contracts.network_primitives import HttpsHeadParametersV1, HttpsHeadResultV1

from .policy import AgentNetworkProbePolicy, NetworkProbeDenied


_STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([2-5]\d{2})(?: [^\r\n]*)?")
_STATUS_LIMIT = 512


def _remaining(deadline: float) -> float:
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise TimeoutError
    return timeout


def _allowed_address(value: str, policy: AgentNetworkProbePolicy) -> bool:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if (address.is_loopback or address.is_unspecified or address.is_link_local
            or address.is_multicast or address.is_reserved):
        return False
    if address.is_global:
        return True
    try:
        policy.require_allowed(str(address))
    except NetworkProbeDenied:
        return False
    return True


def _status_code(connection: ssl.SSLSocket, remaining: Callable[[], float]) -> int | None:
    data = b""
    while len(data) < _STATUS_LIMIT and b"\r\n" not in data:
        connection.settimeout(remaining())
        chunk = connection.recv(_STATUS_LIMIT - len(data))
        if not chunk:
            return None
        data += chunk
    line, boundary, _ = data.partition(b"\r\n")
    match = _STATUS_LINE.fullmatch(line) if boundary else None
    return int(match.group(1)) if match else None


def _read_https_response(
    transport: socket.socket,
    target: str,
    remaining: Callable[[], float],
    context_factory: Callable[[], ssl.SSLContext],
) -> tuple[int | None, str | None, bool]:
    with transport:
        try:
            context = context_factory()
            transport.settimeout(remaining())
            connection = context.wrap_socket(transport, server_hostname=target)
        except ssl.SSLCertVerificationError:
            return None, "tls_certificate_invalid", False
        except TimeoutError:
            return None, "tls_timed_out", False
        except OSError:
            return None, "tls_failed", False

        with connection:
            try:
                connection.settimeout(remaining())
                request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
                connection.sendall(request.encode("ascii"))
                status = _status_code(connection, remaining)
            except TimeoutError:
                return None, "http_timed_out", True
            except OSError:
                return None, "http_failed", True
            if status is None:
                return None, "http_invalid_response", True
            return status, None, True


def https_head(
    parameters: HttpsHeadParametersV1,
    *,
    policy: AgentNetworkProbePolicy,
    resolve: Callable = socket.getaddrinfo,
    connect: Callable = socket.create_connection,
    context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
) -> HttpsHeadResultV1:
    """Check one approved DNS name at port 443 with the OS TLS trust store."""
    remaining = partial(_remaining, time.monotonic() + parameters.timeout_ms / 1000)

    def result(*, http_status=None, error_code=None, tls_verified=False):
        return HttpsHeadResultV1(
            schema_version="https_head_result_v1", target=parameters.target,
            tls_verified=tls_verified, http_status=http_status,
            status="failed" if error_code else "succeeded", error_code=error_code,
            collected_at=datetime.now(UTC),
        )

    policy.require_allowed(parameters.target)
    try:
        records = resolve(parameters.target, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as error:
        return result(error_code="dns_not_found" if error.errno == socket.EAI_NONAME else "dns_failed")
    except OSError:
        return result(error_code="dns_failed")

    addresses = dict.fromkeys(str(record[4][0]) for record in records[:16]
                              if record[0] in {socket.AF_INET, socket.AF_INET6} and record[4])
    if not addresses:
        return result(error_code="dns_not_found")
    allowed = [address for address in addresses if _allowed_address(address, policy)]
    if not allowed:
        return result(error_code="https_address_disallowed")

    for address in allowed:
        try:
            transport = connect((address, 443), timeout=remaining())
        except TimeoutError:
            return result(error_code="tcp_timed_out")
        except OSError:
            continue
        status, error, tls_verified = _read_https_response(
            transport, parameters.target, remaining, context_factory,
        )
        return result(http_status=status, error_code=error, tls_verified=tls_verified)
    return result(error_code="tcp_unreachable")
