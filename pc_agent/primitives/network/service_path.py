"""Verify one local catalog destination using the same numeric socket through TLS and HTTP."""

from __future__ import annotations

import base64
import http.client
import io
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import time
from collections.abc import Mapping
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from queue import Empty, Queue
from threading import Thread

from endpoint_contracts.network_primitives import NetworkAddressV1
from endpoint_contracts.network_service_path import (
    SERVICE_PATH_STAGES,
    UNOBSERVED_SERVICE_PATH_REASONS,
    NetworkServicePathParametersV1,
    NetworkServicePathResultV1,
    NetworkServicePathStepV1,
    ServicePathReasonV1,
    ServicePathStageV1,
)
from pc_agent.context_profiles.probe import _execute_bounded_command

from .destinations import ServiceDestination
from .policy import AgentNetworkProbePolicy, NetworkProbeDenied


_STAGE_TIMEOUT = 4.0
_IS_WINDOWS = os.name == "nt"
_HTTP_HEADER_MAX_BYTES = 65536
_ADDRESS_FAMILIES = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}
_TIMEOUT_REASONS = {
    "dns": "dns_timed_out", "route": "route_timed_out", "tcp": "tcp_timed_out",
    "tls": "tls_timed_out", "http": "http_timed_out",
}
_FAILURE_REASONS = {
    "dns": "dns_failed", "route": "route_unavailable", "tcp": "tcp_unreachable",
    "tls": "tls_failed", "http": "http_failed",
}
_CERTIFICATE_REASONS = {10: "tls_certificate_expired", 62: "tls_hostname_mismatch"}


class _ProbeFailure(Exception):
    def __init__(self, reason: ServicePathReasonV1) -> None:
        self.reason = reason


def _windows_dns_only(hostname: str, port: int, family: socket.AddressFamily, timeout: float) -> list[tuple[int, tuple]]:
    record_type = {socket.AF_INET: "A", socket.AF_INET6: "AAAA"}.get(family, "A_AAAA")
    quoted_name = hostname.replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"
        f"$answers=@(Resolve-DnsName -Name '{quoted_name}' -Type {record_type} -DnsOnly | "
        "Where-Object { $_.Section -eq 'Answer' -and $_.IPAddress } | "
        "Select-Object -First 16 -ExpandProperty IPAddress);"
        "ConvertTo-Json -Compress -InputObject $answers"
    )
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        output = _execute_bounded_command(
            (str(executable), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded),
            timeout, 8192, check_exit=True,
        )
        addresses = json.loads(output)
        if not isinstance(addresses, list) or len(addresses) > 16 or not all(isinstance(item, str) for item in addresses):
            return []
        endpoints = []
        for value in addresses:
            address = ipaddress.ip_address(value)
            actual_family = socket.AF_INET if address.version == 4 else socket.AF_INET6
            endpoint = (str(address), port) if address.version == 4 else (str(address), port, 0, 0)
            endpoints.append((actual_family, endpoint))
        return endpoints
    except subprocess.TimeoutExpired as error:
        raise TimeoutError from error
    except (OSError, ValueError):
        return []


def _resolve(hostname: str, port: int, family: socket.AddressFamily) -> list[tuple[int, tuple]]:
    # getaddrinfo has no portable per-call timeout. The command worker owns this
    # daemon thread and is torn down after its one response.
    deadline = time.monotonic() + _STAGE_TIMEOUT
    reply: Queue[list[tuple[int, tuple]] | OSError] = Queue(maxsize=1)

    def lookup() -> None:
        try:
            records = socket.getaddrinfo(hostname, port, family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            reply.put([(record[0], record[4]) for record in records])
        except OSError as error:
            reply.put(error)

    Thread(target=lookup, daemon=True).start()
    try:
        result = reply.get(timeout=max(0.0, deadline - time.monotonic()))
    except Empty as error:
        raise TimeoutError from error
    if isinstance(result, OSError):
        if _IS_WINDOWS and isinstance(result, socket.gaierror):
            # Winsock can reject a resolved hostname when it finds no usable
            # route. DNS-only answers let the route stage check that separately.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError from result
            resolved = _windows_dns_only(hostname, port, family, remaining)
            if resolved:
                return resolved
        raise result
    return result


def _permitted_endpoint(
    destination: ServiceDestination, policy: AgentNetworkProbePolicy,
) -> tuple[int, tuple, NetworkAddressV1]:
    policy.require_allowed(destination.hostname)
    families = {_ADDRESS_FAMILIES[family] for family in destination.families}
    family_hint = next(iter(families)) if len(families) == 1 else socket.AF_UNSPEC
    records = _resolve(destination.hostname, destination.port, family_hint)
    permitted_family_found = False
    for family, candidate in records[:16]:
        if family not in families:
            continue
        permitted_family_found = True
        address = ipaddress.ip_address(candidate[0])
        if address.version != (4 if family == socket.AF_INET else 6):
            continue
        if family == socket.AF_INET6 and (
            candidate[3] or address.scope_id is not None or address.ipv4_mapped is not None
        ):
            continue
        try:
            policy.require_allowed(str(address))
        except NetworkProbeDenied:
            continue
        if family == socket.AF_INET:
            endpoint = (str(address), destination.port)
            checked = NetworkAddressV1(family="ipv4", address=str(address))
        else:
            endpoint = (str(address), destination.port, 0, 0)
            checked = NetworkAddressV1(family="ipv6", address=str(address))
        return family, endpoint, checked
    raise _ProbeFailure("network_target_denied" if permitted_family_found else "dns_not_found")


class _HttpStageReader(io.RawIOBase):
    """Supply HTTPResponse with a bounded reader over the already pinned TLS socket."""

    def __init__(self, connection: ssl.SSLSocket, deadline: float) -> None:
        super().__init__()
        self._connection = connection
        self._deadline = deadline
        self._remaining_bytes = _HTTP_HEADER_MAX_BYTES

    def makefile(self, mode: str) -> io.BufferedReader:
        return io.BufferedReader(self)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:
        remaining_time = self._deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError
        if self._remaining_bytes <= 0:
            raise _ProbeFailure("http_failed")
        self._connection.settimeout(remaining_time)
        count = self._connection.recv_into(memoryview(buffer)[:self._remaining_bytes])
        self._remaining_bytes -= count
        return count


def _request_http(connection: ssl.SSLSocket, destination: ServiceDestination) -> int:
    authority = destination.hostname if destination.port == 443 else f"{destination.hostname}:{destination.port}"
    request = (
        f"{destination.method} {destination.path} HTTP/1.1\r\n"
        f"Host: {authority}\r\nConnection: close\r\n\r\n"
    )
    deadline = time.monotonic() + _STAGE_TIMEOUT
    connection.settimeout(_STAGE_TIMEOUT)
    connection.sendall(request.encode("ascii"))
    with http.client.HTTPResponse(_HttpStageReader(connection, deadline)) as response:
        response.begin()
        if time.monotonic() >= deadline:
            raise TimeoutError
        if not 200 <= response.status <= 599:
            raise _ProbeFailure("http_failed")
        return response.status


def _tls_context(ca_file: Path | None) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file is not None:
        context.load_verify_locations(cafile=str(ca_file))
    return context


def _reason_for_error(stage: ServicePathStageV1, error: Exception) -> ServicePathReasonV1:
    if isinstance(error, _ProbeFailure):
        return error.reason
    if isinstance(error, NetworkProbeDenied):
        return "network_target_denied"
    if isinstance(error, TimeoutError):
        return _TIMEOUT_REASONS[stage]
    if stage == "dns" and isinstance(error, socket.gaierror) and error.errno in {
        socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME),
    }:
        return "dns_not_found"
    if stage == "tcp" and isinstance(error, ConnectionRefusedError):
        return "tcp_refused"
    if stage == "tls" and isinstance(error, ssl.SSLCertVerificationError):
        return _CERTIFICATE_REASONS.get(getattr(error, "verify_code", None), "tls_certificate_untrusted")
    return _FAILURE_REASONS[stage]


def probe_service_path(
    parameters: NetworkServicePathParametersV1,
    *,
    catalog: Mapping[str, ServiceDestination],
    policy: AgentNetworkProbePolicy,
    ca_file: Path | None = None,
) -> NetworkServicePathResultV1:
    destination = catalog.get(parameters.destination_key)
    steps: list[NetworkServicePathStepV1] = []
    checked_address = route_source = http_status = failure = None
    collected_at = datetime.now(UTC)
    started_at = time.monotonic()

    def mark_stage(reason: ServicePathReasonV1 | None = None) -> None:
        nonlocal started_at
        finished_at = time.monotonic()
        steps.append(NetworkServicePathStepV1(
            stage=SERVICE_PATH_STAGES[len(steps)], status="succeeded" if reason is None else "failed",
            reason=reason, collected_at=datetime.now(UTC),
            duration_ms=min(30000, round((finished_at - started_at) * 1000)),
        ))
        started_at = finished_at

    try:
        if destination is None:
            raise _ProbeFailure("destination_not_configured")
        family, endpoint, checked_address = _permitted_endpoint(destination, policy)
        mark_stage()

        with socket.socket(family, socket.SOCK_DGRAM) as route_socket:
            route_socket.settimeout(_STAGE_TIMEOUT)
            route_socket.connect(endpoint)
            route_source = NetworkAddressV1(family=checked_address.family, address=route_socket.getsockname()[0])
        mark_stage()

        with ExitStack() as sockets:
            connection = sockets.enter_context(socket.socket(family, socket.SOCK_STREAM))
            connection.settimeout(_STAGE_TIMEOUT)
            connection.connect(endpoint)
            mark_stage()

            tls_context = _tls_context(ca_file)
            secure = sockets.enter_context(tls_context.wrap_socket(connection, server_hostname=destination.hostname))
            mark_stage()

            http_status = _request_http(secure, destination)
            if 300 <= http_status < 400:
                raise _ProbeFailure("http_redirect")
            if http_status >= 400:
                raise _ProbeFailure("http_status_unhealthy")
            mark_stage()
    except (OSError, ValueError, http.client.HTTPException, _ProbeFailure) as error:
        failure = _reason_for_error(SERVICE_PATH_STAGES[len(steps)], error)
        mark_stage(failure)
        steps.extend(NetworkServicePathStepV1(
            stage=stage, status="skipped", reason="dependency_failed",
            collected_at=steps[-1].collected_at, duration_ms=0,
        ) for stage in SERVICE_PATH_STAGES[len(steps):])

    unobserved = failure in UNOBSERVED_SERVICE_PATH_REASONS
    return NetworkServicePathResultV1(
        schema_version="network_service_path_result_v1",
        destination_key=parameters.destination_key,
        source="endpoint_agent",
        status="failed" if unobserved else "succeeded",
        error_code=failure if unobserved else None,
        outcome="unknown" if unobserved else "unhealthy" if failure else "healthy",
        collected_at=collected_at,
        checked_address=checked_address,
        route_source_address=route_source,
        http_status=http_status,
        steps=tuple(steps),
    )
