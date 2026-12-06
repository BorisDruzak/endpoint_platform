"""Network path diagnostics with fixed destinations and pinned connections."""

from __future__ import annotations

import socket
import ssl
import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import ValidationError

from endpoint_contracts import AgentCommandV1
from endpoint_contracts.network_service_path import NetworkServicePathParametersV1
from pc_agent.primitives.network import service_path
from pc_agent.primitives.network.policy import AgentNetworkProbePolicy
from pc_agent.runtime.command_executor import CommandExecutor
from pc_agent.transport.protocol import compatibility_agent_hello


_SYSTEM_RESOLVE = service_path._resolve


@pytest.fixture
def destination():
    return service_path.ServiceDestination(
        hostname="app.example.test", port=8443, families=("ipv4", "ipv6"),
        method="HEAD", path="/health",
    )


@pytest.fixture
def probe(monkeypatch, destination):
    class Socket:
        def __init__(self, family, kind):
            self.family = family
            self.kind = kind
            self.address = None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def settimeout(self, seconds):
            assert 0 < seconds <= 4

        def connect(self, address):
            self.address = address
            calls.append((self.kind, self.family, address))
            if self.kind == socket.SOCK_DGRAM and scenario.route_error:
                raise scenario.route_error
            if self.kind == socket.SOCK_STREAM and scenario.tcp_error:
                raise scenario.tcp_error

        def getsockname(self):
            return ("192.0.2.123", 1234) if self.family == socket.AF_INET else ("2001:db8::123", 1234, 0, 0)

        def sendall(self, request):
            calls.append(request)

    class TlsContext:
        def wrap_socket(self, connection, *, server_hostname):
            calls.append(("sni", server_hostname, connection.address))
            if scenario.tls_error:
                raise scenario.tls_error
            return connection

    class HttpResponse:
        def __init__(self, reader):
            assert reader.readable()
            self.status = scenario.http_status

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def begin(self):
            if scenario.http_error:
                raise scenario.http_error

        def read(self):
            pytest.fail("the diagnostic must not read the response body")

    calls = []
    scenario = SimpleNamespace(
        records=[(socket.AF_INET, ("192.0.2.5", 8443))],
        dns_error=None, route_error=None, tcp_error=None, tls_error=None,
        http_error=None, http_status=200,
    )

    def resolve(hostname, port, family):
        calls.append(("dns", hostname, port, family))
        if scenario.dns_error:
            raise scenario.dns_error
        return scenario.records

    monkeypatch.setattr(service_path, "_resolve", resolve)
    monkeypatch.setattr(service_path.socket, "socket", Socket)
    monkeypatch.setattr(service_path, "_tls_context", lambda ca_file: TlsContext())
    monkeypatch.setattr(service_path.http.client, "HTTPResponse", HttpResponse)
    policy = AgentNetworkProbePolicy.from_values(
        allowed_cidrs=("192.0.2.0/24", "2001:db8::/32", "::/0"),
        allowed_suffixes=(".example.test",),
    )

    def run(key="app"):
        return service_path.probe_service_path(
            NetworkServicePathParametersV1(
                schema_version="network_service_path_parameters_v1", destination_key=key,
            ),
            catalog={"app": destination}, policy=policy,
        )

    return run, calls, scenario


@pytest.mark.parametrize(("family", "address", "endpoint"), [
    (socket.AF_INET, "192.0.2.77", ("192.0.2.77", 8443)),
    (socket.AF_INET6, "2001:db8::77", ("2001:db8::77", 8443, 0, 0)),
])
def test_windows_resolver_uses_dns_answer_when_winsock_cannot_select_route(
    monkeypatch, family, address, endpoint,
):
    def winsock_failure(*_args):
        raise socket.gaierror(11004, "No usable address")

    commands = []

    def dns_only(command, timeout, limit, *, check_exit):
        commands.append((command, timeout, limit, check_exit))
        return f'["{address}"]'.encode("ascii")

    monkeypatch.setattr(service_path, "_IS_WINDOWS", True, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", winsock_failure)
    monkeypatch.setattr(service_path, "_execute_bounded_command", dns_only, raising=False)

    assert service_path._resolve("app.example.test", 8443, family) == [(family, endpoint)]
    assert len(commands) == 1
    command, timeout, limit, check_exit = commands[0]
    assert command[0].endswith("powershell.exe")
    assert "-EncodedCommand" in command
    assert 0 < timeout <= service_path._STAGE_TIMEOUT
    assert check_exit is True
    assert 0 < limit <= 16384


def test_windows_dns_only_no_address_preserves_winsock_failure(monkeypatch):
    original = socket.gaierror(socket.EAI_NONAME, "No such host")

    def winsock_failure(*_args):
        raise original

    monkeypatch.setattr(service_path, "_IS_WINDOWS", True, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", winsock_failure)
    monkeypatch.setattr(service_path, "_execute_bounded_command", lambda *_, **_options: b"[]", raising=False)

    with pytest.raises(socket.gaierror) as failure:
        service_path._resolve("missing.example.test", 8443, socket.AF_INET)
    assert failure.value is original


def test_windows_dns_only_answer_reaches_route_before_tcp(monkeypatch, probe):
    run, calls, scenario = probe
    scenario.route_error = OSError("No route")

    def winsock_failure(*_args):
        raise socket.gaierror(11001, "No usable address")

    monkeypatch.setattr(service_path, "_resolve", _SYSTEM_RESOLVE)
    monkeypatch.setattr(service_path, "_IS_WINDOWS", True)
    monkeypatch.setattr(socket, "getaddrinfo", winsock_failure)
    monkeypatch.setattr(service_path, "_execute_bounded_command", lambda *_, **_options: b'["192.0.2.77"]')

    result = run()

    assert result.checked_address.address == "192.0.2.77"
    assert result.route_source_address is None
    assert [(step.stage, step.status, step.reason) for step in result.steps] == [
        ("dns", "succeeded", None), ("route", "failed", "route_unavailable"),
        ("tcp", "skipped", "dependency_failed"), ("tls", "skipped", "dependency_failed"),
        ("http", "skipped", "dependency_failed"),
    ]
    assert calls == [(socket.SOCK_DGRAM, socket.AF_INET, ("192.0.2.77", 8443))]


def test_service_probe_uses_one_validated_connection_without_following_redirects(probe) -> None:
    run, calls, scenario = probe
    scenario.http_status = 302
    result = run()
    assert result.outcome == "unhealthy"
    assert result.source == "endpoint_agent"
    assert result.checked_address.address == "192.0.2.5"
    assert result.route_source_address.address == "192.0.2.123"
    assert result.http_status == 302
    assert [(step.stage, step.status, step.reason) for step in result.steps] == [
        ("dns", "succeeded", None), ("route", "succeeded", None),
        ("tcp", "succeeded", None), ("tls", "succeeded", None),
        ("http", "failed", "http_redirect"),
    ]
    assert calls == [
        ("dns", "app.example.test", 8443, socket.AF_UNSPEC),
        (socket.SOCK_DGRAM, socket.AF_INET, ("192.0.2.5", 8443)),
        (socket.SOCK_STREAM, socket.AF_INET, ("192.0.2.5", 8443)),
        ("sni", "app.example.test", ("192.0.2.5", 8443)),
        b"HEAD /health HTTP/1.1\r\nHost: app.example.test:8443\r\nConnection: close\r\n\r\n",
    ]


def test_http_stage_has_an_absolute_deadline_even_while_headers_arrive(monkeypatch, destination) -> None:
    chunks = iter((b"HTTP/1.1 200 OK\r\n", b"X-Test: value\r\n", b"\r\n"))
    clock = [0.0]

    class TrickleSocket:
        def settimeout(self, seconds):
            self.timeout = seconds

        def sendall(self, request):
            pass

        def recv_into(self, buffer):
            if self.timeout < 0.75:
                raise TimeoutError
            data = next(chunks, b"")
            buffer[:len(data)] = data
            clock[0] += 0.75
            return len(data)

    monkeypatch.setattr(service_path.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service_path, "_STAGE_TIMEOUT", 1.0)
    with pytest.raises(TimeoutError):
        service_path._request_http(TrickleSocket(), destination)


@pytest.mark.parametrize(("field", "exception", "index", "reason"), [
    ("dns_error", socket.gaierror(socket.EAI_NONAME, "private"), 0, "dns_not_found"),
    ("dns_error", TimeoutError(), 0, "dns_timed_out"),
    ("route_error", OSError(), 1, "route_unavailable"),
    ("tcp_error", ConnectionRefusedError(), 2, "tcp_refused"),
    ("tcp_error", TimeoutError(), 2, "tcp_timed_out"),
    ("tls_error", ssl.SSLCertVerificationError(), 3, "tls_certificate_untrusted"),
    ("http_error", TimeoutError(), 4, "http_timed_out"),
])
def test_service_probe_preserves_failed_stage_and_skips_dependents(probe, field, exception, index, reason):
    run, _calls, scenario = probe
    setattr(scenario, field, exception)

    result = run()

    assert result.steps[index].status == "failed"
    assert result.steps[index].reason == reason
    assert all(step.reason == "dependency_failed" for step in result.steps[index + 1:])
    assert "private" not in result.model_dump_json()


def test_service_probe_treats_distinct_eai_nodata_as_not_found(monkeypatch, probe):
    # Windows aliases EAI_NODATA to EAI_NONAME. ALT returns a distinct code.
    nodata = -5
    monkeypatch.setattr(socket, "EAI_NODATA", nodata, raising=False)
    run, _calls, scenario = probe
    scenario.dns_error = socket.gaierror(nodata, "private resolver detail")

    result = run()

    assert result.steps[0].reason == "dns_not_found"
    assert all(step.reason == "dependency_failed" for step in result.steps[1:])
    assert "private resolver detail" not in result.model_dump_json()


def test_service_probe_handles_allowed_ipv6_and_http_503(probe):
    run, calls, scenario = probe
    scenario.records = [(socket.AF_INET6, ("2001:db8::2", 8443, 0, 0))]
    scenario.http_status = 503

    result = run()

    assert result.checked_address.family == "ipv6"
    assert result.http_status == 503
    assert result.steps[-1].reason == "http_status_unhealthy"
    assert (socket.SOCK_STREAM, socket.AF_INET6, ("2001:db8::2", 8443, 0, 0)) in calls


def test_service_probe_reports_certificate_name_mismatch(probe) -> None:
    run, calls, scenario = probe
    error = ssl.SSLCertVerificationError()
    error.verify_code = 62
    scenario.tls_error = error

    result = run()

    assert result.steps[3].reason == "tls_hostname_mismatch"
    assert result.steps[4].status == "skipped"
    assert not any(isinstance(call, bytes) for call in calls)


def test_service_probe_tls_requires_verified_hostname_and_modern_protocol() -> None:
    context = service_path._tls_context(None)

    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname


def test_service_probe_denies_unknown_key_and_mapped_loopback_without_connecting(probe):
    run, calls, scenario = probe
    assert run("unknown").steps[0].reason == "destination_not_configured"
    assert not calls
    scenario.records = [(socket.AF_INET6, ("::ffff:127.0.0.1", 8443, 0, 0))]
    result = run()
    assert result.steps[0].reason == "network_target_denied"
    assert result.checked_address is None
    assert len(calls) == 1


@pytest.mark.parametrize("path", ["//other", "/../admin", "/health\r\nHost: other", "/a?token=secret"])
def test_catalog_requires_a_fixed_origin_path(path) -> None:
    with pytest.raises(ValidationError):
        service_path.ServiceDestination(
            hostname="app.example.test", port=443, families=("ipv4",), method="GET", path=path,
        )


def test_command_accepts_only_destination_key() -> None:
    with pytest.raises(ValidationError):
        NetworkServicePathParametersV1.model_validate({
            "schema_version": "network_service_path_parameters_v1", "destination_key": "app",
            "host": "other.example.test",
        })


def test_service_path_is_advertised_only_with_local_configuration() -> None:
    for platform in ("linux_amd64", "windows_amd64"):
        assert "network.service_path" not in compatibility_agent_hello(platform=platform).capabilities
        assert "network.service_path" in compatibility_agent_hello(
            platform=platform, service_path_configured=True,
        ).capabilities


def test_service_path_runs_in_owned_worker_with_local_destination(destination) -> None:
    policy = AgentNetworkProbePolicy.from_values(
        allowed_cidrs=("192.0.2.0/24",), allowed_suffixes=(".other.test",),
        service_destinations={"app": destination.model_dump(mode="json")},
    )
    now = datetime.now(UTC)
    command = AgentCommandV1(
        schema_version="agent_command_v1", command_id=uuid4(), device_id=uuid4(),
        capability="network.service_path", parameters={"destination_key": "app"},
        requested_by_service="endpoint-platform", idempotency_key="service-path-test",
        created_at=now, deadline_at=now + timedelta(seconds=30),
    )

    async def execute():
        executor = CommandExecutor(network_probe_policy=policy)
        await executor.start()
        try:
            return await executor.execute(command)
        finally:
            await executor.stop()

    response = asyncio.run(execute())

    assert response.status == "failed"
    assert response.message == "network_target_denied"
    assert response.result_items[0]["steps"][0]["reason"] == "network_target_denied"
