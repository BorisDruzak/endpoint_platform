from __future__ import annotations

import socket
import ssl
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from endpoint_contracts.network_primitives import HttpsHeadParametersV1
from pc_agent.primitives.network.https_probe import https_head
from pc_agent.primitives.network.policy import AgentNetworkProbePolicy


def probe(address="192.168.101.118", *, response=b"HTTP/1.1 302 Found\r\n", allowed_cidrs=("192.168.101.118/32",)):
    transport = MagicMock()
    transport.__enter__.return_value = transport
    tls = MagicMock()
    tls.__enter__.return_value = tls
    tls.recv.return_value = response
    connect = Mock(return_value=transport)
    context = SimpleNamespace(wrap_socket=Mock(return_value=tls))
    resolve = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))])
    policy = AgentNetworkProbePolicy.from_values(
        allowed_cidrs=allowed_cidrs, allowed_suffixes=(".example.test",)
    )
    params = HttpsHeadParametersV1(
        schema_version="https_head_parameters_v1", target="portal.example.test", timeout_ms=3000,
    )
    def run():
        return https_head(params, policy=policy, resolve=resolve, connect=connect,
                          context_factory=lambda: context)

    return SimpleNamespace(run=run, connect=connect, context=context, tls=tls, transport=transport,
                           resolve=resolve)


def test_pinned_head_reports_status_without_following_location():
    check = probe(response=b"HTTP/1.1 302 Found\r\nLocation: https://untrusted.invalid/\r\n")
    result = check.run()
    assert result.status == "succeeded"
    assert result.tls_verified and result.http_status == 302
    assert "location" not in result.model_dump_json().lower()
    assert "untrusted.invalid" not in result.model_dump_json()
    assert check.connect.call_args.args == (("192.168.101.118", 443),)
    check.context.wrap_socket.assert_called_once_with(check.transport, server_hostname="portal.example.test")
    check.tls.sendall.assert_called_once_with(
        b"HEAD / HTTP/1.1\r\nHost: portal.example.test\r\nConnection: close\r\n\r\n"
    )


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "192.168.101.119"])
def test_a_registered_hostname_cannot_connect_to_an_unapproved_resolved_address(address):
    check = probe(address)
    assert check.run().error_code == "https_address_disallowed"
    check.connect.assert_not_called()


def test_certificate_failure_is_distinct_from_http_failure():
    check = probe()
    check.context.wrap_socket.side_effect = ssl.SSLCertVerificationError("untrusted CA details")
    result = check.run()
    assert not result.tls_verified and result.http_status is None
    assert result.error_code == "tls_certificate_invalid"
    assert "untrusted CA details" not in result.model_dump_json()

    check = probe(response=b"invalid data\r\n")
    result = check.run()
    assert result.tls_verified and result.http_status is None
    assert result.error_code == "http_invalid_response"
