from datetime import UTC, datetime, timedelta
import json

import pytest

from pc_agent.platform.windows import installer_fence


def test_support_relays_only_when_policy_advertises_tls_diagnostics(tmp_path, monkeypatch):
    import http.client
    import ssl

    from endpoint_contracts.setup_updates import SETUP_OBSERVER_TLS_HEADER, SetupObserverTlsDiagnosticV1
    from pc_agent.platform.windows.support_access import SupportHTTPClient

    advertised = []
    sent = []

    class Context:
        def load_verify_locations(self, **kwargs):
            pass

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, method, path, *, body, headers):
            sent.append((method, path, body))

        def getresponse(self):
            route = sent[-1][1]

            class Response:
                status = 200 if route.endswith("/policy") else 204

                def read(self, length):
                    return b"{}" if self.status == 200 else b""

                def getheader(self, name):
                    return "1" if name == SETUP_OBSERVER_TLS_HEADER and advertised else None

            return Response()

        def close(self):
            pass

    monkeypatch.setattr(ssl, "SSLContext", lambda *_: Context())
    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    client = SupportHTTPClient("https://endpoint.sosnadmin.local", tmp_path/"ca.pem",
                               "eps1." + "0"*32 + "." + "1"*64)
    diagnostic = SetupObserverTlsDiagnosticV1(
        client_version="1.0.17", safe_code="endpoint_tls_trust_failed", observed_at=datetime.now(UTC),
    )
    client.policy()
    client.report_observer_tls(diagnostic)
    assert len(sent) == 1
    advertised.append(True)
    client.policy()
    client.report_observer_tls(diagnostic)
    client.report_observer_tls(diagnostic)
    assert len(sent) == 3
    method, path, body = sent[-1]
    assert (method, path) == ("POST", "/agent/v1/support-access/setup-observer-tls")
    assert json.loads(body) == diagnostic.model_dump(mode="json")


@pytest.mark.parametrize("change", [None, "other_stage", "extra_field", "unknown_code", "stale"])
def test_observer_tls_status_projects_only_fresh_allowlisted_diagnostic(tmp_path, monkeypatch, change):
    from pc_agent.platform.windows import setup_observer_tls_status

    path = tmp_path / "status.json"
    now = datetime.now(UTC)
    record = {
        "client_version": "1.0.17", "utc": now.isoformat(),
        "safe_code": "endpoint_tls_handshake_failed", "stage": "authentication",
        "line": 1800, "assignment_id": None,
    }
    if change == "other_stage":
        record["stage"] = "download"
    if change == "extra_field":
        record["details"] = "unexpected"
    if change == "unknown_code":
        record["safe_code"] = "client_run_failed"
    if change == "stale":
        record["utc"] = (now - timedelta(hours=1)).isoformat()
    path.write_text(json.dumps(record), encoding="utf-8")
    checked = []
    monkeypatch.setattr(installer_fence, "assert_state_security",
                        lambda target, **kwargs: checked.append((target, kwargs)))
    result = setup_observer_tls_status.read_tls_diagnostic(path, now=now)
    assert [target for target, _ in checked] == [path.parent, path]
    assert all(kwargs["secret"] for _, kwargs in checked)
    if change is not None:
        assert result is None
    else:
        assert result.model_dump() == {
            "client_version": "1.0.17", "safe_code": "endpoint_tls_handshake_failed",
            "observed_at": now,
        }
