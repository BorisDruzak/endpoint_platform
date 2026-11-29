"""Windows one-time enrollment provisioning contracts."""

from __future__ import annotations

import io
import re
from datetime import datetime
from pathlib import Path
from uuid import UUID

import pytest


_DEVICE_ID = UUID("00000000-0000-4000-8000-000000000611")
_TOKEN = "t" * 43
_CLAIM = "claim-not-a-command-line-property"


class _Acl:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def protect_directory(self, path: Path) -> None:
        self.events.append(f"acl.directory:{path.name}")

    def protect_credential(self, path: Path) -> None:
        self.events.append(f"acl.credential:{path.name}")

    def protect_claim(self, path: Path) -> None:
        self.events.append(f"acl.claim:{path.name}")

    def assert_protected_file(self, path: Path) -> None:
        self.events.append(f"acl.source:{path.name}")


class _Service:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def start(self) -> None:
        self.events.append("service.start")


class _Enrollment:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def enroll(self, *, claim: str, endpoint_origin: str, ca_file: Path):
        assert claim == _CLAIM
        assert endpoint_origin == "https://endpoint.sosnadmin.local"
        assert ca_file.name == "endpoint-ca.crt"
        self.events.append("gateway.enroll")
        from pc_agent.platform.windows.provision import EnrollmentDelivery

        return EnrollmentDelivery(device_id=_DEVICE_ID, device_token=_TOKEN)


def _request(tmp_path: Path):
    import certifi
    from pc_agent.platform.windows.provision import ProvisioningRequest

    ca_file = tmp_path / "endpoint-ca.crt"
    ca_file.write_bytes(Path(certifi.where()).read_bytes())
    return ProvisioningRequest(
        endpoint_origin="https://endpoint.sosnadmin.local",
        ca_file=ca_file,
        data_root=tmp_path / "protected-data",
    )


@pytest.mark.parametrize("origin", ["http://endpoint.sosnadmin.local", "https://user@endpoint.sosnadmin.local", "https://endpoint.sosnadmin.local/path", "https://:", "https://endpoint.sosnadmin.local:bad", "https://foo bar", "https://foo_bar.example", "https://%41.example", "https://.example", "https://example..com"])
def test_provisioning_rejects_non_origin_https_endpoint(tmp_path: Path, origin: str) -> None:
    """Accepting a route, HTTP, or credentialed URL would widen the enrollment target."""
    from pc_agent.platform.windows.provision import ProvisioningRequest

    ca_file = tmp_path / "endpoint-ca.crt"
    ca_file.write_text("test CA", encoding="ascii")
    request = ProvisioningRequest(origin, ca_file, tmp_path / "data")

    with pytest.raises(ValueError, match="absolute HTTPS origin"):
        request.validate()


@pytest.mark.parametrize("origin", ["https://foo bar", "https://foo_bar.example", "https://%41.example", "https://.example", "https://example..com"])
def test_malformed_origin_is_rejected_before_enrollment_adapter(
    tmp_path: Path, origin: str
) -> None:
    """A malformed host must not reach the enrollment network boundary."""
    from pc_agent.platform.windows.provision import ProvisioningRequest, WindowsProvisioner

    calls: list[str] = []

    class _NeverEnroll:
        def enroll(self, **_kwargs):
            calls.append("enroll")
            raise AssertionError("invalid host reached enrollment")

    request = _request(tmp_path)
    request = ProvisioningRequest(origin, request.ca_file, request.data_root)
    provisioner = WindowsProvisioner(
        request, enrollment=_NeverEnroll(), service=_Service(calls), acl=_Acl(calls)
    )

    with pytest.raises(ValueError, match="absolute HTTPS origin"):
        provisioner.provision_from_stdin(io.StringIO(_CLAIM))
    assert calls == []


def test_provisioning_requires_the_installed_ca_file(tmp_path: Path) -> None:
    """Provisioning without a local CA must fail before reading enrollment material."""
    request = _request(tmp_path)
    request.ca_file.unlink()

    with pytest.raises(ValueError, match="CA file"):
        request.validate()


@pytest.mark.parametrize('changed', [False, True])
def test_resumed_provisioning_binds_only_original_transaction_under_lock(tmp_path, monkeypatch, changed):
    from contextlib import contextmanager
    from dataclasses import replace
    from types import SimpleNamespace
    from pc_agent.platform.windows import installation_lifecycle, installation_notification
    from pc_agent.platform.windows.provision import WindowsProvisioner

    transaction = 'd5839dc6-fcf7-41f6-8603-5aca9dce1186'
    request = replace(_request(tmp_path), native_transaction_id=transaction)
    events = []
    held = False

    @contextmanager
    def lock():
        nonlocal held
        held = True
        try:
            yield
        finally:
            held = False

    def awaiting():
        assert held
        return {'transaction_id': 'other' if changed else transaction}

    def bind(expected, device_id):
        assert held and expected == transaction and device_id == str(_DEVICE_ID)
        assert (request.data_root / 'enrollment-identity.json').is_file()
        events.append('bind')

    def sync(_):
        assert not held and 'bind' in events
        events.append('sync')
        return 'delivered'

    monkeypatch.setattr(installation_lifecycle, 'outbox_for',
                        lambda _: SimpleNamespace(awaiting_enrollment=awaiting, bind_installation=bind))
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', sync)
    provisioner = WindowsProvisioner(request, enrollment=_Enrollment(events),
        service=_Service(events), acl=_Acl(events), mutation_scope=lock,
        support_installer=lambda: {})
    if changed:
        with pytest.raises(ValueError, match='INSTALLATION_NATIVE_CONFLICT'):
            provisioner.provision_from_stdin(io.StringIO(_CLAIM))
        assert not events and not request.data_root.exists()
    else:
        assert provisioner.provision_from_stdin(io.StringIO(_CLAIM)).device_id == _DEVICE_ID
        assert events.index('gateway.enroll') < events.index('bind') < events.index('sync')


@pytest.mark.parametrize('obstruction', ['transient', 'persistent', 'access-denied'])
def test_resumed_provisioning_retries_only_busy_outbox_directory_flush(tmp_path, monkeypatch, obstruction):
    from contextlib import contextmanager
    from dataclasses import replace
    import os
    from datetime import UTC, datetime

    if os.name != 'nt':
        pytest.skip('requires a real Windows directory share')
    import win32con
    import win32file
    from pc_agent.platform.windows import durable_state, installation_lifecycle, installation_notification, provision

    transaction = 'd5839dc6-fcf7-41f6-8603-5aca9dce1186'
    device = str(_DEVICE_ID)
    request = replace(_request(tmp_path), native_transaction_id=transaction)
    box = installation_lifecycle.NativeLifecycleOutbox(tmp_path / 'installation-events')
    monkeypatch.setattr(installation_lifecycle, '_assert_private', lambda _: None)
    monkeypatch.setattr(installation_lifecycle, '_protect_private', lambda _: None)
    monkeypatch.setattr(installation_lifecycle.installer_fence, 'assert_state_security', lambda _: None)
    monkeypatch.setattr(installation_lifecycle, 'outbox_for', lambda _: box)
    box.record(transaction_id=transaction, action='installed', device_id=None,
               native={'version': '3.2.205', 'product_code': '{44A74469-6221-459A-8946-8CCA6F214127}',
                       'source_revision': 'a' * 40, 'msi_sha256': 'b' * 64, 'exit_code': 0},
               cleanup={'support': 'complete', 'browser': 'complete'}, occurred_at=datetime.now(UTC))
    events = []
    attempts = []
    held = False

    @contextmanager
    def lock():
        nonlocal held
        held = True
        try:
            yield
        finally:
            held = False

    real_flush = durable_state.flush_directory

    def flush(path):
        if path != box.root:
            return real_flush(path)
        assert held and (request.data_root / 'enrollment-identity.json').is_file()
        attempts.append(box.pending(device))
        if obstruction == 'access-denied':
            raise PermissionError(0, 'fixture denied', str(path), 5)
        if obstruction == 'transient' and len(attempts) == 2:
            return real_flush(path)
        handle = win32file.CreateFile(str(path), win32con.GENERIC_READ,
                                      win32con.FILE_SHARE_READ | win32con.FILE_SHARE_DELETE, None,
                                      win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
        try:
            real_flush(path)
        finally:
            handle.Close()

    monkeypatch.setattr(durable_state, 'flush_directory', flush)
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', lambda _: 'delivered')
    provisioner = provision.WindowsProvisioner(request, enrollment=_Enrollment(events),
        service=_Service(events), acl=_Acl(events), mutation_scope=lock, support_installer=lambda: {})

    if obstruction == 'transient':
        assert provisioner.provision_from_stdin(io.StringIO(_CLAIM)).device_id == _DEVICE_ID
        assert events.count('service.start') == 1
    else:
        with pytest.raises(PermissionError) as error:
            provisioner.provision_from_stdin(io.StringIO(_CLAIM))
        assert error.value.winerror == (5 if obstruction == 'access-denied' else 32)
        assert 'service.start' not in events
    assert events.count('gateway.enroll') == 1
    assert len(attempts) == (1 if obstruction == 'access-denied' else 2)
    assert all(len(attempt) == 1 for attempt in attempts)
    assert all(attempt == attempts[0] for attempt in attempts)


def test_provisioning_rejects_non_certificate_ca_content(tmp_path: Path) -> None:
    """A readable arbitrary file must not bypass TLS trust validation."""
    request = _request(tmp_path)
    request.ca_file.write_text("not a certificate", encoding="ascii")

    with pytest.raises(ValueError, match="CA file"):
        request.validate()


def test_provisioner_persists_protected_material_proves_credential_then_starts_service(
    tmp_path: Path,
) -> None:
    """Deleting the claim before durable credential proof risks an unrecoverable install."""
    from pc_agent.platform.windows.provision import WindowsProvisioner

    events: list[str] = []
    request = _request(tmp_path)
    provisioner = WindowsProvisioner(
        request,
        enrollment=_Enrollment(events),
        service=_Service(events),
        acl=_Acl(events),
    )

    result = provisioner.provision_from_stdin(io.StringIO(_CLAIM))

    claim_path = request.data_root / "enrollment-claim"
    credential_path = request.data_root / "device-credential"
    identity_path = request.data_root / "enrollment-identity.json"
    installed_ca_path = request.data_root / "endpoint-ca.crt"
    assert result.device_id == _DEVICE_ID
    assert result.claim_removed is True
    assert not claim_path.exists()
    assert installed_ca_path.read_bytes() == request.ca_file.read_bytes()
    assert credential_path.read_text(encoding="ascii") == _TOKEN
    assert _DEVICE_ID.hex in identity_path.read_text(encoding="ascii").replace("-", "")
    assert events == [
        "acl.directory:protected-data",
        "acl.claim:enrollment-claim",
        "gateway.enroll",
        "acl.credential:endpoint-ca.crt",
        "acl.credential:endpoint-origin",
        "acl.credential:device-credential",
        "service.start",
    ]


def test_provisioner_persists_protected_staging_origin_before_service_start(
    tmp_path: Path,
) -> None:
    """A staging enrollment must still use its origin after the service starts."""
    from pc_agent.platform.windows.provision import (
        EnrollmentDelivery,
        ProvisioningRequest,
        WindowsProvisioner,
    )

    events: list[str] = []
    original = _request(tmp_path)
    request = ProvisioningRequest(
        "https://endpoint-staging.example.invalid", original.ca_file, original.data_root
    )
    origin_path = request.data_root / "endpoint-origin"

    class _StagingEnrollment:
        def enroll(self, *, claim: str, endpoint_origin: str, ca_file: Path):
            assert claim == _CLAIM
            assert endpoint_origin == "https://endpoint-staging.example.invalid"
            assert ca_file == original.ca_file
            return EnrollmentDelivery(_DEVICE_ID, _TOKEN)

    class _StartWithOrigin(_Service):
        def start(self) -> None:
            assert origin_path.read_bytes() == b"https://endpoint-staging.example.invalid\n"
            assert "acl.credential:endpoint-origin" in events
            super().start()

    WindowsProvisioner(
        request,
        enrollment=_StagingEnrollment(),
        service=_StartWithOrigin(events),
        acl=_Acl(events),
    ).provision_from_stdin(io.StringIO(_CLAIM))

    assert origin_path.read_bytes() == b"https://endpoint-staging.example.invalid\n"


def test_origin_protection_failure_preserves_claim_without_starting_service(
    tmp_path: Path,
) -> None:
    """The service must not start when its persisted enrollment origin is unprotected."""
    from pc_agent.platform.windows.provision import WindowsProvisioner

    request = _request(tmp_path)
    events: list[str] = []

    class _RejectOriginAcl(_Acl):
        def protect_credential(self, path: Path) -> None:
            if path.name == "endpoint-origin":
                raise OSError("origin protection failed")
            super().protect_credential(path)

    with pytest.raises(OSError, match="origin protection failed"):
        WindowsProvisioner(
            request,
            enrollment=_Enrollment(events),
            service=_Service(events),
            acl=_RejectOriginAcl(events),
        ).provision_from_stdin(io.StringIO(_CLAIM))

    assert (request.data_root / "enrollment-claim").read_text(encoding="ascii") == _CLAIM
    assert "service.start" not in events


def test_provisioner_reads_material_from_a_protected_file_without_echoing_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A protected-file path is allowed, but claim material must not become CLI output."""
    from pc_agent.platform.windows.provision import WindowsProvisioner

    request = _request(tmp_path)
    source = tmp_path / "installer-input"
    source.write_text(_CLAIM, encoding="ascii")
    events: list[str] = []
    provisioner = WindowsProvisioner(
        request,
        enrollment=_Enrollment(events),
        service=_Service(events),
        acl=_Acl(events),
    )

    provisioner.provision_from_protected_file(source)

    assert "acl.source:installer-input" in events
    assert _CLAIM not in capsys.readouterr().out


def test_provisioner_cli_reports_only_failure_type_without_enrollment_material(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A failed packaged provisioner must be diagnosable without leaking its claim."""
    from pc_agent.platform.windows import provision

    class _FailingProvisioner:
        def provision_from_stdin(self) -> None:
            raise RuntimeError(_CLAIM)

    monkeypatch.setattr(provision, "WindowsProvisioner", lambda _request, **_kwargs: _FailingProvisioner())

    assert provision.main([
        "--endpoint-origin", "https://endpoint.sosnadmin.local",
        "--ca-file", str(tmp_path / "endpoint-ca.crt"),
        "--data-dir", str(tmp_path / "data"),
        "--installation-id", "diagnostic-contract",
    ]) == 1

    captured = capsys.readouterr()
    assert "RuntimeError" in captured.err
    assert _CLAIM not in captured.out + captured.err


@pytest.mark.parametrize("origin", ["https://endpoint-staging.sosnadmin.local", "https://endpoint.sosnadmin.local"])
def test_directed_provisioner_reads_private_material_from_inherited_pipe(tmp_path, monkeypatch, capsys, origin):
    import json
    import sys
    from types import SimpleNamespace
    from pc_agent.platform.windows import provision

    installation_id = "inventory-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-222222222222-" + "a" * 32
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(
        "pc_agent.platform.windows.installer_stdio.read_inherited_pipe",
        lambda _: json.dumps({"installation_id": installation_id, "claim": "ic_test"}),
    )
    received = []
    class Provisioner:
        def __init__(self, request, *, mutation_scope):
            assert request.installation_id == installation_id
            assert callable(mutation_scope)

        def provision_from_stdin(self, stream):
            received.append(stream.read())
            return SimpleNamespace(support_access_status="installed", support_access_error=None)

    monkeypatch.setattr(provision, "WindowsProvisioner", Provisioner)
    result = provision.main([
        "--endpoint-origin", origin, "--ca-file", str(tmp_path / "ca"),
        "--data-dir", str(tmp_path), "--inventory-stdin",
    ])
    allowed = origin == "https://endpoint-staging.sosnadmin.local"
    assert result == (0 if allowed else 1)
    assert received == (["ic_test"] if allowed else [])
    output = capsys.readouterr()
    assert installation_id not in output.out + output.err and "ic_test" not in output.out + output.err


def test_legacy_cli_rejects_reserved_inventory_namespace(tmp_path, monkeypatch, capsys):
    from pc_agent.platform.windows import provision

    monkeypatch.setattr(provision, "WindowsProvisioner", lambda *_a, **_kw: pytest.fail("reserved ID reached provisioner"))
    assert provision.main([
        "--endpoint-origin", "https://endpoint.sosnadmin.local", "--ca-file", str(tmp_path / "ca"),
        "--data-dir", str(tmp_path), "--installation-id", "inventory-fixture",
    ]) == 1
    assert "inventory-fixture" not in capsys.readouterr().err


def test_ordinary_provisioner_rechecks_identity_inside_the_mutation_scope(tmp_path):
    from contextlib import contextmanager
    from pc_agent.platform.windows.provision import CREDENTIAL_FILENAME, WindowsProvisioner

    request = _request(tmp_path)
    request.data_root.mkdir()
    credential = request.data_root / CREDENTIAL_FILENAME
    events = []

    @contextmanager
    def concurrent_registration():
        credential.write_text("existing-credential")
        yield

    provisioner = WindowsProvisioner(
        request, enrollment=_Enrollment(events), service=_Service(events), acl=_Acl(events),
        mutation_scope=concurrent_registration,
    )
    with pytest.raises(ValueError, match="enrollment already exists"):
        provisioner.provision_from_stdin(io.StringIO(_CLAIM))
    assert events == []
    assert credential.read_text() == "existing-credential"


def test_provisioner_uses_atomic_replace_for_claim_and_permanent_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A direct write can expose a partial claim or credential after interruption."""
    from pc_agent.platform.windows import provision

    request = _request(tmp_path)
    events: list[str] = []
    replacements: list[tuple[Path, Path]] = []
    original_replace = provision.os.replace

    def capture_replace(source, target) -> None:
        replacements.append((Path(source), Path(target)))
        original_replace(source, target)

    monkeypatch.setattr(provision.os, "replace", capture_replace)
    WindowsProvisioner = provision.WindowsProvisioner
    WindowsProvisioner(
        request,
        enrollment=_Enrollment(events),
        service=_Service(events),
        acl=_Acl(events),
    ).provision_from_stdin(io.StringIO(_CLAIM))

    assert [target.name for _source, target in replacements] == [
        "enrollment-claim",
        "endpoint-ca.crt",
        "endpoint-origin",
        "device-credential",
        "enrollment-identity.json",
    ]
    assert all(source.name.startswith(".") for source, _target in replacements)
    assert not list(request.data_root.glob(".*"))


def test_windows_acl_contract_keeps_ordinary_users_off_the_credential() -> None:
    """Adding Users or granting the updater read would expose the device bearer."""
    from pc_agent.platform.windows.acl import CREDENTIAL_ACL, EXPECTED_PRINCIPALS

    assert EXPECTED_PRINCIPALS == (
        "SYSTEM",
        "Administrators",
        "NT SERVICE\\EndpointAgent",
        "NT SERVICE\\EndpointAgentUpdater",
    )
    assert {rule.principal for rule in CREDENTIAL_ACL} == set(EXPECTED_PRINCIPALS)
    assert {rule.principal for rule in CREDENTIAL_ACL if rule.rights == "read"} == {
        "NT SERVICE\\EndpointAgent"
    }


@pytest.mark.parametrize("inventory", [False, True])
def test_https_windows_enrollment_sends_a_valid_windows_contract_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inventory: bool
) -> None:
    """A malformed Windows request would consume a one-time claim without enrollment."""
    from pc_agent.platform.windows import provision
    from pc_agent.enrollment_bootstrap import EnrollmentDelivery

    observed: dict[str, object] = {}

    class _Transport:
        async def enroll(self, **kwargs):
            observed.update(kwargs)
            return EnrollmentDelivery(device_id=_DEVICE_ID, device_token=_TOKEN)

    def transport(**options):
        assert options == ({"allow_redirects": False} if inventory else {})
        return _Transport()

    def derive(probe):
        expected = provision.collect_windows_inventory_fingerprint
        assert probe is expected
        return "sha256:" + "a" * 64

    monkeypatch.setattr(provision, "HttpsEnrollmentTransport", transport)
    monkeypatch.setattr(provision, "_derive_hardware_fingerprint", derive)
    installation_id = (
        "inventory-11111111-1111-1111-1111-111111111111-22222222-2222-2222-2222-222222222222-" + "a" * 32
        if inventory else "windows-contract-001"
    )
    origin = provision.STAGING_ORIGIN if inventory else "https://endpoint.sosnadmin.local"

    result = provision.HttpsWindowsEnrollmentClient(installation_id).enroll(
        claim=_CLAIM,
        endpoint_origin=origin,
        ca_file=tmp_path / "endpoint-ca.crt",
    )

    assert result.device_id == _DEVICE_ID
    assert observed["endpoint_url"] == origin
    request = observed["request"]
    assert request["schema_version"] == "agent_enrollment_request_v1"
    assert request["platform"] == "windows"
    assert request["hardware_fingerprint"] == "sha256:" + "a" * 64
    assert request["installation_id"] == installation_id
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", request["delivery_nonce"])
    assert datetime.fromisoformat(request["requested_at"])
    assert _CLAIM not in str(request)


def test_support_install_follows_durable_identity_proof_before_core_start(tmp_path, monkeypatch):
    from pc_agent.platform.windows.provision import WindowsProvisioner
    from pc_agent.device_credential import read_device_credential
    from pc_agent.enrollment_identity import read_enrollment_device_id
    request = _request(tmp_path)
    events = []
    from pc_agent.platform.windows import installation_notification
    def delivered(data_root):
        assert read_device_credential(data_root/'device-credential') == _TOKEN
        assert read_enrollment_device_id(data_root/'enrollment-identity.json') == _DEVICE_ID
        events.append('lifecycle.delivered')
        return 'delivered'
    monkeypatch.setattr(installation_notification,'sync_enrolled_installation',delivered)
    def support_installer():
        assert read_device_credential(request.data_root/'device-credential') == _TOKEN
        assert read_enrollment_device_id(request.data_root/'enrollment-identity.json') == _DEVICE_ID
        assert 'service.start' not in events
        events.append('support.install')
        return {'installed':True}
    result = WindowsProvisioner(request,enrollment=_Enrollment(events),service=_Service(events),acl=_Acl(events),
        support_installer=support_installer).provision_from_stdin(io.StringIO(_CLAIM))
    assert events.index('gateway.enroll') < events.index('support.install') < events.index('service.start')
    assert events.index('lifecycle.delivered') < events.index('support.install')
    assert result.support_access_status == 'installed'


def test_support_dependency_failure_preserves_successful_enrollment_without_claim_replay(tmp_path, monkeypatch):
    from pc_agent.platform.windows.provision import WindowsProvisioner
    request = _request(tmp_path)
    events=[]
    from pc_agent.platform.windows import installation_notification
    monkeypatch.setattr(installation_notification,'sync_enrolled_installation',lambda _: 'delivered')
    def failure(): raise RuntimeError('do-not-report-sensitive-error')
    result = WindowsProvisioner(request,enrollment=_Enrollment(events),service=_Service(events),acl=_Acl(events),
        support_installer=failure).provision_from_stdin(io.StringIO(_CLAIM))
    assert result.device_id == _DEVICE_ID
    assert result.claim_removed
    assert result.support_access_status == 'unavailable'
    assert events.count('gateway.enroll') == 1
    assert events.count('service.start') == 1
    assert (request.data_root/'device-credential').read_text() == _TOKEN


def test_new_windows_provisioning_defers_incomplete_fingerprint(monkeypatch, tmp_path):
    from pc_agent.enrollment_bootstrap import EnrollmentTemporaryFailure
    from pc_agent.platform.windows import provision

    def unavailable():
        raise RuntimeError("fixture CIM subprocess exhausted")

    monkeypatch.setattr(provision, "collect_windows_inventory_fingerprint", unavailable)
    monkeypatch.setattr(provision, "HttpsEnrollmentTransport",
                        lambda **_: pytest.fail("must not send an incomplete enrollment"))
    with pytest.raises(EnrollmentTemporaryFailure):
        provision.HttpsWindowsEnrollmentClient("windows-contract-001").enroll(
            claim=_CLAIM,
            endpoint_origin="https://endpoint.sosnadmin.local",
            ca_file=tmp_path / "endpoint-ca.crt",
        )


def test_first_enrollment_retries_failed_fingerprint_with_one_original_ack(tmp_path, monkeypatch):
    from dataclasses import replace
    from datetime import UTC

    from pc_agent.enrollment_bootstrap import EnrollmentDelivery, EnrollmentTemporaryFailure
    from pc_agent.platform.windows import installation_lifecycle, installation_notification, provision
    from pc_agent.tests.windows.test_installation_lifecycle import ack

    transaction = 'd5839dc6-fcf7-41f6-8603-5aca9dce1186'
    device = str(_DEVICE_ID)
    request = replace(_request(tmp_path), native_transaction_id=transaction,
                      installation_id='win-11111111-1111-4111-8111-111111111111')
    box = installation_lifecycle.NativeLifecycleOutbox(tmp_path / 'installation-events')
    monkeypatch.setattr(installation_lifecycle, '_assert_private', lambda _: None)
    monkeypatch.setattr(installation_lifecycle, '_protect_private', lambda _: None)
    monkeypatch.setattr(installation_lifecycle.installer_fence, 'assert_state_security', lambda _: None)
    monkeypatch.setattr(installation_lifecycle, 'outbox_for', lambda _: box)
    box.record(transaction_id=transaction, action='installed', device_id=None,
               native={'version': '3.2.284', 'product_code': '{44A74469-6221-459A-8946-8CCA6F214127}',
                       'source_revision': 'a' * 40, 'msi_sha256': 'b' * 64, 'exit_code': 0},
               cleanup={'support': 'not_applicable', 'browser': 'not_applicable'},
               occurred_at=datetime.now(UTC))
    original = box.awaiting_enrollment()
    snapshot = {'schema': 'fixture', 'components': {'system_serial': 'c' * 64}}
    expected_fingerprint = provision._derive_hardware_fingerprint(lambda: snapshot)
    fresh_claim = 'fixture-fresh-authorized-claim'
    posts = []
    deliveries = []
    probe_calls = 0
    events = []

    def collect():
        nonlocal probe_calls
        probe_calls += 1
        if probe_calls == 1:
            raise RuntimeError('fixture CIM attempts exhausted')
        return snapshot

    class Transport:
        async def enroll(self, *, claim, request, **_):
            assert claim == fresh_claim
            assert request['installation_id'] == retry_request.installation_id
            assert request['hardware_fingerprint'] == expected_fingerprint
            posts.append(claim)
            return EnrollmentDelivery(device_id=_DEVICE_ID, device_token=_TOKEN)

    def send(event):
        deliveries.append(event)
        return ack(event)

    monkeypatch.setattr(provision, 'collect_windows_inventory_fingerprint', collect)
    monkeypatch.setattr(provision, 'HttpsEnrollmentTransport', Transport)
    monkeypatch.setattr(installation_notification, 'sync_enrolled_installation', lambda _: box.deliver(device, send))

    def enroll(req, claim):
        return provision.WindowsProvisioner(
            req, service=_Service(events), acl=_Acl(events), support_installer=lambda: {},
        ).provision_from_stdin(io.StringIO(claim))

    with pytest.raises(EnrollmentTemporaryFailure):
        enroll(request, _CLAIM)
    assert box.awaiting_enrollment() == original
    assert not posts and not deliveries and 'service.start' not in events
    assert not (request.data_root / provision.CREDENTIAL_FILENAME).exists()

    retry_request = replace(request, installation_id='win-22222222-2222-4222-8222-222222222222')
    assert enroll(retry_request, fresh_claim).device_id == _DEVICE_ID
    assert posts == [fresh_claim] and probe_calls == 2
    assert events.count('service.start') == 1
    assert box.deliver(device, send) == 'delivered'
    delivered, = deliveries
    assert delivered['sequence'] == 1 and delivered['native'] == original['native']
    _, journal = box._load()
    fact, = journal['facts']
    assert fact['transaction_id'] == transaction
    assert fact['ack']['event_id'] == delivered['event_id']
