"""Synthetic contexts and isolated memory stores only, never a system store."""
from __future__ import annotations

import ctypes as c
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import io
import json
import struct
import subprocess
from time import monotonic, sleep
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pc_agent.certificates import providers, providers_ipc as ipc, providers_native as capi, providers_worker as worker
from pc_agent.certificates.providers_native import _bind as bind_memory_api


@pytest.fixture(autouse=True)
def isolation(monkeypatch):
    monkeypatch.setattr(ipc, "_pending", {})
    monkeypatch.setattr(ipc, "_recent", {})
    monkeypatch.setattr(capi, "_bind", lambda: pytest.fail("native stores forbidden"))
    monkeypatch.setattr(ipc, "run_worker", lambda **_: pytest.fail("child not mocked"))
    monkeypatch.setattr(providers, "run_worker", lambda **_: pytest.fail("child not mocked"))


@pytest.mark.skipif(not hasattr(c, "WinDLL"), reason="Windows crypt32")
def test_native_memory_store_end_is_unsigned_dword():
    # Keep read_store() blocked by the isolation fixture. Provider 2 is
    # CERT_STORE_PROV_MEMORY, with CERT_STORE_CREATE_NEW_FLAG and no store name.
    api, last_error = bind_memory_api()
    store = api.CertOpenStore(2, 0, None, 0x2000, None)
    assert store
    assert capi._enumerate(api, store, last_error) == ("complete", None, [])


def context(raw=b"synthetic object", serial=b"\x80\x00"):
    body = c.create_string_buffer(raw)
    number = c.create_string_buffer(serial)
    info = capi._Info()
    info.serial = capi._Blob(len(serial), c.cast(number, c.c_void_p))
    info.signature.oid = b"1.2.643.7.1.1.3.2"
    info.start = capi._FileTime(0xd53e8000, 0x019db1de)  # 1970-01-01 UTC
    info.end = capi._FileTime(0xd5d71680, 0x019db1de)
    return c.pointer(capi._Context(1, c.cast(body, c.c_void_p), len(raw), c.pointer(info), None))


def library(monkeypatch, rows, *, end=0x80092004, machine=False):
    api = Mock()
    api.CertOpenStore.return_value = 123
    api.CertEnumCertificatesInStore.side_effect = [*rows, None]
    monkeypatch.setattr(capi, "os", SimpleNamespace(name="nt" if machine else "posix", getuid=lambda: 44, geteuid=lambda: 44))
    monkeypatch.setattr(capi, "_bind", lambda: (api, lambda: end))
    return api


@pytest.mark.parametrize("machine,location", [(True, 0x20000), (False, 0x10000)])
def test_only_readonly_my_exact_hash_gost_and_dedup(monkeypatch, machine, location):
    api = library(monkeypatch, [context(), context()], machine=machine)
    status, reason, rows = capi.read_store(machine=machine)
    api.CertOpenStore.assert_called_once_with(9, 0, None, location | 0xC000, b"MY")
    api.CertCloseStore.assert_called_once_with(123, 0)
    assert {call[0] for call in api.mock_calls} == {"CertOpenStore", "CertEnumCertificatesInStore", "CertCloseStore"}
    assert (status, reason) == ("complete", None)
    assert rows == [{
        "fingerprint_sha256": sha256(b"synthetic object").hexdigest(),
        "serial_hex": "80", "signature_algorithm_oid": "1.2.643.7.1.1.3.2",
        "subject_display": None, "issuer_display": None,
        "not_before": "1970-01-01T00:00:00Z", "not_after": "1970-01-01T00:00:01Z",
    }]


@pytest.mark.parametrize("code,status,reason", [
    (0x80092004, "complete", None), (5, "unavailable", "access_denied"),
    (0x80090022, "unavailable", "interaction_required"), (0, "failed", "incomplete"),
])
def test_valid_end_distinct_from_failure(monkeypatch, code, status, reason):
    library(monkeypatch, [], end=code)
    assert capi.read_store(machine=False) == (status, reason, [])
    if reason:
        library(monkeypatch, [context()], end=code)
        assert capi.read_store(machine=False) == (status, reason, [])


@pytest.mark.parametrize("serial", [b"", b"\x00", b"\xff", b"\x01" * 65])
def test_corrupt_serial_releases_native_context_without_partial_snapshot(monkeypatch, serial):
    api = library(monkeypatch, [context(serial=serial)])
    assert capi.read_store(machine=False) == ("failed", "invalid_data", [])
    api.CertFreeCertificateContext.assert_called_once()
    api.CertCloseStore.assert_called_once()


def test_refuse_machine_and_root_on_alt(monkeypatch):
    monkeypatch.setattr(capi, "os", SimpleNamespace(name="posix", getuid=lambda: 0))
    assert capi.read_store(machine=True) == ("unavailable", "access_denied", [])
    assert capi.read_store(machine=False) == ("unavailable", "access_denied", [])


def test_native_limit(monkeypatch):
    monkeypatch.setattr(capi, "MAX_ENTRIES", 1)
    library(monkeypatch, [context(b"one"), context(b"two")])
    assert capi.read_store(machine=False) == ("failed", "limit_exceeded", [])


def test_timeout_and_interactive_guard(monkeypatch):
    runner = Mock(side_effect=subprocess.TimeoutExpired("synthetic", 30))
    monkeypatch.setattr(subprocess, "run", runner)
    assert worker.run_worker(machine=False, timeout=300).unpack() == ("failed", "timeout", [])
    assert runner.call_args.kwargs["timeout"] == 30
    assert runner.call_args.kwargs["stderr"] == subprocess.DEVNULL
    monkeypatch.setattr(worker, "_pipe", lambda stream, writing: io.BytesIO(worker._REQUEST))
    monkeypatch.setattr(worker, "read_store", lambda **kw: pytest.fail("service user read"))
    assert worker.worker_main(machine=False) == 1
    assert worker.worker_main(machine=False, user_session=lambda: False) == 1


def test_discovery_only_recent_authenticated_principals(monkeypatch):
    monkeypatch.setattr(providers, "sys", SimpleNamespace(platform="win32"))
    sessions = {"1": None, "2": None, "3": None}
    monkeypatch.setattr(providers, "_sessions", lambda: sessions)
    assert providers.discover()[1].collect() == ("unavailable", "access_denied", [])
    for session, principal in (("1", "os-a"), ("2", "os-b"), ("3", "os-a"), ("4", "stale")):
        assert ipc.sensor_frame(principal, session, ipc._POLL).lease is None
    scopes = providers.discover()
    assert [s.principal for s in scopes] == [None, "os-a", "os-b"]
    assert scopes[0].store == "windows_machine_my"
    assert scopes[1].store == scopes[2].store == "windows_user_my"
    assert "os-a" not in repr(scopes)
    sessions.clear()
    assert providers.discover()[1].collect() == ("unavailable", "no_session", [])


def test_missing_csp_and_uid_session_mismatch(monkeypatch):
    monkeypatch.setattr(providers, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(providers, "_sessions", lambda: {"c2": "42"})
    monkeypatch.setattr(providers, "CSP_LIBRARY", SimpleNamespace(is_file=lambda: False))
    ipc.sensor_frame("43", "c2", ipc._POLL)
    assert providers.discover()[0].principal is None
    ipc.sensor_frame("42", "c2", ipc._POLL)
    scope, = providers.discover()
    assert scope.store == "alt_user_my" and scope.principal == "42"
    assert scope.collect() == ("unsupported", "provider_missing", [])


def test_no_worker_without_active_collection():
    ipc._poll_once(lambda payload: ipc.sensor_frame("user", "1", payload).model_dump_json().encode())
    assert not ipc.is_certificate_frame(b"unrelated")


@pytest.mark.parametrize("count", [0, 1, 25, 500])
def test_sensor_to_core_round_trip_and_replay(monkeypatch, count):
    monkeypatch.setattr(ipc, "TIMEOUT", 3)
    entries = [capi._entry(context(str(index).encode()).contents) for index in range(count)]
    result = worker.Result(status="complete", reason=None, entries=entries)
    runner = Mock(return_value=result)
    monkeypatch.setattr(ipc, "run_worker", runner)
    packets = []

    def exchange(payload):
        assert len(payload) <= 16 * 1024
        if payload.startswith(ipc._PART):
            assert not ipc.sensor_frame("other", "1", payload).accepted
            assert not ipc.sensor_frame("user", "2", payload).accepted
            packets.append(payload)
        return ipc.sensor_frame("user", "1", payload).model_dump_json().encode()

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(providers.Scope("windows_user_my", "user").collect)
        deadline = monotonic() + 1
        while not ipc._pending and monotonic() < deadline:
            sleep(0.001)
        assert ipc.request_user("user") == ("failed", "incomplete", [])
        ipc._poll_once(exchange)
        assert future.result(timeout=1) == ("complete", None, entries)
    assert len(packets) == max(1, (count + 23) // 24)
    assert runner.call_count == 1 and runner.call_args.kwargs["machine"] is False
    assert not ipc.sensor_frame("user", "1", packets[0]).accepted


def test_unknown_field_or_non_null_display_fails_closed():
    for key in ("raw_data", "subject_display"):
        pending = ipc._Pending(monotonic() + 10)
        ipc._pending["user"] = pending
        reply = ipc.sensor_frame("user", "1", ipc._POLL)
        row = capi._entry(context().contents)
        row[key] = "forbidden"
        packet = ipc._PART + json.dumps(dict(
            entries=[row], lease=str(reply.lease), status="complete", reason=None, offset=0, total=1,
        )).encode()
        assert not ipc.sensor_frame("user", "1", packet).accepted
        assert pending.ready.is_set()
        assert pending.result == ("failed", "invalid_data", [])


def test_windows_listener_only_registers_authorized_identity(monkeypatch):
    from pc_agent.platform.windows import activity_api

    identity = SimpleNamespace(user_sid="os-a", token_session_id=3)
    authorize = Mock(side_effect=[activity_api.LocalIpcRejected(), identity])
    monkeypatch.setattr(activity_api, "authorize_pipe_client", authorize)
    args = dict(ingress=None, policy_provider=lambda: None, on_observation=lambda _: None)
    rejected = activity_api.handle_local_sensor_payload(object(), ipc._POLL, **args)
    assert rejected.error_code == "IDENTITY_MISMATCH"
    assert not ipc._recent
    authorized = activity_api.handle_local_sensor_payload(object(), ipc._POLL, **args)
    assert authorized.lease is None
    assert ipc.active_principals({"3": None}) == {"3": "os-a"}


def test_linux_listener_rechecks_peer_before_poll(monkeypatch):
    from pc_agent.platform.linux import sensor_listener as listener

    peer = SimpleNamespace(uid=42, session=SimpleNamespace(session_id="c3"))
    credentials = (123, 42, 42)
    connection = SimpleNamespace(getsockopt=lambda *_: struct.pack("iII", *credentials))
    monkeypatch.setattr(listener.socket, "SO_PEERCRED", 17, raising=False)
    monkeypatch.setattr(listener, "read_frame", lambda *_, **kw: ipc._POLL)
    monkeypatch.setattr(listener, "write_frame", Mock())
    monkeypatch.setattr(listener, "authenticate_connection", Mock(side_effect=[
        (peer, (124, 42, 42)), (peer, credentials),
    ]))
    server = listener.create_activity_listener(ingress=None, policy_provider=lambda: None, on_observation=lambda _: None)
    with pytest.raises(listener.LocalIpcRejected):
        server._handler(connection)
    assert not ipc._recent
    server._handler(connection)
    assert ipc.active_principals({"c3": "42"}) == {"c3": "42"}


@pytest.mark.skipif(not hasattr(c, "WinDLL"), reason="Windows crypt32")
def test_synthetic_gost_header_decodes_from_native_memory():
    # A dummy X.509 structure with no identity, usable key or signature.
    # CertCreateCertificateContext decodes only this byte array, with no store.
    def sequence(data):
        return bytes((0x30, len(data))) + data

    algorithm = sequence(bytes.fromhex("06 08 2a 85 03 07 01 01 03 02"))
    validity = sequence(b"\x17\x0d260101000000Z\x17\x0d270101000000Z")
    dummy = b"\x03\x02\x00\x01"
    tbs = sequence(
        b"\x02\x02\x00\x80" + algorithm + sequence(b"") + validity + sequence(b"") + sequence(algorithm + dummy)
    )
    der = sequence(tbs + algorithm + dummy)
    api = c.WinDLL("crypt32.dll", use_last_error=True, winmode=0x800)
    api.CertCreateCertificateContext.argtypes = [c.c_uint32, c.c_char_p, c.c_uint32]
    api.CertCreateCertificateContext.restype = c.POINTER(capi._Context)
    api.CertFreeCertificateContext.argtypes = [c.POINTER(capi._Context)]
    cert = api.CertCreateCertificateContext(1, der, len(der))
    assert cert
    try:
        row = capi._entry(cert.contents)
        assert row["serial_hex"] == "80"
        assert row["not_after"] == "2027-01-01T00:00:00Z"
        assert row["signature_algorithm_oid"] == "1.2.643.7.1.1.3.2"
        assert row["fingerprint_sha256"] == sha256(der).hexdigest()
    finally:
        api.CertFreeCertificateContext(cert)
