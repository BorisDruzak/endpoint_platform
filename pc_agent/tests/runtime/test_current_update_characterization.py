"""Executable baseline for the accepted ALT update and rollback runtime."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path

import pytest

from pc_agent import alt_update_installer, endpoint_gateway, gateway_update_runtime
from pc_agent.gateway_update_runtime import GatewayUpdateRuntime
from pc_agent.launcher import launcher_main
from pc_agent.update_adapter import EndpointRecommendation, RecommendationResult


_OPERATION_ID = "caa31a48-bf2f-4c1c-8b77-d1be77e12b4e"
_SHA256 = hashlib.sha256(b"verified ALT artifact").hexdigest()


@pytest.mark.asyncio
async def test_windows_pending_handoff_retries_only_the_fixed_updater(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stopped updater may be retried without terminating EndpointAgent."""
    from pc_agent.runtime import application
    from pc_agent.platform.windows import service_control

    starts: list[str] = []

    async def pending(_settings: object, _credential: str):
        from pc_agent.platform.windows.online_update_runtime import WindowsOnlineUpdateResult
        return WindowsOnlineUpdateResult("pending")

    async def no_startup_report(_settings: object, _credential: str) -> bool:
        return False

    async def stop_after_first_poll(_seconds: float) -> None:
        if not starts:
            assert 0 <= _seconds <= 15
            return
        raise asyncio.CancelledError

    monkeypatch.setattr(application, "_run_windows_update_check", pending)
    monkeypatch.setattr(application, "_run_windows_startup_report", no_startup_report)
    monkeypatch.setattr(
        service_control, "trigger_pending_updater", lambda: starts.append("updater")
    )

    from pc_agent.platform.windows.update_supervisor import WindowsRecoveryUpdateSupervisor
    with pytest.raises(asyncio.CancelledError):
        await WindowsRecoveryUpdateSupervisor(
            device_id="00000000-0000-4000-8000-000000000001",
            check=lambda: pending(object(), "credential"),
            report=lambda: no_startup_report(object(), "credential"),
            trigger=service_control.trigger_pending_updater,
            sleep=stop_after_first_poll,
        ).run()

    assert starts == ["updater"]


def _recommendation(
    *,
    artifact_url: str = "https://endpoint.sosnadmin.local/agent/v1/updates/artifacts/candidate.tar.gz",
) -> EndpointRecommendation:
    return EndpointRecommendation(
        operation_id=_OPERATION_ID,
        version="3.1.77-rc.1",
        platform="linux_amd64",
        channel="canary",
        artifact_url=artifact_url,
        artifact_name="candidate.tar.gz",
        archive_type="tar.gz",
        sha256=_SHA256,
        size=len(b"verified ALT artifact"),
        reason="scheduled_rollout",
    )


class _ArtifactResponse:
    def __init__(self, body: bytes, *, status: int = 200) -> None:
        self.status = status
        self.content = self
        self._body = body

    async def __aenter__(self) -> _ArtifactResponse:
        return self

    async def __aexit__(self, *_args: object) -> bool:
        return False

    async def iter_chunked(self, _size: int):
        yield self._body

    def raise_for_status(self) -> None:
        return None


class _ArtifactSession:
    def __init__(self, body: bytes, *, status: int = 200) -> None:
        self._response = _ArtifactResponse(body, status=status)
        self.requests: list[tuple[str, dict[str, object]]] = []

    def get(self, url: str, **kwargs: object) -> _ArtifactResponse:
        self.requests.append((url, kwargs))
        return self._response


@pytest.mark.asyncio
@pytest.mark.parametrize("failures", [1, 3])
@pytest.mark.parametrize("platform,archive", [("linux_amd64", "tar.gz"), ("windows_amd64", "zip")])
async def test_interrupted_transfer_retries_only_verified_bytes(tmp_path, monkeypatch, failures, platform, archive):
    import aiohttp
    from dataclasses import replace
    from unittest.mock import AsyncMock, call

    session = _ArtifactSession(b"verified ALT artifact")
    destination = tmp_path / f"candidate.{archive}"
    sleep = AsyncMock()
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")
    monkeypatch.setattr(endpoint_gateway.asyncio, "sleep", sleep)

    async def stream(_size):
        if len(session.requests) <= failures:
            yield b"partial"
            raise aiohttp.ServerDisconnectedError()
        yield b"verified ALT artifact"

    monkeypatch.setattr(session._response, "iter_chunked", stream)
    item = replace(_recommendation(), platform=platform, archive_type=archive, artifact_name=destination.name)
    download = endpoint_gateway._download_gateway_artifact(session, item, destination)
    if failures == 3:
        with pytest.raises(aiohttp.ServerDisconnectedError):
            await download
        assert not destination.exists()
    else:
        await download
        assert destination.read_bytes() == b"verified ALT artifact"
    assert sleep.await_args_list == [call(2), call(8)][:failures]
    assert len(session.requests) == min(failures + 1, 3)
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["capacity", "file_fsync"])
async def test_gateway_disk_failure_prevents_artifact_publication(tmp_path, monkeypatch, failure):
    import errno
    import shutil
    from types import SimpleNamespace
    session = _ArtifactSession(b"verified ALT artifact")
    destination = tmp_path / "candidate.tar.gz"
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")
    if failure == "capacity":
        monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
    else:
        def full(*_):
            raise OSError(errno.ENOSPC, "private/path")
        monkeypatch.setattr(endpoint_gateway.os, "fsync", full)
    with pytest.raises(OSError):
        await endpoint_gateway._download_gateway_artifact(session, _recommendation(), destination)
    assert not destination.exists()
    assert not (tmp_path / ".candidate.tar.gz.tmp").exists()
    if failure == "capacity":
        assert session.requests == []


@pytest.mark.asyncio
async def test_gateway_download_accepts_only_endpoint_artifacts_with_matching_digest_and_size(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A redirected origin or integrity mismatch must never leave a staged artifact."""
    session = _ArtifactSession(b"verified ALT artifact")
    destination = tmp_path / "updates" / "candidate.tar.gz"
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")

    digest, size = await endpoint_gateway._download_gateway_artifact(
        session, _recommendation(), destination
    )

    assert (digest, size) == (_SHA256, len(b"verified ALT artifact"))
    assert destination.read_bytes() == b"verified ALT artifact"
    assert session.requests == [
        (
            "https://endpoint.sosnadmin.local/agent/v1/updates/artifacts/candidate.tar.gz",
            {
                "headers": {"Authorization": "Bearer device-token"},
                "allow_redirects": False,
                "timeout": endpoint_gateway._CORE_ARTIFACT_TIMEOUT,
            },
        )
    ]

    with pytest.raises(ValueError, match="Endpoint origin"):
        await endpoint_gateway._download_gateway_artifact(
            session,
            _recommendation(
                artifact_url="https://downloads.example.test/candidate.tar.gz"
            ),
            tmp_path / "outside-origin.tar.gz",
        )
    assert len(session.requests) == 1

    with pytest.raises(ValueError, match="integrity mismatch"):
        await endpoint_gateway._download_gateway_artifact(
            session,
            EndpointRecommendation(**{**_recommendation().__dict__, "size": 1}),
            tmp_path / "wrong-size.tar.gz",
        )
    assert len(session.requests) == 2  # A digest/size failure is never retried.
    assert not (tmp_path / ".wrong-size.tar.gz.tmp").exists()
    assert not (tmp_path / "wrong-size.tar.gz").exists()


@pytest.mark.asyncio
async def test_gateway_artifact_download_disables_redirects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A controller redirect must not get a chance to send the bearer to another host."""
    session = _ArtifactSession(b"verified ALT artifact")
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")

    await endpoint_gateway._download_gateway_artifact(
        session, _recommendation(), tmp_path / "candidate.tar.gz"
    )

    assert session.requests == [
        (
            "https://endpoint.sosnadmin.local/agent/v1/updates/artifacts/candidate.tar.gz",
            {
                "headers": {"Authorization": "Bearer device-token"},
                "allow_redirects": False,
                "timeout": endpoint_gateway._CORE_ARTIFACT_TIMEOUT,
            },
        )
    ]


@pytest.mark.asyncio
async def test_gateway_artifact_download_rejects_redirect_without_following_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A redirect response is rejected before a second host can receive the bearer."""
    session = _ArtifactSession(b"", status=302)
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")

    with pytest.raises(ValueError, match="unavailable"):
        await endpoint_gateway._download_gateway_artifact(
            session, _recommendation(), tmp_path / "redirected.tar.gz"
        )

    assert session.requests == [
        (
            "https://endpoint.sosnadmin.local/agent/v1/updates/artifacts/candidate.tar.gz",
            {
                "headers": {"Authorization": "Bearer device-token"},
                "allow_redirects": False,
                "timeout": endpoint_gateway._CORE_ARTIFACT_TIMEOUT,
            },
        )
    ]
    assert not (tmp_path / "redirected.tar.gz").exists()


@pytest.mark.asyncio
async def test_gateway_artifact_download_rejects_a_non_https_configured_origin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A configuration regression to HTTP must fail before any artifact request."""
    session = _ArtifactSession(b"verified ALT artifact")
    monkeypatch.setattr(endpoint_gateway, "_ORIGIN", "http://endpoint.sosnadmin.local")
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")

    with pytest.raises(ValueError, match="HTTPS"):
        await endpoint_gateway._download_gateway_artifact(
            session,
            _recommendation(),
            tmp_path / "candidate.tar.gz",
        )

    assert session.requests == []


@pytest.mark.asyncio
async def test_gateway_artifact_download_rejects_sha256_mismatch_even_when_size_matches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An altered artifact with the expected byte count must not be published."""
    session = _ArtifactSession(b"verified ALT artifact")
    monkeypatch.setattr(endpoint_gateway, "_credential", lambda: "device-token")
    recommendation = EndpointRecommendation(
        **{**_recommendation().__dict__, "sha256": "0" * 64}
    )

    with pytest.raises(ValueError, match="integrity mismatch"):
        await endpoint_gateway._download_gateway_artifact(
            session, recommendation, tmp_path / "wrong-sha.tar.gz"
        )

    assert not (tmp_path / "wrong-sha.tar.gz").exists()
    assert not (tmp_path / ".wrong-sha.tar.gz.tmp").exists()


def test_gateway_reads_only_a_strict_immutable_alt_selector(tmp_path: Path) -> None:
    """A legacy selector shape cannot supply the active ALT release version."""
    selector = tmp_path / "current.json"
    selector.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "feedface",
                "version": "3.1.76",
            }
        ),
        encoding="utf-8",
    )

    assert endpoint_gateway.read_gateway_current_version(selector) == "3.1.76"

    selector.write_text(
        json.dumps({"version": "3.1.76", "previous": "3.1.75"}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="ALT release selector"):
        endpoint_gateway.read_gateway_current_version(selector)


class _UpdateAdapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def fetch_recommendation(
        self, *, platform: str, channel: str
    ) -> RecommendationResult:
        self.calls.append((platform, channel))
        return RecommendationResult("endpoint", _recommendation(), False, None)

    async def acknowledge(self, operation_id: str, status: str) -> bool:
        self.calls.append((operation_id, status))
        return True

    def prepare_scheduled_handoff(
        self, operation_id: str, *, assigned_version: str, rollback_version: str
    ) -> bool:
        self.calls.append(
            (operation_id, f"scheduled:{assigned_version}:{rollback_version}")
        )
        return True

    async def retry_scheduled_acknowledgement(self, operation_id: str) -> bool:
        self.calls.append((operation_id, "scheduled_retry"))
        return True

    async def report_terminal(
        self, operation_id: str, *, status: str, reported_version: str, safe_code: str
    ) -> bool:
        self.calls.append((operation_id, f"{status}:{reported_version}:{safe_code}"))
        return True


@pytest.mark.asyncio
async def test_gateway_stages_an_atomic_pending_update(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A controlled update exit is permitted only after durable pending state exists."""
    adapter = _UpdateAdapter()
    replace_events: list[tuple[str, str, bool, bool, dict[str, object]]] = []
    original_replace = os.replace

    def observe_pending_replace(source: Path, target: Path) -> None:
        source, target = Path(source), Path(target)
        if target.name == "pending_alt_update.json":
            assert adapter.calls[-1] == (_OPERATION_ID, "scheduled:3.1.77-rc.1:3.1.76")
            replace_events.append(
                (
                    source.name,
                    target.name,
                    source.exists(),
                    target.exists(),
                    json.loads(source.read_text(encoding="utf-8")),
                )
            )
        return original_replace(source, target)

    monkeypatch.setattr(os, "replace", observe_pending_replace)

    async def download(
        item: EndpointRecommendation, destination: Path
    ) -> tuple[str, int]:
        destination.write_bytes(b"verified ALT artifact")
        return item.sha256, item.size

    runtime = GatewayUpdateRuntime(
        adapter=adapter,
        data_root=tmp_path,
        current_version="3.1.76",
        download=download,
    )

    assert (await runtime.run_once()).status == "scheduled"
    pending_path = tmp_path / "updates" / "pending_alt_update.json"
    assert json.loads(pending_path.read_text(encoding="utf-8")) == {
        "archive_type": "tar.gz",
        "artifact_path": str(
            tmp_path
            / "updates"
            / "downloads"
            / "build-3.1.77-rc.1-caa31a48-bf2f-4c1c-8b77-d1be77e12b4e.tar.gz"
        ),
        "channel": "canary",
        "operation_id": _OPERATION_ID,
        "requested_by": "gateway",
        "requested_reason": "scheduled_rollout",
        "sha256": _SHA256,
        "size": len(b"verified ALT artifact"),
        "target": "linux_amd64",
        "version": "3.1.77-rc.1",
    }
    assert not list(pending_path.parent.glob(".pending_alt_update.json.*.tmp"))
    assert len(replace_events) == 1
    assert replace_events[0][0].startswith(".pending_alt_update.json.")
    assert replace_events == [
        (
            replace_events[0][0],
            "pending_alt_update.json",
            True,
            False,
            json.loads(pending_path.read_text(encoding="utf-8")),
        )
    ]

    assert adapter.calls == [
        ("linux_amd64", "canary"),
        (_OPERATION_ID, "requested"),
        (_OPERATION_ID, "scheduled:3.1.77-rc.1:3.1.76"),
        (_OPERATION_ID, "scheduled_retry"),
    ]


@pytest.mark.asyncio
async def test_gateway_reports_startup_outcome_after_retrying_scheduled_ack(
    tmp_path: Path,
) -> None:
    """An applied update is reported only after restart-derived local history exists."""
    adapter = _UpdateAdapter()
    (tmp_path / "updates").mkdir(parents=True)
    (tmp_path / "updates" / "update_history.json").write_text(
        json.dumps(
            [{"operation_id": _OPERATION_ID, "success": True, "version": "3.1.77-rc.1"}]
        ),
        encoding="utf-8",
    )
    runtime = GatewayUpdateRuntime(
        adapter=adapter,
        data_root=tmp_path,
        current_version="3.1.77-rc.1",
        download=lambda *_args: pytest.fail("startup reporting must not download"),
        startup_stable=lambda: True,
    )
    assert await runtime.report_startup_outcome() is True
    assert adapter.calls == [
        (_OPERATION_ID, "scheduled_retry"),
        (_OPERATION_ID, "applied:3.1.77-rc.1:post_restart_handshake_confirmed"),
    ]


def test_alt_root_worker_uses_the_durable_pending_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The unprivileged ALT agent delegates publication to the root update worker."""
    monkeypatch.setenv("ENDPOINT_AGENT_ALT_UPDATE_MODE", "1")
    pending_path = tmp_path / "data" / "updates" / "pending_alt_update.json"
    pending_path.parent.mkdir(parents=True)
    pending_path.write_text("{}", encoding="utf-8")
    selected_pending, _installer = launcher_main.select_update_installation(
        data_root=tmp_path / "data"
    )
    assert selected_pending == pending_path
    assert (
        launcher_main.pending_update_requires_privileged_worker(
            data_root=tmp_path / "data"
        )
        is True
    )


@pytest.mark.skipif(os.name != "posix", reason="ALT rollback requires POSIX descriptor mode contracts")
def test_alt_rollback_can_select_an_existing_immutable_release(
    tmp_path: Path,
) -> None:
    """Only the root worker may restore the previous manifest-verified release."""
    install_root = tmp_path / "install"
    release = install_root / "versions" / "3.1.76"
    binary = release / "endpoint-agent" / "endpoint-agent"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"accepted")
    binary.chmod(0o755)
    manifest_path = release / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "deadbeef",
                "version": "3.1.76",
                "files": [
                    {
                        "path": "endpoint-agent/endpoint-agent",
                        "sha256": hashlib.sha256(b"accepted").hexdigest(),
                        "mode": "0755",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    current_path = install_root / "current.json"
    current_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "feedface",
                "version": "3.1.77-rc.1",
            }
        ),
        encoding="utf-8",
    )
    (install_root / "previous.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "deadbeef",
                "version": "3.1.76",
            }
        ),
        encoding="utf-8",
    )
    data_root = tmp_path / "data"
    request = data_root / "updates" / "rollback-request.json"
    request.parent.mkdir(parents=True)
    request.write_text(
        json.dumps(
            {
                "crashed_source_revision": "feedface",
                "crashed_version": "3.1.77-rc.1",
                "rollback_source_revision": "deadbeef",
                "rollback_version": "3.1.76",
                "schema_version": "endpoint_alt_rollback_request_v1",
            }
        ),
        encoding="utf-8",
    )
    request.chmod(0o600)

    assert alt_update_installer.apply_alt_rollback(install_root, data_root) == (
        True,
        "3.1.76",
    )

    assert json.loads(current_path.read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "deadbeef",
        "version": "3.1.76",
    }


@pytest.mark.asyncio
async def test_artifact_request_uses_own_transfer_budget(tmp_path):
    session = _ArtifactSession(b"verified ALT artifact")
    await endpoint_gateway._download_gateway_artifact(
        session, _recommendation(), tmp_path / "candidate.tar.gz",
        credential_source=lambda: "test-bearer",
    )
    timeout = session.requests[0][1]["timeout"]
    assert timeout.total > 120
    assert timeout.connect <= 20
    assert timeout.sock_read <= 20


@pytest.mark.parametrize("stalled", [False, True])
@pytest.mark.asyncio
async def test_artifact_stream_uses_transfer_deadlines(tmp_path, monkeypatch, stalled):
    from dataclasses import replace
    from io import BytesIO
    from socket import AF_INET, SOCK_STREAM, socket
    from zipfile import ZipFile

    import aiohttp
    from aiohttp import web

    duration = float(os.getenv("ENDPOINT_TEST_SLOW_ARTIFACT_SECONDS", "0.4"))
    production_deadlines = duration > 20
    control = 20.0 if production_deadlines else duration / 2
    if stalled and not production_deadlines:
        monkeypatch.setattr(endpoint_gateway, "_CORE_ARTIFACT_TIMEOUT", aiohttp.ClientTimeout(
            total=2.0, connect=1.0, sock_read=0.15,
        ))
    idle_timeout = endpoint_gateway._CORE_ARTIFACT_TIMEOUT.sock_read
    core_payload = b"synthetic Core for stream verification"
    archive = BytesIO()
    with ZipFile(archive, "w") as core_zip:
        core_zip.writestr("EndpointCore.exe", core_payload)
    data = archive.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    release_peer = asyncio.Event()
    server_tls, client_tls = _loopback_artifact_tls(tmp_path)

    async def stream(request):
        response = web.StreamResponse()
        await response.prepare(request)
        await response.write(data[:1])
        if stalled:
            await release_peer.wait()
        else:
            for chunk in (data[1:8], data[8:]):
                await asyncio.sleep(duration / 2)
                await response.write(chunk)
        return response

    app = web.Application()
    app.router.add_get("/artifact", stream)
    runner = web.AppRunner(app)
    with socket(AF_INET, SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        await runner.setup()
        origin = f"https://127.0.0.1:{port}"
        item = replace(_recommendation(), artifact_url=f"{origin}/artifact", sha256=digest, size=len(data))
        destination = tmp_path / "EndpointCore.zip"
        try:
            await web.SockSite(runner, listener, ssl_context=server_tls).start()
            async with aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=client_tls), timeout=aiohttp.ClientTimeout(total=control),
            ) as session:
                download = endpoint_gateway._download_gateway_artifact(
                    session, item, destination, endpoint_origin=origin, credential_source=lambda: "test",
                )
                loop = asyncio.get_running_loop()
                started = loop.time()
                if stalled:
                    with pytest.raises(aiohttp.SocketTimeoutError):
                        await asyncio.wait_for(download, timeout=idle_timeout + 3)
                    assert loop.time() - started >= idle_timeout
                    assert not destination.exists()
                else:
                    assert await asyncio.wait_for(download, timeout=duration + 5) == (digest, len(data))
                    assert loop.time() - started > control
                    assert destination.read_bytes() == data
                    with ZipFile(destination) as downloaded:
                        assert downloaded.read("EndpointCore.exe") == core_payload
                assert not list(tmp_path.glob(".*.tmp"))
        finally:
            release_peer.set()
            await runner.cleanup()


def _loopback_artifact_tls(tmp_path):
    import ssl
    from datetime import UTC, datetime, timedelta
    from ipaddress import IPv4Address

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_file, key_file)
    return server, ssl.create_default_context(cafile=str(cert_file))
