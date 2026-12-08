"""Immutable ALT update bundle application contracts."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from pc_agent import alt_update_installer
from pc_agent.alt_update_installer import apply_alt_update

pytestmark = pytest.mark.skipif(os.name != "posix", reason="ALT native POSIX ownership and file modes")


_OPERATION_ID = "caa31a48-bf2f-4f1c-8b77-d1be77e12b4e"


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_bundle(
    path: Path,
    *,
    version: str = "3.1.77-rc.1",
    source_revision: str = "feedface",
    corrupt_manifest: bool = False,
    layout: str = "legacy",
    mode_overrides: dict[str, int] | None = None,
    long_payload_path: bool = False,
) -> None:
    if layout == "legacy":
        files = {
            "launcher": (b"launcher", 0o755),
            "pc_agent/pc_agent": (b"agent", 0o755),
        }
    elif layout == "headless":
        files = {
            "endpoint-agent/_internal/runtime.dat": (b"runtime", 0o644),
            "endpoint-agent/endpoint-agent": (b"headless", 0o755),
        }
    elif layout == "mixed":
        files = {
            "launcher": (b"launcher", 0o755),
            "pc_agent/pc_agent": (b"agent", 0o755),
            "endpoint-agent/endpoint-agent": (b"headless", 0o755),
        }
    else:
        raise AssertionError("unknown fixture layout")
    if long_payload_path:
        files[f"pc_agent/{'x' * 120}.dat"] = (b"data", 0o644)
    if mode_overrides:
        files = {
            name: (value, mode_overrides.get(name, mode))
            for name, (value, mode) in files.items()
        }
    manifest_files = [
        {
            "path": name,
            "sha256": "0" * 64
            if corrupt_manifest and name == "pc_agent/pc_agent"
            else _sha256(value),
            "mode": f"{mode:04o}",
        }
        for name, (value, mode) in sorted(files.items())
    ]
    manifest = json.dumps(
        {
            "schema_version": 1,
            "version": version,
            "source_revision": source_revision,
            "files": manifest_files,
        },
        separators=(",", ":"),
    ).encode()
    with tarfile.open(path, "w:gz") as archive:
        for name, (value, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(value)
            info.mode = mode
            archive.addfile(info, io.BytesIO(value))
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(manifest))


@pytest.fixture(autouse=True)
def local_ota_authorization(request, monkeypatch):
    if request.node.name.startswith("test_alt_publisher_"):
        return

    def authorized(payload):
        with tarfile.open(payload["artifact_path"], "r:gz") as bundle:
            stream = bundle.extractfile("manifest.json")
            assert stream is not None
            return json.load(stream)["source_revision"]

    monkeypatch.setattr(alt_update_installer, "_authorized_source_revision", authorized)


def test_headless_alt_update_selects_task8_layout_without_replacing_stable_launcher(
    tmp_path: Path,
) -> None:
    """Requiring a launcher inside every release would reject the Task 8 artifact."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    stable_launcher = install_root / "launcher"
    stable_launcher.write_bytes(b"stable-launcher")
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="headless")

    ok, version = apply_alt_update(
        install_root, data_root, _pending(data_root, artifact)
    )

    assert (ok, version) == (True, "3.1.77-rc.1")
    selected = install_root / "versions" / "3.1.77-rc.1"
    assert (selected / "endpoint-agent" / "endpoint-agent").read_bytes() == b"headless"
    assert stable_launcher.read_bytes() == b"stable-launcher"
    assert json.loads((install_root / "current.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "feedface",
        "version": "3.1.77-rc.1",
    }


def test_alt_update_rejects_a_mixed_legacy_and_headless_release_shape(
    tmp_path: Path,
) -> None:
    """A mixed tree must not let the launcher select an unintended entrypoint."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="mixed")

    ok, _ = apply_alt_update(install_root, data_root, _pending(data_root, artifact))

    assert ok is False
    assert (
        json.loads((install_root / "current.json").read_text(encoding="utf-8"))[
            "version"
        ]
        == "3.1.76"
    )
    assert not (install_root / "versions" / "3.1.77-rc.1").exists()


def _pending(
    data_root: Path,
    artifact: Path,
    *,
    version: str = "3.1.77-rc.1",
    operation_id: str = _OPERATION_ID,
) -> Path:
    payload = {
        "archive_type": "tar.gz",
        "artifact_path": str(artifact),
        "channel": "canary",
        "operation_id": operation_id,
        "requested_by": "gateway",
        "requested_reason": "scheduled_rollout",
        "sha256": _sha256(artifact.read_bytes()),
        "size": artifact.stat().st_size,
        "target": "linux_amd64",
        "version": version,
    }
    path = data_root / "updates" / "pending_alt_update.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    ("payload_path", "mode"),
    [
        ("endpoint-agent/_internal/runtime.dat", 0o666),
        ("endpoint-agent/endpoint-agent", 0o777),
        ("endpoint-agent/_internal/runtime.dat", 0o757),
        ("endpoint-agent/endpoint-agent", 0o644),
    ],
)
def test_alt_update_rejects_unsafe_or_noncanonical_payload_modes_before_publication(
    tmp_path: Path, payload_path: str, mode: int
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(
        artifact,
        layout="headless",
        mode_overrides={payload_path: mode},
    )

    ok, _ = apply_alt_update(install_root, data_root, _pending(data_root, artifact))

    assert ok is False
    assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"
    assert not (install_root / "versions" / "3.1.77-rc.1").exists()


def test_invalid_pending_leaf_is_consumed_when_failure_destination_is_a_directory(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    updates = data_root / "updates"
    updates.mkdir(parents=True)
    pending = updates / "pending_alt_update.json"
    pending.mkdir()
    failure = updates / "last_failed_alt_update.json"
    failure.mkdir()

    ok, _ = apply_alt_update(install_root, data_root, pending)

    assert ok is False
    assert not pending.exists()
    assert failure.is_file() and not failure.is_symlink()
    assert json.loads(failure.read_text())["reason"] == "invalid_alt_pending_update"


def test_update_history_symlink_is_not_followed_or_incorporated(tmp_path: Path) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="headless")
    external = tmp_path / "external-history.json"
    external.write_text('[{"attacker":"history"}]')
    history = data_root / "updates" / "update_history.json"
    try:
        history.symlink_to(external)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    ok, _ = apply_alt_update(install_root, data_root, _pending(data_root, artifact))

    assert ok is True
    assert external.read_text() == '[{"attacker":"history"}]'
    assert history.is_file() and not history.is_symlink()
    assert json.loads(history.read_text()) == [
        {
            "operation_id": _OPERATION_ID,
            "previous_version": "3.1.76",
            "success": True,
            "version": "3.1.77-rc.1",
        }
    ]


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode recovery")
def test_update_recovers_a_valid_candidate_left_with_staging_directory_mode(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="headless")
    target = install_root / "versions" / "3.1.77-rc.1"
    (target / "endpoint-agent" / "_internal").mkdir(parents=True)
    (target / "endpoint-agent" / "endpoint-agent").write_bytes(b"headless")
    (target / "endpoint-agent" / "endpoint-agent").chmod(0o755)
    (target / "endpoint-agent" / "_internal" / "runtime.dat").write_bytes(
        b"runtime"
    )
    (target / "endpoint-agent" / "_internal" / "runtime.dat").chmod(0o644)
    (target / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "version": "3.1.77-rc.1",
                "source_revision": "feedface",
                "files": [
                    {
                        "path": "endpoint-agent/_internal/runtime.dat",
                        "sha256": _sha256(b"runtime"),
                        "mode": "0644",
                    },
                    {
                        "path": "endpoint-agent/endpoint-agent",
                        "sha256": _sha256(b"headless"),
                        "mode": "0755",
                    },
                ],
            },
            separators=(",", ":"),
        )
    )
    target.chmod(0o700)

    ok, version = apply_alt_update(install_root, data_root, _pending(data_root, artifact))

    assert (ok, version) == (True, "3.1.77-rc.1")
    assert json.loads((install_root / "current.json").read_text())["version"] == (
        "3.1.77-rc.1"
    )


def test_update_fsyncs_final_release_before_selector_and_retries_interruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="headless")
    pending = _pending(data_root, artifact)
    calls: list[Path] = []

    def interrupt_once(release: Path) -> None:
        calls.append(release)
        if release.name == "3.1.77-rc.1" and calls.count(release) == 1:
            raise OSError("simulated interruption after final release rename")

    monkeypatch.setattr(
        alt_update_installer, "_fsync_release_tree", interrupt_once, raising=False
    )

    assert apply_alt_update(install_root, data_root, pending)[0] is False
    assert pending.exists()
    assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"
    assert apply_alt_update(install_root, data_root, pending) == (True, "3.1.77-rc.1")
    assert calls == [
        install_root / "versions" / "_alt_update_staging" / calls[0].name,
        install_root / "versions" / "3.1.77-rc.1",
        install_root / "versions" / "3.1.77-rc.1",
    ]


@pytest.mark.parametrize("commit_point", ["release_fsync", "parent_fsync", "selector"])
def test_durable_candidate_faults_preserve_pending_until_selector_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commit_point: str
) -> None:
    """Each post-rename interruption must replay instead of archiving a valid request."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    candidate = install_root / "versions" / "3.1.77-rc.1"
    interrupted = False

    if commit_point == "release_fsync":
        original = alt_update_installer._fsync_release_tree

        def fail_once(path: Path) -> None:
            nonlocal interrupted
            if path == candidate and not interrupted:
                interrupted = True
                raise OSError("injected release fsync failure")
            original(path)

        monkeypatch.setattr(alt_update_installer, "_fsync_release_tree", fail_once)
    elif commit_point == "parent_fsync":
        original = alt_update_installer._fsync_directory

        def fail_once(path: Path) -> None:
            nonlocal interrupted
            if path == candidate.parent and candidate.exists() and not interrupted:
                interrupted = True
                raise OSError("injected release-parent fsync failure")
            original(path)

        monkeypatch.setattr(alt_update_installer, "_fsync_directory", fail_once)
    else:
        original = alt_update_installer._write_selector

        def fail_once(path: Path, manifest: object) -> None:
            nonlocal interrupted
            if path.name == "current.json" and not interrupted:
                interrupted = True
                raise OSError("injected selector publication failure")
            original(path, manifest)

        monkeypatch.setattr(alt_update_installer, "_write_selector", fail_once)

    assert apply_alt_update(install_root, data_root, pending)[0] is False
    assert interrupted
    assert pending.exists()
    assert json.loads((install_root / "current.json").read_text()) == {
        "schema_version": 1,
        "source_revision": "deadbeef",
        "version": "3.1.76",
    }
    assert apply_alt_update(install_root, data_root, pending) == (True, "3.1.77-rc.1")


def test_staging_release_is_verified_before_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    verified_staging = False
    original_verify = alt_update_installer._verify_existing_release
    original_move = alt_update_installer.shutil.move

    def record_verified(path: Path, manifest: object) -> None:
        nonlocal verified_staging
        if "_alt_update_staging" in path.parts:
            verified_staging = True
        original_verify(path, manifest)

    def reject_unverified_move(source: str, destination: str) -> str:
        assert verified_staging
        return original_move(source, destination)

    monkeypatch.setattr(alt_update_installer, "_verify_existing_release", record_verified)
    monkeypatch.setattr(alt_update_installer.shutil, "move", reject_unverified_move)

    assert apply_alt_update(
        install_root, data_root, _pending(data_root, artifact)
    ) == (True, "3.1.77-rc.1")


def test_update_quarantines_incomplete_candidate_then_publishes_verified_bundle(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, layout="headless")
    target = install_root / "versions" / "3.1.77-rc.1"
    target.mkdir(parents=True)
    (target / "poisoned").write_text("incomplete", encoding="utf-8")

    assert apply_alt_update(
        install_root, data_root, _pending(data_root, artifact)
    ) == (True, "3.1.77-rc.1")
    assert (target / "endpoint-agent" / "endpoint-agent").read_bytes() == b"headless"
    assert any(
        candidate.is_dir() and (candidate / "poisoned").exists()
        for candidate in (install_root / "versions").glob(".rejected-3.1.77-rc.1.*")
    )


def test_pending_symlink_is_consumed_without_reading_its_target(tmp_path: Path) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    updates = data_root / "updates"
    updates.mkdir(parents=True)
    external = tmp_path / "external-pending.json"
    external.write_text('{"attacker":true}', encoding="utf-8")
    pending = updates / "pending_alt_update.json"
    try:
        pending.symlink_to(external)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    ok, _ = apply_alt_update(install_root, data_root, pending)

    assert ok is False
    assert external.read_text(encoding="utf-8") == '{"attacker":true}'
    assert not pending.exists()
    assert (updates / "last_failed_alt_update.json").is_file()


def test_hostile_updates_parent_is_repaired_and_pending_is_terminal(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    data_root.mkdir()
    external = tmp_path / "external-updates"
    external.mkdir()
    updates = data_root / "updates"
    try:
        updates.symlink_to(external, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    ok, _ = apply_alt_update(install_root, data_root, updates / "pending_alt_update.json")

    assert ok is False
    assert updates.is_dir() and not updates.is_symlink()
    assert not list(external.iterdir())
    assert (updates / "last_failed_alt_update.json").is_file()


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO semantics")
def test_history_fifo_is_quarantined_without_blocking_update(tmp_path: Path) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    _pending(data_root, artifact)
    history = data_root / "updates" / "update_history.json"
    os.mkfifo(history)

    assert apply_alt_update(install_root, data_root, data_root / "updates" / "pending_alt_update.json") == (
        True,
        "3.1.77-rc.1",
    )
    assert history.is_file() and not history.is_symlink()


def _initial_selector(install_root: Path) -> None:
    (install_root / "versions" / "3.1.76" / "pc_agent").mkdir(parents=True)
    launcher = install_root / "versions" / "3.1.76" / "launcher"
    launcher.write_bytes(b"old-launcher")
    launcher.chmod(0o755)
    binary = install_root / "versions" / "3.1.76" / "pc_agent" / "pc_agent"
    binary.write_bytes(b"old-agent")
    binary.chmod(0o755)
    (install_root / "versions" / "3.1.76" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "version": "3.1.76",
                "source_revision": "deadbeef",
                "files": [
                    {
                        "path": "launcher",
                        "sha256": _sha256(b"old-launcher"),
                        "mode": "0755",
                    },
                    {
                        "path": "pc_agent/pc_agent",
                        "sha256": _sha256(b"old-agent"),
                        "mode": "0755",
                    },
                ],
            },
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    (install_root / "current.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "deadbeef",
                "version": "3.1.76",
            }
        ),
        encoding="utf-8",
    )


def test_valid_alt_update_preserves_selector_schema_and_prior_release(
    tmp_path: Path, monkeypatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)

    chmod_calls: list[tuple[Path, int]] = []
    original_chmod = alt_update_installer.os.chmod

    def capture_chmod(path: str | Path, mode: int, **kwargs) -> None:
        chmod_calls.append((Path(path), mode))
        original_chmod(path, mode, **kwargs)

    monkeypatch.setattr(alt_update_installer.os, "chmod", capture_chmod)

    ok, version = apply_alt_update(
        install_root, data_root, _pending(data_root, artifact)
    )

    assert (ok, version) == (True, "3.1.77-rc.1")
    assert json.loads((install_root / "current.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "feedface",
        "version": "3.1.77-rc.1",
    }
    assert (
        install_root / "versions" / "3.1.76" / "pc_agent" / "pc_agent"
    ).read_bytes() == b"old-agent"
    history = json.loads(
        (data_root / "updates" / "update_history.json").read_text(encoding="utf-8")
    )
    assert history == [
        {
            "operation_id": _OPERATION_ID,
            "previous_version": "3.1.76",
            "success": True,
            "version": "3.1.77-rc.1",
        }
    ]
    assert (install_root / "versions" / "3.1.77-rc.1", 0o755) in chmod_calls
    assert (
        install_root / "versions" / "3.1.77-rc.1" / "pc_agent",
        0o755,
    ) in chmod_calls
    assert json.loads((install_root / "previous.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "deadbeef",
        "version": "3.1.76",
    }


def _write_rollback_request(
    data_root: Path,
    *,
    crashed_version: str = "3.1.78",
    crashed_revision: str = "badheadless",
    rollback_version: str = "3.1.77",
    rollback_revision: str = "acceptedheadless",
) -> Path:
    request = data_root / "updates" / "rollback-request.json"
    request.parent.mkdir(parents=True, exist_ok=True)
    request.write_text(
        json.dumps(
            {
                "crashed_source_revision": crashed_revision,
                "crashed_version": crashed_version,
                "rollback_source_revision": rollback_revision,
                "rollback_version": rollback_version,
                "schema_version": "endpoint_alt_rollback_request_v1",
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    request.chmod(0o600)
    return request


def _select_two_headless_releases(install_root: Path, data_root: Path) -> None:
    _initial_selector(install_root)
    for version, revision, name in (
        ("3.1.77", "acceptedheadless", "accepted.tar.gz"),
        ("3.1.78", "badheadless", "bad.tar.gz"),
    ):
        artifact = data_root / "updates" / "downloads" / name
        artifact.parent.mkdir(parents=True, exist_ok=True)
        _write_bundle(
            artifact, version=version, source_revision=revision, layout="headless"
        )
        ok, selected = apply_alt_update(
            install_root,
            data_root,
            _pending(data_root, artifact, version=version),
        )
        assert (ok, selected) == (True, version)


def test_root_worker_rolls_bad_headless_release_back_to_verified_previous_headless(
    tmp_path: Path,
) -> None:
    """A worker that trusts history or skips the release manifest can select bad code."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = _write_rollback_request(data_root)

    ok, version = alt_update_installer.apply_alt_rollback(install_root, data_root)

    assert (ok, version) == (True, "3.1.77")
    assert json.loads((install_root / "current.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "acceptedheadless",
        "version": "3.1.77",
    }
    assert not request.exists()
    assert not (install_root / "previous.json").exists()
    marker = json.loads(
        (data_root / "updates" / "last_failed_launch.json").read_text(encoding="utf-8")
    )
    assert marker == {
        "crashed_version": "3.1.78",
        "reason": "startup_crash_rollback",
        "rollback_version": "3.1.77",
    }


def test_root_worker_rejects_request_for_release_other_than_root_previous(
    tmp_path: Path,
) -> None:
    """A service-writable request must not choose an arbitrary installed release."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    original = (install_root / "current.json").read_bytes()
    _write_rollback_request(
        data_root,
        rollback_version="3.1.76",
        rollback_revision="deadbeef",
    )

    ok, reason = alt_update_installer.apply_alt_rollback(install_root, data_root)

    assert (ok, reason) == (False, "ValueError")
    assert (install_root / "current.json").read_bytes() == original
    assert (data_root / "updates" / "last_failed_alt_rollback_request.json").is_file()


def test_root_worker_rejects_tampered_previous_release_without_selector_change(
    tmp_path: Path,
) -> None:
    """Matching selector strings are insufficient when immutable bytes changed."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    original = (install_root / "current.json").read_bytes()
    previous_binary = (
        install_root / "versions" / "3.1.77" / "endpoint-agent" / "endpoint-agent"
    )
    previous_binary.write_bytes(b"tampered")
    _write_rollback_request(data_root)

    ok, reason = alt_update_installer.apply_alt_rollback(install_root, data_root)

    assert (ok, reason) == (False, "ValueError")
    assert (install_root / "current.json").read_bytes() == original


def test_committed_update_replay_preserves_distinct_previous_selector(
    tmp_path: Path, monkeypatch
) -> None:
    """A crash after current.json publication must not destroy rollback authority."""
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    original_append = alt_update_installer._append_history
    interrupted = False

    def interrupt_after_commit(root: Path, entry: dict[str, object]) -> None:
        nonlocal interrupted
        if not interrupted and entry.get("success") is True:
            interrupted = True
            raise OSError("simulated worker death after selector commit")
        original_append(root, entry)

    monkeypatch.setattr(alt_update_installer, "_append_history", interrupt_after_commit)

    assert apply_alt_update(install_root, data_root, pending)[0] is False
    assert pending.exists()
    assert (
        json.loads((install_root / "previous.json").read_text())["version"] == "3.1.76"
    )

    assert apply_alt_update(install_root, data_root, pending) == (
        True,
        "3.1.77-rc.1",
    )
    assert not pending.exists()
    assert (
        json.loads((install_root / "previous.json").read_text())["version"] == "3.1.76"
    )
    history = json.loads((data_root / "updates" / "update_history.json").read_text())
    assert [entry["operation_id"] for entry in history].count(_OPERATION_ID) == 1


@pytest.mark.parametrize("point", ["previous", "current", "history"])
def test_visible_alt_update_requires_directory_durability_before_success(
    tmp_path: Path, monkeypatch, point: str
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    previous_path = install_root / "previous.json"
    current_path = install_root / "current.json"
    history_path = data_root / "updates" / "update_history.json"
    fsync = os.fsync
    dirs = {path.stat().st_ino: path for path in (install_root, pending.parent)}
    interrupted = False

    def fail_directory_flush(descriptor):
        nonlocal interrupted
        directory = dirs.get(os.fstat(descriptor).st_ino)
        reached_commit = (
            (directory == install_root and (
                (point == "previous" and previous_path.exists())
                or (point == "current" and json.loads(current_path.read_text())["version"] == "3.1.77-rc.1")
            ))
            or (directory == pending.parent and point == "history" and history_path.exists())
        )
        if reached_commit and not interrupted:
            interrupted = True
            raise OSError(errno.EIO, "injected directory flush failure")
        fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fail_directory_flush)
    assert apply_alt_update(install_root, data_root, pending)[0] is False
    assert interrupted and pending.exists()
    assert json.loads(previous_path.read_text())["version"] == "3.1.76"
    assert json.loads(current_path.read_text())["version"] == (
        "3.1.76" if point == "previous" else "3.1.77-rc.1"
    )
    assert apply_alt_update(install_root, data_root, pending) == (True, "3.1.77-rc.1")
    assert not pending.exists()
    assert len(json.loads(history_path.read_text())) == 1


@pytest.mark.parametrize("worker", [alt_update_installer.preflight_alt_update, apply_alt_update])
def test_legacy_stable_pending_exposes_terminal_failure_without_accessing_the_artifact(
    tmp_path: Path, monkeypatch, worker,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    payload = json.loads(pending.read_text())
    pending.write_text(json.dumps({**payload, "channel": "stable"}))
    monkeypatch.setattr(alt_update_installer, "_authorized_source_revision",
                        lambda *_: pytest.fail("stable release must never reach OTA authorization"))

    assert worker(install_root, data_root, pending) == (False, "unsupported_alt_channel")
    assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"
    assert not pending.exists()
    assert json.loads((pending.parent / "update_history.json").read_text()) == [{
        "operation_id": _OPERATION_ID, "success": False, "version": payload["version"],
        "safe_code": "unsupported_alt_channel",
    }]


@pytest.mark.parametrize(
    ("invalid_previous", "expected_reason"),
    [("missing", "FileNotFoundError"), ("same_as_current", "ValueError")],
)
def test_committed_update_replay_consumes_inconsistent_previous_authority(
    tmp_path: Path, monkeypatch, invalid_previous: str, expected_reason: str
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    original_append = alt_update_installer._append_history
    interrupted = False

    def interrupt_after_commit(root: Path, entry: dict[str, object]) -> None:
        nonlocal interrupted
        if not interrupted and entry.get("success") is True:
            interrupted = True
            raise OSError("simulated post-commit cleanup interruption")
        original_append(root, entry)

    monkeypatch.setattr(alt_update_installer, "_append_history", interrupt_after_commit)
    assert apply_alt_update(install_root, data_root, pending)[0] is False
    previous = install_root / "previous.json"
    if invalid_previous == "missing":
        previous.unlink()
    else:
        previous.write_bytes((install_root / "current.json").read_bytes())

    ok, reason = apply_alt_update(install_root, data_root, pending)

    assert (ok, reason) == (False, expected_reason)
    assert not pending.exists()
    assert json.loads((install_root / "current.json").read_text())["version"] == (
        "3.1.77-rc.1"
    )
    failure = data_root / "updates" / "last_failed_alt_update.json"
    assert json.loads(failure.read_text()) == {
        "operation_id": _OPERATION_ID,
        "reason": "invalid_committed_alt_update_replay",
        "version": "3.1.77-rc.1",
    }


def test_failed_current_publication_restores_prior_previous_selector(
    tmp_path: Path, monkeypatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    prior_previous = (install_root / "previous.json").read_bytes()
    artifact = data_root / "updates" / "downloads" / "next.tar.gz"
    _write_bundle(
        artifact, version="3.1.79", source_revision="nextheadless", layout="headless"
    )
    original_write = alt_update_installer._write_selector

    def fail_current(path: Path, manifest: object) -> None:
        if path.name == "current.json":
            raise OSError("simulated current selector publication failure")
        original_write(path, manifest)

    monkeypatch.setattr(alt_update_installer, "_write_selector", fail_current)

    ok, _ = apply_alt_update(
        install_root, data_root, _pending(data_root, artifact, version="3.1.79")
    )

    assert ok is False
    assert (install_root / "previous.json").read_bytes() == prior_previous
    assert (
        json.loads((install_root / "current.json").read_text())["version"] == "3.1.78"
    )


def test_committed_rollback_replay_finishes_terminal_marker_and_cleanup(
    tmp_path: Path, monkeypatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = _write_rollback_request(data_root)
    original_write = alt_update_installer._write_update_json
    interrupted = False

    def interrupt_marker(
        updates: Path,
        updates_fd: int | None,
        name: str,
        payload: dict[str, object],
    ) -> None:
        nonlocal interrupted
        if name == "last_failed_launch.json" and not interrupted:
            interrupted = True
            raise OSError("simulated worker death after selector commit")
        original_write(updates, updates_fd, name, payload)

    monkeypatch.setattr(alt_update_installer, "_write_update_json", interrupt_marker)

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (
        json.loads((install_root / "current.json").read_text())["version"] == "3.1.77"
    )
    assert request.exists()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root) == (
        True,
        "3.1.77",
    )
    assert not request.exists()
    assert (
        json.loads((data_root / "updates" / "last_failed_launch.json").read_text())[
            "reason"
        ]
        == "startup_crash_rollback"
    )


def test_committed_rollback_replay_after_request_cleanup_failure(
    tmp_path: Path, monkeypatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = _write_rollback_request(data_root)
    original_unlink = alt_update_installer._unlink_update_leaf
    interrupted = False

    def interrupt_cleanup(updates: Path, updates_fd: int | None, name: str) -> None:
        nonlocal interrupted
        if name == "rollback-request.json" and not interrupted:
            interrupted = True
            raise OSError("simulated request cleanup failure")
        original_unlink(updates, updates_fd, name)

    monkeypatch.setattr(alt_update_installer, "_unlink_update_leaf", interrupt_cleanup)

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert request.exists()
    assert (
        json.loads((data_root / "updates" / "last_failed_launch.json").read_text())[
            "reason"
        ]
        == "startup_crash_rollback"
    )
    assert alt_update_installer.apply_alt_rollback(install_root, data_root) == (
        True,
        "3.1.77",
    )
    assert not request.exists()


@pytest.mark.parametrize("point", ["selector", "marker"])
def test_visible_alt_rollback_requires_directory_durability_before_success(
    tmp_path: Path, monkeypatch, point: str
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = _write_rollback_request(data_root)
    current = install_root / "current.json"
    marker = request.parent / "last_failed_launch.json"
    flush_target = install_root if point == "selector" else request.parent
    flush_inode = flush_target.stat().st_ino
    fsync = os.fsync
    interrupted = False

    def fail_directory_flush(descriptor):
        nonlocal interrupted
        if os.fstat(descriptor).st_ino == flush_inode and not interrupted:
            interrupted = True
            raise OSError(errno.EIO, "injected rollback directory flush failure")
        fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fail_directory_flush)
    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert interrupted and request.exists()
    assert json.loads(current.read_text())["version"] == "3.1.77"
    assert marker.exists() == (point == "marker")
    assert alt_update_installer.apply_alt_rollback(install_root, data_root) == (True, "3.1.77")
    assert not request.exists()
    assert json.loads(marker.read_text())["reason"] == "startup_crash_rollback"


def test_root_worker_rejects_release_with_unmanifested_empty_directory(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    (install_root / "versions" / "3.1.77" / "unexpected-empty").mkdir()
    original = (install_root / "current.json").read_bytes()
    _write_rollback_request(data_root)

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (install_root / "current.json").read_bytes() == original


def test_rejected_request_is_consumed_when_failure_destination_is_hostile_directory(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = _write_rollback_request(data_root, rollback_version="3.1.76")
    failure = data_root / "updates" / "last_failed_alt_rollback_request.json"
    failure.mkdir()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert not request.exists()
    assert failure.is_file() and not failure.is_symlink()


def test_unsafe_request_directory_is_consumed_as_fixed_regular_failure(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = data_root / "updates" / "rollback-request.json"
    request.mkdir()
    (request / "attacker-content").write_text("x")

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert not request.exists()
    failure = data_root / "updates" / "last_failed_alt_rollback_request.json"
    assert failure.is_file() and not failure.is_symlink()


def test_symlinked_updates_parent_is_rejected_without_selector_change(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    updates = data_root / "updates"
    redirected = tmp_path / "redirected-updates"
    updates.rename(redirected)
    try:
        updates.symlink_to(redirected, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable: {exc}")
    original = (install_root / "current.json").read_bytes()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (install_root / "current.json").read_bytes() == original


def test_symlinked_previous_selector_is_rejected_without_selector_change(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    _write_rollback_request(data_root)
    previous = install_root / "previous.json"
    redirected = install_root / "redirected-previous.json"
    previous.replace(redirected)
    try:
        previous.symlink_to(redirected)
    except OSError as exc:
        pytest.skip(f"file symlinks unavailable: {exc}")
    original = (install_root / "current.json").read_bytes()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (install_root / "current.json").read_bytes() == original


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode contract")
def test_group_writable_previous_selector_is_rejected(tmp_path: Path) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    _write_rollback_request(data_root)
    previous = install_root / "previous.json"
    previous.chmod(0o664)
    original = (install_root / "current.json").read_bytes()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (install_root / "current.json").read_bytes() == original


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership contract")
def test_non_root_previous_selector_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    _write_rollback_request(data_root)
    previous = install_root / "previous.json"
    if os.geteuid() == 0:
        os.chown(previous, 1, 1)
    else:
        monkeypatch.setattr(alt_update_installer.os, "geteuid", lambda: 0)
    original = (install_root / "current.json").read_bytes()

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert (install_root / "current.json").read_bytes() == original


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO contract")
def test_fifo_rollback_request_is_consumed_without_blocking(tmp_path: Path) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _select_two_headless_releases(install_root, data_root)
    request = data_root / "updates" / "rollback-request.json"
    os.mkfifo(request, 0o600)

    assert alt_update_installer.apply_alt_rollback(install_root, data_root)[0] is False
    assert not request.exists()
    assert (data_root / "updates" / "last_failed_alt_rollback_request.json").is_file()


def test_manifest_hash_mismatch_leaves_active_alt_selector_unchanged(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact, corrupt_manifest=True)

    ok, _ = apply_alt_update(install_root, data_root, _pending(data_root, artifact))

    assert ok is False
    assert json.loads((install_root / "current.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "deadbeef",
        "version": "3.1.76",
    }
    assert not (install_root / "versions" / "3.1.77-rc.1").exists()
    assert json.loads(
        (data_root / "updates" / "update_history.json").read_text(encoding="utf-8")
    ) == [
        {
            "operation_id": _OPERATION_ID,
            "success": False,
            "version": "3.1.77-rc.1",
        }
    ]


def test_verified_existing_alt_release_can_be_selected_for_rollback(
    tmp_path: Path,
) -> None:
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)

    ok, version = apply_alt_update(
        install_root, data_root, _pending(data_root, artifact)
    )
    assert (ok, version) == (True, "3.1.77-rc.1")
    existing_release = install_root / "versions" / "3.1.77-rc.1"
    existing_launcher = (existing_release / "launcher").read_bytes()
    current_release = install_root / "versions" / "3.1.78"
    (current_release / "pc_agent").mkdir(parents=True)
    current_launcher = current_release / "launcher"
    current_launcher.write_bytes(b"newer-launcher")
    current_launcher.chmod(0o755)
    current_binary = current_release / "pc_agent" / "pc_agent"
    current_binary.write_bytes(b"newer-agent")
    current_binary.chmod(0o755)
    (current_release / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "version": "3.1.78",
                "source_revision": "newerbuild",
                "files": [
                    {
                        "path": "launcher",
                        "sha256": _sha256(b"newer-launcher"),
                        "mode": "0755",
                    },
                    {
                        "path": "pc_agent/pc_agent",
                        "sha256": _sha256(b"newer-agent"),
                        "mode": "0755",
                    },
                ],
            },
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    (install_root / "current.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source_revision": "newerbuild",
                "version": "3.1.78",
            }
        ),
        encoding="utf-8",
    )

    rollback_operation = "caa31a48-bf2f-4f1c-8b77-d1be77e12b4f"
    ok, version = apply_alt_update(
        install_root,
        data_root,
        _pending(data_root, artifact, operation_id=rollback_operation),
    )

    assert (ok, version) == (True, "3.1.77-rc.1")
    assert (existing_release / "launcher").read_bytes() == existing_launcher
    assert json.loads((install_root / "current.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "source_revision": "feedface",
        "version": "3.1.77-rc.1",
    }
    history = json.loads(
        (data_root / "updates" / "update_history.json").read_text(encoding="utf-8")
    )
    assert history[-1] == {
        "operation_id": rollback_operation,
        "previous_version": "3.1.78",
        "success": True,
        "version": "3.1.77-rc.1",
    }


@pytest.mark.parametrize(
    ("limit", "value", "message"),
    [
        ("_MAX_EXPANDED_BYTES", 10, "expanded"),
        ("_MAX_MEMBER_BYTES", 6, "size limit"),
        ("_MAX_ARCHIVE_MEMBERS", 2, "member count"),
        ("_MAX_MANIFEST_BYTES", 128, "size limit"),
    ],
)
def test_alt_archive_limits_reject_before_creating_staging(
    tmp_path, monkeypatch, limit, value, message
):
    artifact = tmp_path / "bundle.tar.gz"
    _write_bundle(artifact)
    monkeypatch.setattr(alt_update_installer, limit, value)
    staging = tmp_path / "staging"
    with pytest.raises(ValueError, match=message):
        alt_update_installer._extract_and_validate(
            artifact_path=artifact, staging=staging, expected_version="3.1.77-rc.1",
        )
    assert not staging.exists()


def test_alt_pax_long_path_remains_publishable(tmp_path):
    artifact = tmp_path / "bundle.tar.gz"
    _write_bundle(artifact, long_payload_path=True)
    staging = tmp_path / "staging"
    alt_update_installer._extract_and_validate(
        artifact_path=artifact, staging=staging, expected_version="3.1.77-rc.1",
    )
    assert (staging / "pc_agent" / ("x" * 120 + ".dat")).read_bytes() == b"data"


@pytest.mark.parametrize("filesystem", ["install", "data"])
@pytest.mark.parametrize("shortage", ["bytes", "inodes"])
def test_alt_preflight_rejects_allocation_shortage_without_changing_release(
    tmp_path, monkeypatch, filesystem, shortage
):
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    selector = install_root / "current.json"
    original = selector.read_bytes()

    def allocation(path):
        exhausted = path.is_relative_to(tmp_path / filesystem)
        return SimpleNamespace(
            f_frsize=4096,
            f_bsize=4096,
            f_bavail=1 if exhausted and shortage == "bytes" else 20000,
            f_files=10000,
            f_favail=1 if exhausted and shortage == "inodes" else 10000,
        )

    monkeypatch.setattr(alt_update_installer.os, "statvfs", allocation)
    assert alt_update_installer.preflight_alt_update(
        install_root, data_root, pending
    ) == (False, "alt_update_no_space")
    assert selector.read_bytes() == original
    assert not (install_root / "versions" / "_alt_update_staging").exists()
    assert not pending.exists()
    history = json.loads((data_root / "updates" / "update_history.json").read_text())
    assert history[-1]["operation_id"] == _OPERATION_ID
    assert history[-1]["success"] is False


def test_alt_preflight_keeps_pending_if_failure_cannot_be_recorded(tmp_path, monkeypatch):
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)

    def no_space(*args, **kwargs):
        raise OSError(errno.ENOSPC, "test allocation exhausted")

    monkeypatch.setattr(alt_update_installer, "_require_update_space", no_space)
    monkeypatch.setattr(alt_update_installer, "_append_history", no_space)
    assert alt_update_installer.preflight_alt_update(
        install_root, data_root, pending
    ) == (False, "alt_update_no_space")
    assert pending.is_file()


def test_alt_retained_bundle_survives_original_download_replacement(tmp_path, monkeypatch):
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    original = alt_update_installer._inspect_archive

    def inspect(retained, expected_version):
        details = os.fstat(retained.fileno())
        assert details.st_nlink == 0
        assert details.st_mode & 0o077 == 0
        artifact.rename(artifact.with_suffix(".saved"))
        artifact.write_bytes(b"replacement file")
        return original(retained, expected_version)

    monkeypatch.setattr(alt_update_installer, "_inspect_archive", inspect)
    assert apply_alt_update(install_root, data_root, pending) == (True, "3.1.77-rc.1")


def test_alt_preflight_rejects_redirected_download_directory(tmp_path, monkeypatch):
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    downloads = data_root / "updates" / "downloads"
    downloads.parent.mkdir(parents=True)
    external = tmp_path / "other-downloads"
    external.mkdir()
    _write_bundle(external / "candidate.tar.gz")
    downloads.symlink_to(external, target_is_directory=True)
    pending = _pending(data_root, downloads / "candidate.tar.gz")
    monkeypatch.setattr(alt_update_installer, "_authorized_source_revision", lambda _: "feedface")

    assert alt_update_installer.preflight_alt_update(
        install_root, data_root, pending
    ) == (False, "invalid_alt_archive")
    assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"

@pytest.fixture(scope="module")
def ota_signing_key(tmp_path_factory):
    gpg = "/usr/bin/gpg"
    if not Path(gpg).is_file() or os.geteuid() != 0:
        pytest.skip("ALT OTA trust test requires root and GnuPG")
    home = tmp_path_factory.mktemp("ota-signing-key")
    home.chmod(0o700)
    command = [gpg, "--no-options", "--homedir", str(home), "--batch"]
    subprocess.run(
        [*command, "--gen-key"],
        input=b"Key-Type: RSA\nKey-Length: 2048\nKey-Usage: sign\nName-Real: Test OTA signer\n"
              b"Name-Email: ota@example.invalid\nExpire-Date: 0\n%no-protection\n%commit\n",
        capture_output=True, check=True, timeout=30,
    )
    fingerprint = subprocess.check_output(
        [*command, "--with-colons", "--fingerprint"],
        timeout=10,
    ).decode().split("fpr:::::::::")[1].split(":")[0]
    return command, fingerprint, subprocess.check_output([*command, "--armor", "--export"], timeout=10)


@pytest.mark.parametrize(
    "case", ["valid", "missing", "changed_json", "wrong_source", "wrong_version", "wrong_signer", "wrong_digest"]
)
def test_alt_publisher_authorization_is_required_and_bound(
    tmp_path, monkeypatch, ota_signing_key, case
):
    command, fingerprint, key = ota_signing_key
    # Use a root-owned directory from the actual native trust boundary.
    trust = tmp_path / "ota-authorizations"
    trust.mkdir(mode=0o700)
    monkeypatch.setattr(alt_update_installer, "_validate_authority_file",
                        lambda path, **kwargs: path.lstat())
    pubkey = tmp_path / "publisher.asc"
    pubkey.write_bytes(key)
    monkeypatch.setattr(alt_update_installer, "_OTA_AUTHORIZATIONS", trust)
    monkeypatch.setattr(alt_update_installer, "_PUBLISHER_KEY", pubkey)
    monkeypatch.setattr(alt_update_installer, "_PUBLISHER_KEY_SHA256", _sha256(key))
    monkeypatch.setattr(
        alt_update_installer, "_PUBLISHER_FINGERPRINT",
        "0" * 40 if case == "wrong_signer" else fingerprint,
    )

    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    revision = "a" * 40
    _write_bundle(artifact, source_revision=revision)
    pending = _pending(data_root, artifact)
    payload = json.loads(pending.read_text())
    authorization = {
        "schema_version": "endpoint_alt_ota_v1",
        "version": "3.1.78" if case == "wrong_version" else payload["version"],
        "source_revision": "b" * 40 if case == "wrong_source" else revision,
        "sha256": "0" * 64 if case == "wrong_digest" else payload["sha256"],
        "size": payload["size"],
        "target": "linux_amd64",
        "channel": "canary",
        "archive_type": "tar.gz",
    }
    manifest = trust / (payload["sha256"] + ".json")
    manifest.write_text(json.dumps(authorization))
    if case != "missing":
        subprocess.run(
            [*command, "--digest-algo", "SHA256", "--output", str(manifest.with_suffix(".json.sig")),
             "--detach-sign", str(manifest)],
            capture_output=True, check=True, timeout=10,
        )
    if case == "changed_json":
        manifest.write_text(manifest.read_text() + "\n")
    ready, _ = alt_update_installer.preflight_alt_update(install_root, data_root, pending)
    assert ready == (case == "valid")
    if ready:
        assert apply_alt_update(install_root, data_root, pending) == (True, payload["version"])
    else:
        assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"
        assert not (install_root / "versions" / payload["version"]).exists()

def test_alt_pending_replacement_preserves_active_selector(tmp_path, monkeypatch):
    install_root, data_root = tmp_path / "install", tmp_path / "data"
    _initial_selector(install_root)
    artifact = data_root / "updates" / "downloads" / "candidate.tar.gz"
    artifact.parent.mkdir(parents=True)
    _write_bundle(artifact)
    pending = _pending(data_root, artifact)
    verify = alt_update_installer._verify_existing_release

    def replace_pending(release, manifest):
        verify(release, manifest)
        if release.name == "3.1.77-rc.1":
            replacement = json.loads(pending.read_text())
            replacement["operation_id"] = "417237de-1c81-4e59-9a8f-931402ecdbfb"
            pending.write_text(json.dumps(replacement))

    monkeypatch.setattr(alt_update_installer, "_verify_existing_release", replace_pending)
    assert apply_alt_update(install_root, data_root, pending) == (False, "alt_pending_changed")
    assert json.loads((install_root / "current.json").read_text())["version"] == "3.1.76"
    assert not (install_root / "previous.json").exists()
    assert json.loads(pending.read_text())["operation_id"] == "417237de-1c81-4e59-9a8f-931402ecdbfb"

def test_alt_publisher_trust_rejects_writable_file_and_symlink(tmp_path):
    trusted = tmp_path / "publisher.asc"
    trusted.write_bytes(b"test public key")
    trusted.chmod(0o666)
    with pytest.raises(ValueError, match="unsafe ALT OTA trust path"):
        alt_update_installer._validate_authority_file(trusted)
    trusted.chmod(0o644)
    link = tmp_path / "redirect.asc"
    link.symlink_to(trusted)
    with pytest.raises(ValueError, match="unsafe ALT OTA trust path"):
        alt_update_installer._validate_authority_file(link)
