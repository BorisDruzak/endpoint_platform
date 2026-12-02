"""Contracts for the native ALT Endpoint Agent RPM."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = ROOT / "packaging" / "alt"
SPEC = PACKAGE_ROOT / "endpoint-agent.spec"
BUILD = PACKAGE_ROOT / "build-rpm.sh"
README = PACKAGE_ROOT / "README.md"
SOURCES = PACKAGE_ROOT / "SOURCES"
SERVICE = SOURCES / "endpoint-agent.service"
TMPFILES = SOURCES / "endpoint-agent.tmpfiles"
LOGROTATE = SOURCES / "endpoint-agent.logrotate"
LIFECYCLE_HARNESS = Path(__file__).with_name("verify_alt_rpm_lifecycle.sh")
SYSTEMD_CREDENTIAL_HARNESS = Path(__file__).with_name(
    "verify_systemd_credential_gate.sh"
)


def _text(path: Path) -> str:
    assert path.is_file(), f"missing ALT RPM artifact: {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def test_native_support_start_requires_its_own_bootstrap_configuration():
    unit = _text(SOURCES / "endpoint-support-access.service")
    unit_section = unit.split("[Unit]\n", 1)[1].split("\n[Service]", 1)[0].splitlines()
    assert "ConditionPathExists=/var/lib/endpoint-support-access/config.json" in unit_section
    assert not any("runtime-ready" in line or "core-ready" in line for line in unit_section)


@pytest.mark.parametrize("checker_exit", [0, 1])
def test_native_rpm_match_requires_a_runnable_core(monkeypatch, checker_exit):
    from pc_agent.platform.linux.installation_coordinator import RPMBackend

    source = {
        "core_nevra": "endpoint-agent-3.2.183-alt6.x86_64",
        "user_sensor_nevra": "endpoint-agent-user-sensor-3.2.183-alt6.x86_64",
    }
    checker = "/usr/lib/endpoint-agent/check-start-prerequisites"
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if args[:2] == ["/usr/bin/rpm", "-q"]:
            rows = "\n".join(source.values()).encode()
            return subprocess.CompletedProcess(args, 0, rows, b"")
        if args[:2] == ["/usr/bin/rpm", "-V"]:
            return subprocess.CompletedProcess(args, 0, b"", b"")
        assert args == [checker, "--allow-unconfigured"]
        return subprocess.CompletedProcess(args, checker_exit, b"", b"")

    monkeypatch.setattr(subprocess, "run", run)
    backend = RPMBackend(None)
    assert backend.matches("install", source) is (checker_exit == 0)
    assert calls[-1] == [checker, "--allow-unconfigured"]
    assert backend.installed_packages_match("install", source)
    assert calls[-1][:2] == ["/usr/bin/rpm", "-V"]


def test_native_browser_policy_unit_waits_for_full_bootstrap() -> None:
    unit = "%buildroot/usr/lib/systemd/system/endpoint-agent-browser-policy.service"
    spec = _text(SPEC)
    after_install = spec.split(f"install -m 0644 %{{SOURCE44}} {unit}\n", 1)[1]
    native_setup = after_install.split("%if_with native_setup\n", 1)[1].split("%endif", 1)[0]
    assert "ConditionPathExists=/var/lib/endpoint-agent-installation/runtime-ready" in native_setup
    assert unit in native_setup


@pytest.mark.parametrize(
    ("rpm_count", "repair", "retained", "expected"),
    [
        (1, "no", None, ""),
        (2, "no", None, "enable endpoint-support-access.service"),
        ("", "no", None, "enable endpoint-support-access.service"),
        (1, "no", "private", "enable endpoint-support-access.service"),
        (1, "no", "public", "enable endpoint-support-access.service"),
        (1, "yes", None, "scriptlet --intent repair-core-done"),
    ],
)
def test_native_support_boot_enable_waits_for_first_configuration(tmp_path, rpm_count, repair, retained, expected):
    shell = shutil.which("bash")
    if shell is None:
        pytest.skip("bash is required for RPM scriptlets")
    private, public = (tmp_path / name for name in ("private", "public"))
    if retained is not None:
        (tmp_path / retained).mkdir()
    section = _text(SPEC).split("# Only the owning coordinator may bootstrap or start Core after real native0.\n", 1)[1]
    section = section.split("\n%else\n", 1)[0]
    section = section.replace("/usr/lib/endpoint-agent-setup/endpoint-agent-setup ", "setup_command ")
    section = section.replace("/var/lib/endpoint-support-access-public", shlex.quote(public.as_posix()))
    section = section.replace("/var/lib/endpoint-support-access", shlex.quote(private.as_posix()))
    script = f'repair={repair}\nsystemctl() {{ echo "$*"; }}\nsetup_command() {{ echo "$*"; }}\n{section}'
    result = subprocess.run(
        [shell, "-c", script, "scriptlet", str(rpm_count)],
        text=True, capture_output=True, check=True,
    )
    assert result.stdout.strip() == expected


def test_rpm_spec_disables_debuginfo_rewriting_of_manifest_covered_payload() -> None:
    assert "%global __find_debuginfo_files %{nil}" in _text(SPEC)


def test_headless_rpm_includes_the_pinned_ota_verifier_inputs() -> None:
    from pc_agent.alt_update_installer import _PUBLISHER_KEY, _PUBLISHER_KEY_SHA256

    key = PACKAGE_ROOT / "pilot" / _PUBLISHER_KEY.name
    key_path = _PUBLISHER_KEY.as_posix()
    spec = _text(SPEC)
    assert hashlib.sha256(key.read_bytes()).hexdigest() == _PUBLISHER_KEY_SHA256
    assert f"Source57: {key.name}\n%if_with native_setup" in spec
    assert "Requires: gnupg\n%if_with native_setup" in spec
    assert f"install -m 0644 %{{SOURCE57}} %buildroot{key_path}" in (
        spec.split("%install\n", 1)[1].split("%if_with native_setup", 1)[0]
    )
    assert key_path in (
        spec.split("%files\n", 1)[1].split("%if_with native_setup", 1)[0]
    )
    assert f'stage_file 0644 "$script_dir/pilot/{key.name}"' in (
        _text(BUILD).split("native_setup=false", 1)[0]
    )


@pytest.mark.parametrize(
    ("selected_version", "previous_rpm_version", "refresh"),
    [("3.2.205", "3.2.205", True), ("3.2.183", "3.2.183", True),
     ("3.2.206", "3.2.205", False)],
)
def test_rpm_refreshes_the_selected_package_release(
    tmp_path: Path, selected_version: str, previous_rpm_version: str, refresh: bool,
) -> None:
    """A same-version RPM transaction replaces the selected manifest's bytes."""
    shell = shutil.which("bash")
    if shell is None:
        pytest.skip("bash is required for RPM scriptlets")
    releases = tmp_path / "package-releases"
    releases.mkdir()
    (releases / previous_rpm_version).touch()
    scriptlet = _text(SPEC).split('elif [ "$1" -gt 1 ]; then\n', 1)[1].split(
        "\nfi\n", 1
    )[0].replace(
        "/usr/lib/endpoint-agent/check-start-prerequisites --print-selected-version",
        'printf "%s\\n" "$SELECTED_VERSION"',
    ).replace(
        "/usr/lib/endpoint-agent/package-releases", "$PACKAGE_RELEASES"
    ).replace("%{version}", "3.2.205")
    result = subprocess.run(
        [shell, "-ec", 'install_current_selector() { echo refreshed; }\n' + scriptlet],
        env={**os.environ, "SELECTED_VERSION": selected_version,
             "PACKAGE_RELEASES": releases.as_posix()},
        check=True, capture_output=True, text=True,
    )
    assert result.stdout == ("refreshed\n" if refresh else "")


def test_git_archive_emits_the_alt_spec_with_lf_line_endings() -> None:
    """CRLF in the archived spec makes rpmbuild append CR to %{SOURCE0}."""
    archive = subprocess.run(
        [
            "git",
            "archive",
            "--format=tar",
            "HEAD",
            "packaging/alt/endpoint-agent.spec",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as bundle:
        spec = bundle.extractfile("packaging/alt/endpoint-agent.spec")
        assert spec is not None
        payload = spec.read()

    assert b"\r\n" not in payload
    assert b"\n" in payload


def test_git_archive_emits_alt_helper_python_files_with_lf_line_endings() -> None:
    """CRLF shebangs in helpers make RPM dependency discovery reject them."""
    helper_paths = (
        "packaging/alt/SOURCES/check-start-prerequisites.py",
        "packaging/alt/SOURCES/start-endpoint-agent.py",
    )
    archive = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD", *helper_paths],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as bundle:
        for helper_path in helper_paths:
            helper = bundle.extractfile(helper_path)
            assert helper is not None
            payload = helper.read()

            assert b"\r\n" not in payload
            assert payload.startswith(b"#!/usr/bin/python3\n")


def _write_release_fixture(
    root: Path,
    *,
    core_version: str = "3.1.76",
    directory_mode: int = 0o755,
    entrypoint_mode: int = 0o755,
    extra_payload: bool = False,
    launcher_version: str = "3.1.76",
    manifest_mode: int = 0o644,
    runtime_mode: int = 0o644,
    release_version: str = "3.1.76",
    source_revision: str = "967fa56",
) -> tuple[Path, Path, Path]:
    payload_root = root / "payload"
    executable = payload_root / "endpoint-agent" / "endpoint-agent"
    runtime = payload_root / "endpoint-agent" / "_internal" / "runtime.dat"
    runtime.parent.mkdir(parents=True)
    executable.write_bytes(
        (
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"--print-version\" ]; then\n"
            f"  printf '%s\\n' '{core_version}'\n"
            "fi\n"
        ).encode("ascii")
    )
    executable.chmod(entrypoint_mode)
    runtime.write_bytes(b"runtime-fixture\n")
    runtime.chmod(runtime_mode)
    manifest_files = [
        {
            "mode": f"{runtime_mode:04o}",
            "path": "endpoint-agent/_internal/runtime.dat",
            "sha256": hashlib.sha256(runtime.read_bytes()).hexdigest(),
        },
        {
            "mode": f"{entrypoint_mode:04o}",
            "path": "endpoint-agent/endpoint-agent",
            "sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
        },
    ]
    if extra_payload:
        unexpected = payload_root / "unexpected.bin"
        unexpected.write_bytes(b"unexpected-fixture\n")
        unexpected.chmod(runtime_mode)
        manifest_files.append(
            {
                "mode": f"{runtime_mode:04o}",
                "path": "unexpected.bin",
                "sha256": hashlib.sha256(unexpected.read_bytes()).hexdigest(),
            }
        )
    inner_manifest = {
        "files": manifest_files,
        "schema_version": 1,
        "source_revision": source_revision,
        "version": release_version,
    }
    (payload_root / "manifest.json").write_text(
        json.dumps(inner_manifest, sort_keys=True) + "\n", encoding="utf-8"
    )
    archive = root / f"endpoint-agent-linux_amd64-{release_version}.tar.gz"

    def normalized_mode(info: tarfile.TarInfo) -> tarfile.TarInfo:
        if info.isdir():
            info.mode = directory_mode
        elif info.name == "endpoint-agent/endpoint-agent":
            info.mode = entrypoint_mode
        elif info.name == "manifest.json":
            info.mode = manifest_mode
        else:
            info.mode = runtime_mode
        return info

    with tarfile.open(archive, "w:gz") as bundle:
        for path in sorted(payload_root.rglob("*")):
            bundle.add(
                path,
                arcname=path.relative_to(payload_root).as_posix(),
                recursive=False,
                filter=normalized_mode,
            )
    sidecar = root / f"endpoint-agent-linux_amd64-{release_version}.manifest.json"
    sidecar.write_text(
        json.dumps(
            {
                "archive_type": "tar.gz",
                "artifact_name": archive.name,
                "build_identifier": f"endpoint-agent-linux_amd64-{release_version}",
                "channel": "stable",
                "platform": "linux_amd64",
                "schema_version": "endpoint_linux_agent_artifact_v1",
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "size": archive.stat().st_size,
                "source_revision": source_revision,
                "version": release_version,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    launcher = root / "launcher"
    launcher.write_bytes(
        (
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"--print-version\" ]; then\n"
            f"  printf '%s\\n' '{launcher_version}'\n"
            "fi\n"
        ).encode("ascii")
    )
    launcher.chmod(0o755)
    return archive, sidecar, launcher


def _prepare_sources(
    tmp_path: Path,
    *,
    core_version: str = "3.1.76",
    extra_payload: bool = False,
    launcher_version: str = "3.1.76",
    mutate_archive: bool = False,
    mode_overrides: dict[str, int] | None = None,
) -> subprocess.CompletedProcess[str]:
    archive, sidecar, launcher = _write_release_fixture(
        tmp_path,
        core_version=core_version,
        extra_payload=extra_payload,
        launcher_version=launcher_version,
        **(mode_overrides or {}),
    )
    if mutate_archive:
        archive.write_bytes(archive.read_bytes() + b"tampered")
    output = tmp_path / "output"
    return subprocess.run(
        [
            "bash",
            BUILD.as_posix(),
            "--release-archive",
            archive.as_posix(),
            "--release-manifest",
            sidecar.as_posix(),
            "--launcher",
            launcher.as_posix(),
            "--output",
            output.as_posix(),
            "--prepare-only",
        ],
        cwd=ROOT,
        env={**os.environ, "PYTHON": sys.executable},
        check=False,
        capture_output=True,
        text=True,
    )


def test_prepare_only_accepts_the_task8_archive_and_rejects_changed_bytes(
    tmp_path: Path,
) -> None:
    """Skipping the Task 8 sidecar check could package substituted release bytes."""
    accepted = _prepare_sources(tmp_path / "accepted")
    rejected = _prepare_sources(tmp_path / "rejected", mutate_archive=True)

    assert accepted.returncode == 0, accepted.stderr
    assert "prepared=" in accepted.stdout
    assert rejected.returncode != 0
    assert "release archive digest mismatch" in rejected.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="KDE sensor builds require Linux")
def test_sensor_toolchain_failure_precedes_freezing(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    cmake = tools / "cmake"
    cmake.write_text("#!/bin/sh\nprintf 'KDE configure failed\\n' >&2\nexit 42\n", encoding="utf-8")
    python = tools / "python"
    python.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = '-m' ]; then printf 'unexpected freeze\\n' >&2; exit 17; fi\n"
        f"exec {shlex.quote(sys.executable)} \"$@\"\n",
        encoding="utf-8",
    )
    cmake.chmod(0o700)
    python.chmod(0o700)
    output = tmp_path / "output"
    result = subprocess.run(["bash", str(BUILD), "--with-user-sensor", "--output", str(output)],
                            cwd=ROOT, env={**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
                                           "PYTHON": str(python)}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 42
    assert "KDE configure failed" in result.stderr
    assert "unexpected freeze" not in result.stderr
    assert not output.exists()


def test_prepare_only_canonicalizes_relative_output_before_passing_it_to_rpmbuild(
    tmp_path: Path,
) -> None:
    """A relative topdir is rewritten by rpmbuild and breaks its %prep path."""
    archive, sidecar, launcher = _write_release_fixture(tmp_path)
    output = tmp_path / "output"
    relative_output = os.path.relpath(output, ROOT)

    result = subprocess.run(
        [
            "bash",
            BUILD.as_posix(),
            "--release-archive",
            archive.as_posix(),
            "--release-manifest",
            sidecar.as_posix(),
            "--launcher",
            launcher.as_posix(),
            "--output",
            relative_output,
            "--prepare-only",
        ],
        cwd=ROOT,
        env={**os.environ, "PYTHON": sys.executable},
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert f"prepared={output.resolve().as_posix()}/rpmbuild" in result.stdout


@pytest.mark.parametrize(
    ("core_version", "launcher_version", "expected_error"),
    [
        ("3.1.75", "3.1.76", "frozen core version"),
        ("3.1.76", "3.1.75", "launcher version"),
    ],
)
def test_prepare_only_rejects_binaries_whose_compiled_version_disagrees_with_release_metadata(
    tmp_path: Path,
    core_version: str,
    launcher_version: str,
    expected_error: str,
) -> None:
    """A sidecar label must not let mismatched frozen core or launcher reach rpmbuild."""
    result = _prepare_sources(
        tmp_path,
        core_version=core_version,
        launcher_version=launcher_version,
    )

    assert result.returncode != 0
    assert expected_error in result.stderr


@pytest.mark.parametrize(
    "mode_overrides",
    [
        {"directory_mode": 0o700},
        {"entrypoint_mode": 0o644},
        {"manifest_mode": 0o600},
        {"runtime_mode": 0o755},
    ],
)
def test_prepare_only_rejects_self_consistent_non_normalized_task8_modes(
    tmp_path: Path, mode_overrides: dict[str, int]
) -> None:
    """Trusting manifest-declared modes would admit an unsafe substituted archive."""
    result = _prepare_sources(tmp_path, mode_overrides=mode_overrides)

    assert result.returncode != 0
    assert "release archive mode is not normalized" in result.stderr


def test_prepare_only_rejects_self_consistent_unexpected_task8_layout(
    tmp_path: Path,
) -> None:
    """Manifesting an extra root payload must not widen the Task 8 package shape."""
    result = _prepare_sources(tmp_path, extra_payload=True)

    assert result.returncode != 0
    assert "release archive layout is invalid" in result.stderr


def test_rpm_payload_is_limited_to_program_units_and_nonsecret_runtime_scaffolding() -> (
    None
):
    """Owning enrollment inputs would leak or delete device-specific state."""
    spec = _text(SPEC)

    for forbidden in (
        "/etc/endpoint-agent/config.yaml",
        "/etc/endpoint-agent/ca.crt",
        "/etc/endpoint-agent/provisioning-claim",
        "/var/lib/endpoint-agent/device-credential",
        "/var/lib/endpoint-agent/enrollment-identity.json",
        "BEGIN PRIVATE KEY",
    ):
        assert forbidden not in spec
    for required in (
        "/opt/endpoint-agent/launcher",
        "/opt/endpoint-agent/versions/%{version}/endpoint-agent/endpoint-agent",
        "/usr/lib/systemd/system/endpoint-agent.service",
        "/usr/lib/systemd/system/endpoint-agent-update.service",
        "/usr/lib/systemd/system/endpoint-agent-update.path",
        "/usr/lib/endpoint-agent/apply-pending-alt-update",
        "/usr/lib/endpoint-agent/start-endpoint-agent",
    ):
        assert required in spec


def test_service_requires_config_ca_and_durable_credential_or_loaded_claim() -> None:
    """A package install must not start an unconfigured or unauthenticated agent."""
    service = _text(SERVICE)

    assert (
        "LoadCredential=endpoint-agent-config:/etc/endpoint-agent/config.yaml"
        in service
    )
    assert "LoadCredential=endpoint-agent-ca:/etc/endpoint-agent/ca.crt" in service
    assert "LoadCredential=endpoint-enrollment-claim" in service
    assert "LoadCredential=endpoint-enrollment-claim:/" not in service
    assert "ExecCondition=+/usr/lib/endpoint-agent/check-start-prerequisites" in service
    assert "--credential-representation source" in service
    assert "--config /etc/endpoint-agent/config.yaml" in service
    assert "--claim /etc/credstore/endpoint-enrollment-claim" in service
    assert "ExecStart=/usr/lib/endpoint-agent/start-endpoint-agent" in service
    assert "RestartPreventExitStatus=78 243" in service
    assert "%d/endpoint-agent-config" not in next(
        line for line in service.splitlines() if line.startswith("ExecCondition=")
    )
    assert "/versions/" not in service


def test_service_account_is_nonlogin_and_reused_without_password_material() -> None:
    """A login-capable or password-bearing package account widens host access."""
    spec = _text(SPEC)

    assert "getent group endpoint-agent" in spec
    assert "groupadd -r endpoint-agent" in spec
    assert "getent passwd endpoint-agent" in spec
    assert (
        "useradd -r -g endpoint-agent -d /nonexistent -s /sbin/nologin endpoint-agent"
        in spec
    )
    for password_mutation in ("chpasswd", "useradd -p", "useradd --password"):
        assert password_mutation not in spec.lower()


def test_upgrade_advances_only_an_rpm_owned_selection_before_validated_restart() -> (
    None
):
    """Erasing a selected old RPM release would leave current.json dangling."""
    spec = _text(SPEC)

    assert (
        "if [ ! -e /opt/endpoint-agent/current.json ] "
        "&& [ ! -L /opt/endpoint-agent/current.json ]; then"
    ) in spec
    assert "--print-selected-version" in spec
    assert "/usr/lib/endpoint-agent/package-releases/%{version}" in spec
    assert (
        'if [ -f "/usr/lib/endpoint-agent/package-releases/$selected_version" ]' in spec
    )
    assert "check-start-prerequisites --allow-unconfigured" in spec
    assert "systemctl try-restart endpoint-agent.service" in spec
    assert spec.index("check-start-prerequisites --allow-unconfigured") < spec.index(
        "systemctl try-restart endpoint-agent.service"
    )
    assert "LoadCredential=endpoint-enrollment-claim:/" not in _text(SERVICE)


@pytest.mark.skipif(os.name == "nt", reason="native RPM systemd lifecycle")
def test_package_configuration_activates_an_inactive_update_watcher(tmp_path: Path) -> None:
    """An installed/configured agent must consume an OTA without a host reboot."""
    executable = tmp_path / "systemctl"
    active = tmp_path / "watcher-active"
    executable.write_text(
        '#!/bin/sh\n'
        'if [ "$2" = endpoint-agent-update.path ]; then\n'
        '  case "$1" in start|restart) touch "$WATCHER_ACTIVE" ;; esac\n'
        'fi\n',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    post_install = _text(SPEC).split("%post\n", 1)[1].split("%preun\n", 1)[0]
    commands = "\n".join(
        line for line in post_install.splitlines() if line.startswith("systemctl ")
    )
    subprocess.run(
        ["/bin/sh", "-ec", commands],
        check=True,
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
             "WATCHER_ACTIVE": str(active)},
    )
    assert active.exists(), "pending Gateway updates would wait until the next boot"


@pytest.mark.skipif(os.name == "nt", reason="native RPM installation layout")
def test_rpm_installed_release_is_accepted_as_an_ota_rollback_baseline(tmp_path: Path) -> None:
    """Execute the RPM payload installation and validate it with the real updater."""
    from pc_agent.alt_update_installer import _verify_selected_release

    archive, sidecar, launcher = _write_release_fixture(tmp_path)
    source = tmp_path / "unpacked"
    source.mkdir()
    # Match the RPM preparation shell's payload permissions under a private CI umask.
    subprocess.run(
        ["tar", "-xzf", str(archive)], cwd=source, check=True, umask=0o022,
    )
    buildroot = tmp_path / "buildroot"
    install = _text(SPEC).split("%install\n", 1)[1].split(
        "install -m 0644 %{SOURCE10}", 1
    )[0]
    install = (install.replace("%buildroot", shlex.quote(str(buildroot)))
               .replace("%{version}", "3.1.76")
               .replace("%{SOURCE1}", shlex.quote(str(sidecar)))
               .replace("%{SOURCE2}", shlex.quote(str(launcher))))
    subprocess.run(["/bin/sh", "-ec", install], cwd=source, check=True)
    _verify_selected_release(buildroot / "opt/endpoint-agent", {
        "schema_version": 1, "version": "3.1.76", "source_revision": "967fa56",
    })


def test_uninstall_preserves_identity_credentials_configuration_and_ca() -> None:
    """Ordinary RPM removal must never silently purge endpoint identity or trust."""
    spec = _text(SPEC)

    assert "systemctl disable --now endpoint-agent.service" in spec
    assert "systemctl disable --now endpoint-agent-update.path" in spec
    for preserved in (
        "/var/lib/endpoint-agent",
        "/etc/endpoint-agent",
    ):
        assert f"rm -rf {preserved}" not in spec
        assert f"%dir {preserved}" not in spec
    assert "%ghost /var/lib/endpoint-agent" not in spec
    assert "%ghost /etc/endpoint-agent" not in spec


def test_tmpfiles_and_logrotate_do_not_own_or_expose_device_secrets() -> None:
    """Runtime directory management must not create credential placeholders or broad modes."""
    tmpfiles = _text(TMPFILES)
    logrotate = _text(LOGROTATE)

    assert tmpfiles.splitlines() == [
        "d /etc/endpoint-agent 0755 root root - -",
        "d /var/lib/endpoint-agent 0750 endpoint-agent endpoint-agent - -",
        "d /var/log/endpoint-agent 0750 endpoint-agent endpoint-agent - -",
    ]
    assert "credential" not in tmpfiles
    assert "claim" not in tmpfiles
    assert "/var/log/endpoint-agent/*.log" in logrotate
    assert "su endpoint-agent endpoint-agent" in logrotate
    assert "create 0600 endpoint-agent endpoint-agent" in logrotate
    spec = _text(SPEC)
    assert "/usr/bin/systemd-tmpfiles" not in spec
    assert "check-start-prerequisites --prepare-directories" in spec


def test_signing_is_external_and_private_keys_are_rejected_from_sources() -> None:
    """An in-repository signing key would make every package provenance claim unsafe."""
    readme = _text(README)

    assert "rpm --addsign" in readme
    assert "external" in readme.lower()
    assert "private key" in readme.lower()
    for source in PACKAGE_ROOT.rglob("*"):
        if source.is_file():
            payload = source.read_bytes()
            assert (
                re.search(
                    rb"-----BEGIN (?:RSA )?PRIVATE KEY-----\s+"
                    rb"[A-Za-z0-9+/=\r\n]{32,}"
                    rb"-----END (?:RSA )?PRIVATE KEY-----",
                    payload,
                )
                is None
            )


def test_lifecycle_harness_uses_private_mounts_and_checks_preserved_state() -> None:
    """A lifecycle check against live fixed paths could mutate the accepted pilot."""
    harness = _text(LIFECYCLE_HARNESS)

    for required in (
        "sudo --non-interactive bwrap --unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--tmpfs /opt",
        "--tmpfs /etc/endpoint-agent",
        "--tmpfs /var/lib/endpoint-agent",
        'rpm --dbpath "$database" -Uvh --nodeps',
        'rpm --dbpath "$database" -e endpoint-agent',
        "identity-preserved-after-upgrade",
        "state-preserved-after-uninstall",
    ):
        assert required in harness


def test_lifecycle_harness_handles_absent_managed_mount_targets() -> None:
    """A disposable ALT host need not have prior Endpoint Agent directories."""
    harness = _text(LIFECYCLE_HARNESS)

    for required in (
        "mount_targets=(",
        "created_mount_targets=()",
        "ensure_mount_target",
        "rmdir --",
        "mutable_etc=",
        "passwd group shadow gshadow",
        "nsswitch.conf login.defs",
        "pam.d security default",
        "shadow-maint/groupadd-pre.d",
        "tcb",
        "-g auth -m 0710",
        "-m 0770",
        "endpoint-agent:x:65530",
        '--bind "$mutable_etc" /etc',
    ):
        assert required in harness


def test_systemd_harness_exercises_loaded_credentials_without_touching_live_agent() -> (
    None
):
    """A hand-made source fixture cannot reproduce systemd's credential boundary."""
    harness = _text(SYSTEMD_CREDENTIAL_HARNESS)

    for required in (
        "LoadCredential=endpoint-agent-config:",
        "credential-gate-mode=",
        "0:0:440",
        "service_before=",
        '[[ "$service_before" == "$service_after" ]]',
    ):
        assert required in harness


@pytest.mark.skipif(os.name == "nt", reason="RPM inspection runs on the ALT worker")
def test_built_rpm_contains_only_the_approved_absolute_paths() -> None:
    """The real RPM file list must not gain device-specific or mutable selector paths."""
    rpm_path = os.environ.get("ENDPOINT_AGENT_TEST_RPM")
    if not rpm_path:
        pytest.skip("set ENDPOINT_AGENT_TEST_RPM to inspect a built ALT RPM")
    result = subprocess.run(
        ["rpm", "-qpl", rpm_path], check=True, capture_output=True, text=True
    )
    paths = set(result.stdout.splitlines())
    assert "/opt/endpoint-agent/launcher" in paths
    assert "/opt/endpoint-agent/current.json" not in paths
    assert not {
        "/etc/endpoint-agent/config.yaml",
        "/etc/endpoint-agent/ca.crt",
        "/etc/endpoint-agent/provisioning-claim",
        "/var/lib/endpoint-agent/device-credential",
        "/var/lib/endpoint-agent/enrollment-identity.json",
    }.intersection(paths)


@pytest.mark.skipif(os.name == "nt", reason="RPM inspection runs on the ALT worker")
def test_built_sensor_rpm_keeps_qt_requirements_without_kde_idle_dependency() -> None:
    rpm_path = os.environ.get("ENDPOINT_AGENT_TEST_SENSOR_RPM")
    if not rpm_path:
        pytest.skip("set ENDPOINT_AGENT_TEST_SENSOR_RPM to inspect the built sensor RPM")
    result = subprocess.run(
        ["rpm", "-qp", "--requires", "--", rpm_path], check=True, capture_output=True, text=True
    )
    requirements = {line.split()[0] for line in result.stdout.splitlines() if line}
    assert "libKF6IdleTime.so.6()(64bit)" not in requirements
    assert all(
        f"libQt6{component}.so.6()(64bit)" in requirements
        for component in ("Core", "DBus", "Gui")
    )
    assert {"endpoint-agent", "libnotify"} <= requirements


def test_rpm_update_path_rearms_after_rate_limit_without_manual_reset() -> None:
    units = ROOT / "deploy" / "agent" / "alt"
    updater = _text(units / "endpoint-agent-update.service")
    timer = _text(units / "endpoint-agent-update-rearm.timer")
    rearm = _text(units / "endpoint-agent-update-rearm.service")
    assert "StartLimitIntervalSec=900s" in updater
    assert "StartLimitBurst=3" in updater
    assert "PartOf=endpoint-agent-update.path" in timer
    assert "OnActiveSec=16min" in timer
    assert "RemainAfterElapse=no" in timer
    assert "OnUnitActiveSec=" not in timer
    assert "ExecCondition=/usr/bin/systemctl is-enabled --quiet endpoint-agent-update.path" in rearm
    assert "ExecCondition=/usr/bin/systemctl is-failed --quiet endpoint-agent-update.path" in rearm
    assert "ExecStart=/usr/bin/systemctl start endpoint-agent-update.path" in rearm
    assert "reset-failed" not in rearm
    spec = _text(SPEC)
    assert "OnFailure=endpoint-agent-update-rearm.timer" in spec
    assert "endpoint-agent-update.path endpoint-agent-update-rearm.service; do" in spec
    for name in ("endpoint-agent-update-rearm.timer", "endpoint-agent-update-rearm.service"):
        assert f"/usr/lib/systemd/system/{name}" in spec
        assert f"/deploy/agent/alt/{name}" in _text(BUILD)


@pytest.mark.skipif(os.name != "posix", reason="ALT native staging requires Linux")
def test_prepare_only_stages_native_inputs_for_a_new_agent_version(tmp_path: Path) -> None:
    source = tmp_path / "source"
    for name in (
        "packaging/alt",
        "deploy/agent/alt",
        "tools/build_linux_native_payload.py",
        "tools/build_linux_native_manifest.py",
    ):
        origin, target = ROOT / name, source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if origin.is_dir():
            shutil.copytree(origin, target)
        else:
            shutil.copyfile(origin, target)
    git = ["git", "-C", str(source)]
    subprocess.run([*git, "init"], check=True, capture_output=True)
    subprocess.run([*git, "add", "."], check=True, capture_output=True)
    subprocess.run(
        [*git, "-c", "user.name=ALT Fixture", "-c", "user.email=alt@example.invalid",
         "commit", "-m", "test: pin ALT packaging fixture"],
        check=True, capture_output=True,
    )
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    version = "3.2.278"
    archive, sidecar, launcher = _write_release_fixture(
        tmp_path / "inputs", core_version=version, launcher_version=version,
        release_version=version, source_revision=revision,
    )
    support = tmp_path / "support"
    support.mkdir()
    setup = tmp_path / "setup"

    def write_executable(path, component, reported_version):
        data = {
            "schema_version": "endpoint_linux_native_build_v1",
            "source_revision": revision, "component": component, "version": reported_version,
        }
        path.write_text(
            "#!/bin/sh\n"
            f"if [ \"$1\" = '--version' ]; then echo '{reported_version}'; "
            f"else echo '{json.dumps(data)}'; fi\n", encoding="utf-8",
        )
        path.chmod(0o755)

    write_executable(support / "endpoint-support-access", "support", "1.0.0")
    write_executable(setup, "setup", version)
    command = [
        "bash", str(source / "packaging/alt/build-rpm.sh"),
        "--release-archive", str(archive), "--release-manifest", str(sidecar),
        "--launcher", str(launcher), "--prepare-only", "--with-native-setup",
        "--support-directory", str(support), "--setup-executable", str(setup),
    ]
    accepted = subprocess.run(
        [*command, "--output", str(tmp_path / "accepted")],
        text=True, capture_output=True, check=False, timeout=30,
    )
    assert accepted.returncode == 0, accepted.stderr
    sources = tmp_path / "accepted/rpmbuild/SOURCES"
    assert (sources / "endpoint-agent-setup.bin").read_bytes() == setup.read_bytes()
    assert (sources / "endpoint-support-access.tar.gz").is_file()
    assert (sources / "build_linux_native_manifest.py").is_file()
    write_executable(setup, "setup", "3.2.183")
    rejected = subprocess.run(
        [*command, "--output", str(tmp_path / "rejected")],
        text=True, capture_output=True, check=False, timeout=30,
    )
    assert rejected.returncode != 0
    assert "native frozen source identity mismatch" in rejected.stderr
    assert not (tmp_path / "rejected/rpmbuild/SOURCES/endpoint-agent-setup.bin").exists()
