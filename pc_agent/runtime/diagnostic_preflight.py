"""Read-only local diagnostics with historical, redacted runtime observations."""

from __future__ import annotations

import json
import logging
import os
import re
import ssl
import stat
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field

from endpoint_contracts.base import ContractModelV1
from endpoint_contracts.service_printer_primitives import ServiceStatusParametersV1, ServiceStatusResultV1
from pc_agent.context_profiles.probe import _execute_bounded_command
from pc_agent.primitives.service_printer.handlers import service_status
from pc_agent.transport.base import GatewayCredentialRejected, GatewayProtocolIncompatible


_LOG = logging.getLogger(__name__)
_MAX_RECORD_BYTES = 4096
_GATEWAY_FILE = "diagnostic-gateway.json"
_COMMAND_FILE = "diagnostic-completion.json"
_VERSION = r"^[0-9]{1,14}\.[0-9]{1,14}\.[0-9]{1,14}$"
_HEX_SHA256 = r"^[a-f0-9]{64}$"
_HEX_REVISION = r"^[a-f0-9]{40}$"
_VERSION_VALUE = Annotated[str, Field(strict=True, max_length=48, pattern=_VERSION)]


class Observation(ContractModelV1):
    observed_at: AwareDatetime
    age_seconds: Annotated[int, Field(ge=0)] | None = None


class WssObservation(Observation):
    status: Literal["connected", "disconnected"]
    reason: Literal[
        "gateway_unavailable", "gateway_tls_rejected", "gateway_auth_rejected", "gateway_incompatible",
    ] | None = None


class TlsObservation(Observation):
    status: Literal["verified", "rejected"]


class GatewayObservation(ContractModelV1):
    source: Literal["local_runtime"] = "local_runtime"
    wss: WssObservation | None = None
    tls: TlsObservation | None = None


class CompletionObservation(Observation):
    source: Literal["local_command_completion"] = "local_command_completion"
    status: Literal["succeeded", "failed", "expired", "canceled"]


class PackageObservation(ContractModelV1):
    source: Literal["windows_foundation_record", "windows_installer_receipt", "rpm_database", "release_selector", "unavailable"]
    status: Literal["observed", "unknown"]
    observed_at: AwareDatetime
    package_version: _VERSION_VALUE | None = None
    core_version: _VERSION_VALUE | None = None
    core_revision: Annotated[str, Field(pattern=_HEX_REVISION)] | None = None
    core_source: Literal["release_selector"] | None = None
    checksum: Annotated[str, Field(pattern=_HEX_SHA256)] | None = None
    checksum_scope: Literal["msi_sha256", "rpm_header_sha256"] | None = None


class LocalDiagnosticPreflight(ContractModelV1):
    schema_version: Literal["endpoint_local_diagnostic_preflight_v1"] = "endpoint_local_diagnostic_preflight_v1"
    collected_at: AwareDatetime
    services_source: Literal["local_service_manager"] = "local_service_manager"
    services: tuple[ServiceStatusResultV1, ServiceStatusResultV1]
    package: PackageObservation
    gateway: GatewayObservation
    last_command: CompletionObservation | None


def _plain_item(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("unexpected local diagnostic file type")
    return info


def _read_record(path: Path) -> bytes:
    _plain_item(path.parent, directory=True)
    if _plain_item(path).st_size > _MAX_RECORD_BYTES:
        raise ValueError("local diagnostic record exceeds the size limit")
    with path.open("rb") as stream:
        payload = stream.read(_MAX_RECORD_BYTES + 1)
    if len(payload) > _MAX_RECORD_BYTES:
        raise ValueError("local diagnostic record exceeds the size limit")
    return payload


def _tls_rejected(error: BaseException) -> bool:
    cause = error
    for _ in range(4):
        if isinstance(cause, ssl.SSLError):
            return True
        if cause.__cause__ is None:
            break
        cause = cause.__cause__
    return False


class LocalDiagnosticEvidence:
    """Best-effort local history. Errors in this sink cannot stop the agent."""

    def __init__(self, data_root: Path) -> None:
        self._data_root = data_root

    def read_gateway(self) -> GatewayObservation:
        try:
            return GatewayObservation.model_validate_json(_read_record(self._data_root / _GATEWAY_FILE))
        except (OSError, ValueError):
            return GatewayObservation()

    def read_completion(self) -> CompletionObservation | None:
        try:
            return CompletionObservation.model_validate_json(_read_record(self._data_root / _COMMAND_FILE))
        except (OSError, ValueError):
            return None

    def record_gateway_ready(self, *, at: datetime | None = None) -> None:
        when = at or datetime.now(UTC)
        self._write(_GATEWAY_FILE, GatewayObservation(
            wss=WssObservation(status="connected", observed_at=when),
            tls=TlsObservation(status="verified", observed_at=when),
        ))

    def record_gateway_failure(self, error: BaseException, *, at: datetime | None = None) -> None:
        when = at or datetime.now(UTC)
        if _tls_rejected(error):
            tls = TlsObservation(status="rejected", observed_at=when)
            reason = "gateway_tls_rejected"
        else:
            tls = self.read_gateway().tls
            if isinstance(error, GatewayCredentialRejected):
                reason = "gateway_auth_rejected"
            elif isinstance(error, GatewayProtocolIncompatible):
                reason = "gateway_incompatible"
            else:
                reason = "gateway_unavailable"
        self._write(_GATEWAY_FILE, GatewayObservation(
            wss=WssObservation(status="disconnected", reason=reason, observed_at=when), tls=tls,
        ))

    def record_completion(self, marker: dict[str, object]) -> None:
        try:
            safe_marker = CompletionObservation.model_validate({
                "status": marker.get("status"), "observed_at": marker.get("timestamp"),
            })
        except ValueError:
            _LOG.warning("endpoint_local_diagnostic_completion_invalid")
            return
        self._write(_COMMAND_FILE, safe_marker)

    def _write(self, filename: str, record: ContractModelV1) -> None:
        temporary = None
        try:
            _plain_item(self._data_root, directory=True)
            with tempfile.NamedTemporaryFile(dir=self._data_root, prefix=".diagnostic-", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(record.model_dump_json(exclude_none=True).encode("utf-8"))
            os.replace(temporary, self._data_root / filename)
        except (OSError, ValueError):
            _LOG.warning("endpoint_local_diagnostic_record_unavailable")
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    _LOG.warning("endpoint_local_diagnostic_temp_unavailable")


def _read_mapping(path: Path) -> dict[str, object]:
    try:
        value = json.loads(_read_record(path))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _matching_value(record: dict[str, object], key: str, pattern: str) -> str | None:
    value = record.get(key)
    if isinstance(value, str) and len(value) <= 64 and re.fullmatch(pattern, value):
        return value
    return None


def _windows_package_metadata(data_root: Path, install_root: Path) -> tuple[str | None, str | None, str]:
    # Read the recorded identity only. Native Setup remains the owner of package
    # verification and admission.
    foundation = _read_mapping(install_root.parent / "installer-state" / "foundation.json")
    release = foundation.get("release")
    if foundation and isinstance(release, dict):
        record, source = release, "windows_foundation_record"
    else:
        record = _read_mapping(data_root / "installer-cache" / "installer-provenance.json")
        source = "windows_installer_receipt"
    return _matching_value(record, "version", _VERSION), _matching_value(record, "package_sha256", _HEX_SHA256), source


def _linux_package_metadata() -> tuple[str | None, str | None, str]:
    def query(template: str) -> list[str]:
        try:
            return _execute_bounded_command((
                "/usr/bin/rpm", "-q", "--queryformat", template, "endpoint-agent",
            ), 3.0, _MAX_RECORD_BYTES, check_exit=True).decode("ascii").splitlines()
        except (OSError, ValueError, subprocess.SubprocessError):
            return []

    lines = query("%{VERSION}\n%{SHA256HEADER}\n")
    if len(lines) == 2 and re.fullmatch(_VERSION, lines[0]):
        checksum = lines[1] if re.fullmatch(_HEX_SHA256, lines[1]) else None
        return lines[0], checksum, "rpm_database"

    # Older ALT RPM builds can reject SHA256HEADER and produce no stdout even
    # though the package is installed and the command exits successfully.
    lines = query("%{VERSION}\n")
    version = lines[0] if len(lines) == 1 and re.fullmatch(_VERSION, lines[0]) else None
    return version, None, "rpm_database"


def _installed_package(data_root: Path, install_root: Path, when: datetime) -> PackageObservation:
    selector = _read_mapping(install_root / "current.json")
    core_version = _matching_value(selector, "version", _VERSION)
    core_revision = _matching_value(selector, "source_revision", _HEX_REVISION) if core_version else None
    if os.name == "nt":
        version, checksum, source = _windows_package_metadata(data_root, install_root)
        checksum_scope = "msi_sha256"
    else:
        version, checksum, source = _linux_package_metadata()
        checksum_scope = "rpm_header_sha256"
    if version is None:
        source = "release_selector" if core_version else "unavailable"
        checksum = None
    return PackageObservation(
        source=source, status="observed" if version or core_version else "unknown", observed_at=when,
        package_version=version, core_version=core_version, core_revision=core_revision,
        core_source="release_selector" if core_version else None,
        checksum=checksum, checksum_scope=checksum_scope if checksum else None,
    )


def _with_age(observation: Observation | None, now: datetime):
    if observation is None or observation.observed_at > now:
        return None
    return observation.model_copy(update={"age_seconds": int((now - observation.observed_at).total_seconds())})


def collect_preflight(data_root: Path, install_root: Path, *, now: datetime | None = None) -> LocalDiagnosticPreflight:
    """Read the fixed local sources without initiating a network connection."""
    services = tuple(service_status(ServiceStatusParametersV1(
        schema_version="service_status_v2_parameters_v1", service_key=key,
    )) for key in ("endpoint_agent", "endpoint_agent_updater"))
    evidence = LocalDiagnosticEvidence(data_root)
    when = now or datetime.now(UTC)
    package = _installed_package(data_root, install_root, when)
    gateway = evidence.read_gateway()
    return LocalDiagnosticPreflight(
        collected_at=now or datetime.now(UTC), services=services,
        package=package,
        gateway=GatewayObservation(wss=_with_age(gateway.wss, when), tls=_with_age(gateway.tls, when)),
        last_command=_with_age(evidence.read_completion(), when),
    )
