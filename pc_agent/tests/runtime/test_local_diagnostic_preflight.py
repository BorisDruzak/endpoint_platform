"""Offline agent facts are bounded and distinguish observation from absence."""

from __future__ import annotations

import json
import runpy
import ssl
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from endpoint_contracts.service_printer_primitives import ServiceFactV1, ServiceStatusResultV1
from pc_agent.runtime import diagnostic_preflight
from pc_agent.transport.base import GatewayRetryableError, GatewayTerminalError
from tools.canary.verify_installed_alt_agent import main as alt_preflight


def test_offline_preflight_keeps_separate_ages_and_no_command_identity(monkeypatch, tmp_path: Path) -> None:
    now = datetime.now(UTC)
    evidence = diagnostic_preflight.LocalDiagnosticEvidence(tmp_path)
    evidence.record_gateway_ready(at=now - timedelta(minutes=5))
    evidence.record_gateway_failure(GatewayRetryableError("private connection text"), at=now - timedelta(seconds=5))
    evidence.record_completion({
        "command_id": "private identifier", "capability": "private capability", "status": "succeeded",
        "timestamp": (now - timedelta(seconds=10)).isoformat(),
    })

    def service_status(parameters):
        return ServiceStatusResultV1(
            schema_version="service_status_v2_result_v1", status="succeeded", collected_at=now,
            service=ServiceFactV1(
                service_key=parameters.service_key, display_name="agent", installed=True,
                state="stopped", startup_type="automatic",
            ),
        )

    monkeypatch.setattr(diagnostic_preflight, "service_status", service_status)
    report = diagnostic_preflight.collect_preflight(tmp_path, tmp_path, now=now)

    assert [service.service.state for service in report.services] == ["stopped", "stopped"]
    assert report.gateway.wss.status == "disconnected"
    assert report.gateway.wss.age_seconds == 5
    assert report.gateway.tls.status == "verified"
    assert report.gateway.tls.age_seconds == 300
    assert report.last_command.status == "succeeded"
    assert report.last_command.age_seconds == 10
    assert report.package.status == "unknown"
    assert "private" not in report.model_dump_json()


def test_offline_preflight_reports_strict_tls_rejection_without_raw_error(tmp_path: Path) -> None:
    failure = GatewayTerminalError("sensitive exception text")
    failure.__cause__ = ssl.SSLCertVerificationError("sensitive certificate details")
    evidence = diagnostic_preflight.LocalDiagnosticEvidence(tmp_path)
    evidence.record_gateway_failure(failure)

    record = evidence.read_gateway()

    assert record.wss.status == "disconnected"
    assert record.wss.reason == "gateway_tls_rejected"
    assert record.tls.status == "rejected"
    assert "sensitive" not in record.model_dump_json()


def test_preflight_cli_requires_no_ca_or_gateway_and_unknown_is_reported(monkeypatch, tmp_path, capsys) -> None:
    entrypoint = str(Path(diagnostic_preflight.__file__).with_name("main.py"))
    monkeypatch.setattr(sys, "argv", [
        entrypoint, "--diagnostic-preflight", "--data-dir", str(tmp_path), "--install-root", str(tmp_path),
        "--ca-file", str(tmp_path / "missing-ca.pem"), "--endpoint-origin", "https://invalid.invalid",
    ])

    with pytest.raises(SystemExit) as exit_info:
        runpy.run_path(entrypoint, run_name="__main__")

    assert exit_info.value.code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == "endpoint_local_diagnostic_preflight_v1"
    assert report["gateway"]["wss"] is None
    assert report["gateway"]["tls"] is None
    assert report["last_command"] is None


def test_offline_preflight_keeps_version_evidence_when_no_native_package_is_known(tmp_path: Path) -> None:
    (tmp_path / "current.json").write_text(json.dumps({
        "version": "3.2.205", "source_revision": "a" * 40, "private_input": "never projected",
    }), encoding="utf-8")

    report = diagnostic_preflight.collect_preflight(tmp_path, tmp_path)

    assert report.package.core_source == "release_selector"
    assert report.package.core_version == "3.2.205"
    assert report.package.core_revision == "a" * 40
    assert "never projected" not in report.model_dump_json()


def test_alt_preflight_offline_mode_uses_existing_report_writer(tmp_path: Path) -> None:
    output = tmp_path / "offline.json"

    assert alt_preflight([
        "--offline-report", "--output", str(output), "--install-root", str(tmp_path), "--data-root", str(tmp_path),
    ]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["schema_version"] == "endpoint_local_diagnostic_preflight_v1"
    assert report["gateway"] == {"source": "local_runtime", "wss": None, "tls": None}


def test_alt_rpm_without_sha256header_still_reports_installed_version(monkeypatch) -> None:
    def run(argv, timeout, limit, *, check_exit):
        assert argv[0] == "/usr/bin/rpm" and argv[-1] == "endpoint-agent"
        # ALT RPM can report an unsupported query tag on stderr and exit zero.
        return b"" if "SHA256HEADER" in argv[3] else b"3.2.183\n"

    monkeypatch.setattr(diagnostic_preflight, "_execute_bounded_command", run)

    assert diagnostic_preflight._linux_package_metadata() == ("3.2.183", None, "rpm_database")
