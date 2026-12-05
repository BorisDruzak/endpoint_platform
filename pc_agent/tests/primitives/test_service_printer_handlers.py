"""Fixed service keys and privacy-preserving printer reads."""

from __future__ import annotations

from endpoint_contracts.service_printer_primitives import (
    PrinterListParametersV1,
    PrinterQueueSummaryParametersV1,
    PrinterStatusParametersV1,
    ServiceListParametersV1,
    ServiceStatusParametersV1,
)


def test_fixed_service_catalog_maps_print_service_per_platform() -> None:
    from pc_agent.primitives.service_printer.handlers import service_list, service_status

    seen: list[str] = []
    def query(name: str) -> tuple[bool, str, str]:
        seen.append(name)
        return (True, "running", "automatic")

    result = service_status(
        ServiceStatusParametersV1(schema_version="service_status_v2_parameters_v1", service_key="print_service"),
        platform_name="windows",
        windows_query=query,
    )
    assert result.service.state == "running"
    assert seen == ["Spooler"]
    listed = service_list(
        ServiceListParametersV1(schema_version="service_list_parameters_v1"),
        platform_name="linux",
        linux_query=query,
    )
    assert len(listed.services) == 3
    assert "endpoint-agent-update.service" in seen
    assert "cups.service" in seen


def test_windows_updater_status_survives_denied_config_read(monkeypatch) -> None:
    from pc_agent.primitives.service_printer import handlers
    from pc_agent.platform.windows import service_control

    def deny_config(name: str):
        assert name == "EndpointAgentUpdater"
        raise handlers.psutil.AccessDenied(name=name)

    monkeypatch.setattr(handlers.psutil, "win_service_get", deny_config, raising=False)
    monkeypatch.setattr(service_control, "read_updater_service_status", lambda: "inactive")

    result = handlers.service_status(
        ServiceStatusParametersV1(
            schema_version="service_status_v2_parameters_v1", service_key="endpoint_agent_updater"
        ),
        platform_name="windows",
    )

    assert result.status == "succeeded"
    assert result.service is not None
    assert result.service.installed is True
    assert result.service.state == "stopped"
    assert result.service.startup_type == "unknown"


def test_no_printers_is_safe_empty_result_and_unknown_name_is_absent() -> None:
    from pc_agent.primitives.service_printer.handlers import printer_list, printer_status

    listed = printer_list(
        PrinterListParametersV1(schema_version="printer_list_parameters_v1"),
        enumerate_printers=lambda: [],
    )
    assert listed.status == "succeeded"
    assert listed.printers == []
    status = printer_status(
        PrinterStatusParametersV1(schema_version="printer_status_parameters_v1", printer_name="Office"),
        enumerate_printers=lambda: [],
    )
    assert status.status == "succeeded"
    assert not status.exists


def test_cups_no_destinations_is_an_empty_inventory(monkeypatch) -> None:
    from pc_agent.primitives.service_printer import handlers
    from pc_agent.platform.linux import cups

    monkeypatch.setattr(cups, "query", lambda *a, **k: [])
    assert handlers._linux_printers() == []


def test_queue_summary_discards_private_backend_fields() -> None:
    from pc_agent.primitives.service_printer.handlers import printer_queue_summary

    result = printer_queue_summary(
        PrinterQueueSummaryParametersV1(schema_version="printer_queue_summary_parameters_v1"),
        query_summary=lambda: {"job_count": 1, "printing_count": 0, "queued_count": 1, "paused_count": 0, "error_count": 0, "oldest_job_age_seconds": 12, "document_name": "secret.docx", "username": "person"},
    )
    assert result.status == "succeeded"
    assert result.job_count == 1
    assert "secret" not in str(result.model_dump(mode="json"))
    assert "person" not in str(result.model_dump(mode="json"))


def test_selected_cups_queue_reads_only_its_jobs_and_preserves_held_count(monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta
    from pc_agent.platform.linux import cups

    calls = []

    def query(operation, attributes, **kwargs):
        calls.append((operation, attributes, kwargs))
        if operation == 0x000B:
            if kwargs["queue"] == "unknown":
                return []
            return [{"printer-name": "Office", "printer-state": 5}]
        return [
            {"job-state": 3, "time-at-creation": int((datetime.now(UTC) - timedelta(seconds=20)).timestamp())},
            {"job-state": 4, "time-at-creation": int(datetime.now(UTC).timestamp())},
        ]

    monkeypatch.setattr(cups, "query", query)

    result = cups.inspect_queue("office")

    assert result["state"] == "paused"
    assert result["queued_count"] == 1 and result["held_count"] == 1
    assert result["oldest_job_age_seconds"] >= 20
    assert calls[0] == (0x000B, ("printer-name", "printer-state"), {"queue": "office"})
    assert calls[-1] == (0x000A, ("job-id", "job-state", "time-at-creation"), {"queue": "Office"})
    assert cups.inspect_queue("unknown") is None


def test_selected_printer_reports_empty_queue_and_service_unavailable_without_private_fields() -> None:
    from datetime import UTC, datetime
    from endpoint_contracts.service_printer_primitives import (
        PrinterQueueInspectParametersV1, ServiceFactV1, ServiceStatusResultV1,
    )
    from pc_agent.primitives.service_printer.handlers import printer_queue_inspect

    parameters = PrinterQueueInspectParametersV1(
        schema_version="printer_queue_inspect_parameters_v1", printer_name="Office",
    )

    def service(installed):
        return ServiceStatusResultV1(
            schema_version="service_status_v2_result_v1", status="succeeded", collected_at=datetime.now(UTC),
            service=ServiceFactV1(
                service_key="print_service", display_name="Printer service", installed=installed,
                state="running" if installed else "not_found", startup_type="automatic" if installed else "unknown",
            ),
        )

    def inspect(name):
        assert name == "Office"
        return {
            "state": "ready", "queued_count": 0, "held_count": 0,
            "oldest_job_age_seconds": None, "truncated": False, "document_name": "secret.docx", "user": "private",
        }

    empty = printer_queue_inspect(parameters, platform_name="windows", inspect=inspect, query_service=lambda: service(True))
    assert empty.queue_exists and empty.queued_count == empty.held_count == 0
    assert empty.completeness == "complete"
    assert "secret" not in empty.model_dump_json() and "private" not in empty.model_dump_json()

    unavailable = printer_queue_inspect(parameters, platform_name="linux", inspect=inspect, query_service=lambda: service(False))
    assert unavailable.status == "failed"
    assert unavailable.error_code == "print_service_unavailable"
    assert unavailable.queued_count is None and unavailable.queue_exists is None


def test_windows_spooler_selects_one_local_queue_and_drops_job_private_fields() -> None:
    from datetime import UTC, datetime, timedelta
    from pc_agent.platform.windows.printer_queue import _read_local_queue

    class PrintApi:
        PRINTER_ENUM_LOCAL = 2
        PRINTER_ATTRIBUTE_NETWORK = 16
        PRINTER_ACCESS_USE = 8
        PRINTER_STATUS_PAUSED, PRINTER_STATUS_OFFLINE, PRINTER_STATUS_ERROR = 1, 128, 2
        JOB_STATUS_PAUSED, JOB_STATUS_PRINTING, JOB_STATUS_PRINTED = 1, 16, 128
        JOB_STATUS_COMPLETE, JOB_STATUS_DELETING, JOB_STATUS_DELETED = 4096, 4, 256

        def EnumPrinters(self, flags, name, level):
            assert (flags, name, level) == (self.PRINTER_ENUM_LOCAL, None, 4)
            return [
                {"pPrinterName": "Office", "pServerName": "remote", "Attributes": self.PRINTER_ATTRIBUTE_NETWORK},
                {"pPrinterName": "Office", "pServerName": None, "Attributes": 0},
            ]

        def OpenPrinter(self, printer, defaults):
            assert printer == "Office"
            assert defaults == {"DesiredAccess": self.PRINTER_ACCESS_USE}
            return printer

        def GetPrinter(self, handle, level):
            return {"Status": self.PRINTER_STATUS_PAUSED}

        def EnumJobs(self, handle, first, count, level):
            assert (handle, first, count, level) == ("Office", 0, 129, 1)
            return [
                {"Status": state, "Submitted": datetime.now(UTC) - timedelta(seconds=42),
                 "pDocument": "private document", "pUserName": "private person"}
                for state in (0, self.JOB_STATUS_PAUSED, self.JOB_STATUS_PRINTED)
            ]

        def ClosePrinter(self, handle):
            assert handle == "Office"

    observed = _read_local_queue(PrintApi(), "office")
    assert observed == {
        "state": "paused", "queued_count": 1, "held_count": 1, "oldest_job_age_seconds": 42, "truncated": False,
    }
