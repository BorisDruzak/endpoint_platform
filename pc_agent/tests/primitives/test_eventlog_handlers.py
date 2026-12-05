"""Event Log projection keeps metadata and drops messages/XML."""

from __future__ import annotations

from datetime import UTC, datetime
import json

import pytest

from endpoint_contracts.eventlog_primitives import EventQueryParametersV1, RecentErrorsParametersV1


def test_event_query_filters_and_projects_only_safe_metadata() -> None:
    from pc_agent.primitives.eventlog.handlers import event_query

    now = datetime.now(UTC)
    rows = [{"timestamp": now.isoformat(), "severity": "error", "event_id": 123, "provider": "Service", "message": "password=secret", "raw_xml": "<secret/>"}]
    result = event_query(
        EventQueryParametersV1(schema_version="eventlog_query_parameters_v1", profile="system", lookback_minutes=30, severity="error", max_events=32),
        query_profile=lambda profile: rows,
        platform_name="windows",
    )
    assert result.status == "succeeded" and result.event_count == 1
    payload = str(result.model_dump(mode="json"))
    assert "secret" not in payload
    assert "raw_xml" not in payload
    assert result.events[0].message_code == "event_123"


def test_recent_errors_caps_results_at_twenty() -> None:
    from pc_agent.primitives.eventlog.handlers import recent_errors

    now = datetime.now(UTC)
    rows = [{"timestamp": now.isoformat(), "severity": "error", "event_id": n, "provider": "Service"} for n in range(100)]
    result = recent_errors(
        RecentErrorsParametersV1(schema_version="eventlog_recent_errors_parameters_v1", profile="system", lookback_minutes=60),
        query_profile=lambda profile: rows,
        platform_name="windows",
    )
    assert result.event_count == 20


def test_unknown_platform_event_query_is_explicitly_unsupported() -> None:
    from pc_agent.primitives.eventlog.handlers import event_query

    result = event_query(
        EventQueryParametersV1(schema_version="eventlog_query_parameters_v1", profile="system", lookback_minutes=30, severity="error", max_events=10),
        query_profile=lambda profile: [],
        platform_name="other",
    )
    assert result.status == "failed" and result.error_code == "eventlog_unsupported"


def test_linux_event_query_uses_existing_safe_contract() -> None:
    from pc_agent.primitives.eventlog.handlers import event_query

    result = event_query(
        EventQueryParametersV1(schema_version="eventlog_query_parameters_v1", profile="system", lookback_minutes=30, severity="error", max_events=10),
        query_profile=lambda _: [{"timestamp": datetime.now(UTC), "severity": "error", "event_id": 3, "provider": "cups.service", "message": "private document"}],
        platform_name="linux",
    )
    assert result.status == "succeeded" and result.event_count == 1
    assert "private" not in result.model_dump_json()


def test_linux_journal_never_requests_messages_and_projects_metadata(monkeypatch) -> None:
    import json
    from pc_agent.platform.linux import journal

    def run(argv, timeout, limit, *, check_exit, env, permission_denied_markers):
        assert argv[0] == "journalctl" and check_exit
        assert env["LC_ALL"] == "C"
        assert permission_denied_markers
        assert "--output-fields=__REALTIME_TIMESTAMP,PRIORITY,_SYSTEMD_UNIT,_TRANSPORT" in argv
        assert "MESSAGE" not in " ".join(argv)
        assert "--lines=64" in argv and "--priority=0..3" in argv
        assert timeout <= 10 and limit <= 65536
        return (json.dumps({"__REALTIME_TIMESTAMP": str(int(datetime.now(UTC).timestamp() * 1000000)), "PRIORITY": "3", "_SYSTEMD_UNIT": "cups.service", "MESSAGE": "secret"}) + "\n").encode()

    monkeypatch.setattr(journal, "_execute_bounded_command", run)
    rows = journal.query_profile("print")
    assert len(rows) == 1 and rows[0]["provider"] == "cups.service"
    assert "secret" not in str(rows) and "MESSAGE" not in str(rows)


@pytest.mark.parametrize(("stderr", "reason"), [
    ("No journal files were opened due to insufficient permissions.", "eventlog_access_denied"),
    ("Failed to open a journal file: Permission denied", "eventlog_access_denied"),
    ("Failed to read the journal", "eventlog_query_failed"),
])
def test_linux_journal_distinguishes_denied_from_query_failure(monkeypatch, stderr, reason) -> None:
    import sys

    from endpoint_contracts.eventlog_primitives import EventMetadataParametersV1
    from pc_agent.context_profiles import probe
    from pc_agent.primitives.eventlog.handlers import event_metadata

    popen = probe.subprocess.Popen

    def fail_journalctl(argv, **kwargs):
        assert argv[0] == "journalctl"
        return popen([sys.executable, "-c", "import sys; sys.stderr.write(sys.argv[1]); sys.exit(1)", stderr], **kwargs)

    monkeypatch.setattr(probe.subprocess, "Popen", fail_journalctl)
    result = event_metadata(EventMetadataParametersV1(
        schema_version="eventlog_metadata_parameters_v1", profile="application",
        lookback_minutes=5, severity="error", max_events=1,
    ), platform_name="linux")

    assert result.error_code == reason
    assert result.status == "failed"
    assert result.completeness == "unavailable"
    assert result.events == []
    assert stderr not in result.model_dump_json()


def test_linux_journal_rejects_truncated_invalid_and_untrusted_metadata(monkeypatch) -> None:
    import pytest
    from pc_agent.platform.linux import journal

    for output in (b"{" * 65536, b"not json\n", b'{"PRIORITY":["3","6"]}\n'):
        monkeypatch.setattr(journal, "_execute_bounded_command", lambda *a, **k: output)
        with pytest.raises(ValueError):
            journal.query_profile("system")


def test_linux_journal_unknown_profile_is_rejected_before_running(monkeypatch) -> None:
    import pytest
    from pc_agent.platform.linux import journal

    monkeypatch.setattr(journal, "_execute_bounded_command", lambda *a, **k: pytest.fail("invalid query executed"))
    with pytest.raises(ValueError):
        journal.query_profile("system --all")


def test_windows_filters_severity_and_time_before_the_query_limit(monkeypatch) -> None:
    from pc_agent.primitives.eventlog import handlers

    def powershell(script, *, limit):
        assert "StartTime=(Get-Date).AddMinutes(-7)" in script
        assert "Level=@(1,2)" in script
        assert script.index("Level=@(1,2)") < script.index("-MaxEvents 3")
        return json.dumps({"outcome": "observed", "events": [
            {"timestamp": datetime.now(UTC).isoformat(), "level": 2, "event_id": 101, "provider": "Example"},
        ] * 3})

    monkeypatch.setattr(handlers, "_powershell", powershell)
    result = handlers.event_query(EventQueryParametersV1(
        schema_version="eventlog_query_parameters_v1", profile="application",
        lookback_minutes=7, severity="error", max_events=2,
    ), platform_name="windows")

    assert result.status == "succeeded"
    assert result.event_count == 2
    assert result.error_code == "eventlog_result_truncated"


@pytest.mark.parametrize(("outcome", "status", "reason"), [
    ("observed", "succeeded", None),
    ("disabled", "failed", "eventlog_source_disabled"),
    ("denied", "failed", "eventlog_access_denied"),
])
def test_windows_distinguishes_empty_disabled_and_denied(monkeypatch, outcome, status, reason) -> None:
    from pc_agent.primitives.eventlog import handlers

    monkeypatch.setattr(handlers, "_powershell", lambda *_args, **_kwargs: json.dumps({
        "outcome": outcome, "events": [],
    }))
    result = handlers.recent_errors(RecentErrorsParametersV1(
        schema_version="eventlog_recent_errors_parameters_v1", profile="application", lookback_minutes=5,
    ), platform_name="windows")

    assert result.status == status
    assert result.error_code == reason
    assert result.events == []


def test_linux_filters_configured_unit_time_and_severity_in_journald(monkeypatch) -> None:
    from pc_agent.platform.linux import journal
    from pc_agent.primitives.eventlog import handlers

    def run(argv, timeout, limit, *, check_exit, env, permission_denied_markers):
        assert "--unit=endpoint-agent.service" in argv
        assert "--since=-5min" in argv
        assert "--lines=3" in argv
        assert "--priority=4" in argv
        timestamp = str(int(datetime.now(UTC).timestamp() * 1_000_000))
        return (json.dumps({
            "__REALTIME_TIMESTAMP": timestamp, "PRIORITY": "4", "_SYSTEMD_UNIT": "init.scope",
        }) + "\n").encode()

    monkeypatch.setattr(journal, "_execute_bounded_command", run)
    result = handlers.event_query(EventQueryParametersV1(
        schema_version="eventlog_query_parameters_v1", profile="endpoint",
        lookback_minutes=5, severity="warning", max_events=2,
    ), platform_name="linux")

    assert result.status == "succeeded" and result.event_count == 1
    assert result.events[0].provider == "init.scope"


def test_structured_event_observation_distinguishes_empty_and_unavailable(monkeypatch) -> None:
    from endpoint_contracts.eventlog_primitives import EventMetadataParametersV1
    from pc_agent.primitives.eventlog import handlers

    parameters = EventMetadataParametersV1(
        schema_version="eventlog_metadata_parameters_v1", profile="application",
        lookback_minutes=5, severity="error", max_events=2,
    )
    monkeypatch.setattr(handlers, "_powershell", lambda *_args, **_kwargs: '{"outcome":"observed","events":[]}')

    empty = handlers.event_metadata(parameters, platform_name="windows")

    assert empty.completeness == "complete" and empty.event_count == 0
    assert empty.source == "windows_event_log" and empty.error_code is None

    monkeypatch.setattr(handlers, "_powershell", lambda *_args, **_kwargs: '{"outcome":"denied","events":[]}')
    denied = handlers.event_metadata(parameters, platform_name="windows")

    assert denied.completeness == "unavailable"
    assert denied.error_code == "eventlog_access_denied"
