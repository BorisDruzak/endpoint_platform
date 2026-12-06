"""Bounded System/Process primitives, native smoke check and privacy boundary."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from uuid import uuid4

import pytest

from endpoint_contracts.system_process_primitives import (
    ProcessFindParametersV1,
    ProcessListParametersV1,
    SystemResourceSnapshotParametersV1,
)


def test_system_snapshot_reports_machine_facts_without_process_data() -> None:
    from pc_agent.primitives.system_process.handlers import resource_snapshot

    result = resource_snapshot(SystemResourceSnapshotParametersV1(schema_version="system_resource_snapshot_parameters_v1"))
    assert result.status == "succeeded"
    assert result.memory_total_bytes > 0
    assert 0 <= result.cpu_percent <= 100
    assert "processes" not in result.model_dump()


def test_resource_series_keeps_independent_samples_and_sample_times(monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta

    from endpoint_contracts.system_process_primitives import SystemResourceSeriesParametersV1
    from pc_agent.primitives.system_process import handlers

    start = datetime.now(UTC)
    clock = [0.0]
    waits = []
    samples = iter((30.0, None, 60.0))

    def snapshot(parameters):
        value = next(samples)
        at = start + timedelta(seconds=clock[0])
        clock[0] += 0.125
        return handlers.SystemResourceSnapshotResultV1(
            schema_version=parameters.schema_version.replace("parameters", "result"),
            status="failed" if value is None else "succeeded", collected_at=at,
            **({"error_code": "resource_snapshot_failed"} if value is None else {
                "cpu_percent": value, "uptime_seconds": 123, "memory_total_bytes": 4096,
                "memory_available_bytes": 1024, "system_drive_free_bytes": 8192,
            }),
        )

    def sleep(seconds):
        waits.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(handlers, "resource_snapshot", snapshot)
    monkeypatch.setattr(handlers, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))
    result = handlers.resource_series(SystemResourceSeriesParametersV1(schema_version="system_resource_series_parameters_v1"))

    assert result.status == "succeeded" and result.completeness == "partial"
    assert [sample.collected_at for sample in result.samples] == [start + timedelta(seconds=i) for i in range(3)]
    assert [sample.cpu_percent for sample in result.samples] == [30.0, None, 60.0]
    assert waits == [0.875, 0.875]


@pytest.fixture
def bounded_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    processes = [SimpleNamespace(info={
        "pid": 123,
        "name": "privacy-fixture.exe",
        "status": "running",
        "cpu_percent": 0.0,
        "memory_info": SimpleNamespace(rss=4096),
        "cmdline": "private-command-must-not-be-returned",
    })]
    for process in processes:
        process.as_dict = lambda attrs, ad_value, item=process: {
            key: item.info.get(key, ad_value) for key in attrs
        }
    monkeypatch.setattr(handlers.psutil, "process_iter", lambda **kwargs: iter(processes))


@pytest.mark.parametrize(("observed", "searched"), [
    ("foo\nbar", "foobar"),
    ("x" * 129, "x" * 128),
    (" program ", "program"),
])
def test_process_find_compares_before_sanitizing_display_name(monkeypatch, observed, searched) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    process = SimpleNamespace(
        info={"name": observed, "pid": 42},
        as_dict=lambda **_: {"status": "running", "cpu_percent": 0.0, "memory_info": SimpleNamespace(rss=1)},
    )
    monkeypatch.setattr(handlers.psutil, "process_iter", lambda **_: iter([process]))
    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name=searched,
    ))
    assert result.status == "succeeded"
    assert result.present is False


def test_native_process_list_reports_safe_fields() -> None:
    from pc_agent.primitives.system_process.handlers import process_list

    result = process_list(ProcessListParametersV1(schema_version="process_list_parameters_v1"))
    assert result.status == "succeeded"
    assert 0 < result.process_count <= 32
    assert all(set(item.model_dump()) == {"pid", "name", "state", "cpu_percent", "memory_bytes"} for item in result.processes)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process snapshot")
def test_native_windows_process_find_confirms_absence_without_opening_processes(monkeypatch) -> None:
    from pc_agent.primitives.system_process import handlers

    def unexpected_process_query(*_args, **_kwargs):
        raise AssertionError("a nonmatching process must not be opened")

    monkeypatch.setattr(handlers.psutil, "process_iter", unexpected_process_query)
    monkeypatch.setattr(handlers.psutil, "Process", unexpected_process_query)

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name=f"absent-{uuid4()}.exe",
    ))

    assert result.status == "succeeded"
    assert result.present is False
    assert result.process_count == 0
    assert not result.matches


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process snapshot")
def test_native_windows_process_find_keeps_the_existing_system_idle_name() -> None:
    from pc_agent.primitives.system_process.handlers import process_find

    result = process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="System Idle Process",
    ))

    assert result.status == "succeeded"
    assert result.present
    assert result.matches[0].pid == 0
    assert result.matches[0].name == "System Idle Process"


def test_windows_process_find_preserves_identity_when_pid_now_names_another_process(monkeypatch) -> None:
    from pc_agent.primitives.system_process import handlers

    def snapshot():
        yield 123, "TARGET.EXE"

    def unexpected_metrics(**_kwargs):
        raise AssertionError("metrics would describe a different process")

    monkeypatch.setattr(handlers, "_WINDOWS", True)
    monkeypatch.setattr(handlers, "iter_process_names", snapshot)
    monkeypatch.setattr(handlers.psutil, "Process", lambda _pid: SimpleNamespace(
        name=lambda: "other.exe", as_dict=unexpected_metrics,
    ))

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.exe",
    ))

    assert result.status == "succeeded"
    assert result.present
    assert result.error_code == "process_find_metrics_unavailable"
    assert result.matches[0].name == "TARGET.EXE"
    assert result.matches[0].memory_bytes is None


def test_windows_process_find_reports_denied_snapshot_as_unknown(monkeypatch) -> None:
    from pc_agent.primitives.system_process import handlers

    def snapshot():
        raise PermissionError("fixture access denied")

    monkeypatch.setattr(handlers, "_WINDOWS", True)
    monkeypatch.setattr(handlers, "iter_process_names", snapshot)

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.exe",
    ))

    assert result.status == "failed"
    assert result.error_code == "process_find_access_denied"
    assert result.process_count == 0


def test_windows_process_find_stops_before_metrics_when_identity_check_spends_budget(monkeypatch) -> None:
    from pc_agent.primitives.system_process import handlers

    now = 0.0

    def snapshot():
        yield 123, "target.exe"

    def name():
        nonlocal now
        now = handlers._PROCESS_DEADLINE_SECONDS
        return "target.exe"

    def unexpected_metrics(**_kwargs):
        raise AssertionError("the metrics read must not start after the deadline")

    monkeypatch.setattr(handlers, "_WINDOWS", True)
    monkeypatch.setattr(handlers, "iter_process_names", snapshot)
    monkeypatch.setattr(handlers.time, "monotonic", lambda: now)
    monkeypatch.setattr(handlers.psutil, "Process", lambda _pid: SimpleNamespace(
        name=name, as_dict=unexpected_metrics,
    ))

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.exe",
    ))

    assert result.status == "succeeded"
    assert result.error_code == "process_find_metrics_timed_out"
    assert result.process_count == 1
    assert result.matches[0].state == "unknown"


def test_process_list_and_find_expose_only_safe_fields(bounded_processes: None) -> None:
    from pc_agent.primitives.system_process.handlers import process_find, process_list

    listed = process_list(ProcessListParametersV1(schema_version="process_list_parameters_v1"))
    assert listed.status == "succeeded"
    assert 0 < listed.process_count <= 32
    assert all(set(item.model_dump()) == {"pid", "name", "state", "cpu_percent", "memory_bytes"} for item in listed.processes)
    target = listed.processes[0].name
    found = process_find(ProcessFindParametersV1(schema_version="process_find_parameters_v1", name=target))
    assert found.status == "succeeded"
    assert found.present
    assert found.process_count >= 1
    assert all(item.name.casefold() == target.casefold() for item in found.matches)


def test_process_find_uses_plain_text_for_regex_metacharacters(bounded_processes: None) -> None:
    from pc_agent.primitives.system_process.handlers import process_find

    result = process_find(ProcessFindParametersV1(schema_version="process_find_parameters_v1", name=".*"))
    assert result.status == "succeeded"
    assert not result.present


def test_process_find_reports_failure_when_enumeration_exceeds_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    clock = iter([0.0, handlers._PROCESS_DEADLINE_SECONDS])
    monkeypatch.setattr(handlers.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(handlers.psutil, "process_iter", lambda **kwargs: iter([SimpleNamespace(info={})]))

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="deadline-fixture.exe",
    ))

    assert result.status == "failed"
    assert result.error_code == "process_find_timed_out"
    assert not result.present
    assert result.matches == []


def test_process_find_scans_names_before_reading_bounded_match_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    scanned: list[int] = []
    measured: list[int] = []

    def metrics(pid: int, attrs: tuple[str, ...], ad_value: object) -> dict:
        assert len(scanned) == 525
        assert set(attrs) == {"status", "cpu_percent", "memory_info"}
        assert ad_value is None
        measured.append(pid)
        return {"status": "running", "memory_info": SimpleNamespace(rss=8192)}

    def process_iter(*, attrs: tuple[str, ...], ad_value: object):
        assert set(attrs) == {"pid", "name"}
        assert ad_value is None
        for pid in range(525):
            scanned.append(pid)
            yield SimpleNamespace(
                info={"pid": pid, "name": "TARGET.exe" if pid >= 500 else "other.exe"},
                as_dict=lambda attrs, ad_value, pid=pid: metrics(pid, attrs, ad_value),
            )

    monkeypatch.setattr(handlers.psutil, "process_iter", process_iter)

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.EXE",
    ))

    assert result.status == "succeeded"
    assert result.present
    assert result.process_count == 25
    assert measured == list(range(500, 520))
    assert [match.pid for match in result.matches] == measured
    assert {match.memory_bytes for match in result.matches} == {8192}


@pytest.mark.parametrize(("exception_name", "error_code"), [
    ("NoSuchProcess", "process_find_metrics_unavailable"),
    ("AccessDenied", "process_find_metrics_access_denied"),
])
def test_process_find_preserves_observed_match_when_metrics_are_unavailable(
    monkeypatch: pytest.MonkeyPatch, exception_name: str, error_code: str,
) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    def unavailable(**kwargs):
        raise getattr(handlers.psutil, exception_name)(123)

    monkeypatch.setattr(handlers.psutil, "process_iter", lambda **kwargs: iter([
        SimpleNamespace(info={"pid": 123, "name": "target.exe"}, as_dict=unavailable),
    ]))

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.exe",
    ))

    assert result.status == "succeeded"
    assert result.error_code == error_code
    assert result.process_count == 1
    assert result.matches[0].pid == 123
    assert result.matches[0].state == "unknown"
    assert result.matches[0].memory_bytes is None


def test_process_find_unreadable_name_is_incomplete_and_never_matches_placeholder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    monkeypatch.setattr(handlers.psutil, "process_iter", lambda **kwargs: iter([
        SimpleNamespace(info={"pid": 123, "name": None}),
    ]))

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="unknown",
    ))

    assert result.status == "failed"
    assert result.error_code == "process_find_name_unavailable"
    assert not result.present
    assert result.process_count == 0


def test_process_find_reports_metrics_budget_exhaustion_after_complete_name_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pc_agent.primitives.system_process import handlers

    monkeypatch.setattr(handlers, "_WINDOWS", False)
    now = 0.0

    def metrics(**kwargs):
        nonlocal now
        now = handlers._PROCESS_DEADLINE_SECONDS
        return {"status": "running"}

    def process_iter(**kwargs):
        return iter([
            SimpleNamespace(info={"pid": 1, "name": "target.exe"}, as_dict=metrics),
            SimpleNamespace(info={"pid": 2, "name": "target.exe"}, as_dict=metrics),
        ])

    monkeypatch.setattr(handlers.time, "monotonic", lambda: now)
    monkeypatch.setattr(handlers.psutil, "process_iter", process_iter)

    result = handlers.process_find(ProcessFindParametersV1(
        schema_version="process_find_parameters_v1", name="target.exe",
    ))

    assert result.status == "succeeded"
    assert result.error_code == "process_find_metrics_timed_out"
    assert result.process_count == 2
    assert [match.state for match in result.matches] == ["unknown", "unknown"]
