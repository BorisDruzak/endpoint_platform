"""Bounded machine facts without process command lines or private paths."""

from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime
import math
import os
import re
import time

import psutil

from endpoint_contracts.system_process_primitives import (
    ProcessFindParametersV1,
    ProcessFindResultV1,
    ProcessListParametersV1,
    ProcessListResultV1,
    ProcessSummaryV1,
    SystemResourceSeriesParametersV1,
    SystemResourceSeriesResultV1,
    SystemResourceSnapshotParametersV1,
    SystemResourceSnapshotResultV1,
)
from pc_agent.platform.windows.process_snapshot import iter_process_names


_PROCESS_IDENTITY_FIELDS = ("pid", "name")
_PROCESS_METRIC_FIELDS = ("status", "cpu_percent", "memory_info")
_PROCESS_FIELDS = (*_PROCESS_IDENTITY_FIELDS, *_PROCESS_METRIC_FIELDS)
_PROCESS_FIND_MATCH_LIMIT = 20
_PROCESS_STATES = frozenset({
    "running", "sleeping", "disk_sleep", "stopped", "zombie", "dead",
    "waking", "parked", "idle", "locked", "waiting", "unknown",
})
_PROCESS_DEADLINE_SECONDS = 5.0
_WINDOWS = os.name == "nt"


def resource_snapshot(
    parameters: SystemResourceSnapshotParametersV1,
) -> SystemResourceSnapshotResultV1:
    del parameters
    now = datetime.now(UTC)
    try:
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(os.path.abspath(os.sep))
        cpu = float(psutil.cpu_percent(interval=0.1))
        uptime = max(0, int(time.time() - psutil.boot_time()))
        if not math.isfinite(cpu):
            raise ValueError("CPU result is not finite")
        return SystemResourceSnapshotResultV1(
            schema_version="system_resource_snapshot_result_v1",
            uptime_seconds=uptime,
            cpu_percent=max(0.0, min(100.0, cpu)),
            memory_total_bytes=max(0, int(memory.total)),
            memory_available_bytes=max(0, int(memory.available)),
            system_drive_free_bytes=max(0, int(disk.free)),
            status="succeeded",
            collected_at=now,
        )
    except (OSError, ValueError, psutil.Error):
        return SystemResourceSnapshotResultV1(
            schema_version="system_resource_snapshot_result_v1",
            status="failed",
            error_code="resource_snapshot_failed",
            collected_at=now,
        )


def resource_series(
    parameters: SystemResourceSeriesParametersV1,
) -> SystemResourceSeriesResultV1:
    del parameters
    snapshot_parameters = SystemResourceSnapshotParametersV1(schema_version="system_resource_snapshot_parameters_v1")
    # Use a monotonic clock for spacing and the existing per-snapshot wall time.
    samples = []
    for index in range(3):
        started = time.monotonic()
        samples.append(resource_snapshot(snapshot_parameters))
        if index < 2:
            time.sleep(max(0.0, 1.0 - (time.monotonic() - started)))
    successful = sum(sample.status == "succeeded" for sample in samples)
    if successful == len(samples):
        completeness = "complete"
    elif successful:
        completeness = "partial"
    else:
        completeness = "unavailable"
    return SystemResourceSeriesResultV1(
        schema_version="system_resource_series_result_v1",
        samples=tuple(samples), status="succeeded" if successful else "failed",
        completeness=completeness, error_code=None if successful else "resource_series_unavailable",
        collected_at=samples[0].collected_at,
    )


def _process_name(raw_name: object) -> str:
    if not isinstance(raw_name, str):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]", "", raw_name).strip()[:128]


def _summary(info: dict[str, object]) -> ProcessSummaryV1 | None:
    try:
        pid = info.get("pid")
        if type(pid) is not int or pid < 0 or pid > 2**31 - 1:
            return None
        name = _process_name(info.get("name")) or "unknown"
        raw_state = info.get("status")
        state = raw_state if isinstance(raw_state, str) and raw_state in _PROCESS_STATES else "unknown"
        raw_cpu = info.get("cpu_percent")
        cpu = float(raw_cpu) if isinstance(raw_cpu, (int, float)) and math.isfinite(raw_cpu) else None
        if cpu is not None:
            cpu = max(0.0, min(10000.0, cpu))
        raw_memory = info.get("memory_info")
        raw_rss = getattr(raw_memory, "rss", None)
        memory_bytes = max(0, min(2**63 - 1, int(raw_rss))) if isinstance(raw_rss, int) else None
        return ProcessSummaryV1(pid=pid, name=name, state=state, cpu_percent=cpu, memory_bytes=memory_bytes)
    except (TypeError, ValueError, OverflowError):
        return None


def _iter_summaries():
    deadline = time.monotonic() + _PROCESS_DEADLINE_SECONDS
    for process in psutil.process_iter(attrs=_PROCESS_FIELDS, ad_value=None):
        if time.monotonic() >= deadline:
            raise TimeoutError("process enumeration exceeded deadline")
        summary = _summary(process.info)
        if summary is not None:
            yield summary


def process_list(parameters: ProcessListParametersV1) -> ProcessListResultV1:
    del parameters
    now = datetime.now(UTC)
    try:
        items: list[ProcessSummaryV1] = []
        for summary in _iter_summaries():
            items.append(summary)
            if len(items) == 32:
                break
        return ProcessListResultV1(
            schema_version="process_list_result_v1",
            processes=items,
            process_count=len(items),
            status="succeeded",
            collected_at=now,
        )
    except (OSError, TimeoutError, psutil.Error):
        return ProcessListResultV1(
            schema_version="process_list_result_v1",
            process_count=0,
            status="failed",
            error_code="process_list_failed",
            collected_at=now,
        )


def _process_identities():
    if _WINDOWS:
        with closing(iter_process_names()) as names:
            for pid, name in names:
                yield pid, name, None
        return
    for process in psutil.process_iter(attrs=_PROCESS_IDENTITY_FIELDS, ad_value=None):
        yield process.info.get("pid"), process.info.get("name"), process


def process_find(parameters: ProcessFindParametersV1) -> ProcessFindResultV1:
    now = datetime.now(UTC)
    deadline = time.monotonic() + _PROCESS_DEADLINE_SECONDS
    wanted = parameters.name.casefold()
    count = 0
    selected: list[tuple[int, str, psutil.Process | None]] = []
    error_code = None
    try:
        with closing(_process_identities()) as identities:
            for pid, name, process in identities:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                if not isinstance(name, str) or not name or type(pid) is not int or not 0 <= pid <= 2**31 - 1:
                    error_code = "process_find_name_unavailable"
                elif name.casefold() == wanted:
                    count += 1
                    if len(selected) < _PROCESS_FIND_MATCH_LIMIT:
                        selected.append((pid, name, process))
        if time.monotonic() >= deadline:
            raise TimeoutError
    except TimeoutError:
        error_code = "process_find_timed_out"
    except (PermissionError, psutil.AccessDenied):
        error_code = "process_find_access_denied"
    except (OSError, psutil.Error):
        error_code = "process_find_failed"

    # An unreadable name prevents confirming absence. A directly observed match
    # still establishes presence, with a lower-bound count.
    succeeded = error_code is None or (error_code == "process_find_name_unavailable" and count > 0)
    matches: list[ProcessSummaryV1] = []
    for pid, name, process in selected:
        metrics = {}
        if error_code == "process_find_timed_out" or time.monotonic() >= deadline:
            error_code = error_code or "process_find_metrics_timed_out"
        else:
            try:
                if process is None:
                    process = psutil.Process(pid)
                    if process.name().casefold() != name.casefold():
                        raise psutil.NoSuchProcess(pid)
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                measured = process.as_dict(attrs=_PROCESS_METRIC_FIELDS, ad_value=None)
                if time.monotonic() >= deadline:
                    raise TimeoutError
                metrics = measured
                if any(value is None for value in metrics.values()):
                    error_code = error_code or "process_find_metrics_unavailable"
            except TimeoutError:
                error_code = error_code or "process_find_metrics_timed_out"
            except (PermissionError, psutil.AccessDenied):
                error_code = error_code or "process_find_metrics_access_denied"
            except (OSError, psutil.NoSuchProcess):
                # The name was observed during the scan, even if the metrics are gone.
                error_code = error_code or "process_find_metrics_unavailable"
        summary = _summary({**metrics, "pid": pid, "name": name})
        if summary is not None:
            matches.append(summary)

    return ProcessFindResultV1(
        schema_version="process_find_result_v1",
        present=count > 0,
        process_count=count,
        matches=matches,
        status="succeeded" if succeeded else "failed",
        error_code=error_code,
        collected_at=now,
    )
