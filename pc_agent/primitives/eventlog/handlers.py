"""Fixed Event Log/journald profiles; never collect messages or raw XML."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
import json
import os
import re
import subprocess

from pydantic import ValidationError

from endpoint_contracts.eventlog_primitives import (
    EventFactV1,
    EventMetadataParametersV1,
    EventMetadataResultV1,
    EventQueryParametersV1,
    EventQueryResultV1,
    RecentErrorsParametersV1,
    RecentErrorsResultV1,
)
from pc_agent.primitives.service_printer.handlers import _powershell


_CHANNELS = {
    "system": "System",
    "application": "Application",
    "print": "Microsoft-Windows-PrintService/Operational",
    "endpoint": "Application",
}
_LEVELS = {1: "error", 2: "error", 3: "warning", 4: "information"}
_WINDOWS_SOURCE_REASONS = {
    "disabled": "eventlog_source_disabled",
    "denied": "eventlog_access_denied",
    "unavailable": "eventlog_source_unavailable",
}


class EventSourceError(ValueError):
    """A closed failure code from a fixed platform source."""


def _windows_profile(profile: str, *, lookback_minutes: int, severity: str, limit: int) -> list[dict[str, object]]:
    channel = _CHANNELS[profile]
    levels = ",".join(str(level) for level, label in _LEVELS.items() if label == severity)
    if not levels or not 1 <= lookback_minutes <= 60 or not 1 <= limit <= 33:
        raise ValueError("invalid bounded Event Log query")
    provider = ";ProviderName='*Endpoint*'" if profile == "endpoint" else ""
    script = (
        "$outcome='observed';$items=@();try {"
        f"$log=Get-WinEvent -ListLog '{channel}' -ErrorAction Stop;"
        "if(-not $log.IsEnabled){$outcome='disabled'}else{"
        f"$filter=@{{LogName='{channel}';StartTime=(Get-Date).AddMinutes(-{int(lookback_minutes)});Level=@({levels}){provider}}};"
        f"$items=@(Get-WinEvent -FilterHashtable $filter -MaxEvents {int(limit)} -ErrorAction Stop "
        "| ForEach-Object {[pscustomobject]@{timestamp=$_.TimeCreated.ToUniversalTime().ToString('o');"
        "level=[int]$_.Level;event_id=[int]$_.Id;provider=[string]$_.ProviderName}})"
        "}}catch{"
        "if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*' -or "
        "$_.FullyQualifiedErrorId -like 'NoMatchingProvider*'){$outcome='observed'}"
        "elseif($_.Exception -is [System.UnauthorizedAccessException] -or "
        "$_.CategoryInfo.Category -eq 'PermissionDenied'){$outcome='denied'}else{$outcome='unavailable'}"
        "};ConvertTo-Json -InputObject @{outcome=$outcome;events=$items} -Depth 3 -Compress"
    )
    value = json.loads(_powershell(script, limit=65536))
    if not isinstance(value, dict) or set(value) != {"outcome", "events"} or not isinstance(value["events"], list):
        raise ValueError("invalid Event Log metadata shape")
    if value["outcome"] != "observed":
        outcome = value["outcome"]
        if not isinstance(outcome, str):
            raise ValueError("invalid Event Log source outcome")
        raise EventSourceError(_WINDOWS_SOURCE_REASONS.get(outcome, "eventlog_query_failed"))
    return [row for row in value["events"] if isinstance(row, dict)]


def _safe_event(raw: dict[str, object]) -> EventFactV1 | None:
    try:
        stamp = raw.get("timestamp")
        when = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        if when.tzinfo is None:
            return None
        level = raw.get("level")
        severity = raw.get("severity") if raw.get("severity") in {"error", "warning", "information"} else _LEVELS.get(level)
        if severity is None:
            return None
        event_id = int(raw.get("event_id"))
        if event_id < 0 or event_id > 2**32 - 1:
            return None
        provider = re.sub(r"[\x00-\x1f\x7f]", "", str(raw.get("provider") or "")).strip()[:128] or "unknown"
        code = raw.get("message_code")
        code = code if isinstance(code, str) and re.fullmatch(r"journal_priority_[0-7]", code) else f"event_{event_id}"
        return EventFactV1(
            timestamp=when, severity=severity, event_id=event_id,
            provider=provider, message_code=code,
        )
    except (TypeError, ValueError, OverflowError, ValidationError):
        return None


def _select(
    raw_events: list[dict[str, object]], *, require_endpoint_provider: bool, lookback_minutes: int,
    severity: str, maximum: int, now: datetime,
) -> list[EventFactV1]:
    since = now - timedelta(minutes=lookback_minutes)
    events: list[EventFactV1] = []
    for raw in raw_events[:200]:
        event = _safe_event(raw)
        if event is None or event.timestamp < since or event.timestamp > now + timedelta(minutes=1):
            continue
        if require_endpoint_provider and "endpoint" not in event.provider.casefold():
            continue
        if event.severity != severity:
            continue
        events.append(event)
        if len(events) >= maximum:
            break
    return events


def _read_events(
    *, profile: str, lookback_minutes: int, severity: str, maximum: int, now: datetime,
    platform: str, query_profile: Callable[[str], list[dict[str, object]]] | None,
) -> tuple[list[EventFactV1], str | None]:
    if platform not in {"windows", "linux"}:
        return [], "eventlog_unsupported"
    try:
        if query_profile is not None:
            rows = query_profile(profile)
        else:
            if platform == "windows":
                read_profile = _windows_profile
            else:
                from pc_agent.platform.linux.journal import query_profile as read_profile
            rows = read_profile(
                profile, severity=severity, lookback_minutes=lookback_minutes, limit=maximum + 1,
            )
        events = _select(
            rows, require_endpoint_provider=platform == "windows" and profile == "endpoint",
            lookback_minutes=lookback_minutes,
            severity=severity, maximum=maximum + 1, now=now,
        )
        truncated = len(events) > maximum or (query_profile is None and len(rows) > maximum)
        return events[:maximum], "eventlog_result_truncated" if truncated else None
    except EventSourceError as error:
        return [], str(error)
    except (TimeoutError, subprocess.TimeoutExpired):
        return [], "eventlog_timed_out"
    except PermissionError:
        return [], "eventlog_access_denied"
    except (OSError, ValueError, KeyError):
        return [], "eventlog_query_failed"


def event_query(
    parameters: EventQueryParametersV1,
    *, query_profile: Callable[[str], list[dict[str, object]]] | None = None,
    platform_name: str | None = None,
) -> EventQueryResultV1:
    now = datetime.now(UTC)
    platform = platform_name or ("windows" if os.name == "nt" else "linux")
    events, reason = _read_events(
        profile=parameters.profile, lookback_minutes=parameters.lookback_minutes,
        severity=parameters.severity, maximum=parameters.max_events, now=now,
        platform=platform, query_profile=query_profile,
    )
    return EventQueryResultV1(
        schema_version="eventlog_query_result_v1", events=events, event_count=len(events),
        status="succeeded" if reason in (None, "eventlog_result_truncated") else "failed",
        error_code=reason, collected_at=now,
    )


def recent_errors(
    parameters: RecentErrorsParametersV1,
    *, query_profile: Callable[[str], list[dict[str, object]]] | None = None,
    platform_name: str | None = None,
) -> RecentErrorsResultV1:
    now = datetime.now(UTC)
    platform = platform_name or ("windows" if os.name == "nt" else "linux")
    events, reason = _read_events(
        profile=parameters.profile, lookback_minutes=parameters.lookback_minutes,
        severity="error", maximum=20, now=now, platform=platform, query_profile=query_profile,
    )
    return RecentErrorsResultV1(
        schema_version="eventlog_recent_errors_result_v1", events=events, event_count=len(events),
        status="succeeded" if reason in (None, "eventlog_result_truncated") else "failed",
        error_code=reason, collected_at=now,
    )


def event_metadata(parameters: EventMetadataParametersV1, *, platform_name: str | None = None) -> EventMetadataResultV1:
    now = datetime.now(UTC)
    platform = platform_name or ("windows" if os.name == "nt" else "linux")
    events, reason = _read_events(
        profile=parameters.profile, lookback_minutes=parameters.lookback_minutes,
        severity=parameters.severity, maximum=parameters.max_events, now=now,
        platform=platform, query_profile=None,
    )
    truncated = reason == "eventlog_result_truncated"
    unavailable = reason is not None and not truncated
    return EventMetadataResultV1(
        schema_version="eventlog_metadata_result_v1", profile=parameters.profile,
        source={"windows": "windows_event_log", "linux": "systemd_journal"}.get(platform, "unsupported"),
        events=events, event_count=len(events), collected_at=now,
        completeness="unavailable" if unavailable else "truncated" if truncated else "complete",
        status="failed" if unavailable else "succeeded", error_code=reason if unavailable else None,
    )
