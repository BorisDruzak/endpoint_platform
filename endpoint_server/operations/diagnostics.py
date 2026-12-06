"""Read closed diagnostic views from existing Gateway and operation records."""

from datetime import UTC, datetime, timedelta
import re
from typing import NamedTuple
from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from endpoint_contracts.browser_status import BrowserFamilyStatusV1, BrowserFamilyV1
from endpoint_contracts.capabilities import module_capability_descriptor
from endpoint_contracts.context import DeviceContextSessionV1
from endpoint_contracts.diagnostics import (
    BrowserDiagnosticObservationV1,
    EndpointDiagnosticDeliveryStepV1,
    EndpointDiagnosticDeliveryV1,
    EndpointDiagnosticObservationV1,
    EndpointDiagnosticPresenceV1,
    EndpointDiagnosticSessionV1,
    InteractiveDiagnosticObservationV1,
)
from endpoint_contracts.eventlog_primitives import EventMetadataResultV1
from endpoint_contracts.modules import ModuleStepSafeResultV1
from endpoint_contracts.network_primitives import DnsResolveResultV1, TcpConnectResultV1
from endpoint_contracts.network_service_path import NetworkServicePathResultV1
from endpoint_contracts.service_printer_primitives import PrinterQueueInspectResultV1, ServiceStatusResultV1
from endpoint_contracts.software_primitives import SoftwareFindResultV1
from endpoint_contracts.system_process_primitives import (
    ProcessFindResultV1,
    SystemResourceSeriesResultV1,
    SystemResourceSnapshotResultV1,
)
from endpoint_server.console.fleet import PRESENCE_TTL
from endpoint_server.context.models import ContextCurrent, ContextSnapshot
from endpoint_server.context.policy import OPERATION_RESULT_TTL
from endpoint_server.context.scheduler import SCHEDULE_RULES
from endpoint_server.db.models import (
    Command,
    CommandDelivery,
    Device,
    DeviceInstance,
    DeviceSession,
    EndpointOperation,
    ModuleOperationStep,
    OperationEvidence,
)
from endpoint_server.gateway.connection_registry import ConnectionRegistry
from endpoint_server.modules.operation_service import ModuleOperationNotFound
from endpoint_server.policy.browser_status import load_browser_status
from endpoint_server.policy.compliance import _HEARTBEAT_FRESHNESS, _STATUS_FRESHNESS

from .projection import _as_utc


_REASON_CODE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_VERSION = re.compile(r"[0-9]{1,10}\.[0-9]{1,10}\.[0-9]{1,10}")
_INTERACTIVE_FRESHNESS = 2 * next(rule.interval for rule in SCHEDULE_RULES if rule.profile == "session_v1")
_PARENT_SKIP_REASONS = {"failed": "dependency_failed", "canceled": "operation_canceled", "expired": "operation_expired"}


class _CommandTiming(NamedTuple):
    kind: str
    created_at: datetime
    acknowledged_at: datetime | None


def _reason(code: str | None) -> str | None:
    return code if code and _REASON_CODE.fullmatch(code) else None


async def project_presence(
    session: AsyncSession, registry: ConnectionRegistry, device_id: UUID,
) -> EndpointDiagnosticPresenceV1 | None:
    device = await session.get(Device, device_id)
    if device is None or device.retired_at is not None:
        return None
    row = (await session.execute(
        select(
            DeviceSession.id, DeviceSession.last_seen_at, DeviceSession.closed_at,
            DeviceSession.expires_at, DeviceInstance.agent_version,
        )
        .outerjoin(DeviceInstance, and_(
            DeviceInstance.id == DeviceSession.device_instance_id,
            DeviceInstance.device_id == device_id,
        ))
        .where(DeviceSession.device_id == device_id)
        .order_by(DeviceSession.created_at.desc(), DeviceSession.id.desc())
        .limit(1)
    )).one_or_none()
    connection = await registry.get(device_id)
    now = datetime.now(UTC)
    current_capabilities = []
    seen = version = None
    state = "unknown"
    if row is not None:
        version = row.agent_version
        if row.last_seen_at is not None:
            seen = _as_utc(row.last_seen_at)
            if seen < now - PRESENCE_TTL:
                state = "stale"
            elif seen <= now:
                state = "no_current_session"
                if (
                    connection is not None and connection.session_id == row.id
                    and row.closed_at is None and _as_utc(row.expires_at) > now
                ):
                    state = "current"
                    version = connection.agent_version
                    current_capabilities = sorted(connection.effective_capabilities)
            else:
                seen = None
                version = None
    return EndpointDiagnosticPresenceV1(
        device_id=device_id, observed_at=now, last_seen_at=seen,
        state=state, agent_version=version if version and _VERSION.fullmatch(version) else None,
        effective_capabilities=current_capabilities,
    )


def _retained_snapshot(evidence: OperationEvidence, now: datetime) -> tuple[dict[int, object] | None, bool]:
    expiry = _as_utc(evidence.expires_at) if evidence.expires_at is not None else None
    expired = evidence.pinned_at is None and (expiry is None or expiry <= now)
    if expired or not isinstance(evidence.safe_payload, dict) or evidence.result_kind != "module":
        return None, expired

    items = evidence.safe_payload.get("steps")
    if not isinstance(items, list):
        return {}, False
    return {
        item["sequence"]: item.get("safe_result") for item in items
        if isinstance(item, dict) and type(item.get("sequence")) is int
    }, False


async def visible_module_results(
    session: AsyncSession, operation: EndpointOperation, steps: list[ModuleOperationStep], *, now: datetime,
) -> tuple[dict[int, object], bool]:
    """Apply one retention policy to detail and delivery, even before cleanup runs."""
    evidence = await session.scalar(select(OperationEvidence).where(OperationEvidence.operation_id == operation.id))
    cutoff = now - OPERATION_RESULT_TTL
    if evidence is None:
        if operation.completed_at is not None and _as_utc(operation.completed_at) <= cutoff:
            return {}, True
        return {
            step.sequence: step.safe_result_json for step in steps
            if step.safe_result_json is not None and step.completed_at is not None
            and _as_utc(step.completed_at) > cutoff
        }, False

    stored, expired = _retained_snapshot(evidence, now)
    if stored is None:
        return {}, expired
    stored.update({step.sequence: step.safe_result_json for step in steps if step.safe_result_json is not None})
    return stored, False


def _observed_outcome(result: ModuleStepSafeResultV1):
    match result:
        case NetworkServicePathResultV1(outcome="healthy"):
            return "positive"
        case NetworkServicePathResultV1(outcome="unhealthy"):
            return "negative"
        case ProcessFindResultV1(error_code="process_find_name_unavailable"):
            return "unknown"
    if result.status == "failed":
        return "unknown"
    match result:
        case ProcessFindResultV1() | SoftwareFindResultV1():
            return "positive" if result.present else "negative"
        case DnsResolveResultV1():
            return "positive" if result.address_count else "negative"
        case TcpConnectResultV1():
            return "positive" if result.reachable else "negative"
        case ServiceStatusResultV1(service=service) if service is not None:
            if service.state == "unknown" and service.installed:
                return "unknown"
            return "positive" if service.installed and service.state == "running" else "negative"
        case PrinterQueueInspectResultV1(queue_exists=False):
            return "negative"
        case _:
            return "observed"


def _observation_completeness(result: ModuleStepSafeResultV1):
    match result:
        case NetworkServicePathResultV1(outcome="unknown"):
            return "unavailable"
        case NetworkServicePathResultV1():
            return "partial" if result.steps[-1].status == "skipped" else "complete"
        case EventMetadataResultV1() | PrinterQueueInspectResultV1() | SystemResourceSeriesResultV1():
            return result.completeness
        case ProcessFindResultV1():
            if result.error_code is not None:
                return "partial" if result.present else "unavailable"
            return "truncated" if result.process_count > len(result.matches) else "complete"
    if result.status == "failed":
        return "unavailable"
    if isinstance(result, (DnsResolveResultV1, TcpConnectResultV1, ServiceStatusResultV1, SystemResourceSnapshotResultV1)):
        return "complete"
    return "unknown"


def _project_step_observation(step: ModuleOperationStep, payload: object) -> EndpointDiagnosticObservationV1 | None:
    if payload is None:
        return None
    try:
        descriptor = module_capability_descriptor(step.capability)
        result = descriptor.result_model.model_validate(payload)
    except ValueError:
        return None
    if result.status != step.status:
        return None
    source = "endpoint_agent"
    reason = result.error_code
    if isinstance(result, (EventMetadataResultV1, PrinterQueueInspectResultV1)) and result.source != "unsupported":
        source = result.source
    if isinstance(result, NetworkServicePathResultV1):
        reason = next((stage.reason for stage in result.steps if stage.status == "failed"), None)
    return EndpointDiagnosticObservationV1(
        source=source, collected_at=result.collected_at, outcome=_observed_outcome(result),
        completeness=_observation_completeness(result), reason=_reason(reason),
    )


def _step_transition(step: ModuleOperationStep, command: _CommandTiming | None) -> datetime | None:
    if step.completed_at is not None:
        return step.completed_at
    if step.status == "queued":
        return step.created_at
    if step.delivery_transition_at is not None or command is None:
        return step.delivery_transition_at
    if step.status == "delivered":
        return command.created_at
    if step.status == "acknowledged":
        return command.acknowledged_at or step.started_at
    return None


def _gateway_elapsed_ms(command: _CommandTiming | None, completed_at: datetime | None) -> int | None:
    if command is None or completed_at is None:
        return None
    duration = _as_utc(completed_at) - _as_utc(command.created_at)
    return duration // timedelta(milliseconds=1) if duration >= timedelta() else None


def _project_delivery_step(
    step: ModuleOperationStep,
    operation: EndpointOperation,
    command: _CommandTiming | None,
    payload: object,
    *,
    expired: bool,
) -> EndpointDiagnosticDeliveryStepV1:
    skip_reason = (
        _PARENT_SKIP_REASONS.get(operation.status)
        if command is None and step.status in {"queued", "canceled", "expired"} else None
    )
    transition = operation.completed_at if skip_reason is not None else _step_transition(step, command)
    if skip_reason is not None:
        execution = "skipped"
    elif step.completed_at is not None:
        execution = "finished"
    elif step.status == "queued":
        execution = "pending"
    else:
        execution = "active"

    observation = _project_step_observation(step, payload)
    evidence_state = "available" if observation is not None else "unavailable"
    if expired and execution == "finished" and command is not None:
        evidence_state = "expired"
    return EndpointDiagnosticDeliveryStepV1(
        sequence=step.sequence, step_id=step.recipe_step_key, capability=step.capability, command_id=step.command_id,
        state=step.status, reason=skip_reason or _reason(step.error_code),
        last_transition_at=_as_utc(transition) if transition is not None else None,
        execution=execution, gateway_elapsed_ms=_gateway_elapsed_ms(command, step.completed_at),
        collection_elapsed_ms=step.collection_elapsed_ms,
        observation=observation, evidence_state=evidence_state,
    )


async def project_module_delivery(
    session: AsyncSession, operation: EndpointOperation, steps: list[ModuleOperationStep],
) -> EndpointDiagnosticDeliveryV1:
    now = datetime.now(UTC)
    results, expired = await visible_module_results(session, operation, steps, now=now)
    command_ids = {step.command_id for step in steps if step.command_id is not None}
    commands = {}
    if command_ids:
        rows = (await session.execute(
            select(
                Command.id, Command.command_kind, Command.created_at,
                func.max(CommandDelivery.acknowledged_at),
            )
            .outerjoin(CommandDelivery, CommandDelivery.command_id == Command.id)
            .where(Command.id.in_(command_ids), Command.device_id == operation.device_id)
            .group_by(Command.id, Command.command_kind, Command.created_at)
        )).all()
        commands = {
            identifier: _CommandTiming(kind, created, acknowledged)
            for identifier, kind, created, acknowledged in rows
        }

    projected = []
    for step in steps:
        command = commands.get(step.command_id) if step.command_id is not None else None
        if step.command_id is not None and (command is None or command.kind != step.capability):
            raise ModuleOperationNotFound("module operation delivery is unavailable")
        projected.append(_project_delivery_step(
            step, operation, command, results.get(step.sequence), expired=expired,
        ))

    if operation.completed_at is not None:
        last_transition = _as_utc(operation.completed_at)
    elif operation.status == "queued":
        last_transition = _as_utc(operation.created_at)
    elif operation.delivery_transition_at is not None:
        last_transition = _as_utc(operation.delivery_transition_at)
    else:
        last_transition = max(
            (item.last_transition_at for item in projected if item.state == operation.status and item.last_transition_at),
            default=None,
        )
    return EndpointDiagnosticDeliveryV1(
        operation_id=operation.id, device_id=operation.device_id, observed_at=now,
        state=operation.status, last_transition_at=last_transition,
        reason=_reason(operation.error_code), steps=projected,
    )


async def _interactive_observation(
    session: AsyncSession, device_id: UUID, now: datetime,
) -> InteractiveDiagnosticObservationV1:
    row = (await session.execute(
        select(
            ContextCurrent.last_projection,
            ContextSnapshot.normalized_projection, ContextSnapshot.collected_at,
        )
        .join(ContextSnapshot, and_(
            ContextSnapshot.id == ContextCurrent.snapshot_id,
            ContextSnapshot.device_id == ContextCurrent.device_id,
            ContextSnapshot.profile == ContextCurrent.profile,
        ))
        .where(ContextCurrent.device_id == device_id, ContextCurrent.profile == "session_v1")
    )).one_or_none()
    if row is None:
        return InteractiveDiagnosticObservationV1(state="unknown", observed_at=None, reason="unobserved")
    raw = row.last_projection if row.last_projection is not None else row.normalized_projection
    try:
        payload = DeviceContextSessionV1.model_validate(raw)
    except ValueError:
        return InteractiveDiagnosticObservationV1(
            state="unknown", observed_at=_as_utc(row.collected_at), reason="unavailable",
        )
    observed = payload.collected_at
    if observed > now:
        return InteractiveDiagnosticObservationV1(state="unknown", observed_at=None, reason="unavailable")
    if now - observed > _INTERACTIVE_FRESHNESS:
        return InteractiveDiagnosticObservationV1(state="unknown", observed_at=observed, reason="stale")
    if "probe_unavailable" in payload.warnings:
        return InteractiveDiagnosticObservationV1(state="unknown", observed_at=observed, reason="unavailable")
    return InteractiveDiagnosticObservationV1(
        state="present" if payload.sections.interactive_session_present else "absent", observed_at=observed,
    )


def _browser_observation(
    family: BrowserFamilyV1, item: BrowserFamilyStatusV1 | None, seen: datetime | None, now: datetime,
) -> BrowserDiagnosticObservationV1:
    heartbeat = item.extension_last_seen_at if item is not None else None
    if seen is not None and seen > now:
        seen = None
    if heartbeat is not None and heartbeat > now:
        heartbeat = None
    state, reason = "unknown", "unobserved"
    if item is not None and seen is not None:
        if now - seen > _STATUS_FRESHNESS:
            reason = "stale"
        elif item.browser_state == "ABSENT":
            state, reason = "not_installed", None
        elif item.browser_state == "DETECTED" and item.running_state == "CLOSED":
            state, reason = "closed", None
        elif item.running_state == "RUNNING" and item.native_host_state == "READY" and heartbeat is not None:
            if now - heartbeat <= _HEARTBEAT_FRESHNESS:
                state, reason = "active", None
            else:
                reason = "stale"
        else:
            reason = "unavailable"
    return BrowserDiagnosticObservationV1(
        browser_family=family, state=state, reason=reason, observed_at=seen, extension_seen_at=heartbeat,
    )


async def project_diagnostic_session(
    session: AsyncSession, registry: ConnectionRegistry, device_id: UUID,
) -> EndpointDiagnosticSessionV1 | None:
    presence = await project_presence(session, registry, device_id)
    if presence is None:
        return None
    interactive = await _interactive_observation(session, device_id, presence.observed_at)
    try:
        browser_report = await load_browser_status(session, device_id)
    except ValueError:
        browser_report = None
    browser_facts = {item.browser_family: item for item in browser_report.browsers} if browser_report else {}
    seen = browser_report.observed_at if browser_report else None
    return EndpointDiagnosticSessionV1(
        device_id=device_id, observed_at=presence.observed_at,
        service_presence=presence, interactive=interactive,
        browsers=tuple(
            _browser_observation(family, browser_facts.get(family), seen, presence.observed_at)
            for family in ("chrome", "yandex")
        ),
    )
