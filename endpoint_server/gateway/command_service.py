"""Durable command delivery and result handling for Gateway WSS."""

from __future__ import annotations

import inspect
import hashlib
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import AbstractSet
from uuid import UUID, uuid4

from pydantic import BaseModel
from sqlalchemy import ColumnElement, and_, case, func, or_, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from endpoint_contracts import (
    AgentCommandAckV1,
    AgentResultV1,
    CommandCorrelationV1,
    DeviceContextDiagnosticV1,
    DiagnosticCollectionParametersV1,
)
from endpoint_contracts.capabilities import module_capability_descriptor
from endpoint_contracts.cups_actions import (
    CUPS_ACTION_PARAMETERS, CupsActionResultV1, CupsQueueConfigureParametersV1,
)
from endpoint_contracts.eventlog_primitives import EventMetadataResultV1
from endpoint_contracts.modules import EndpointRecipeModuleSpecV1
from endpoint_contracts.network_service_path import NetworkServicePathResultV1
from endpoint_contracts.service_printer_primitives import PrinterQueueInspectResultV1
from endpoint_contracts.gateway_ws import (
    CommandCancelEnvelopeV1,
    CommandCancelV1,
    CommandEnvelopeV1,
    CommandStartEnvelopeV1,
    GatewayCommandV1,
    ResultAckEnvelopeV1,
    ResultAckV1,
)
from endpoint_server.context.ingestion import ingest_context_result, ingest_new_context_result
from endpoint_server.context.models import ContextCollection, ContextSnapshot
from endpoint_server.context.repository import (
    expire_overdue_collections,
    link_collection_command,
    overdue_collection_statement,
)
from endpoint_server.context.scheduler import SCHEDULE_RULES
from endpoint_server.context.service import ContextError
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import (
    Command,
    CommandDelivery,
    CommandResult,
    Device,
    DeviceInstance,
    DeviceSession,
    EndpointOperation,
    ModuleOperationStep,
)
from endpoint_server.db.models.modules import ModuleVersion
from endpoint_server.db.models.operations import MODULE_OPERATION_STEP_CAPABILITIES
from endpoint_server.db.session import SessionProvider
from endpoint_server.operations.projection import project_diagnostic_result
from endpoint_server.operations.evidence import create_operation_evidence
from endpoint_server.operations.redaction import sanitize_agent_public_text
from endpoint_server.operations.service import (
    append_operation_terminal_audit,
    expire_operation_if_due,
)
from endpoint_server.modules.recipe_engine import (
    RecipeCommandPlanItem,
    RecipeExecutionError,
    build_recipe_command_plan,
)

SendCommand = Callable[[CommandEnvelopeV1], Awaitable[None] | None]
_TERMINAL_STATUSES = frozenset({"succeeded", "failed", "canceled", "expired"})
_DELIVERABLE_COLLECTION_STATUSES = ("requested", "delivered")
_ACTIVE_MODULE_STEP_STATUSES = ("delivered", "acknowledged", "running")
_ACTIVE_MODULE_STATUSES = ("queued", *_ACTIVE_MODULE_STEP_STATUSES)
_MAX_AGENT_CLOCK_SKEW = timedelta(minutes=5)
# Native Event Log and journald readers allow this much skew from the collection time.
_EVENT_METADATA_CLOCK_SKEW = timedelta(minutes=1)
_QUERY_BOUND_MODULE_CAPABILITIES = frozenset({
    "network.service_path", "eventlog.metadata", "printer.queue.inspect",
})
_CUPS_QUEUE_FULL_ERROR = "agent_command_queue_full"
_CAPABILITIES = {
    **{rule.profile: rule.capability for rule in SCHEDULE_RULES},
    "diagnostic_v1": "context.diagnostic.collect",
}


_CONTEXT_CAPABILITIES = frozenset(_CAPABILITIES.values())
_MODULE_CAPABILITIES = frozenset(MODULE_OPERATION_STEP_CAPABILITIES)


class CommandStateRejected(ValueError):
    pass


def _is_cups_queue_refusal(result: AgentResultV1) -> bool:
    return result.status == "failed" and result.message == "AGENT_COMMAND_QUEUE_FULL" and not result.result_items


def _validated_cups_result(operation: EndpointOperation, result: AgentResultV1) -> CupsActionResultV1:
    if len(result.result_items) != 1:
        raise CommandStateRejected("CUPS result shape is invalid")
    try:
        action = CupsActionResultV1.model_validate(result.result_items[0])
    except ValueError as error:
        raise CommandStateRejected("CUPS result shape is invalid") from error
    if (
        action.capability != operation.capability
        or action.queue != operation.parameters["queue"]
        or result.status != ("succeeded" if action.error_code is None else "failed")
    ):
        raise CommandStateRejected("CUPS result does not match its operation")
    if action.outcome == "configured":
        desired = CupsQueueConfigureParametersV1.model_validate(operation.parameters)
        if any(
            change != "keep" and getattr(action.after, field) != (change == "on")
            for field, change in (("enabled", desired.enabled), ("accepting", desired.accepting))
        ):
            raise CommandStateRejected("CUPS configuration result does not match the requested state")
    return action


def _command_payload(
    command: Command,
    collection: ContextCollection,
    capability: str,
    operation: EndpointOperation | None = None,
) -> GatewayCommandV1:
    created_at = _as_utc(command.created_at)
    deadline_at = _as_utc(command.expires_at)
    if created_at is None or deadline_at is None:
        raise CommandStateRejected("command timing is unavailable")
    parameters: dict[str, object] = {}
    requested_by_service = collection.requested_by
    idempotency_key = f"context-{collection.id.hex}"
    correlation = CommandCorrelationV1()
    if operation is not None:
        if capability != "context.diagnostic.collect":
            raise CommandStateRejected("operation capability is unavailable")
        try:
            parameters = DiagnosticCollectionParametersV1.model_validate(
                operation.parameters
            ).model_dump(mode="json")
        except Exception as error:
            raise CommandStateRejected(
                "operation parameters are unavailable"
            ) from error
        requested_by_service = "endpoint-platform"
        idempotency_key = f"endpoint-operation:{operation.id.hex}"
        correlation = CommandCorrelationV1(request_id=operation.id)
        deadline_at = _as_utc(operation.deadline_at)
        if deadline_at is None:
            raise CommandStateRejected("operation timing is unavailable")
    return GatewayCommandV1(
        schema_version="agent_command_v1",
        command_id=command.id,
        device_id=command.device_id,
        capability=capability,
        parameters=parameters,
        requested_by_service=requested_by_service,
        idempotency_key=idempotency_key,
        created_at=created_at,
        deadline_at=deadline_at,
        correlation=correlation,
    )


def _planned_module_step(
    module_version: ModuleVersion, operation: EndpointOperation, step: ModuleOperationStep,
) -> RecipeCommandPlanItem:
    if not isinstance(operation.module_inputs, dict):
        raise CommandStateRejected("module recipe inputs are unavailable")
    try:
        recipe = EndpointRecipeModuleSpecV1.model_validate(module_version.recipe)
        plan = build_recipe_command_plan(recipe, operation.module_inputs)
    except (RecipeExecutionError, ValueError) as error:
        raise CommandStateRejected("module recipe plan is unavailable") from error
    plan_item = next(
        (item for item in plan if item.sequence == step.sequence and item.step_id == step.recipe_step_key),
        None,
    )
    if plan_item is None or plan_item.capability != step.capability:
        raise CommandStateRejected("module step plan is unavailable")
    return plan_item


def _module_step_payload(
    command: Command,
    operation: EndpointOperation,
    step: ModuleOperationStep,
    *,
    parameters: dict[str, str | int],
) -> GatewayCommandV1:
    """Expose one previously-expanded primitive, never its containing recipe."""
    created_at = _as_utc(command.created_at)
    deadline_at = _as_utc(operation.deadline_at)
    if created_at is None or deadline_at is None:
        raise CommandStateRejected("module command timing is unavailable")
    if (
        command.command_kind != step.capability
        or command.device_id != operation.device_id
    ):
        raise CommandStateRejected("module command relation is unavailable")
    return GatewayCommandV1(
        schema_version="agent_command_v1",
        command_id=command.id,
        device_id=operation.device_id,
        capability=step.capability,
        parameters=parameters,
        requested_by_service="endpoint-platform",
        idempotency_key=f"endpoint-module:{operation.id.hex}:{step.id.hex}",
        created_at=created_at,
        deadline_at=deadline_at,
        correlation=CommandCorrelationV1(request_id=operation.id),
    )


def _active_module_operations(device_id: UUID):
    return select(EndpointOperation).where(
        EndpointOperation.device_id == device_id,
        EndpointOperation.capability == "endpoint.module.recipe",
        EndpointOperation.status.in_(_ACTIVE_MODULE_STATUSES),
    )


async def _next_pending_module_command(
    session,
    device_id: UUID,
    allowed_capabilities: AbstractSet[str] | None,
    agent_platform: str | None,
) -> GatewayCommandV1 | None:
    """Materialize at most one WSS-only child command for a module parent."""
    operations = (
        await session.scalars(
            _active_module_operations(device_id)
            .order_by(EndpointOperation.created_at, EndpointOperation.id)
            .with_for_update(skip_locked=True)
        )
    ).all()
    now = datetime.now(UTC)
    for operation in operations:
        if operation.module_version_id is None or operation.module_inputs is None:
            raise CommandStateRejected("module operation shape is unavailable")
        execution_mode = (
            operation.parameters.get("execution_mode", "published")
            if isinstance(operation.parameters, dict)
            else None
        )
        expected_version_state = {
            "published": "published",
            "lab": "validated",
        }.get(execution_mode)
        if expected_version_state is None:
            raise CommandStateRejected("module execution mode is unavailable")
        lab_execution_platform: str | None = None
        if execution_mode == "lab":
            if agent_platform not in {"linux_amd64", "windows_amd64"}:
                raise CommandStateRejected("lab agent platform is unavailable")
            lab_execution_platform = operation.parameters.get("execution_platform")
            if (
                lab_execution_platform is not None
                and lab_execution_platform != agent_platform
            ):
                raise CommandStateRejected(
                    "lab agent platform changed before completion"
                )
        module_version = await session.get(ModuleVersion, operation.module_version_id)
        if module_version is None or module_version.state != expected_version_state:
            raise CommandStateRejected(
                "module version is unavailable for execution mode"
            )
        if _as_utc(operation.deadline_at) is None or now >= _as_utc(
            operation.deadline_at
        ):
            continue
        steps = (
            await session.scalars(
                select(ModuleOperationStep)
                .where(ModuleOperationStep.operation_id == operation.id)
                .order_by(ModuleOperationStep.sequence, ModuleOperationStep.id)
                .with_for_update(skip_locked=True)
            )
        ).all()
        if not steps:
            raise CommandStateRejected("module operation has no durable steps")
        active_steps = [
            step
            for step in steps
            if step.status in _ACTIVE_MODULE_STEP_STATUSES
        ]
        if active_steps:
            if len(active_steps) != 1 or active_steps[0].status != "delivered":
                continue
            step = active_steps[0]
            if step.command_id is None:
                raise CommandStateRejected("module step command is unavailable")
            command = await session.scalar(
                select(Command)
                .where(Command.id == step.command_id, Command.device_id == device_id)
                .with_for_update()
            )
            if command is None or command.status != "delivered":
                raise CommandStateRejected("module step delivery is unavailable")
        else:
            queued_steps = [step for step in steps if step.status == "queued"]
            if not queued_steps:
                continue
            step = queued_steps[0]
            if any(
                previous.status != "succeeded" for previous in steps[: step.sequence]
            ):
                continue
            if (
                allowed_capabilities is not None
                and step.capability not in allowed_capabilities
            ):
                continue
            command = Command(
                id=uuid4(),
                created_at=now,
                command_identifier=f"module-{operation.id.hex}-{step.id.hex}",
                device_id=device_id,
                command_kind=step.capability,
                status="delivered",
                expires_at=operation.deadline_at,
            )
            session.add(command)
            await session.flush()
            step.command_id = command.id
            step.status = "delivered"
            operation.status = "delivered"
            step.delivery_transition_at = operation.delivery_transition_at = now
            session.add(
                CommandDelivery(
                    id=uuid4(),
                    command_id=command.id,
                    device_session_id=None,
                    delivery_identifier=f"delivery-{command.id.hex}",
                    status="delivered",
                    acknowledged_at=None,
                )
            )

        if (
            allowed_capabilities is not None
            and step.capability not in allowed_capabilities
        ):
            continue
        if execution_mode == "lab" and lab_execution_platform is None:
            operation.parameters = {
                **operation.parameters,
                "execution_platform": agent_platform,
            }
        plan_item = _planned_module_step(module_version, operation, step)
        return _module_step_payload(
            command,
            operation,
            step,
            parameters=plan_item.parameters,
        )
    return None


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def result_payload_digest(result: AgentResultV1) -> str:
    """Return a non-reversible identity for an accepted terminal result."""
    normalized = result.model_copy(
        update={"completed_at": result.completed_at.astimezone(UTC)}
    )
    payload = json.dumps(
        # A replay can pass through a Gateway that does not negotiate timing.
        normalized.model_dump(mode="json", exclude={"collection_elapsed_ms"}),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


async def resolve_module_step_relation(
    session,
    command: Command,
) -> tuple[ModuleOperationStep, EndpointOperation] | None:
    """Return a fully-owned module child relation, or classify it as non-module."""
    operation_id = await session.scalar(
        select(ModuleOperationStep.operation_id).where(
            ModuleOperationStep.command_id == command.id
        )
    )
    if operation_id is None:
        return None
    operation = await session.scalar(
        select(EndpointOperation)
        .where(EndpointOperation.id == operation_id)
        .with_for_update()
    )
    step = await session.scalar(
        select(ModuleOperationStep)
        .where(
            ModuleOperationStep.command_id == command.id,
            ModuleOperationStep.operation_id == operation_id,
        )
        .with_for_update()
    )
    if (
        operation is None
        or step is None
        or operation.capability != "endpoint.module.recipe"
        or operation.device_id != command.device_id
        or operation.command_id is not None
        or command.command_kind != step.capability
    ):
        raise CommandStateRejected("module step relation is unavailable")
    return step, operation


def _require_matching_module_result(
    result: BaseModel,
    parameters: Mapping[str, str | int],
) -> None:
    if isinstance(result, NetworkServicePathResultV1):
        if result.destination_key != parameters["destination_key"]:
            raise CommandStateRejected("service path destination does not match the delivered step")
    elif isinstance(result, PrinterQueueInspectResultV1):
        if result.printer_name != parameters["printer_name"]:
            raise CommandStateRejected("printer queue name does not match the delivered step")
    elif isinstance(result, EventMetadataResultV1):
        _require_matching_event_metadata(result, parameters)


def _require_matching_event_metadata(
    result: EventMetadataResultV1,
    parameters: Mapping[str, str | int],
) -> None:
    if result.profile != parameters["profile"]:
        raise CommandStateRejected("event log profile does not match the delivered step")
    if result.event_count > int(parameters["max_events"]):
        raise CommandStateRejected("event log result exceeds the requested limit")
    start = result.collected_at - timedelta(minutes=int(parameters["lookback_minutes"]))
    end = result.collected_at + _EVENT_METADATA_CLOCK_SKEW
    for event in result.events:
        if event.severity != parameters["severity"]:
            raise CommandStateRejected("event log severity does not match the delivered step")
        if not start <= event.timestamp <= end:
            raise CommandStateRejected("event log timestamp is outside the requested window")


def _safe_module_step_result(
    step: ModuleOperationStep,
    result: AgentResultV1,
    *,
    delivered_parameters: Mapping[str, str | int] | None = None,
) -> tuple[dict[str, object] | None, str | None]:
    """Accept only the declared result DTO; persist no raw agent message or trace."""
    try:
        result_model = module_capability_descriptor(step.capability).result_model
    except ValueError as error:
        raise CommandStateRejected("module step capability is unavailable") from error
    if result.status == "succeeded" and len(result.result_items) != 1:
        raise CommandStateRejected("successful module step must contain one result")
    if not result.result_items:
        return None, "module_step_failed"
    if result.status not in {"succeeded", "failed"}:
        raise CommandStateRejected("terminal module step must not contain raw results")
    if len(result.result_items) != 1:
        raise CommandStateRejected("failed module step result is unavailable")
    try:
        accepted = result_model.model_validate(result.result_items[0])
    except ValueError as error:
        raise CommandStateRejected("module step result is unavailable") from error
    if accepted.status != result.status:
        label = "successful" if result.status == "succeeded" else "failed"
        raise CommandStateRejected(f"{label} module result is inconsistent")
    if delivered_parameters is not None:
        _require_matching_module_result(accepted, delivered_parameters)
    if result.status == "succeeded":
        return accepted.model_dump(mode="json"), None
    # These diagnostics carry closed stage observations even on failure.
    safe_result = (
        accepted.model_dump(mode="json")
        if step.capability in {
            "process.find", "network.service_path", "eventlog.metadata", "printer.queue.inspect",
            "system.resource_series",
        }
        else None
    )
    return safe_result, accepted.error_code or "module_step_failed"


async def _append_module_terminal_audit(
    session,
    operation: EndpointOperation,
    step: ModuleOperationStep,
    *,
    occurred_at: datetime,
) -> None:
    action = (
        "endpoint.module_operation_completed"
        if operation.status == "succeeded"
        else "endpoint.module_operation_failed"
        if operation.status == "failed"
        else f"endpoint.module_operation_{operation.status}"
    )
    await append_audit_event(
        session,
        actor_kind="device",
        actor_identifier=str(operation.device_id),
        action=action,
        object_kind="endpoint_operation",
        object_identifier=str(operation.id),
        request_id=f"module-operation-{operation.id.hex}",
        details={
            "step_sequence": step.sequence,
            "capability": step.capability,
            "error_code": step.error_code,
        },
        occurred_at=occurred_at,
    )


async def _require_authoritative_module_step_set(
    session,
    operation: EndpointOperation,
) -> int:
    """Require the immutable child-step set before accepting any terminal result."""
    expected_step_count = operation.expected_step_count
    if (
        isinstance(expected_step_count, bool)
        or not isinstance(expected_step_count, int)
        or not 1 <= expected_step_count <= 8
    ):
        raise CommandStateRejected("module operation step set is unavailable")
    sequences = list(
        await session.scalars(
            select(ModuleOperationStep.sequence)
            .where(ModuleOperationStep.operation_id == operation.id)
            .order_by(ModuleOperationStep.sequence)
            .with_for_update()
        )
    )
    if sequences != list(range(expected_step_count)):
        raise CommandStateRejected("module operation step set is unavailable")
    return expected_step_count


async def _record_module_step_result(
    session,
    *,
    command: Command,
    delivery: CommandDelivery | None,
    step: ModuleOperationStep,
    operation: EndpointOperation,
    instance: DeviceInstance,
    device_instance_id: UUID,
    session_id: UUID,
    result_sequence: int,
    result: AgentResultV1,
    payload_digest: str,
    same_instance_delivery: bool = False,
) -> None:
    """Commit one child result, advancing only a still-successful parent chain."""
    expected_step_count = await _require_authoritative_module_step_set(
        session, operation
    )
    result_identifier = f"result-{command.id.hex}"
    stored = await session.scalar(
        select(CommandResult)
        .where(CommandResult.result_identifier == result_identifier)
        .with_for_update()
    )
    if stored is not None:
        if (
            delivery is None
            or (delivery.device_session_id != session_id and not same_instance_delivery)
            or stored.command_id != command.id
            or stored.delivery_id != delivery.id
            or stored.result_payload_digest != payload_digest
            or stored.status != result.status
            or command.status != result.status
            or delivery.status != result.status
            or step.status != result.status
        ):
            raise CommandStateRejected(
                "module result replay conflicts with stored result"
            )
        instance.last_result_sequence = max(
            instance.last_result_sequence, result_sequence
        )
        return
    if (
        delivery is None
        or (delivery.device_session_id != session_id and not same_instance_delivery)
        or command.status not in {"delivered", "acknowledged", "running"}
        or step.status not in {"delivered", "acknowledged", "running"}
        or operation.status not in {"delivered", "acknowledged", "running"}
    ):
        raise CommandStateRejected("module result delivery is unavailable")
    accepted_at = datetime.now(UTC)
    completed_at = _as_utc(result.completed_at)
    created_at = _as_utc(operation.created_at)
    deadline_at = _as_utc(operation.deadline_at)
    if (
        completed_at is None
        or created_at is None
        or deadline_at is None
        or completed_at < created_at
        or completed_at > accepted_at + _MAX_AGENT_CLOCK_SKEW
        or accepted_at >= deadline_at
    ):
        raise CommandStateRejected("module result timing is unavailable")
    delivered_parameters = None
    if step.capability in _QUERY_BOUND_MODULE_CAPABILITIES and result.result_items:
        version = await session.get(ModuleVersion, operation.module_version_id)
        if version is None:
            raise CommandStateRejected("module version is unavailable for result")
        delivered_parameters = _planned_module_step(version, operation, step).parameters
    safe_result, error_code = _safe_module_step_result(
        step, result, delivered_parameters=delivered_parameters,
    )
    stored = CommandResult(
        id=uuid4(),
        command_id=command.id,
        delivery_id=delivery.id,
        result_identifier=result_identifier,
        status=result.status,
        completed_at=accepted_at,
        result_sequence=result_sequence,
        result_payload_digest=payload_digest,
    )
    session.add(stored)
    command.status = result.status
    delivery.status = result.status
    step.status = result.status
    step.safe_result_json = safe_result
    step.collection_elapsed_ms = result.collection_elapsed_ms
    step.error_code = error_code
    step.completed_at = accepted_at
    if result.status == "succeeded":
        if step.sequence == expected_step_count - 1:
            operation.status = "succeeded"
            operation.completed_at = accepted_at
            await session.flush()
            completed_steps = (await session.scalars(select(ModuleOperationStep)
                .where(ModuleOperationStep.operation_id == operation.id)
                .order_by(ModuleOperationStep.sequence))).all()
            await create_operation_evidence(
                session, operation, result_kind="module", created_at=accepted_at,
                safe_payload={"steps": [
                    {"sequence": item.sequence, "capability": item.capability,
                     "safe_result": item.safe_result_json}
                    for item in completed_steps
                ]},
            )
            await _append_module_terminal_audit(
                session, operation, step, occurred_at=accepted_at
            )
        elif operation.status != "running":
            operation.status = "running"
            operation.delivery_transition_at = accepted_at
    else:
        operation.status = result.status
        operation.completed_at = accepted_at
        operation.error_code = error_code
        await _append_module_terminal_audit(
            session, operation, step, occurred_at=accepted_at
        )
    instance.last_result_sequence = max(instance.last_result_sequence, result_sequence)


async def _operation_for_collection(
    session,
    collection: ContextCollection,
    *,
    command: Command | None = None,
) -> EndpointOperation | None:
    if collection.operation_id is None:
        return None
    operation = await session.scalar(
        select(EndpointOperation)
        .where(EndpointOperation.id == collection.operation_id)
        .with_for_update()
    )

    return _validate_operation_relation(collection, operation, command=command)


def _validate_operation_relation(
    collection: ContextCollection,
    operation: EndpointOperation | None,
    *,
    command: Command | None = None,
) -> EndpointOperation:
    expected_capability = _CAPABILITIES.get(collection.profile)
    if (
        operation is None
        or collection.operation_id != operation.id
        or operation.context_collection_id != collection.id
        or operation.device_id != collection.device_id
        or operation.capability != expected_capability
        or collection.profile != "diagnostic_v1"
    ):
        raise CommandStateRejected("operation collection relation is unavailable")
    if command is not None and (
        collection.command_id != command.id
        or operation.command_id != command.id
        or command.device_id != operation.device_id
        or command.command_kind != operation.capability
    ):
        raise CommandStateRejected("operation command relation is unavailable")
    return operation


async def resolve_command_context_relation(
    session,
    command: Command,
) -> tuple[ContextCollection | None, EndpointOperation | None]:
    """Classify a context command from both sides of the operation relation."""
    collection = await session.scalar(
        select(ContextCollection)
        .where(ContextCollection.command_id == command.id)
        .with_for_update()
    )
    direct_operation = await session.scalar(
        select(EndpointOperation)
        .where(EndpointOperation.command_id == command.id)
        .with_for_update()
    )
    if command.command_kind in CUPS_ACTION_PARAMETERS:
        if (
            direct_operation is None or collection is not None
            or direct_operation.capability != command.command_kind
            or direct_operation.device_id != command.device_id
            or direct_operation.context_collection_id is not None
        ):
            raise CommandStateRejected("CUPS command relation is unavailable")
        return None, direct_operation
    if direct_operation is None:
        if collection is None or collection.operation_id is None:
            return collection, None
        return collection, await _operation_for_collection(
            session,
            collection,
            command=command,
        )

    canonical_collection = collection
    if (
        canonical_collection is None
        or canonical_collection.id != direct_operation.context_collection_id
    ):
        canonical_collection = await session.scalar(
            select(ContextCollection)
            .where(ContextCollection.id == direct_operation.context_collection_id)
            .with_for_update()
        )
    if canonical_collection is None or (
        collection is not None and collection.id != canonical_collection.id
    ):
        raise CommandStateRejected("operation collection relation is unavailable")
    return canonical_collection, _validate_operation_relation(
        canonical_collection,
        direct_operation,
        command=command,
    )


def _safe_operation_result(
    operation: EndpointOperation,
    result: AgentResultV1,
) -> AgentResultV1:
    try:
        parameters = DiagnosticCollectionParametersV1.model_validate(
            operation.parameters
        )
    except Exception as error:
        raise CommandStateRejected("operation parameters are unavailable") from error

    safe_message = result.message
    if safe_message is not None:
        safe_message, _ = sanitize_agent_public_text(
            safe_message,
            limit=4096,
            allow_multiline=True,
        )
    if result.status != "succeeded":
        if result.result_items:
            raise CommandStateRejected(
                "failed diagnostic result must not contain context"
            )
        return result.model_copy(update={"message": safe_message})
    if len(result.result_items) != 1:
        raise CommandStateRejected(
            "successful diagnostic result must contain one context envelope"
        )
    try:
        diagnostic = DeviceContextDiagnosticV1.model_validate(result.result_items[0])
    except Exception as error:
        raise CommandStateRejected("diagnostic context is unavailable") from error
    if diagnostic.sections.reason != parameters.reason:
        raise CommandStateRejected("diagnostic reason does not match operation")

    redaction_applied = False
    safe_processes = []
    for process in diagnostic.sections.processes:
        name, changed = sanitize_agent_public_text(process.name, limit=128)
        redaction_applied = redaction_applied or changed
        safe_processes.append(process.model_copy(update={"name": name}))
    safe_excerpt = diagnostic.sections.log_excerpt
    if safe_excerpt is not None:
        safe_excerpt, changed = sanitize_agent_public_text(
            safe_excerpt,
            limit=8192,
            allow_multiline=True,
        )
        redaction_applied = redaction_applied or changed
    warnings = list(diagnostic.warnings)
    if redaction_applied and "redaction_applied" not in warnings:
        warnings = [*warnings[:15], "redaction_applied"]
    safe_sections = diagnostic.sections.model_copy(
        update={
            "processes": safe_processes,
            "log_excerpt": safe_excerpt,
        }
    )
    safe_diagnostic = diagnostic.model_copy(
        update={"sections": safe_sections, "warnings": warnings}
    )
    return result.model_copy(
        update={
            "result_items": [safe_diagnostic.model_dump(mode="json")],
            "message": safe_message,
        }
    )


async def _lock_command_device(session: AsyncSession, device_id: UUID) -> None:
    # Serialize delivery and feedback with the same parent lock before either
    # path locks a command or collection. Both HTTP pull and WSS use this row.
    await session.scalar(select(Device.id).where(Device.id == device_id).with_for_update())


async def _next_pending_cups_command(
    session: AsyncSession,
    device_id: UUID,
    allowed_capabilities: AbstractSet[str] | None,
    device_instance_id: UUID | None,
    *,
    current_session_id: UUID | None,
) -> _PendingCommand | None:
    if device_instance_id is None or not allowed_capabilities:
        return None
    capabilities = set(CUPS_ACTION_PARAMETERS) & allowed_capabilities
    if not capabilities:
        return None
    now = datetime.now(UTC)
    work = _pending_cups_operations(device_id, capabilities, now, current_session_id).where(
        or_(
            EndpointOperation.action_device_instance_id == device_instance_id,
            EndpointOperation.action_device_instance_id.is_(None),
        ),
    )
    operation = await session.scalar(
        work.order_by(EndpointOperation.created_at, EndpointOperation.id).limit(1).with_for_update(skip_locked=True)
    )
    if operation is None:
        return None
    delivery = None
    if operation.command_id is None:
        if operation.status != "queued":
            raise CommandStateRejected("CUPS operation delivery is unavailable")
        command = Command(
            id=uuid4(), created_at=now, command_identifier=f"cups-{operation.id.hex}",
            device_id=device_id, command_kind=operation.capability, status="delivered",
            expires_at=operation.deadline_at,
        )
        session.add(command)
        await session.flush()
        operation.command_id = command.id
        operation.status = "delivered"
        operation.action_device_instance_id = device_instance_id
        delivery = CommandDelivery(
            id=uuid4(), command_id=command.id, delivery_identifier=f"delivery-{command.id.hex}", status="delivered",
        )
    else:
        command = await session.get(Command, operation.command_id)
        if (
            operation.action_device_instance_id != device_instance_id
            or command is None or command.device_id != device_id or command.command_kind != operation.capability
            or command.status != operation.status
        ):
            raise CommandStateRejected("CUPS operation command is unavailable")
    payload = GatewayCommandV1(
        schema_version="agent_command_v1", command_id=command.id, device_id=device_id,
        capability=operation.capability, parameters=operation.parameters, requested_by_service="endpoint-platform",
        idempotency_key=f"endpoint-cups:{operation.id.hex}", created_at=_as_utc(command.created_at),
        deadline_at=_as_utc(operation.deadline_at), correlation=CommandCorrelationV1(request_id=operation.id),
    )
    return _PendingCommand(payload, delivery)


async def next_pending_command(
    session,
    device_id: UUID,
    allowed_capabilities: AbstractSet[str] | None = None,
    *,
    transport: str = "http_pull",
    agent_platform: str | None = None,
    device_instance_id: UUID | None = None,
) -> GatewayCommandV1 | None:
    """Replay only unacknowledged deliveries before creating a new command."""
    pending = await _next_pending_command(
        session, device_id, allowed_capabilities, transport=transport, agent_platform=agent_platform,
        device_instance_id=device_instance_id,
    )
    if pending is None:
        return None
    if pending.new_delivery is not None:
        session.add(pending.new_delivery)
    return pending.payload


@dataclass(frozen=True, slots=True)
class _PendingCommand:
    payload: GatewayCommandV1
    new_delivery: CommandDelivery | None = None


async def _next_pending_command(
    session: AsyncSession,
    device_id: UUID,
    allowed_capabilities: AbstractSet[str] | None = None,
    *,
    transport: str,
    agent_platform: str | None,
    device_instance_id: UUID | None = None,
    current_session_id: UUID | None = None,
) -> _PendingCommand | None:
    from endpoint_server.installation_lifecycle.service import installation_state_statement, removed
    await _lock_command_device(session, device_id)
    has_module_work = False
    if transport == "gateway_wss":
        # Use a fresh statement after the device lock. A module insert can
        # commit while that lock waits on its foreign-key check.
        state, has_module_work = (await session.execute(select(
            installation_state_statement(device_id).scalar_subquery(),
            _active_module_operations(device_id).with_only_columns(EndpointOperation.id).exists(),
        ))).one()
        installation_removed = state == "removed"
    else:
        installation_removed = await removed(session, device_id)
    if installation_removed:
        return None
    if transport not in {"http_pull", "gateway_wss"}:
        raise ValueError("unsupported gateway transport")
    await expire_overdue_collections(session, device_id, now=datetime.now(UTC))
    if (
        transport == "gateway_wss"
        and agent_platform == "linux_amd64"
        and allowed_capabilities
        and not allowed_capabilities.isdisjoint(CUPS_ACTION_PARAMETERS)
    ):
        if current_session_id is not None:
            gateway_session = await session.scalar(_open_gateway_session(device_id, current_session_id))
            if gateway_session is None:
                raise CommandStateRejected("gateway session is unavailable")
            device_instance_id = gateway_session.device_instance_id
        cups_payload = await _next_pending_cups_command(
            session, device_id, allowed_capabilities, device_instance_id,
            current_session_id=current_session_id,
        )
        if cups_payload is not None:
            return cups_payload
    if has_module_work:
        module_payload = await _next_pending_module_command(
            session,
            device_id,
            allowed_capabilities,
            agent_platform,
        )
        if module_payload is not None:
            return _PendingCommand(module_payload)
    collections = (
        await session.scalars(
            select(ContextCollection)
            .where(
                ContextCollection.device_id == device_id,
                ContextCollection.status.in_(_DELIVERABLE_COLLECTION_STATUSES),
            )
            .order_by(ContextCollection.requested_at, ContextCollection.id)
            .with_for_update(skip_locked=True)
        )
    ).all()
    now = datetime.now(UTC)
    for collection in collections:
        if collection.operation_id is not None and transport != "gateway_wss":
            continue
        capability = _CAPABILITIES.get(collection.profile)
        if capability is None or (
            allowed_capabilities is not None and capability not in allowed_capabilities
        ):
            continue
        operation = await _operation_for_collection(session, collection)
        if collection.command_id is not None:
            command = await session.scalar(
                select(Command)
                .where(
                    Command.id == collection.command_id,
                    Command.device_id == device_id,
                )
                .with_for_update()
            )
            if command is not None and command.status == "delivered":
                operation = await _operation_for_collection(
                    session,
                    collection,
                    command=command,
                )
                if operation is not None and await expire_operation_if_due(
                    session,
                    operation,
                    now=datetime.now(UTC),
                    collection=collection,
                ):
                    continue
                if operation is not None and operation.status != "delivered":
                    raise CommandStateRejected(
                        "operation delivery state is unavailable"
                    )
                if command.expires_at is None:
                    created_at = _as_utc(command.created_at)
                    if created_at is None:
                        raise CommandStateRejected("command timing is unavailable")
                    command.expires_at = created_at + timedelta(minutes=15)
                    await session.flush()
                return _PendingCommand(_command_payload(command, collection, capability, operation))
            continue
        if operation is not None and await expire_operation_if_due(
            session,
            operation,
            now=datetime.now(UTC),
            collection=collection,
        ):
            continue
        if operation is not None and operation.status != "queued":
            raise CommandStateRejected("operation is not queued for delivery")
        deadline_at = (
            operation.deadline_at
            if operation is not None
            else collection.expires_at or now + timedelta(minutes=15)
        )
        command = Command(
            id=uuid4(),
            created_at=now,
            command_identifier=f"ctx-{collection.id.hex}",
            device_id=device_id,
            command_kind=capability,
            status="delivered",
            expires_at=deadline_at,
        )
        session.add(command)
        await session.flush()
        link_collection_command(collection, command)
        collection.status = "delivered"
        if operation is not None:
            operation.command_id = command.id
            operation.status = "delivered"
        delivery = CommandDelivery(
            id=uuid4(),
            command_id=command.id,
            device_session_id=None,
            delivery_identifier=f"delivery-{command.id.hex}",
            status="delivered",
            acknowledged_at=None,
        )
        return _PendingCommand(_command_payload(command, collection, capability, operation), delivery)
    return None


def _open_gateway_session(device_id: UUID, session_id: UUID):
    return select(DeviceSession).where(
        DeviceSession.id == session_id,
        DeviceSession.device_id == device_id,
        DeviceSession.closed_at.is_(None),
    )


def _pending_cups_operations(
    device_id: UUID,
    capabilities: AbstractSet[str],
    now: datetime,
    current_session_id: UUID | None,
):
    operation = EndpointOperation
    work = select(operation).where(
        operation.device_id == device_id,
        operation.capability.in_(capabilities),
        operation.deadline_at > now,
        operation.status.in_(("queued", "delivered", "acknowledged", "running")),
    )
    if current_session_id is not None:
        already_delivered = select(CommandDelivery.id).where(
            CommandDelivery.command_id == operation.command_id,
            CommandDelivery.device_session_id == current_session_id,
        ).correlate(operation).exists()
        work = work.where(~already_delivered)
    return work


def wss_work_available(
    device_id: UUID, allowed_capabilities: AbstractSet[str] | None, *,
    current_session_id: UUID | None = None,
) -> ColumnElement[bool]:
    """Probe for possible work before entering the locked dispatch path."""
    profiles = tuple(profile for profile, capability in _CAPABILITIES.items()
                     if allowed_capabilities is None or capability in allowed_capabilities)
    deliverable = select(ContextCollection.id).where(
        ContextCollection.device_id == device_id,
        ContextCollection.status.in_(_DELIVERABLE_COLLECTION_STATUSES),
        ContextCollection.profile.in_(profiles),
    )
    if current_session_id is not None:
        delivered_here = select(CommandDelivery.id).where(
            CommandDelivery.command_id == ContextCollection.command_id,
            CommandDelivery.device_session_id == current_session_id,
        ).correlate(ContextCollection).exists()
        deliverable = deliverable.where(or_(ContextCollection.status != "delivered", ~delivered_here))
    module = _active_module_operations(device_id).with_only_columns(EndpointOperation.id)
    overdue = overdue_collection_statement(device_id, now=datetime.now(UTC))
    work = [deliverable.exists(), module.exists(), overdue.exists()]
    cups_capabilities = set(CUPS_ACTION_PARAMETERS).intersection(allowed_capabilities or ())
    if cups_capabilities:
        cups = _pending_cups_operations(
            device_id, cups_capabilities, datetime.now(UTC), current_session_id,
        ).with_only_columns(EndpointOperation.id)
        work.append(cups.exists())
    return or_(*work)


class CommandService:
    def __init__(self, session_provider: SessionProvider) -> None:
        self._session_provider = session_provider

    async def scheduled_pending_devices(
        self, capabilities: Mapping[UUID, AbstractSet[str]],
    ) -> tuple[UUID, ...]:
        """Find new work for online devices without claiming rows or opening deliveries."""
        context_devices = [
            device_id for device_id, advertised in capabilities.items()
            if not _CONTEXT_CAPABILITIES.isdisjoint(advertised)
        ]
        module_devices = [
            device_id for device_id, advertised in capabilities.items()
            if not _MODULE_CAPABILITIES.isdisjoint(advertised)
        ]
        cups_devices = [
            device_id for device_id, advertised in capabilities.items()
            if not set(CUPS_ACTION_PARAMETERS).isdisjoint(advertised)
        ]
        if not context_devices and not module_devices and not cups_devices:
            return ()
        now = datetime.now(UTC)
        collection = ContextCollection
        context_requests = (
            select(
                collection.device_id,
                case(_CAPABILITIES, value=collection.profile).label("capability"),
                func.min(collection.requested_at).label("requested_at"),
            )
            .where(
                collection.device_id.in_(context_devices),
                collection.profile.in_(_CAPABILITIES),
                collection.status == "requested",
                collection.command_id.is_(None),
                or_(collection.expires_at.is_(None), collection.expires_at > now),
            )
            .group_by(collection.device_id, collection.profile)
        )
        operation, step = EndpointOperation, ModuleOperationStep
        sibling = aliased(ModuleOperationStep)
        blocked = select(sibling.id).where(
            sibling.operation_id == step.operation_id,
            or_(
                sibling.status.in_(_ACTIVE_MODULE_STEP_STATUSES),
                and_(sibling.sequence < step.sequence, sibling.status != "succeeded"),
            ),
        ).exists()
        module_requests = (
            select(operation.device_id, step.capability, operation.created_at.label("requested_at"))
            .join(step, step.operation_id == operation.id)
            .where(
                operation.device_id.in_(module_devices),
                operation.capability == "endpoint.module.recipe",
                operation.status.in_(_ACTIVE_MODULE_STATUSES),
                operation.deadline_at > now,
                step.status == "queued",
                ~blocked,
            )
        )
        cups_requests = select(
            operation.device_id, operation.capability, operation.created_at.label("requested_at"),
        ).where(
            operation.device_id.in_(cups_devices),
            operation.capability.in_(CUPS_ACTION_PARAMETERS),
            operation.status == "queued",
            operation.deadline_at > now,
            operation.command_id.is_(None),
        )
        requests = union_all(context_requests, module_requests, cups_requests).subquery()
        statement = select(requests.c.device_id, requests.c.capability).order_by(
            requests.c.requested_at, requests.c.device_id,
        )
        async with self._session_provider() as session:
            rows = (await session.execute(statement)).all()
        return tuple(dict.fromkeys(
            device_id for device_id, capability in rows if capability in capabilities[device_id]
        ))

    async def deliver_next(
        self,
        device_id: UUID,
        session_id: UUID,
        send: SendCommand,
        *,
        allowed_capabilities: AbstractSet[str] | None = None,
        agent_platform: str | None = None,
    ) -> bool:
        """Commit one delivery before exposing it to the network callback."""
        async with self._session_provider() as session:
            try:
                work_available = wss_work_available(device_id, allowed_capabilities)
                if not await session.scalar(select(work_available)):
                    return False
                pending = await _next_pending_command(
                    session,
                    device_id,
                    allowed_capabilities,
                    transport="gateway_wss",
                    agent_platform=agent_platform,
                    current_session_id=session_id,
                )
                if pending is None:
                    await session.commit()
                    return False
                payload = pending.payload
                delivery = pending.new_delivery
                if delivery is None:
                    cups = payload.capability in CUPS_ACTION_PARAMETERS
                    delivery = await session.scalar(
                        select(CommandDelivery)
                        .where(CommandDelivery.command_id == payload.command_id)
                        .with_for_update(skip_locked=cups)
                    )
                    if cups and delivery is None:
                        await session.rollback()
                        return False
                    if delivery is None:
                        raise CommandStateRejected("command delivery is unavailable")
                if await session.scalar(_open_gateway_session(device_id, session_id)) is None:
                    raise CommandStateRejected("gateway session is unavailable")
                if delivery.device_session_id == session_id:
                    # A heartbeat or unrelated result can ask for more work
                    # before this command is acknowledged.  Replay only when
                    # a new WSS session takes ownership of the delivery.
                    await session.commit()
                    return False
                delivery.device_session_id = session_id
                if pending.new_delivery is not None:
                    session.add(delivery)
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        envelope = CommandEnvelopeV1(
            schema_version="gateway_ws_envelope_v1",
            kind="command",
            sequence=1,
            payload=payload,
        )
        sent = send(envelope)
        if inspect.isawaitable(sent):
            await sent
        return True

    async def record_ack(
        self,
        *,
        device_id: UUID,
        session_id: UUID,
        acknowledgement: AgentCommandAckV1,
        start_permission: bool = False,
    ) -> CommandStartEnvelopeV1 | CommandCancelEnvelopeV1 | None:
        if acknowledgement.device_id != device_id:
            raise CommandStateRejected("acknowledgement device does not match session")
        if acknowledgement.status not in {"acknowledged", "running"}:
            raise CommandStateRejected("acknowledgement status is not actionable")
        async with self._session_provider() as session:
            try:
                await _lock_command_device(session, device_id)
                row = (await session.execute(
                    select(Command, DeviceSession.device_instance_id)
                    .join(DeviceSession, DeviceSession.device_id == Command.device_id)
                    .where(
                        Command.id == acknowledgement.command_id,
                        Command.device_id == device_id,
                        DeviceSession.id == session_id,
                        DeviceSession.closed_at.is_(None),
                    )
                    .with_for_update(of=(DeviceSession, Command))
                )).one_or_none()
                if row is None:
                    raise CommandStateRejected("command is unavailable")
                command, session_instance_id = row
                delivery = await session.scalar(
                    select(CommandDelivery)
                    .where(CommandDelivery.command_id == command.id)
                    .with_for_update()
                )
                if delivery is None or delivery.device_session_id != session_id:
                    raise CommandStateRejected("command delivery is unavailable")
                module_relation = await resolve_module_step_relation(session, command)
                if module_relation is not None:
                    step, module_operation = module_relation
                    denied = _deny_start(command, module_operation, acknowledgement, start_permission)
                    if denied is not None:
                        await session.rollback()
                        return denied
                    if command.status in _TERMINAL_STATUSES:
                        if step.status != command.status:
                            raise CommandStateRejected(
                                "module step terminal state is unavailable"
                            )
                        await session.rollback()
                        return
                    if (
                        command.status not in {"delivered", "acknowledged", "running"}
                        or step.status not in {"delivered", "acknowledged", "running"}
                        or module_operation.status
                        not in {"delivered", "acknowledged", "running"}
                    ):
                        raise CommandStateRejected(
                            "module acknowledgement is unavailable"
                        )
                    transitioned_at = datetime.now(UTC)
                    if (
                        command.status != "running"
                        or acknowledgement.status == "running"
                    ):
                        command.status = acknowledgement.status
                        delivery.status = acknowledgement.status
                        if step.status != acknowledgement.status:
                            step.delivery_transition_at = transitioned_at
                        step.status = acknowledgement.status
                    if (
                        module_operation.status != "running"
                        or acknowledgement.status == "running"
                    ):
                        if module_operation.status != acknowledgement.status:
                            module_operation.delivery_transition_at = transitioned_at
                        module_operation.status = acknowledgement.status
                    if delivery.acknowledged_at is None:
                        delivery.acknowledged_at = acknowledgement.acknowledged_at
                    if step.started_at is None:
                        step.started_at = acknowledgement.acknowledged_at
                    await session.commit()
                    return _start_permission(acknowledgement, start_permission)
                collection, operation = await resolve_command_context_relation(
                    session,
                    command,
                )
                if (operation is not None and operation.capability in CUPS_ACTION_PARAMETERS
                    and operation.action_device_instance_id != session_instance_id):
                    raise CommandStateRejected("CUPS acknowledgement device instance does not match")
                denied = _deny_start(command, operation, acknowledgement, start_permission)
                if denied is not None:
                    await session.rollback()
                    return denied
                if command.status in _TERMINAL_STATUSES:
                    if operation is not None and operation.status != command.status:
                        raise CommandStateRejected(
                            "operation terminal state is unavailable"
                        )
                    await session.rollback()
                    return
                if command.status not in {"delivered", "acknowledged", "running"}:
                    raise CommandStateRejected("command is unavailable")
                if operation is not None and operation.status not in {
                    "delivered",
                    "acknowledged",
                    "running",
                }:
                    raise CommandStateRejected("operation is unavailable")
                if command.status != "running" or acknowledgement.status == "running":
                    command.status = acknowledgement.status
                    delivery.status = acknowledgement.status
                if operation is not None and (
                    operation.status != "running" or acknowledgement.status == "running"
                ):
                    operation.status = acknowledgement.status
                if delivery.acknowledged_at is None:
                    delivery.acknowledged_at = acknowledgement.acknowledged_at
                if collection is not None:
                    collection.status = "collecting"
                await session.commit()
                return _start_permission(acknowledgement, start_permission)
            except Exception:
                await session.rollback()
                raise

    async def record_result(
        self,
        *,
        device_id: UUID,
        device_instance_id: UUID,
        session_id: UUID,
        result_sequence: int,
        result: AgentResultV1,
        durable_replay: bool = False,
    ) -> ResultAckEnvelopeV1:
        acknowledgement, _ = await self.record_result_with_work_hint(
            device_id=device_id,
            device_instance_id=device_instance_id,
            session_id=session_id,
            result_sequence=result_sequence,
            result=result,
            durable_replay=durable_replay,
            allowed_capabilities=None,
        )
        return acknowledgement

    async def record_result_with_work_hint(
        self,
        *,
        device_id: UUID,
        device_instance_id: UUID,
        session_id: UUID,
        result_sequence: int,
        result: AgentResultV1,
        allowed_capabilities: AbstractSet[str] | None,
        durable_replay: bool = False,
    ) -> tuple[ResultAckEnvelopeV1, bool]:
        """Return the committed result ACK and whether WSS delivery should check for work."""
        if result_sequence < 0:
            raise CommandStateRejected("result sequence must be non-negative")
        if result.device_id != device_id or result.status not in _TERMINAL_STATUSES:
            raise CommandStateRejected("terminal result does not match session")
        payload_digest = result_payload_digest(result)
        acknowledgement = ResultAckEnvelopeV1(
            schema_version="gateway_ws_envelope_v1",
            kind="result_ack",
            sequence=result_sequence,
            payload=ResultAckV1(
                schema_version="result_ack_v1",
                command_id=result.command_id,
                result_sequence=result_sequence,
            ),
        )
        async with self._session_provider() as session:
            try:
                await _lock_command_device(session, device_id)
                gateway_session = await session.scalar(
                    select(DeviceSession)
                    .where(
                        DeviceSession.id == session_id,
                        DeviceSession.device_id == device_id,
                        DeviceSession.device_instance_id == device_instance_id,
                        DeviceSession.closed_at.is_(None),
                    )
                    .with_for_update()
                )
                instance = await session.scalar(
                    select(DeviceInstance)
                    .where(
                        DeviceInstance.id == device_instance_id,
                        DeviceInstance.device_id == device_id,
                    )
                    .with_for_update()
                )
                command_lookup = (
                    select(Command)
                    .where(
                        Command.id == result.command_id, Command.device_id == device_id
                    )
                    .with_for_update()
                )
                if allowed_capabilities is None:
                    command = await session.scalar(command_lookup)
                    has_work = True
                else:
                    row = (await session.execute(command_lookup.add_columns(
                        wss_work_available(device_id, allowed_capabilities, current_session_id=session_id),
                    ))).one_or_none()
                    command, has_work = (None, True) if row is None else row
                if gateway_session is None or instance is None:
                    raise CommandStateRejected("result ownership is unavailable")
                if command is None:
                    if (
                        durable_replay and result.status == "failed" and not result.result_items
                        and result.message in {
                            "AGENT_COMMAND_INTERRUPTED_BEFORE_START", "AGENT_COMMAND_OUTCOME_UNKNOWN",
                        }
                    ):
                        # The agent recovered a journal entry for which this device
                        # has no server command. Settle transport delivery without
                        # recording a command outcome or changing device ownership.
                        await session.rollback()
                        return acknowledgement, True
                    raise CommandStateRejected("result ownership is unavailable")

                delivery = await session.scalar(
                    select(CommandDelivery)
                    .where(CommandDelivery.command_id == command.id)
                    .with_for_update()
                )
                same_instance_delivery = False
                if durable_replay:
                    delivery_session_id = delivery.device_session_id if delivery is not None else None
                    # The locked current session already proves its device and instance.
                    if delivery_session_id == gateway_session.id:
                        same_instance_delivery = True
                    elif delivery_session_id is not None:
                        owner = await session.scalar(
                            select(DeviceSession.device_instance_id).where(
                                DeviceSession.id == delivery_session_id,
                                DeviceSession.device_id == device_id,
                            )
                        )
                        same_instance_delivery = owner == device_instance_id
                    if not same_instance_delivery:
                        raise CommandStateRejected("result delivery belongs to another instance")
                    deadline = _as_utc(command.expires_at)
                    if command.status in {"expired", "canceled"} or (
                        deadline is not None and datetime.now(UTC) >= deadline
                        and command.status not in _TERMINAL_STATUSES
                    ):
                        # Receipt lets the journal settle a late delivery. It
                        # does not publish a result or change server expiry.
                        await session.rollback()
                        return acknowledgement, True
                module_relation = await resolve_module_step_relation(session, command)
                if module_relation is not None:
                    step, module_operation = module_relation
                    await _record_module_step_result(
                        session,
                        command=command,
                        delivery=delivery,
                        step=step,
                        operation=module_operation,
                        instance=instance,
                        device_instance_id=device_instance_id,
                        session_id=session_id,
                        result_sequence=result_sequence,
                        result=result,
                        payload_digest=payload_digest,
                        same_instance_delivery=same_instance_delivery,
                    )
                    await session.commit()
                    # A result can make the next step of a module runnable.
                    return acknowledgement, True
                collection, operation = await resolve_command_context_relation(
                    session,
                    command,
                )

                result_identifier = f"result-{command.id.hex}"
                stored = await session.scalar(
                    select(CommandResult)
                    .where(CommandResult.result_identifier == result_identifier)
                    .with_for_update()
                )
                if stored is None:
                    accepted_result = result
                    accepted_at: datetime | None = None
                    cups_result = None
                    if operation is not None:
                        if (
                            delivery is None
                            or (delivery.device_session_id != session_id and not same_instance_delivery)
                            or command.status
                            not in {"delivered", "acknowledged", "running"}
                            or operation.status
                            not in {"delivered", "acknowledged", "running"}
                        ):
                            raise CommandStateRejected(
                                "operation result delivery is unavailable"
                            )
                        completed_at = _as_utc(result.completed_at)
                        created_at = _as_utc(operation.created_at)
                        deadline_at = _as_utc(operation.deadline_at)
                        accepted_at = datetime.now(UTC)
                        if (
                            completed_at is None
                            or created_at is None
                            or deadline_at is None
                            or completed_at < created_at
                            or completed_at > accepted_at + _MAX_AGENT_CLOCK_SKEW
                            or accepted_at >= deadline_at
                        ):
                            raise CommandStateRejected(
                                "operation result timing is unavailable"
                            )
                        if operation.capability in CUPS_ACTION_PARAMETERS:
                            if operation.action_device_instance_id != device_instance_id:
                                raise CommandStateRejected("CUPS result device instance does not match")
                            if _is_cups_queue_refusal(result):
                                if not command.status == delivery.status == operation.status == "acknowledged":
                                    raise CommandStateRejected("CUPS queue refusal requires acknowledgement before start")
                            else:
                                cups_result = _validated_cups_result(operation, result)
                            accepted_result = result.model_copy(update={"completed_at": accepted_at})
                        else:
                            accepted_result = _safe_operation_result(
                                operation,
                                result,
                            ).model_copy(update={"completed_at": accepted_at})
                    stored = CommandResult(
                        id=uuid4(),
                        command_id=command.id,
                        delivery_id=delivery.id if delivery is not None else None,
                        result_identifier=result_identifier,
                        status=result.status,
                        completed_at=accepted_result.completed_at,
                        result_sequence=result_sequence,
                        result_payload_digest=payload_digest,
                    )
                    session.add(stored)
                    await session.flush()
                    if command.command_kind.startswith("context."):
                        if collection is None:
                            ingested_collection = await ingest_context_result(
                                session, stored.id, accepted_result, now=accepted_at,
                            )
                        else:
                            ingested_collection = await ingest_new_context_result(
                                session, stored, command, collection, accepted_result, now=accepted_at,
                            )
                        if operation is not None and (
                            ingested_collection.id != collection.id
                            or ingested_collection.operation_id != operation.id
                            or (
                                result.status == "succeeded"
                                and ingested_collection.status != "completed"
                            )
                            or (
                                result.status != "succeeded"
                                and ingested_collection.status != "failed"
                            )
                        ):
                            raise CommandStateRejected(
                                "operation context result is unavailable"
                            )
                    command.status = result.status
                    if delivery is not None:
                        delivery.status = result.status
                    if operation is not None and operation.capability in CUPS_ACTION_PARAMETERS:
                        operation.status = result.status
                        operation.completed_at = accepted_at
                        operation.action_result = cups_result.model_dump(mode="json") if cups_result is not None else None
                        outcome = operation.action_result or {
                            "outcome": "rejected", "job_id": None, "before": None, "after": None,
                            "error_code": _CUPS_QUEUE_FULL_ERROR,
                        }
                        operation.error_code = outcome["error_code"]
                        await append_audit_event(
                            session, actor_kind="device", actor_identifier=str(device_id),
                            action=f"endpoint.cups_action_{result.status}", object_kind="endpoint_operation",
                            object_identifier=str(operation.id), request_id=f"cups-operation-{operation.id.hex}",
                            details={
                                "capability": operation.capability, "queue": operation.parameters["queue"],
                                "outcome": outcome["outcome"], "cups_job_id": outcome["job_id"],
                                "before": outcome["before"], "after": outcome["after"],
                                "error_code": operation.error_code,
                            }, occurred_at=accepted_at,
                        )
                    elif operation is not None:
                        operation.status = result.status
                        operation.completed_at = accepted_at
                        if result.status != "succeeded":
                            operation.error_code = ingested_collection.failure_code
                        if result.status == "succeeded":
                            diagnostic_snapshot = await session.scalar(
                                select(ContextSnapshot).where(
                                    ContextSnapshot.collection_id == operation.context_collection_id,
                                    ContextSnapshot.device_id == operation.device_id,
                                    ContextSnapshot.profile == "diagnostic_v1",
                                )
                            )
                            safe_diagnostic = (
                                project_diagnostic_result(operation, diagnostic_snapshot)
                                if diagnostic_snapshot is not None else None
                            )
                            if safe_diagnostic is None:
                                raise CommandStateRejected("safe diagnostic result is unavailable")
                            await create_operation_evidence(
                                session, operation, result_kind="diagnostic",
                                safe_payload=safe_diagnostic.model_dump(mode="json"),
                                created_at=accepted_at,
                            )
                        await append_operation_terminal_audit(
                            session,
                            operation,
                            occurred_at=accepted_at,
                        )
                else:
                    if operation is not None:
                        delivery_session = (
                            await session.scalar(
                                select(DeviceSession)
                                .where(
                                    DeviceSession.id == delivery.device_session_id,
                                    DeviceSession.device_id == device_id,
                                )
                                .with_for_update()
                            )
                            if delivery is not None
                            and delivery.device_session_id is not None
                            else None
                        )
                        if (
                            delivery is None
                            or delivery_session is None
                            or delivery_session.device_instance_id != device_instance_id
                            or stored.command_id != command.id
                            or stored.delivery_id != delivery.id
                            or stored.result_sequence is None
                            or stored.result_sequence < 0
                            or stored.result_payload_digest != payload_digest
                            or stored.status != result.status
                            or command.status != result.status
                            or delivery.status != result.status
                            or operation.status != result.status
                            or operation.completed_at is None
                            or _as_utc(stored.completed_at)
                            != _as_utc(operation.completed_at)
                            or (collection is not None and collection.command_result_id != stored.id)
                        ):
                            raise CommandStateRejected(
                                "operation result replay conflicts with stored result"
                            )
                        if operation.capability in CUPS_ACTION_PARAMETERS:
                            if operation.action_result is None and not (
                                operation.action_device_instance_id == device_instance_id
                                and operation.error_code == _CUPS_QUEUE_FULL_ERROR
                                and _is_cups_queue_refusal(result)
                            ):
                                raise CommandStateRejected("stored CUPS operation result is unavailable")
                        elif result.status == "succeeded":
                            snapshot = await session.scalar(
                                select(ContextSnapshot).where(
                                    ContextSnapshot.collection_id == collection.id
                                )
                            )
                            if (
                                collection.status != "completed"
                                or snapshot is None
                                or project_diagnostic_result(operation, snapshot)
                                is None
                            ):
                                raise CommandStateRejected(
                                    "operation result replay is unavailable"
                                )
                        elif collection.status != "failed":
                            raise CommandStateRejected(
                                "operation failure replay is unavailable"
                            )
                    else:
                        if durable_replay and stored.result_payload_digest != payload_digest:
                            raise CommandStateRejected("result replay conflicts with stored result")
                        if stored.result_sequence is None:
                            stored.result_sequence = result_sequence

                instance.last_result_sequence = max(
                    instance.last_result_sequence,
                    result_sequence,
                )
                await session.commit()
            except ContextError as error:
                await session.rollback()
                raise CommandStateRejected(
                    "context result conflicts with command"
                ) from error
            except Exception:
                await session.rollback()
                raise

        return acknowledgement, has_work


def _deny_start(
    command: Command, operation: EndpointOperation | None,
    acknowledgement: AgentCommandAckV1, enabled: bool,
) -> CommandCancelEnvelopeV1 | None:
    if not enabled or acknowledgement.status != "running":
        return None
    now = datetime.now(UTC)
    deadline = _as_utc(command.expires_at)
    if operation is not None:
        operation_deadline = _as_utc(operation.deadline_at)
        if operation_deadline is None or deadline is None:
            deadline = None
        else:
            deadline = min(deadline, operation_deadline)
    if command.status == "canceled":
        reason = "operator_requested"
    elif command.status == "expired" or deadline is None or now >= deadline:
        reason = "expired"
    elif command.status in _TERMINAL_STATUSES:
        reason = "superseded"
    else:
        return None
    return CommandCancelEnvelopeV1(
        schema_version="gateway_ws_envelope_v1", sequence=0, kind="command_cancel",
        payload=CommandCancelV1(
            schema_version="command_cancel_v1", command_id=acknowledgement.command_id,
            reason=reason, canceled_at=now,
        ),
    )


def _start_permission(acknowledgement: AgentCommandAckV1, enabled: bool) -> CommandStartEnvelopeV1 | None:
    if not enabled or acknowledgement.status != "running":
        return None
    return CommandStartEnvelopeV1(
        schema_version="gateway_ws_envelope_v1", sequence=0, kind="command_start",
        payload=acknowledgement,
    )


__all__ = [
    "CommandService",
    "CommandStateRejected",
    "next_pending_command",
    "resolve_command_context_relation",
    "result_payload_digest",
]
