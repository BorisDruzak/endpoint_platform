"""Execution-gated HTTP entry point for Endpoint-owned module parents."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY
from endpoint_contracts.diagnostics import EndpointDiagnosticDeliveryV1
from endpoint_contracts.modules import (
    ModuleLabOperationCreateV1,
    ModuleOperationCreateV1,
    ModuleOperationDetailV1,
    ModuleOperationStepV1,
    ModuleOperationV1,
)
from endpoint_server.auth.scopes import (
    MODULE_OPERATIONS_CREATE_SCOPE,
    MODULE_OPERATIONS_READ_SCOPE,
    MODULES_VALIDATE_SCOPE,
    ServicePrincipal,
    require_service_scope,
)
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import EndpointOperation, ModuleOperationStep
from endpoint_server.db.models.modules import ModuleDefinition, ModuleVersion
from endpoint_server.http.correlation import CORRELATION_ID_PATTERN
from endpoint_server.operations.capabilities import module_capability_incompatibility_code
from endpoint_server.operations.diagnostics import project_module_delivery, visible_module_results
from endpoint_server.policy.network_targets import NetworkTargetPolicyV1

from .operation_service import (
    ModuleOperationConflict,
    ModuleOperationError,
    ModuleOperationNotFound,
    ModuleOperationUnavailable,
    create_module_parent_operation,
)


router = APIRouter(prefix="/api/v1", tags=["endpoint-module-execution"])
_IDEMPOTENCY_KEY_PATTERN = r"^[!-~][ -~]{6,126}[!-~]$"


_DIAGNOSTIC_FEATURE_FLAGS = {
    "endpoint_network_service_path_enabled",
    "endpoint_diagnostic_extensions_enabled",
}
_OPERATION_CONFLICT_RESPONSE = {
    409: {
        "description": (
            "Idempotency conflict or diagnostic capability unavailable. "
            "For an unavailable capability, detail.reason_code identifies the compatibility constraint."
        ),
    },
}


class ModuleOperationEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    data: ModuleOperationV1


class ModuleOperationDetailEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    data: ModuleOperationDetailV1


class ModuleOperationDeliveryEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    data: EndpointDiagnosticDeliveryV1


def _stored_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def _unavailable_diagnostic_capabilities(request: Request, device_id: UUID) -> dict[str, str]:
    settings = request.app.state.settings
    connection = await request.app.state.gateway_connection_registry.get(device_id)
    unavailable = {}
    for capability, descriptor in MODULE_CAPABILITY_REGISTRY.items():
        feature_flag = descriptor.metadata.feature_flag
        if feature_flag not in _DIAGNOSTIC_FEATURE_FLAGS:
            continue
        if connection is not None:
            reason = module_capability_incompatibility_code(settings, connection, descriptor)
        elif not getattr(settings, feature_flag):
            reason = "feature_disabled"
        elif descriptor.metadata.policy == "network_target_policy" and not (
            settings.endpoint_network_probe_allowed_cidrs or settings.endpoint_network_probe_allowed_suffixes
        ):
            reason = "network_policy_missing"
        else:
            reason = None
        if reason is not None:
            unavailable[capability] = reason
    return unavailable


def _module_operation_error(error: ModuleOperationError) -> HTTPException:
    if isinstance(error, ModuleOperationUnavailable):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": error.code, "reason_code": error.reason_code},
        )
    if isinstance(error, ModuleOperationNotFound):
        status_code = status.HTTP_404_NOT_FOUND
    elif isinstance(error, ModuleOperationConflict):
        status_code = status.HTTP_409_CONFLICT
    else:
        status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    return HTTPException(status_code=status_code, detail={"code": error.code})


async def _load_authoritative_steps(session, operation: EndpointOperation) -> list[ModuleOperationStep]:
    steps = (
        await session.scalars(
            select(ModuleOperationStep)
            .where(ModuleOperationStep.operation_id == operation.id)
            .order_by(ModuleOperationStep.sequence)
        )
    ).all()
    expected_step_count = operation.expected_step_count
    if (
        isinstance(expected_step_count, bool)
        or not isinstance(expected_step_count, int)
        or not 1 <= expected_step_count <= 8
        or len(steps) != expected_step_count
        or [step.sequence for step in steps] != list(range(expected_step_count))
    ):
        raise ModuleOperationNotFound("module operation was not found")
    return list(steps)


async def _project_module_operation(
    session,
    operation: EndpointOperation,
) -> ModuleOperationDetailV1:
    if operation.module_version_id is None or operation.command_id is not None:
        raise ModuleOperationNotFound("module operation was not found")
    version = await session.get(ModuleVersion, operation.module_version_id)
    if version is None:
        raise ModuleOperationNotFound("module operation was not found")
    definition = await session.get(ModuleDefinition, version.module_definition_id)
    if definition is None:
        raise ModuleOperationNotFound("module operation was not found")
    steps = await _load_authoritative_steps(session, operation)
    expected_step_count = len(steps)
    results, _ = await visible_module_results(session, operation, steps, now=datetime.now(UTC))
    return ModuleOperationDetailV1(
        schema_version="endpoint_module_operation_v1",
        operation_id=operation.id,
        device_id=operation.device_id,
        module_key=definition.module_key,
        version=version.version,
        status=operation.status,
        created_at=_stored_utc(operation.created_at),
        deadline_at=_stored_utc(operation.deadline_at),
        completed_at=_stored_utc(operation.completed_at),
        expected_step_count=expected_step_count,
        steps=[
            ModuleOperationStepV1(
                sequence=step.sequence,
                capability=step.capability,
                status=step.status,
                error_code=step.error_code,
                safe_result=results.get(step.sequence),
            )
            for step in steps
        ],
    )


@router.post(
    "/devices/{device_id}/module-operations",
    status_code=status.HTTP_201_CREATED,
    response_model=ModuleOperationEnvelope,
    responses=_OPERATION_CONFLICT_RESPONSE,
)
async def create_module_operation(
    device_id: UUID,
    body: ModuleOperationCreateV1,
    request: Request,
    response: Response,
    principal: Annotated[
        ServicePrincipal,
        Depends(require_service_scope(MODULE_OPERATIONS_CREATE_SCOPE)),
    ],
    idempotency_key: Annotated[
        str,
        Header(
            alias="Idempotency-Key",
            min_length=8,
            max_length=128,
            pattern=_IDEMPOTENCY_KEY_PATTERN,
        ),
    ],
    correlation_id: Annotated[
        str,
        Header(
            alias="X-Correlation-ID",
            min_length=1,
            max_length=128,
            pattern=CORRELATION_ID_PATTERN,
        ),
    ],
) -> ModuleOperationEnvelope:
    """Create/replay a module parent; only Gateway WSS can deliver its children."""
    settings = request.app.state.settings
    policy = NetworkTargetPolicyV1(
        allowed_cidrs=settings.endpoint_network_probe_allowed_cidrs,
        allowed_suffixes=settings.endpoint_network_probe_allowed_suffixes,
    )
    async with request.app.state.session_provider() as session:
        try:
            operation, created = await create_module_parent_operation(
                session,
                service_client_id=principal.client.id,
                device_id=device_id,
                module_key=body.module_key,
                version=body.version,
                inputs=body.inputs,
                idempotency_key=idempotency_key,
                network_policy=policy,
                unavailable_capabilities=await _unavailable_diagnostic_capabilities(request, device_id),
            )
            await session.commit()
        except ModuleOperationError as error:
            await session.rollback()
            raise _module_operation_error(error) from error
        except Exception:
            await session.rollback()
            raise
    if not created:
        response.status_code = status.HTTP_200_OK
    response.headers["X-Correlation-ID"] = correlation_id
    return ModuleOperationEnvelope(
        data=ModuleOperationV1(
            schema_version="endpoint_module_operation_v1",
            operation_id=operation.id,
            device_id=operation.device_id,
            module_key=body.module_key,
            version=body.version,
            status=operation.status,
            created_at=_stored_utc(operation.created_at),
            deadline_at=_stored_utc(operation.deadline_at),
            completed_at=_stored_utc(operation.completed_at),
        )
    )


@router.post(
    "/modules/{module_key}/versions/{version}/lab-operations/{device_id}",
    status_code=status.HTTP_201_CREATED,
    response_model=ModuleOperationEnvelope,
    responses=_OPERATION_CONFLICT_RESPONSE,
)
async def create_module_lab_operation(
    module_key: str,
    version: str,
    device_id: UUID,
    body: ModuleLabOperationCreateV1,
    request: Request,
    response: Response,
    principal: Annotated[
        ServicePrincipal,
        Depends(require_service_scope(MODULES_VALIDATE_SCOPE)),
    ],
    idempotency_key: Annotated[
        str,
        Header(
            alias="Idempotency-Key",
            min_length=8,
            max_length=128,
            pattern=_IDEMPOTENCY_KEY_PATTERN,
        ),
    ],
    correlation_id: Annotated[
        str,
        Header(
            alias="X-Correlation-ID",
            min_length=1,
            max_length=128,
            pattern=CORRELATION_ID_PATTERN,
        ),
    ],
) -> ModuleOperationEnvelope:
    """Create a lab-only module parent while its immutable version is validated."""
    settings = request.app.state.settings
    policy = NetworkTargetPolicyV1(
        allowed_cidrs=settings.endpoint_network_probe_allowed_cidrs,
        allowed_suffixes=settings.endpoint_network_probe_allowed_suffixes,
    )
    async with request.app.state.session_provider() as session:
        try:
            operation, created = await create_module_parent_operation(
                session,
                service_client_id=principal.client.id,
                device_id=device_id,
                module_key=module_key,
                version=version,
                inputs=body.inputs,
                idempotency_key=idempotency_key,
                network_policy=policy,
                unavailable_capabilities=await _unavailable_diagnostic_capabilities(request, device_id),
                execution_mode="lab",
            )
            await session.commit()
        except ModuleOperationError as error:
            await session.rollback()
            raise _module_operation_error(error) from error
        except Exception:
            await session.rollback()
            raise
    if not created:
        response.status_code = status.HTTP_200_OK
    response.headers["X-Correlation-ID"] = correlation_id
    return ModuleOperationEnvelope(
        data=ModuleOperationV1(
            schema_version="endpoint_module_operation_v1",
            operation_id=operation.id,
            device_id=operation.device_id,
            module_key=module_key,
            version=version,
            status=operation.status,
            created_at=_stored_utc(operation.created_at),
            deadline_at=_stored_utc(operation.deadline_at),
            completed_at=_stored_utc(operation.completed_at),
        )
    )


@router.get(
    "/module-operations/{operation_id}",
    response_model=ModuleOperationDetailEnvelope,
)
async def read_module_operation(
    operation_id: UUID,
    request: Request,
    response: Response,
    principal: Annotated[
        ServicePrincipal,
        Depends(require_service_scope(MODULE_OPERATIONS_READ_SCOPE)),
    ],
    correlation_id: Annotated[
        str,
        Header(
            alias="X-Correlation-ID",
            min_length=1,
            max_length=128,
            pattern=CORRELATION_ID_PATTERN,
        ),
    ],
) -> ModuleOperationDetailEnvelope:
    """Read only a caller-owned parent and its safe typed child summaries."""
    async with request.app.state.session_provider() as session:
        operation = await session.scalar(
            select(EndpointOperation).where(
                EndpointOperation.id == operation_id,
                EndpointOperation.requested_by_service_client_id == principal.client.id,
                EndpointOperation.capability == "endpoint.module.recipe",
            )
        )
        if operation is None:
            raise _module_operation_error(
                ModuleOperationNotFound("module operation was not found")
            )
        try:
            data = await _project_module_operation(session, operation)
            await append_audit_event(
                session,
                actor_kind="service",
                actor_identifier=principal.client.client_identifier,
                action="endpoint.module_operation_read",
                object_kind="endpoint_operation",
                object_identifier=str(operation.id),
                request_id=f"module-operation-{operation.id.hex}",
                details={"status": operation.status},
            )
            await session.commit()
        except ModuleOperationError as error:
            await session.rollback()
            raise _module_operation_error(error) from error
        except Exception:
            await session.rollback()
            raise
    response.headers["X-Correlation-ID"] = correlation_id
    return ModuleOperationDetailEnvelope(data=data)


@router.get(
    "/module-operations/{operation_id}/delivery",
    response_model=ModuleOperationDeliveryEnvelope,
    openapi_extra={
        "security": [{"ServiceBearer": [MODULE_OPERATIONS_READ_SCOPE]}],
        "x-required-scopes": [MODULE_OPERATIONS_READ_SCOPE],
    },
)
async def read_module_operation_delivery(
    operation_id: UUID,
    request: Request,
    response: Response,
    principal: Annotated[ServicePrincipal, Depends(require_service_scope(MODULE_OPERATIONS_READ_SCOPE))],
    correlation_id: Annotated[
        str, Header(alias="X-Correlation-ID", min_length=1, max_length=128, pattern=CORRELATION_ID_PATTERN),
    ],
) -> ModuleOperationDeliveryEnvelope:
    """Read durable delivery stages and IDs for a caller-owned diagnostic operation."""
    async with request.app.state.session_provider() as session:
        operation = await session.scalar(select(EndpointOperation).where(
            EndpointOperation.id == operation_id,
            EndpointOperation.requested_by_service_client_id == principal.client.id,
            EndpointOperation.capability == "endpoint.module.recipe",
            EndpointOperation.module_version_id.is_not(None),
            EndpointOperation.command_id.is_(None),
        ))
        if operation is None:
            raise _module_operation_error(ModuleOperationNotFound("module operation was not found"))
        try:
            steps = await _load_authoritative_steps(session, operation)
            data = await project_module_delivery(session, operation, steps)
        except ModuleOperationError as error:
            raise _module_operation_error(error) from error
    response.headers["X-Correlation-ID"] = correlation_id
    return ModuleOperationDeliveryEnvelope(data=data)


__all__ = ["router"]
