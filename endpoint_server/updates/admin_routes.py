"""Authenticated administrator routes for immutable update rollouts."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Security, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyCookie
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError
from sqlalchemy import and_, case, func, select, text
from sqlalchemy.orm import aliased

from endpoint_contracts import UpdateBuildManifestV1, UpdateRolloutCreateV1
from endpoint_contracts.updates import SafeCodeV1, SemanticVersionV1, UpdateWaitingReasonV1
from endpoint_server.audit.request_ids import audit_request_id
from endpoint_server.auth.admin_sessions import (
    AdminPrincipal,
    require_admin,
    require_admin_update_scope,
    revalidate_update_admin_in_transaction,
)
from endpoint_server.console.fleet import PRESENCE_TTL
from endpoint_server.db.models import Device, DeviceSession, UpdateBuild, UpdateReport, UpdateRollout, UpdateTarget
from endpoint_server.installation_lifecycle.models import InstallationState
from endpoint_server.setup_updates.routes import revalidate_admin

from .errors import (
    RolloutBlocker,
    UpdateConflict,
    UpdateError,
    UpdateNotFound,
    UpdateRolloutBlocked,
    UpdateStateError,
    UpdateValidationError,
)
from .service import (
    cancel_paused_singleton_rollout,
    rollout_cancellation_context,
    activate_rollout,
    complete_rollout,
    create_rollback_rollout,
    create_rollout,
    pause_rollout,
    register_build,
)
from .admin_contracts import (
    UpdateRolloutCancellationContextV1, UpdateRolloutCancellationRequestV1,
    UpdateRolloutCancellationResponseV1, UpdateCancellationUnavailableV1,
    UnrequestedBulkCancellationContext, UnrequestedBulkCancellationRequest,
    UnrequestedBulkCancellationReceipt,
)
from .admin_transaction import NOT_APPLIED
from .agent_routes import _artifact_path
from .auto_policy import CoreAutoPolicy, PolicyChange, configure_policy
from .bulk_cancellation import bulk_cancellation_context, cancel_unrequested_bulk


router = APIRouter(prefix="/api/admin/updates", tags=["admin-updates"])
_REPORT_VERSION = TypeAdapter(SemanticVersionV1)
_REPORT_CODE = TypeAdapter(SafeCodeV1)
_WAITING_REASON = TypeAdapter(UpdateWaitingReasonV1)
_CANCELLATION_COOKIE = APIKeyCookie(name="endpoint_admin_session", auto_error=False,
    scheme_name="UpdateAdminCookie", description="Persisted interactive administrator with updates:write")
_CANCELLATION_RESPONSES = {code: {"description": description} for code, description in (
    (401, "Invalid administrator session"), (403, "CSRF or persisted updates:write denied"),
    (404, "Absent rollout"), (409, "Cancellation context conflicts"), (422, "Invalid bounded input"))}
_CANCELLATION_RESPONSES[503] = {"model": UpdateCancellationUnavailableV1,
    "description": "Bounded failure; retry the identical request to resolve an unknown outcome"}


async def _bounded_cancellation_route(request: Request, *, readonly: bool, operation):
    provider = request.app.state.update_admin_provider
    try:
        if provider is None:
            raise HTTPException(503, NOT_APPLIED)
        return await provider.run(request, readonly=readonly, operation=operation)
    except HTTPException as error:
        if error.status_code == 503:
            return JSONResponse(status_code=503, content={"code": error.detail, "detail": error.detail})
        raise


@router.get("/rollouts/{rollout_id}/cancellation-context",
    response_model=UpdateRolloutCancellationContextV1, responses=_CANCELLATION_RESPONSES)
async def get_rollout_cancellation_context(
    rollout_id: UUID, request: Request,
    cookie: Annotated[str | None, Security(_CANCELLATION_COOKIE)] = None,
):
    """Read a safe paused singleton context using persisted updates:write authority."""
    async def operation(session, budget, principal):
        try:
            return await rollout_cancellation_context(session, rollout_id, operation_budget=budget)
        except UpdateError as error:
            raise _admin_error(error) from error
    return await _bounded_cancellation_route(request, readonly=True, operation=operation)


@router.post("/rollouts/{rollout_id}/cancel",
    response_model=UpdateRolloutCancellationResponseV1, responses=_CANCELLATION_RESPONSES,
    openapi_extra={"parameters": [{"name": "x-csrf-token", "in": "header", "required": True,
        "description": "Mandatory per-session CSRF token; enforced within bounded authentication",
        "schema": {"type": "string"}}]})
async def cancel_rollout(
    rollout_id: UUID, cancellation: UpdateRolloutCancellationRequestV1, request: Request,
    cookie: Annotated[str | None, Security(_CANCELLATION_COOKIE)] = None,
):
    """Retire a paused singleton after separately verified recovery; requires updates:write."""
    async def operation(session, budget, principal):
        async def revalidate():
            await revalidate_update_admin_in_transaction(request, session, principal, budget)
        try:
            return await cancel_paused_singleton_rollout(session, rollout_id, cancellation, principal,
                audit_request_id(request), authorization_revalidator=revalidate, operation_budget=budget)
        except UpdateError as error:
            raise _admin_error(error) from error
    return await _bounded_cancellation_route(request, readonly=False, operation=operation)


@router.get("/rollouts/{rollout_id}/unrequested-cancellation-context",
    response_model=UnrequestedBulkCancellationContext, responses=_CANCELLATION_RESPONSES)
async def get_unrequested_cancellation_context(
    rollout_id: UUID, request: Request,
    cookie: Annotated[str | None, Security(_CANCELLATION_COOKIE)] = None,
):
    async def operation(session, budget, principal):
        try:
            return await bulk_cancellation_context(session, rollout_id, budget=budget)
        except UpdateError as error:
            raise _admin_error(error) from error
    return await _bounded_cancellation_route(request, readonly=True, operation=operation)


@router.post("/rollouts/{rollout_id}/cancel-unrequested",
    response_model=UnrequestedBulkCancellationReceipt, responses=_CANCELLATION_RESPONSES,
    openapi_extra={"parameters": [{"name": "x-csrf-token", "in": "header", "required": True,
        "description": "Mandatory per-session CSRF token; enforced within bounded authentication",
        "schema": {"type": "string"}}]})
async def cancel_bulk_rollout(
    rollout_id: UUID, cancellation: UnrequestedBulkCancellationRequest, request: Request,
    cookie: Annotated[str | None, Security(_CANCELLATION_COOKIE)] = None,
):
    """Retire a paused bulk rollout before delivery; requires updates:write."""
    async def operation(session, budget, principal):
        async def revalidate():
            await revalidate_update_admin_in_transaction(request, session, principal, budget)
        try:
            return await cancel_unrequested_bulk(session, rollout_id, cancellation, principal,
                                                 audit_request_id(request), budget=budget, revalidate=revalidate)
        except UpdateError as error:
            raise _admin_error(error) from error
    return await _bounded_cancellation_route(request, readonly=False, operation=operation)


def latest_reports():
    """Latest terminal report with deterministic ties and only public columns."""
    return select(
        UpdateReport.update_target_id,
        UpdateReport.status.label("report_status"), UpdateReport.reported_version,
        UpdateReport.safe_code, UpdateReport.created_at.label("report_created_at"),
        func.row_number().over(partition_by=UpdateReport.update_target_id,
            order_by=(UpdateReport.created_at.desc(), UpdateReport.id.desc())).label("rank"),
    ).where(UpdateReport.status.in_(("applied", "failed", "rolled_back"))).subquery()


def report_columns(reports):
    return (reports.c.report_status, reports.c.reported_version, reports.c.safe_code, reports.c.report_created_at)


def target_observability(target: UpdateTarget, row) -> dict[str, object]:
    """Project named safe fields, including legacy-invalid values as unknown."""
    def validated(value, adapter):
        if value is None:
            return None
        try:
            return adapter.validate_python(value)
        except ValidationError:
            return None
    return {
        "assigned_at": target.assigned_at, "requested_at": target.requested_at,
        "scheduled_at": target.scheduled_at, "updated_at": target.updated_at,
        "terminal_at": target.terminal_at, "safe_reason": target.safe_reason,
        "waiting_reason": validated(target.waiting_reason, _WAITING_REASON)
        if target.status in {"requested", "scheduled"} else None,
        "report_status": row.report_status,
        "reported_version": validated(row.reported_version, _REPORT_VERSION),
        "safe_code": validated(row.safe_code, _REPORT_CODE),
        "report_created_at": row.report_created_at,
    }


class UpdateBuildResponse(BaseModel):
    """Public identity of one registered immutable build."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    build_identifier: str
    version: str
    minimum_launcher_version: SemanticVersionV1 | None = None
    platform: Literal["linux_amd64", "windows_amd64"]
    channel: Literal["stable", "canary"]


class UpdateRolloutResponse(BaseModel):
    """Bounded lifecycle summary returned by administrator mutations."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    rollout_identifier: str
    build_id: UUID
    mode: Literal["canary", "bulk", "rollback"]
    reason: str | None
    status: Literal["draft", "active", "paused", "completed", "cancelled"]
    started_at: datetime | None
    paused_at: datetime | None
    completed_at: datetime | None


def _build_response(build: UpdateBuild) -> UpdateBuildResponse:
    return UpdateBuildResponse(
        id=build.id,
        build_identifier=build.build_identifier,
        version=build.version,
        minimum_launcher_version=build.minimum_launcher_version,
        platform=build.platform,
        channel=build.channel,
    )


def _rollout_response(rollout: UpdateRollout) -> UpdateRolloutResponse:
    return UpdateRolloutResponse(
        id=rollout.id,
        rollout_identifier=rollout.rollout_identifier,
        build_id=rollout.build_id,
        mode=rollout.mode,
        reason=rollout.reason,
        status=rollout.status,
        started_at=rollout.started_at,
        paused_at=rollout.paused_at,
        completed_at=rollout.completed_at,
    )


def _safe_build(build: UpdateBuild) -> dict[str, object]:
    return {
        "id": str(build.id), "build_identifier": build.build_identifier,
        "version": build.version, "platform": build.platform, "channel": build.channel,
        "sha256": build.sha256_digest, "size": build.size,
        "artifact_name": build.artifact_name, "release_notes": build.release_notes,
        "minimum_launcher_version": build.minimum_launcher_version,
        "created_at": build.created_at,
    }


def _safe_rollout(
    rollout: UpdateRollout, build: UpdateBuild, counts: dict[str, int]
) -> dict[str, object]:
    return {
        "id": str(rollout.id), "rollout_identifier": rollout.rollout_identifier,
        "build_id": str(build.id), "build_identifier": build.build_identifier,
        "version": build.version, "platform": build.platform,
        "mode": rollout.mode, "status": rollout.status, "reason": rollout.reason,
        "created_at": rollout.created_at, "started_at": rollout.started_at,
        "paused_at": rollout.paused_at, "completed_at": rollout.completed_at,
        "cancelled_at": rollout.cancelled_at, "counts": counts,
    }


async def _target_counts(session, rollout_ids: list[UUID]) -> dict[UUID, dict[str, int]]:
    if not rollout_ids:
        return {}
    rows = (await session.execute(
        select(UpdateTarget.rollout_id, UpdateTarget.status, func.count())
        .where(UpdateTarget.rollout_id.in_(rollout_ids))
        .group_by(UpdateTarget.rollout_id, UpdateTarget.status)
    )).all()
    counts: dict[UUID, dict[str, int]] = {rollout_id: {} for rollout_id in rollout_ids}
    for rollout_id, target_status, count in rows:
        counts[rollout_id][target_status] = count
    return counts


@router.get("/automatic")
async def list_core_policies(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> dict[str, object]:
    async with request.app.state.session_provider() as session:
        rows = (await session.execute(
            select(CoreAutoPolicy, UpdateBuild).join(UpdateBuild).order_by(CoreAutoPolicy.platform)
        )).all()
        return {"data": [{
            "platform": policy.platform, "build_id": policy.build_id, "version": build.version,
            "channel": build.channel, "revision": policy.revision, "enabled": policy.enabled,
            "max_parallel": policy.max_parallel, "stage": policy.stage,
            "canary_id": policy.canary_id, "verified_at": policy.verified_at, "checked_at": policy.checked_at,
        } for policy, build in rows]}


def _served_build_matches(build: UpdateBuild, settings) -> bool:
    expected = f"{settings.public_base_url}/agent/v1/updates/artifacts/{build.build_identifier}"
    if build.artifact_url != expected:
        return False
    try:
        artifact = _artifact_path(settings.artifact_root, build.artifact_identifier)
        if not artifact or artifact.stat().st_size != build.size:
            return False
        with artifact.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest() == build.sha256_digest
    except OSError:
        return False


@router.post("/automatic")
async def change_core_policy(
    body: PolicyChange, request: Request,
    principal: Annotated[AdminPrincipal, Depends(require_admin_update_scope)],
) -> dict[str, int]:
    async def apply(session):
        if session.bind.dialect.name == "postgresql":
            await session.execute(text("SET LOCAL lock_timeout = '5s'"))
            await session.execute(text("SET LOCAL statement_timeout = '10s'"))
        if body.enabled:
            build = await session.get(UpdateBuild, body.build_id)
            if not build:
                raise UpdateNotFound("update build not found")
            if not await asyncio.to_thread(_served_build_matches, build, request.app.state.settings):
                raise UpdateRolloutBlocked(RolloutBlocker.ARTIFACT_UNAVAILABLE)
        policy = await configure_policy(session, body, principal.user.id, audit_request_id(request))
        await revalidate_admin(request, session, principal)
        return {"revision": policy.revision}

    async with request.app.state.session_provider() as session:
        return await _commit_mutation(session, apply(session))


@router.get("/builds")
async def list_update_builds(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> dict[str, object]:
    async with request.app.state.session_provider() as session:
        total = await session.scalar(select(func.count()).select_from(UpdateBuild)) or 0
        builds = (await session.execute(
            select(UpdateBuild)
            .order_by(UpdateBuild.created_at.desc(), UpdateBuild.id.desc())
            .limit(limit).offset(offset)
        )).scalars().all()
    return {"data": [_safe_build(build) for build in builds], "total": total, "limit": limit, "offset": offset}


@router.get("/builds/{build_id}")
async def read_update_build(
    build_id: UUID,
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> dict[str, object]:
    async with request.app.state.session_provider() as session:
        build = await session.scalar(select(UpdateBuild).where(UpdateBuild.id == build_id))
    if build is None:
        raise HTTPException(status_code=404, detail="Релиз не найден")
    return {"data": _safe_build(build)}


@router.get("/rollouts")
async def list_update_rollouts(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    terminal: bool = False,
) -> dict[str, object]:
    filters = (UpdateRollout.status.in_(("completed", "cancelled")),) if terminal else ()
    async with request.app.state.session_provider() as session:
        total = await session.scalar(select(func.count()).select_from(UpdateRollout).where(*filters)) or 0
        rows = (await session.execute(
            select(UpdateRollout, UpdateBuild)
            .join(UpdateBuild, UpdateBuild.id == UpdateRollout.build_id)
            .where(*filters)
            .order_by(UpdateRollout.created_at.desc(), UpdateRollout.id.desc())
            .limit(limit).offset(offset)
        )).all()
        counts = await _target_counts(session, [rollout.id for rollout, _ in rows])
    return {
        "data": [_safe_rollout(rollout, build, counts.get(rollout.id, {})) for rollout, build in rows],
        "total": total, "limit": limit, "offset": offset,
    }


@router.get("/rollouts/{rollout_id}")
async def read_update_rollout(
    rollout_id: UUID,
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> dict[str, object]:
    now = datetime.now(UTC)
    async with request.app.state.session_provider() as session:
        row = (await session.execute(
            select(UpdateRollout, UpdateBuild)
            .join(UpdateBuild, UpdateBuild.id == UpdateRollout.build_id)
            .where(UpdateRollout.id == rollout_id)
        )).one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Развёртывание не найдено")
        rollout, build = row
        counts = (await _target_counts(session, [rollout_id])).get(rollout_id, {})
        reports = latest_reports()
        connection = aliased(DeviceSession)
        latest_connection = (
            select(DeviceSession.id)
            .where(DeviceSession.device_id == UpdateTarget.device_id)
            .order_by(DeviceSession.created_at.desc(), DeviceSession.id.desc())
            .limit(1).correlate(UpdateTarget).scalar_subquery()
        )
        last_contact = func.coalesce(connection.last_seen_at, connection.created_at)
        connection_state = case(
            (connection.id.is_(None), "unobserved"),
            (and_(connection.closed_at.is_(None), connection.expires_at > now,
                  last_contact.between(now - PRESENCE_TTL, now)), "online"),
            else_="offline",
        )
        targets = (await session.execute(
            select(UpdateTarget, Device.display_name, Device.device_identifier, Device.retired_at,
                   InstallationState.state.label("installation_state"),
                   last_contact.label("last_contact_at"), connection_state.label("connection_state"),
                   *report_columns(reports))
            .join(Device, Device.id == UpdateTarget.device_id)
            .outerjoin(connection, connection.id == latest_connection)
            .outerjoin(InstallationState, InstallationState.device_id == Device.id)
            .outerjoin(reports, and_(reports.c.update_target_id == UpdateTarget.id, reports.c.rank == 1))
            .where(UpdateTarget.rollout_id == rollout_id)
            .order_by(UpdateTarget.assigned_at, UpdateTarget.id)
            .limit(limit).offset(offset)
        )).all()
    return {
        **_safe_rollout(rollout, build, counts),
        "targets_total": sum(counts.values()), "target_limit": limit, "target_offset": offset,
        "targets": [{
            "assignment_id": str(row.UpdateTarget.id),
            "device_id": str(row.UpdateTarget.device_id),
            "device_name": row.display_name or row.device_identifier,
            "status": row.UpdateTarget.status,
            "device_retired": row.retired_at is not None,
            "installation_removed": row.installation_state == "removed",
            "connection_state": row.connection_state,
            "last_contact_at": row.last_contact_at,
            "age_seconds": _active_assignment_age(row.UpdateTarget, now),
            **target_observability(row.UpdateTarget, row),
        } for row in targets],
    }


def _active_assignment_age(target: UpdateTarget, now: datetime) -> int | None:
    if target.status not in {"assigned", "requested", "scheduled"}:
        return None
    assigned_at = target.assigned_at
    if assigned_at.tzinfo is None:
        assigned_at = assigned_at.replace(tzinfo=UTC)
    return max(0, int((now - assigned_at).total_seconds()))


def _admin_error(error: UpdateError) -> HTTPException:
    if isinstance(error, UpdateNotFound):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Update resource not found",
        )
    if isinstance(error, UpdateValidationError):
        return HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid update request",
        )
    if isinstance(error, UpdateRolloutBlocked):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=error.blocker.value)
    if isinstance(error, (UpdateConflict, UpdateStateError)):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Update request conflicts with current state",
        )
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Update request rejected",
    )


async def _commit_mutation(session, operation):
    try:
        result = await operation
        await session.commit()
        return result
    except UpdateError as error:
        await session.rollback()
        raise _admin_error(error) from error
    except Exception:
        await session.rollback()
        raise


async def _build_id_by_identifier(session, build_identifier: str) -> UUID:
    build_id = await session.scalar(
        select(UpdateBuild.id).where(UpdateBuild.build_identifier == build_identifier)
    )
    if build_id is None:
        raise UpdateNotFound("update build not found")
    return build_id


@router.post(
    "/builds",
    status_code=status.HTTP_201_CREATED,
    response_model=UpdateBuildResponse,
)
async def create_update_build(
    body: UpdateBuildManifestV1,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateBuildResponse:
    """Register one immutable build under an explicitly scoped admin session."""
    async with request.app.state.session_provider() as session:
        build = await _commit_mutation(
            session,
            register_build(
                session,
                body,
                principal.user.id,
                audit_request_id(request),
                artifact_root=request.app.state.settings.artifact_root,
            ),
        )
    return _build_response(build)


@router.post(
    "/rollouts",
    status_code=status.HTTP_201_CREATED,
    response_model=UpdateRolloutResponse,
)
async def create_update_rollout(
    body: UpdateRolloutCreateV1,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateRolloutResponse:
    """Create one active canary or bulk rollout."""
    async with request.app.state.session_provider() as session:
        try:
            build_id = await _build_id_by_identifier(
                session,
                body.build_identifier,
            )
            rollout = await _commit_mutation(
                session,
                create_rollout(
                    session,
                    build_id,
                    body.mode,
                    body.device_ids,
                    body.reason,
                    principal.user.id,
                    audit_request_id(request),
                ),
            )
        except UpdateError as error:
            await session.rollback()
            raise _admin_error(error) from error
    return _rollout_response(rollout)


async def _transition_rollout(
    rollout_id: UUID,
    request: Request,
    principal: AdminPrincipal,
    transition,
) -> UpdateRolloutResponse:
    if await request.body():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid update request",
        )
    async with request.app.state.session_provider() as session:
        rollout = await _commit_mutation(
            session,
            transition(
                session,
                rollout_id,
                principal.user.id,
                audit_request_id(request),
            ),
        )
    return _rollout_response(rollout)


@router.post(
    "/rollouts/{rollout_id}/activate",
    response_model=UpdateRolloutResponse,
)
async def activate_update_rollout(
    rollout_id: UUID,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateRolloutResponse:
    return await _transition_rollout(
        rollout_id,
        request,
        principal,
        activate_rollout,
    )


@router.post(
    "/rollouts/{rollout_id}/pause",
    response_model=UpdateRolloutResponse,
)
async def pause_update_rollout(
    rollout_id: UUID,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateRolloutResponse:
    return await _transition_rollout(
        rollout_id,
        request,
        principal,
        pause_rollout,
    )


@router.post(
    "/rollouts/{rollout_id}/complete",
    response_model=UpdateRolloutResponse,
)
async def complete_update_rollout(
    rollout_id: UUID,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateRolloutResponse:
    return await _transition_rollout(
        rollout_id,
        request,
        principal,
        complete_rollout,
    )


@router.post(
    "/rollouts/{triggering_rollout_id}/rollback",
    status_code=status.HTTP_201_CREATED,
    response_model=UpdateRolloutResponse,
)
async def create_update_rollback(
    triggering_rollout_id: UUID,
    body: UpdateRolloutCreateV1,
    request: Request,
    principal: Annotated[
        AdminPrincipal,
        Depends(require_admin_update_scope),
    ],
) -> UpdateRolloutResponse:
    """Create a new rollback rollout linked to one triggering rollout."""
    if body.mode != "rollback":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid update request",
        )
    async with request.app.state.session_provider() as session:
        try:
            build_id = await _build_id_by_identifier(
                session,
                body.build_identifier,
            )
            rollout = await _commit_mutation(
                session,
                create_rollback_rollout(
                    session,
                    triggering_rollout_id,
                    build_id,
                    body.device_ids,
                    body.reason or "",
                    principal.user.id,
                    audit_request_id(request),
                ),
            )
        except UpdateError as error:
            await session.rollback()
            raise _admin_error(error) from error
    return _rollout_response(rollout)


__all__ = ["router"]
