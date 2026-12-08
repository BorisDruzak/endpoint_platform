"""Session-protected Console shell and safe browser bootstrap."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY
from endpoint_contracts.updates import SemanticVersionV1, UpdateWaitingReasonV1

from endpoint_contracts.context import (
    ServerRoleV1,
    BaselineSectionsV1, HealthSectionsV1, InventorySectionsV1,
    NetworkSectionsV1, SessionSectionsV1,
)
from endpoint_server.auth.admin_sessions import (
    ADMIN_SESSION_COOKIE,
    AdminPrincipal,
    normalize_admin_scopes,
    require_admin,
)
from endpoint_server.auth.csrf import csrf_token_for_session
from endpoint_server.audit.request_ids import audit_request_id
from endpoint_server.audit.service import append_audit_event
from endpoint_server.console.fleet import CONTEXT_TTL, dashboard_fleet, device_presence, list_fleet
from endpoint_server.console.component_evidence import DeviceComponentEvidence, device_component_evidence, updater_evidence
from endpoint_server.power.projection import PowerSummary, power_summary, enrich_power_summaries
from endpoint_server.context.diff import compare_snapshots
from endpoint_server.context.models import ContextCollection, ContextCurrent, ContextSnapshot, DeviceEvent
from endpoint_server.context.policy import CONTEXT_RETENTION_POLICIES
from endpoint_server.context.projection import snapshot_projection
from endpoint_server.context.projection import collection_projection
from endpoint_server.context.repository import request_collection_outcome
from endpoint_server.context.service import ContextError
from endpoint_server.db.models import Device, EnrollmentCampaign, EnrollmentRequest, UpdateBuild, UpdateRollout, UpdateTarget
from endpoint_server.enrollment.admin_routes import CampaignCreateRequest, CampaignProjection, create_campaign, project_campaign
from endpoint_server.enrollment.admin_request_routes import EnrollmentRequestQueueItem, project_enrollment_request
from endpoint_server.operations.capabilities import compatible_module_capabilities
from endpoint_server.updates.admin_routes import latest_reports, report_columns, target_observability
from sqlalchemy import and_, func, select


ASSET_ROOT = Path(__file__).resolve().parents[2] / "webapp" / "dist"
router = APIRouter(tags=["admin-console"])
_INDEX_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    ),
}


class ConsoleSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str
    scopes: list[str]
    csrf_token: str


class ConsoleCollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str


class ConsoleEnrollmentQueueResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[EnrollmentRequestQueueItem]
    total: int
    limit: int
    offset: int


class ConsoleCampaignPageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[CampaignProjection]
    total: int
    limit: int
    offset: int


class ConsoleCampaignCreateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID


class ConsoleEnrollmentDetail(EnrollmentRequestQueueItem):
    model_config = ConfigDict(extra="forbid")

    device_id: UUID | None
    updated_at: datetime
    decided_at: datetime | None


class ConsoleEnrollmentDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: ConsoleEnrollmentDetail


class ConsoleCollection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    device_id: UUID
    profile: Literal["baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1"]
    status: str
    requested_at: datetime
    result_received_at: datetime | None
    completed_at: datetime | None
    failure_code: str | None


class ConsoleCollectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: ConsoleCollection


class ConsoleDashboardVersion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str | None
    count: int


class ConsoleDashboardAttention(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["update_failed", "context_stale"]
    device_id: UUID
    label: str


class ConsoleDashboardResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    online: int
    offline: int
    context_stale: int
    enrollment_pending: int
    updates_active: int
    updates_failed: int
    operations_active: int
    versions: list[ConsoleDashboardVersion]
    attention: list[ConsoleDashboardAttention]


class ConsoleFleetDevice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    device_identifier: str
    display_name: str
    online: bool
    installation_state: Literal["installed", "removed", "unknown"] = "unknown"
    installation_conflict: bool = False
    last_seen_at: datetime | None
    agent_version: str | None
    launcher_version: str | None
    core_newer_than_foundation: bool
    hostname: str | None
    platform: str | None
    os_name: str | None
    os_version: str | None
    server_role: ServerRoleV1 | None = None
    cpu_model: str | None
    ram_bytes: int | None
    current_user: str | None
    context_collected_at: datetime | None
    context_fresh: bool
    update_status: str | None
    power: PowerSummary | None = None


class ConsoleFleetPageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ConsoleFleetDevice]
    total: int
    limit: int
    offset: int


class ConsoleDeviceHeader(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    device_identifier: str
    display_name: str
    hostname: str | None
    os_name: str | None
    os_version: str | None
    current_user: str | None
    online: bool
    installation_state: Literal["installed", "removed", "unknown"] = "unknown"
    installation_conflict: bool = False
    last_seen_at: datetime | None
    agent_version: str | None
    launcher_version: str | None
    core_newer_than_foundation: bool
    power: PowerSummary | None = None
    last_activity_observed_at: datetime | None = None
    component_evidence: DeviceComponentEvidence | None = None


class ConsoleCurrentSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    profile: Literal["baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1"]
    collected_at: datetime
    semantic_hash: str | None
    warnings: list[str]
    sections: BaselineSectionsV1 | HealthSectionsV1 | NetworkSectionsV1 | InventorySectionsV1 | SessionSectionsV1
    fresh: bool
    last_observed_at: datetime | None = None


class ConsoleDeviceCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capability: str
    display_name_ru: str
    category: str


class ConsoleDeviceDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device: ConsoleDeviceHeader
    snapshots: list[ConsoleCurrentSnapshot]
    capabilities: list[ConsoleDeviceCapability]


class ConsoleContextChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    profile: str
    collected_at: datetime
    before_snapshot_id: UUID
    after_snapshot_id: UUID
    before_value: str | int | float | None
    after_value: str | int | float | None


class ConsoleChangesPageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ConsoleContextChange]
    limit: int
    offset: int
    has_more: bool


class ConsoleDeviceEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    event_kind: str
    profile: str
    occurred_at: datetime
    summary_code: str
    safe_details: dict[str, object]


class ConsoleDeviceEventPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ConsoleDeviceEvent]
    limit: int
    offset: int
    has_more: bool


class ConsoleContextHistoryPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ConsoleCurrentSnapshot]
    limit: int
    offset: int
    has_more: bool


class ConsoleDeviceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rollout_id: UUID
    version: str
    mode: str
    status: str
    assigned_at: datetime
    requested_at: datetime | None
    scheduled_at: datetime | None
    updated_at: datetime | None
    terminal_at: datetime | None
    safe_reason: str | None
    waiting_reason: UpdateWaitingReasonV1 | None
    report_status: str | None
    reported_version: str | None
    safe_code: str | None
    report_created_at: datetime | None


class ConsoleDeviceUpdatesPageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: list[ConsoleDeviceUpdate]
    total: int
    limit: int
    offset: int


EnrollmentQueue = Literal["pending", "review", "active", "denied", "completed", "failed", "other"]
_ENROLLMENT_QUEUE_STATUSES: dict[str, tuple[str, ...]] = {
    "pending": ("waiting_approval",),
    "review": ("review_required",),
    "active": ("created", "validating", "auto_approved", "approved", "claim_issued", "enrolling", "device_registered", "waiting_wss"),
    "denied": ("denied",),
    "completed": ("completed",),
    "failed": ("failed", "expired"),
}


@router.get("/api/admin/console/enrollment/requests", response_model=ConsoleEnrollmentQueueResponse)
async def console_enrollment_requests(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    queue: EnrollmentQueue = "pending",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ConsoleEnrollmentQueueResponse:
    known_statuses = tuple(status for values in _ENROLLMENT_QUEUE_STATUSES.values() for status in values)
    condition = (
        EnrollmentRequest.status.not_in(known_statuses)
        if queue == "other" else EnrollmentRequest.status.in_(_ENROLLMENT_QUEUE_STATUSES[queue])
    )
    async with request.app.state.session_provider() as session:
        total = await session.scalar(select(func.count()).select_from(EnrollmentRequest).where(condition)) or 0
        records = (await session.execute(
            select(EnrollmentRequest).where(condition)
            .order_by(EnrollmentRequest.created_at.desc(), EnrollmentRequest.id.desc())
            .limit(limit).offset(offset)
        )).scalars().all()
    return ConsoleEnrollmentQueueResponse(
        data=[project_enrollment_request(record) for record in records],
        total=total, limit=limit, offset=offset,
    )


@router.get("/api/admin/console/campaigns", response_model=ConsoleCampaignPageResponse)
async def console_list_campaigns(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ConsoleCampaignPageResponse:
    condition = EnrollmentCampaign.target_platform == "windows"
    async with request.app.state.session_provider() as session:
        total = await session.scalar(
            select(func.count()).select_from(EnrollmentCampaign).where(condition)
        ) or 0
        campaigns = (await session.execute(
            select(EnrollmentCampaign).where(condition)
            .order_by(EnrollmentCampaign.created_at.desc(), EnrollmentCampaign.id.desc())
            .limit(limit).offset(offset)
        )).scalars().all()
    return ConsoleCampaignPageResponse(
        data=[project_campaign(campaign) for campaign in campaigns],
        total=total, limit=limit, offset=offset,
    )


@router.post("/api/admin/console/campaigns", status_code=201, response_model=ConsoleCampaignCreateResponse)
async def console_create_campaign(
    body: CampaignCreateRequest,
    request: Request,
    principal: Annotated[AdminPrincipal, Depends(require_admin)],
) -> ConsoleCampaignCreateResponse:
    """Use the canonical campaign path while keeping its show-once bearer server-side."""
    created = await create_campaign(body, request, principal)
    return ConsoleCampaignCreateResponse(id=created.id)


@router.get("/api/admin/console/enrollment/requests/{request_id}", response_model=ConsoleEnrollmentDetailResponse)
async def console_enrollment_request_detail(
    request: Request,
    request_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> ConsoleEnrollmentDetailResponse:
    async with request.app.state.session_provider() as session:
        record = await session.scalar(select(EnrollmentRequest).where(EnrollmentRequest.id == request_id))
        if record is None:
            raise HTTPException(status_code=404, detail="Запрос регистрации не найден")
        return ConsoleEnrollmentDetailResponse(data=ConsoleEnrollmentDetail(
            **project_enrollment_request(record).model_dump(), device_id=record.device_id,
            updated_at=record.updated_at, decided_at=record.decided_at,
        ))


@router.post("/api/admin/console/devices/{device_id}/context/collections", status_code=201, response_model=ConsoleCollectionResponse)
async def console_request_context(
    request: Request,
    response: Response,
    device_id: UUID,
    body: ConsoleCollectionRequest,
    principal: Annotated[AdminPrincipal, Depends(require_admin)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ConsoleCollectionResponse:
    if body.profile not in {"baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1"}:
        raise HTTPException(status_code=422, detail="Недопустимый профиль Context")
    if (not idempotency_key or len(idempotency_key) > 128 or
        not idempotency_key.isascii() or idempotency_key != idempotency_key.strip() or
        any(not 32 <= ord(character) <= 126 for character in idempotency_key)):
        raise HTTPException(status_code=422, detail="Недопустимый ключ запроса")
    async with request.app.state.session_provider() as session:
        try:
            collection, created = await request_collection_outcome(
                session, device_id, body.profile, f"admin:{principal.user.id}", idempotency_key,
            )
        except ContextError as error:
            await session.rollback()
            raise HTTPException(status_code=404, detail="Устройство не найдено") from error
        projected = collection_projection(collection)
        if created:
            await append_audit_event(
                session, actor_kind="admin", actor_identifier=str(principal.user.id),
                action="context.collection_requested", object_kind="context_collection",
                object_identifier=str(collection.id), request_id=audit_request_id(request),
                details={"device_id": str(device_id), "profile": body.profile},
            )
            await session.commit()
        else:
            await session.rollback()
            response.status_code = 200
    return ConsoleCollectionResponse.model_validate({"data": projected})


@router.get("/api/admin/console/context/collections/{collection_id}", response_model=ConsoleCollectionResponse)
async def console_collection_status(
    request: Request,
    collection_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> ConsoleCollectionResponse:
    async with request.app.state.session_provider() as session:
        collection = await session.scalar(
            select(ContextCollection).where(
                ContextCollection.id == collection_id,
                ContextCollection.profile.in_(("baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1")),
            )
        )
        if collection is None:
            raise HTTPException(status_code=404, detail="Сбор Context не найден")
        return ConsoleCollectionResponse.model_validate({"data": collection_projection(collection)})


@router.get("/api/admin/console/dashboard", response_model=ConsoleDashboardResponse)
async def console_dashboard(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> ConsoleDashboardResponse:
    async with request.app.state.session_provider() as session:
        return ConsoleDashboardResponse.model_validate(await dashboard_fleet(session))


@router.get("/api/admin/console/devices", response_model=ConsoleFleetPageResponse)
async def console_devices(
    request: Request,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    search: Annotated[str | None, Query(max_length=128)] = None,
    online: bool | None = None,
    include_power: bool = False,
    platform: Annotated[str | None, Query(pattern="^(windows|linux)$")] = None,
    agent_version: Annotated[str | None, Query(max_length=128)] = None,
    core_outdated: SemanticVersionV1 | None = None,
    foundation_outdated: SemanticVersionV1 | None = None,
    core_newer_than_foundation: bool | None = None,
    foundation_unknown: bool | None = None,
    context: Annotated[str | None, Query(pattern="^(fresh|stale)$")] = None,
    update: Annotated[str | None, Query(pattern="^(none|active|failed)$")] = None,
) -> ConsoleFleetPageResponse:
    async with request.app.state.session_provider() as session:
        result = await list_fleet(
            session, limit=limit, offset=offset, search=search, online=online,
            platform=platform, agent_version=agent_version, context=context, update=update,
            core_outdated=core_outdated, foundation_outdated=foundation_outdated,
            core_newer_than_foundation=core_newer_than_foundation, foundation_unknown=foundation_unknown,
        )
        if include_power:
            await enrich_power_summaries(session, result['data'])
    return ConsoleFleetPageResponse.model_validate(result)


@router.get("/api/admin/console/devices/{device_id}", response_model=ConsoleDeviceDetailResponse)
async def console_device_detail(
    request: Request,
    device_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    include_power: bool = False,
    include_components: bool = False,
) -> ConsoleDeviceDetailResponse:
    async with request.app.state.session_provider() as session:
        device = await session.scalar(select(Device).where(Device.id == device_id, Device.retired_at.is_(None)))
        if device is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        rows = (await session.execute(
            select(ContextSnapshot, ContextCurrent)
            .join(ContextCurrent, ContextCurrent.snapshot_id == ContextSnapshot.id)
            .where(
                ContextCurrent.device_id == device_id,
                ContextCurrent.profile.in_((
                    "baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1",
                )),
            )
            .order_by(ContextSnapshot.profile)
        )).all()
        snapshots = []
        for row, current in rows:
            safe = snapshot_projection(row, include_server_health=True)
            if safe is not None:
                safe["last_observed_at"] = current.last_observed_at or current.updated_at
                snapshots.append(safe)
        now = datetime.now(UTC)
        for snapshot in snapshots:
            collected = snapshot["last_observed_at"]
            if isinstance(collected, datetime) and collected.tzinfo is None:
                collected = collected.replace(tzinfo=UTC)
            snapshot["fresh"] = isinstance(collected, datetime) and now - CONTEXT_TTL <= collected <= now
        presence = await device_presence(session, device_id)
        if include_components:
            evidence = await device_component_evidence(session, device_id, now)
            health_snapshot = next((item for item in snapshots if item["profile"] == "health_v1"), None)
            if health_snapshot is not None:
                evidence.updater = updater_evidence(
                    HealthSectionsV1.model_validate(health_snapshot["sections"]), health_snapshot["collected_at"], now,
                )
            presence["component_evidence"] = evidence
        from endpoint_server.installation_lifecycle.service import projection_data, connection_conflicts_with_removal
        installation = await projection_data(session, device_id)
        presence["installation_state"] = installation["state"]
        presence["installation_conflict"] = connection_conflicts_with_removal(
            installation["state"], presence["last_seen_at"], installation["received_at"])
        if include_power:
            presence['power'] = await power_summary(
                session, device_id, online=presence['online'], last_seen_at=presence['last_seen_at'],
            )
            if request.app.state.settings.endpoint_policy_enabled:
                observed = await session.scalar(select(ContextCurrent.last_observed_at).where(
                    ContextCurrent.device_id == device_id,
                    ContextCurrent.profile == 'activity_v1',
                ))
                presence['last_activity_observed_at'] = (
                    observed.replace(tzinfo=UTC) if observed is not None and observed.tzinfo is None else observed
                )
        by_profile = {snapshot["profile"]: snapshot["sections"] for snapshot in snapshots}
        inventory = by_profile.get("inventory_v1", {})
        system = inventory.get("system", {}) if isinstance(inventory, dict) else {}
        session_info = by_profile.get("session_v1", {})
        connection = await request.app.state.gateway_connection_registry.get(device_id)
        capabilities = [
            {
                "capability": capability,
                "display_name_ru": MODULE_CAPABILITY_REGISTRY[capability].metadata.display_name_ru,
                "category": MODULE_CAPABILITY_REGISTRY[capability].metadata.category,
            }
            for capability in compatible_module_capabilities(request.app.state.settings, connection)
        ]
        return ConsoleDeviceDetailResponse.model_validate({
            "device": {
                "id": str(device.id),
                "device_identifier": device.device_identifier,
                "display_name": device.display_name or device.device_identifier,
                "hostname": system.get("hostname") if isinstance(system, dict) else None,
                "os_name": system.get("os_name") if isinstance(system, dict) else None,
                "os_version": system.get("os_version") if isinstance(system, dict) else None,
                "current_user": session_info.get("current_user_login") if isinstance(session_info, dict) else None,
                **presence,
            },
            "snapshots": snapshots,
            "capabilities": capabilities,
        })


@router.get("/api/admin/console/devices/{device_id}/changes", response_model=ConsoleChangesPageResponse)
async def console_device_changes(
    request: Request,
    device_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ConsoleChangesPageResponse:
    async with request.app.state.session_provider() as session:
        exists = await session.scalar(select(Device.id).where(Device.id == device_id, Device.retired_at.is_(None)))
        if exists is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        ranked = select(
            ContextSnapshot.id.label("after_id"),
            func.lead(ContextSnapshot.id).over(
                partition_by=ContextSnapshot.profile,
                order_by=(ContextSnapshot.collected_at.desc(), ContextSnapshot.id.desc()),
            ).label("before_id"),
            ContextSnapshot.collected_at.label("collected_at"),
        ).where(
            ContextSnapshot.device_id == device_id,
            ContextSnapshot.profile.in_(("baseline_v1", "inventory_v1")),
        ).subquery()
        pairs = (await session.execute(
            select(ranked.c.after_id, ranked.c.before_id)
            .where(ranked.c.before_id.is_not(None))
            .order_by(ranked.c.collected_at.desc(), ranked.c.after_id.desc())
            .limit(limit + 1).offset(offset)
        )).all()
        has_more = len(pairs) > limit
        page_pairs = [(UUID(str(after_id)), UUID(str(before_id))) for after_id, before_id in pairs[:limit]]
        snapshot_ids = {snapshot_id for pair in page_pairs for snapshot_id in pair}
        snapshots = (await session.execute(
            select(ContextSnapshot).where(ContextSnapshot.id.in_(snapshot_ids))
        )).scalars().all() if snapshot_ids else []
        by_id = {snapshot.id: snapshot for snapshot in snapshots}
    changes: list[dict[str, object]] = []
    for after_id, before_id in page_pairs:
        after, before = by_id[after_id], by_id[before_id]
        after_safe = snapshot_projection(after)
        before_safe = snapshot_projection(before)
        if after_safe is None or before_safe is None:
            continue
        try:
            diff = compare_snapshots(before_safe, after_safe)
        except (TypeError, ValueError):
            continue
        for change in diff.changes:
            before_sections = before_safe["sections"]
            after_sections = after_safe["sections"]
            field_path = {
                "RAM_CHANGED": ("memory", "total_bytes"),
                "HOSTNAME_CHANGED": ("system", "hostname"),
                "OS_CHANGED": ("system", "os_name"),
            }.get(change.code)
            old_value = new_value = None
            if field_path is not None:
                before_part = before_sections.get(field_path[0], {})
                after_part = after_sections.get(field_path[0], {})
                if isinstance(before_part, dict) and isinstance(after_part, dict):
                    old_value = before_part.get(field_path[1])
                    new_value = after_part.get(field_path[1])
            changes.append({
                "code": change.code,
                "profile": after.profile,
                "collected_at": after.collected_at,
                "before_snapshot_id": str(before.id),
                "after_snapshot_id": str(after.id),
                "before_value": old_value,
                "after_value": new_value,
            })
    changes.sort(key=lambda row: row["collected_at"], reverse=True)
    return ConsoleChangesPageResponse(
        data=[ConsoleContextChange.model_validate(change) for change in changes],
        limit=limit, offset=offset, has_more=has_more,
    )


@router.get("/api/admin/console/devices/{device_id}/events", response_model=ConsoleDeviceEventPage)
async def console_device_events(
    request: Request,
    device_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    since: datetime | None = None,
    until: datetime | None = None,
    event_kind: Annotated[str | None, Query(max_length=64)] = None,
) -> ConsoleDeviceEventPage:
    if (since is not None and since.tzinfo is None) or (until is not None and until.tzinfo is None) or (since and until and since > until):
        raise HTTPException(status_code=422, detail="Неверный период")
    async with request.app.state.session_provider() as session:
        if await session.scalar(select(Device.id).where(Device.id == device_id)) is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        filters = [DeviceEvent.device_id == device_id]
        if since is not None:
            filters.append(DeviceEvent.occurred_at >= since)
        if until is not None:
            filters.append(DeviceEvent.occurred_at <= until)
        if event_kind is not None:
            filters.append(DeviceEvent.event_kind == event_kind)
        rows = (await session.scalars(select(DeviceEvent).where(*filters)
            .order_by(DeviceEvent.occurred_at.desc(), DeviceEvent.id.desc())
            .limit(limit + 1).offset(offset))).all()
    return ConsoleDeviceEventPage(
        data=[ConsoleDeviceEvent(
            event_id=row.id, event_kind=row.event_kind, profile=row.profile,
            occurred_at=row.occurred_at, summary_code=row.summary_code,
            safe_details=row.details,
        ) for row in rows[:limit]],
        limit=limit, offset=offset, has_more=len(rows) > limit,
    )


@router.get("/api/admin/console/devices/{device_id}/context/history", response_model=ConsoleContextHistoryPage)
async def console_context_history(
    request: Request,
    device_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    profile: Literal["baseline_v1", "health_v1", "network_v1", "inventory_v1", "session_v1"],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ConsoleContextHistoryPage:
    policy = CONTEXT_RETENTION_POLICIES[profile]
    filters = [ContextSnapshot.device_id == device_id, ContextSnapshot.profile == profile]
    if policy.ttl is not None:
        filters.append(ContextSnapshot.collected_at >= datetime.now(UTC) - policy.ttl)
    async with request.app.state.session_provider() as session:
        if await session.scalar(select(Device.id).where(Device.id == device_id)) is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        rows = (await session.scalars(select(ContextSnapshot).where(*filters)
            .order_by(ContextSnapshot.collected_at.desc(), ContextSnapshot.id.desc())
            .limit(limit + 1).offset(offset))).all()
    now = datetime.now(UTC)
    safe = [snapshot_projection(row, include_server_health=True) for row in rows[:limit]]
    return ConsoleContextHistoryPage(
        data=[ConsoleCurrentSnapshot.model_validate({
            **item,
            "fresh": now - CONTEXT_TTL <= item["collected_at"] <= now,
        }) for item in safe if item is not None],
        limit=limit, offset=offset, has_more=len(rows) > limit,
    )


@router.get("/api/admin/console/devices/{device_id}/updates", response_model=ConsoleDeviceUpdatesPageResponse)
async def console_device_updates(
    request: Request,
    device_id: UUID,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ConsoleDeviceUpdatesPageResponse:
    async with request.app.state.session_provider() as session:
        exists = await session.scalar(select(Device.id).where(Device.id == device_id, Device.retired_at.is_(None)))
        if exists is None:
            raise HTTPException(status_code=404, detail="Устройство не найдено")
        total = await session.scalar(
            select(func.count()).select_from(UpdateTarget).where(UpdateTarget.device_id == device_id)
        ) or 0
        reports = latest_reports()
        rows = (await session.execute(
            select(UpdateTarget, UpdateRollout, UpdateBuild, *report_columns(reports))
            .join(UpdateRollout, UpdateRollout.id == UpdateTarget.rollout_id)
            .join(UpdateBuild, UpdateBuild.id == UpdateRollout.build_id)
            .outerjoin(reports, and_(reports.c.update_target_id == UpdateTarget.id, reports.c.rank == 1))
            .where(UpdateTarget.device_id == device_id)
            .order_by(UpdateTarget.assigned_at.desc(), UpdateTarget.id.desc())
            .limit(limit).offset(offset)
        )).all()
    return ConsoleDeviceUpdatesPageResponse(data=[ConsoleDeviceUpdate(
        rollout_id=row.UpdateRollout.id, version=row.UpdateBuild.version,
        mode=row.UpdateRollout.mode, status=row.UpdateTarget.status,
        **target_observability(row.UpdateTarget, row),
    ) for row in rows], total=total, limit=limit, offset=offset)


def install_console_assets(app: FastAPI) -> None:
    """Register only public, built assets; page and API routes remain protected."""
    app.mount(
        "/admin/assets",
        StaticFiles(directory=ASSET_ROOT / "assets", check_dir=False),
        name="admin-console-assets",
    )


def _index() -> FileResponse:
    path = ASSET_ROOT / "index.html"
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Console bundle is not installed",
        )
    return FileResponse(path, media_type="text/html", headers=_INDEX_HEADERS)


@router.get("/api/admin/console/session", response_model=ConsoleSessionResponse)
async def console_session(
    request: Request,
    response: Response,
    principal: Annotated[AdminPrincipal, Depends(require_admin)],
) -> ConsoleSessionResponse:
    """Return the interactive user's safe identity and session-bound CSRF token."""
    session_token = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    try:
        scopes = normalize_admin_scopes(principal.user.scopes)
    except (TypeError, ValueError) as error:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN) from error
    return ConsoleSessionResponse(
        username=principal.user.username,
        scopes=scopes,
        csrf_token=csrf_token_for_session(
            session_token, request.app.state.settings.session_secret
        ),
    )


@router.get("/admin/login", include_in_schema=False)
async def console_login_page() -> FileResponse:
    return _index()


@router.get("/admin", include_in_schema=False)
async def console_dashboard_page(
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> FileResponse:
    return _index()


@router.get("/admin/{path:path}", include_in_schema=False)
async def console_deep_link_page(
    path: str,
    _: Annotated[AdminPrincipal, Depends(require_admin)],
) -> FileResponse:
    if path.startswith("assets/"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return _index()
