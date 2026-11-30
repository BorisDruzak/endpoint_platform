"""Console-only full Setup fleet policy, preview and persisted safe decisions."""
from collections import Counter
from types import SimpleNamespace
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import and_, select

from endpoint_server.audit.request_ids import audit_request_id
from endpoint_server.auth.admin_sessions import AdminPrincipal, require_admin, require_admin_update_scope
from endpoint_server.context.models import ContextCurrent, ContextSnapshot
from endpoint_server.db.models import Device
from .models import SetupFleetPolicy, SetupFleetDecision, SetupRelease
from .policy import (FleetPolicyUpdate, update_policy, qualification_records, qualify_release, active_chain_devices,
                     load_device_facts, evaluate_device, describe_setup_route, current_windows_profile,
                     qualification_evidence_issue, SupportQualificationRequired)
from .preparation import preparation_builds
from .routes import mutate_admin
from .service import now_utc
from .source_profile import describe_source_profile, native_installation_observations

router = APIRouter(prefix='/api/admin/setup-updates/fleet', tags=['admin-setup-updates'])


class FleetQualificationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    release_id: UUID
    evidence_assignment_id: UUID


@router.post('/qualifications')
async def qualify(body: FleetQualificationRequest, request: Request,
                  principal: Annotated[AdminPrincipal, Depends(require_admin_update_scope)]):
    async def operation(session):
        try:
            row = await qualify_release(session, body.release_id, body.evidence_assignment_id,
                actor=principal.user.id, request_id=audit_request_id(request))
        except SupportQualificationRequired as error:
            raise HTTPException(409, error.code) from error
        data = {key: getattr(row, key) for key in ('id', 'release_id', 'source_foundation',
            'source_core', 'source_msi_sha256', 'evidence_assignment_id', 'qualified_at',
            'expires_at', 'windows_edition', 'windows_build', 'evidence_code')}
        return {'data': {**data, 'lab_only': False}}
    return await mutate_admin(request, principal, operation)


def policy_data(row):
    if row is None:
        return dict(revision=0, enabled=False, release_id=None, scope='all_active', device_ids=[],
            max_parallel=1, reason='', updated_at=None, safe_code=None)
    return {key: getattr(row, key) for key in ('revision', 'enabled', 'release_id', 'scope', 'device_ids',
        'max_parallel', 'reason', 'updated_at', 'safe_code')}


@router.get('')
async def fleet_status(request: Request, _: Annotated[AdminPrincipal, Depends(require_admin)]):
    async with request.app.state.session_provider() as session:
        row = await session.scalar(select(SetupFleetPolicy))
        releases = (await session.scalars(select(SetupRelease).order_by(SetupRelease.created_at.desc()).limit(100))).all()
        qualified = {}
        for release in releases:
            items = await qualification_records(session, release.id)
            qualified[str(release.id)] = [dict(source_foundation=q.source_foundation,
                source_core=q.source_core, source_msi_sha256=q.source_msi_sha256,
                windows_edition=q.windows_edition, windows_build=q.windows_build,
                qualified_at=q.qualified_at, expires_at=q.expires_at, evidence_code=q.evidence_code, lab_only=False,
                evidence_issue=qualification_evidence_issue(q, release),
                evidence_assignment_id=q.evidence_assignment_id) for q in items]
        decisions = []
        if row:
            decisions = (await session.execute(select(SetupFleetDecision, Device.display_name)
                .join(Device, Device.id == SetupFleetDecision.device_id)
                .where(SetupFleetDecision.policy_id == row.id)
                .order_by(SetupFleetDecision.evaluated_at.desc()).limit(100))).all()
        return dict(data=policy_data(row), qualifications=qualified, active_chains=len(await active_chain_devices(session)),
            decisions=[dict(device_id=d.device_id, display_name=name, policy_revision=d.policy_revision,
                release_id=d.release_id, status=d.status, safe_code=d.safe_code, job_id=d.job_id,
                evaluated_at=d.evaluated_at) for d, name in decisions])


@router.put('')
async def change_policy(body: FleetPolicyUpdate, request: Request,
                        principal: Annotated[AdminPrincipal, Depends(require_admin_update_scope)]):
    async def operation(session):
        row = await update_policy(session, body, actor=principal.user.id, request_id=audit_request_id(request))
        return {'data': policy_data(row)}
    return await mutate_admin(request, principal, operation)


class FleetPreviewRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    release_id: UUID
    scope: str = Field(pattern='^(all_active|selected)$', default='all_active')
    device_ids: list[UUID] = Field(default_factory=list, max_length=500)
    max_parallel: int = Field(default=1, ge=1, le=2)
    page_size: int = Field(default=500, ge=1, le=500)
    after_device_id: UUID | None = None


@router.post('/preview')
async def preview(body: FleetPreviewRequest, request: Request,
                  _: Annotated[AdminPrincipal, Depends(require_admin)]):
    # POST carries a bounded draft, with existing cookie/CSRF protection. It is
    # read-only and does not insert a policy, qualification, decision or job.
    now = now_utc()
    async with request.app.state.session_provider() as session:
        release = await session.get(SetupRelease, body.release_id)
        policy = SimpleNamespace(enabled=True, scope=body.scope, device_ids=[str(i) for i in body.device_ids])
        hostname = ContextSnapshot.normalized_projection["sections"]["system"]["hostname"].as_string()
        query = (select(Device, hostname)
            .outerjoin(ContextCurrent, and_(ContextCurrent.device_id == Device.id,
                        ContextCurrent.profile == 'inventory_v1'))
            .outerjoin(ContextSnapshot, ContextSnapshot.id == ContextCurrent.snapshot_id)
            .where(Device.retired_at.is_(None)).order_by(Device.id))
        if body.scope == 'selected':
            query = query.where(Device.id.in_(body.device_ids))
        if body.after_device_id is not None:
            query = query.where(Device.id > body.after_device_id)
        devices = (await session.execute(query.limit(body.page_size + 1))).all()
        page = devices[:body.page_size]
        truncated = len(devices) > body.page_size
        native = await native_installation_observations(session, [device.id for device, _ in page], now)
        builds = await preparation_builds(session)
        data, counts = [], Counter()
        for device, hostname in page:
            facts = await load_device_facts(session, device.id, body.release_id, now=now, setup_builds=builds)
            result = evaluate_device(policy, release, facts, now=now)
            counts[result.status] += 1
            presence = facts['client']
            profile = presence if current_windows_profile(presence, now) else None
            data.append(dict(device_id=device.id, display_name=device.display_name, hostname=hostname,
                status=result.status, safe_code=result.code,
                windows_edition=profile.windows_edition if profile else None,
                windows_build=profile.windows_build if profile else None,
                native_route=describe_setup_route(release, facts, result, builds, now=now),
                source_profile=describe_source_profile(facts, native.get(device.id), now=now)))
        active = len(await active_chain_devices(session))
        return dict(read_only=True, evaluated_at=now, counts=counts, evaluated_count=len(data), truncated=truncated,
            next_after_device_id=page[-1][0].id if truncated else None,
            target=dict(release_id=release.id, version=release.version, exe_sha256=release.sha256) if release else None,
            active_chains=active, available_slots=max(0, body.max_parallel-active), data=data)
