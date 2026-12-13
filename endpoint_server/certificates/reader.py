"""Device-granted, read-only certificate inventory. Never expose raw scan messages."""

from __future__ import annotations

import base64
import hmac
import secrets
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, Security
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import aliased, load_only

from endpoint_contracts.certificates import MAX_ENTRIES, CertificateEntry, CertificateStore, PublicReason, ScanStatus
from endpoint_server.auth.scopes import CERTIFICATES_READ_SCOPE, ServicePrincipal, require_service_scope
from endpoint_server.operations.routes import service_bearer

from .models import CertificateGrant, CertificateScan, CertificateScope
from .service import support_statuses


class _Projection(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CertificateReadError(_Projection):
    code: str
    correlation_id: UUID


class CertificateAttempt(_Projection):
    observed_at: AwareDatetime
    status: ScanStatus
    reason: PublicReason | None


class CertificateSnapshotReference(_Projection):
    snapshot_id: UUID
    revision: int = Field(ge=1)
    observed_at: AwareDatetime
    entry_count: int = Field(ge=0, le=MAX_ENTRIES)


class CertificateScopeSummary(_Projection):
    device_id: UUID
    scope_id: UUID | None
    store: CertificateStore | None
    user_ref: str | None = Field(pattern=r"^[a-f0-9]{64}$")
    last_attempt: CertificateAttempt | None
    last_complete: CertificateSnapshotReference | None


_Cursor = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]


class CertificateScopePage(_Projection):
    data: list[CertificateScopeSummary] = Field(max_length=250)
    next_cursor: _Cursor | None


class CertificateEntryPage(CertificateSnapshotReference):
    device_id: UUID
    scope_id: UUID
    data: list[CertificateEntry] = Field(max_length=250)
    next_cursor: _Cursor | None


_ERROR_CODES = {
    401: "invalid_credential",
    403: "missing_scope",
    404: "snapshot_not_found",
    410: "snapshot_expired_refresh_scopes",
    422: "invalid_request",
    429: "rate_limited",
    503: "inventory_unavailable",
}


class _ReadRoute(APIRoute):
    """Keep request validation values and malformed records out of diagnostics."""

    def get_route_handler(self):
        handle = super().get_route_handler()

        async def read(request: Request) -> Response:
            correlation = str(uuid4())
            headers = {"Cache-Control": "no-store", "X-Correlation-ID": correlation}
            try:
                response = await handle(request)
            except HTTPException as error:
                status = error.status_code
                headers.update(error.headers or {})
            except RequestValidationError:
                status = 422
            except (ResponseValidationError, ValidationError, SQLAlchemyError):
                status = 503
            else:
                response.headers.update(headers)
                return response
            return JSONResponse(
                {"code": _ERROR_CODES[status], "correlation_id": correlation},
                status_code=status, headers=headers,
            )

        return read


_ERRORS = {
    status: {"model": CertificateReadError, "description": code}
    for status, code in _ERROR_CODES.items() if status not in {404, 410}
}
_ERRORS[429]["headers"] = {"Retry-After": {"schema": {"type": "string"}}}
router = APIRouter(
    prefix="/api/v1/certificate-inventory",
    tags=["certificate-inventory"],
    route_class=_ReadRoute,
    dependencies=[Security(service_bearer, scopes=[CERTIFICATES_READ_SCOPE])],
    responses=_ERRORS,
)
_Access = Annotated[ServicePrincipal, Depends(require_service_scope(CERTIFICATES_READ_SCOPE))]
_Limit = Annotated[int, Query(ge=1, le=250)]
_QueryCursor = Annotated[str | None, Query(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]
_SCOPE = {"x-required-scopes": [CERTIFICATES_READ_SCOPE]}


class _PageCursor:
    """Encrypt the seek position and bind it to the client and exact query."""

    def __init__(self, request: Request, client_id: UUID, limit: int, snapshot: UUID | None = None):
        key = hmac.digest(request.app.state.settings.session_secret, b"certificate-inventory-cursor-v1", "sha256")
        self.cipher = AESGCM(key)
        self.binding = client_id.bytes + bytes([limit]) + (snapshot.bytes if snapshot else b"")

    def encode(self, position: bytes) -> str:
        nonce = secrets.token_bytes(12)
        sealed = self.cipher.encrypt(nonce, position, self.binding)
        return base64.urlsafe_b64encode(nonce + sealed).rstrip(b"=").decode("ascii")

    def decode(self, cursor: str) -> bytes:
        try:
            raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
            if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != cursor:
                raise ValueError
            return self.cipher.decrypt(raw[:12], raw[12:], self.binding)
        except (ValueError, InvalidTag):
            raise HTTPException(422) from None


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _scope_query(client_id: UUID, after: bytes | None):
    attempt, complete = aliased(CertificateScan), aliased(CertificateScan)
    query = (
        select(CertificateGrant.device_id, CertificateScope, attempt, complete)
        .select_from(CertificateGrant)
        .where(CertificateGrant.service_client_id == client_id)
        .outerjoin(CertificateScope, CertificateScope.device_id == CertificateGrant.device_id)
        .outerjoin(attempt, and_(
            attempt.id == CertificateScope.last_attempt_id,
            attempt.device_id == CertificateGrant.device_id,
            attempt.scope_id == CertificateScope.id,
        ))
        .outerjoin(complete, and_(
            complete.id == CertificateScope.last_complete_id,
            complete.device_id == CertificateGrant.device_id,
            complete.scope_id == CertificateScope.id,
            complete.status == "complete",
        ))
        .options(
            load_only(attempt.created_at, attempt.observed_at, attempt.status, attempt.reason),
            load_only(complete.id, complete.revision, complete.observed_at, complete.entry_count),
        )
        .order_by(CertificateGrant.device_id, CertificateScope.id)
    )
    if after:
        device = UUID(bytes=after[:16])
        query = query.where(or_(
            CertificateGrant.device_id > device,
            and_(CertificateGrant.device_id == device, CertificateScope.id > UUID(bytes=after[16:])),
        ))
    return query


def _summary(device, scope, attempt, complete, statuses, now):
    # The consumer's closed schema represents device-only state with null
    # scope fields. An anonymous placeholder is never a user store.
    named = scope and (scope.store == "windows_machine_my" or scope.user_ref)
    latest = None
    if attempt:
        reason = attempt.reason
        if reason == "incomplete":
            reason = "invalid_data" if attempt.observed_at else "timeout"
        latest = CertificateAttempt(
            observed_at=_utc(attempt.observed_at or attempt.created_at),
            status=attempt.status,
            reason=reason,
        )
    elif not scope:
        latest = CertificateAttempt(observed_at=now, status=statuses[device], reason=None)
    return CertificateScopeSummary(
        device_id=device, scope_id=scope.id if named else None,
        store=scope.store if named else None, user_ref=scope.user_ref if named else None,
        last_attempt=latest,
        last_complete=CertificateSnapshotReference(
            snapshot_id=complete.id, revision=complete.revision,
            observed_at=_utc(complete.observed_at), entry_count=complete.entry_count,
        ) if complete else None,
    )


@router.get("/scopes", openapi_extra=_SCOPE)
async def list_certificate_scopes(
    request: Request, principal: _Access, limit: _Limit = 100, cursor: _QueryCursor = None,
) -> CertificateScopePage:
    """Read granted scopes, including devices with no known store or user yet."""
    client_id = principal.client.id
    pager = _PageCursor(request, client_id, limit)
    query = _scope_query(client_id, pager.decode(cursor) if cursor else None)
    async with request.app.state.session_provider() as session:
        rows = (await session.execute(query.limit(limit + 1))).all()
        unknown = [device for device, scope, *_ in rows[:limit] if scope is None]
        statuses = await support_statuses(session, unknown) if unknown else {}
        now = datetime.now(UTC)
        data = [_summary(*row, statuses, now) for row in rows[:limit]]
    next_cursor = None
    if len(rows) > limit:
        device, scope, *_ = rows[limit - 1]
        next_cursor = pager.encode(device.bytes + (scope.id if scope else UUID(int=0)).bytes)
    return CertificateScopePage(data=data, next_cursor=next_cursor)


@router.get(
    "/snapshots/{snapshot_id}/entries", openapi_extra=_SCOPE,
    responses={
        404: {"model": CertificateReadError, "description": "Snapshot unavailable to this client"},
        410: {"model": CertificateReadError, "description": "Snapshot expired. Refresh scopes."},
    },
)
async def list_certificate_entries(
    request: Request, principal: _Access, snapshot_id: UUID,
    limit: _Limit = 100, cursor: _QueryCursor = None,
) -> CertificateEntryPage:
    """Read one immutable, complete snapshot. Recheck the device grant on every page."""
    client_id = principal.client.id
    pager = _PageCursor(request, client_id, limit, snapshot_id)
    offset = int.from_bytes(pager.decode(cursor)) if cursor else 0
    async with request.app.state.session_provider() as session:
        scan = await session.scalar(
            select(CertificateScan)
            .join(CertificateGrant, CertificateGrant.device_id == CertificateScan.device_id)
            .join(CertificateScope, and_(
                CertificateScope.id == CertificateScan.scope_id,
                CertificateScope.device_id == CertificateScan.device_id,
            ))
            .where(
                CertificateGrant.service_client_id == client_id,
                CertificateScan.id == snapshot_id,
                CertificateScan.status.in_(("complete", "expired")),
            )
        )
        if scan is None:
            raise HTTPException(404)
        if scan.status == "expired":
            raise HTTPException(410)
        if scan.entries is None or len(scan.entries) != scan.entry_count:
            raise HTTPException(503)
        end = offset + limit
        return CertificateEntryPage(
            device_id=scan.device_id, scope_id=scan.scope_id, snapshot_id=scan.id,
            observed_at=_utc(scan.observed_at), revision=scan.revision, entry_count=scan.entry_count,
            data=scan.entries[offset:end],
            next_cursor=pager.encode(end.to_bytes(4)) if end < scan.entry_count else None,
        )
