"""Device-authenticated side channel. Never route payloads through generic results."""
import json
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy.exc import SQLAlchemyError

from endpoint_contracts.certificates import MAX_BYTES, Delivery, Poll
from endpoint_server.updates.agent_routes import _authenticate_device, _revalidate_device_principal
from .service import accept, schedule

router = APIRouter(prefix="/agent/v1/certificates", include_in_schema=False)


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


async def _read(request, model):
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "certificate_message_too_large")
        data.extend(chunk)
    try:
        return model.model_validate(json.loads(data.decode("utf-8"), object_pairs_hook=_unique))
    except (ValueError, RecursionError):
        raise HTTPException(422, "invalid_certificate_message") from None


async def _transaction(request, model, execute):
    message = await _read(request, model)
    try:
        async with request.app.state.session_provider() as session:
            principal = await _authenticate_device(session, request)
            await _revalidate_device_principal(session, request, principal)
            response = await execute(session, principal.device.id, message, datetime.now(UTC))
            await session.commit()
    except (SQLAlchemyError, ValueError):
        raise HTTPException(503, "inventory_unavailable") from None
    if response is None:
        raise HTTPException(409, "certificate_part_rejected")
    return response


@router.post("/plan")
async def plan(request: Request):
    return await _transaction(request, Poll, schedule)


@router.post("/parts")
async def receive(request: Request):
    return await _transaction(request, Delivery, accept)
