"""Durable server-observed Gateway session and heartbeat presence."""

from __future__ import annotations

import ipaddress
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, literal, select
from sqlalchemy.ext.asyncio import AsyncSession

from endpoint_contracts import AgentHeartbeatV1, AgentHelloV1
from endpoint_server.audit.service import append_audit_event
from endpoint_server.context.scheduler import SCHEDULE_RULES
from endpoint_server.db.models import Device, DeviceInstance, DeviceSession
from endpoint_server.db.session import SessionProvider


_PRESENCE_LIFETIME = timedelta(seconds=90)


class PresenceRejected(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class GatewayPresence:
    session_id: UUID
    device_instance_id: UUID
    replaced_session_ids: frozenset[UUID] = frozenset()


def _utc(value: datetime | None = None) -> datetime:
    timestamp = value or datetime.now(UTC)
    if timestamp.tzinfo is None:
        raise ValueError("presence timestamp must be timezone-aware")
    return timestamp.astimezone(UTC)


async def record_http_pull_presence(
    session: AsyncSession,
    *,
    device_id: UUID,
    source_address: str,
    observed_at: datetime | None = None,
    command_poll: bool = False,
) -> None:
    """Refresh a dedicated fallback session from an authenticated pull request."""
    try:
        canonical_source = str(ipaddress.ip_address(source_address))
    except ValueError as error:
        raise PresenceRejected("observed source address is invalid") from error
    now = _utc(observed_at)
    device = await session.scalar(
        select(Device)
        .where(Device.id == device_id, Device.retired_at.is_(None))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if device is None:
        raise PresenceRejected("gateway device is unavailable")
    if command_poll:
        # HTTP command polls have no capability handshake.
        device.scheduled_context_profiles = None
    identifier = f"http-pull-{device_id.hex}"
    pull_session = await session.scalar(
        select(DeviceSession)
        .where(
            DeviceSession.device_id == device_id,
            DeviceSession.session_identifier == identifier,
        )
        .with_for_update()
    )
    if pull_session is None:
        session.add(
            DeviceSession(
                id=uuid4(),
                device_id=device_id,
                device_instance_id=None,
                session_identifier=identifier,
                expires_at=now + _PRESENCE_LIFETIME,
                closed_at=None,
                last_seen_at=now,
                source_address=canonical_source,
            )
        )
        return
    pull_session.closed_at = None
    pull_session.last_seen_at = now
    pull_session.expires_at = now + _PRESENCE_LIFETIME
    pull_session.source_address = canonical_source


class PresenceService:
    def __init__(self, session_provider: SessionProvider) -> None:
        self._session_provider = session_provider

    async def open_session(
        self,
        *,
        device_id: UUID,
        hello: AgentHelloV1,
        source_address: str,
        effective_capabilities: Collection[str] | None = None,
        observed_at: datetime | None = None,
    ) -> GatewayPresence:
        if hello.device_id != device_id:
            raise PresenceRejected("agent hello device does not match credential")
        try:
            canonical_source = str(ipaddress.ip_address(source_address))
        except ValueError as error:
            raise PresenceRejected("observed source address is invalid") from error
        now = _utc(observed_at)
        async with self._session_provider() as session:
            try:
                device = await session.scalar(
                    select(Device)
                    .where(Device.id == device_id, Device.retired_at.is_(None))
                    .with_for_update()
                )
                if device is None:
                    raise PresenceRejected("gateway device is unavailable")
                # Heartbeat and result handling also acquire session before instance.
                active_sessions = (
                    await session.scalars(
                        select(DeviceSession)
                        .where(
                            DeviceSession.device_id == device_id,
                            DeviceSession.closed_at.is_(None),
                        )
                        .order_by(DeviceSession.created_at, DeviceSession.id)
                        .with_for_update()
                    )
                ).all()
                instance = await session.scalar(
                    select(DeviceInstance)
                    .where(
                        DeviceInstance.device_id == device_id,
                        DeviceInstance.instance_identifier
                        == str(hello.agent_instance_id),
                    )
                    .with_for_update()
                )
                if instance is None:
                    instance = DeviceInstance(
                        id=uuid4(),
                        device_id=device_id,
                        instance_identifier=str(hello.agent_instance_id),
                        agent_version=hello.agent_version,
                        launcher_version=hello.launcher_version,
                        platform=hello.platform,
                        last_seen_at=now,
                        last_result_sequence=0,
                    )
                    session.add(instance)
                    await session.flush()
                else:
                    instance.agent_version = hello.agent_version
                    instance.launcher_version = hello.launcher_version
                    instance.platform = hello.platform
                    instance.last_seen_at = now

                for active in active_sessions:
                    active.closed_at = now
                    await self._audit(
                        session,
                        device_id=device_id,
                        session_id=active.id,
                        action="gateway.session_replaced",
                        details={"replacement": "new_authenticated_session"},
                        occurred_at=now,
                    )

                gateway_session = DeviceSession(
                    id=uuid4(),
                    device_id=device_id,
                    device_instance_id=instance.id,
                    session_identifier=f"gateway-{uuid4().hex}",
                    created_at=now,
                    expires_at=now + _PRESENCE_LIFETIME,
                    closed_at=None,
                    last_seen_at=now,
                    source_address=canonical_source,
                    certificate_capable=(None if effective_capabilities is None else
                                         'context.certificates.collect' in effective_capabilities),
                )
                session.add(gateway_session)
                if effective_capabilities is not None:
                    device.scheduled_context_profiles = [
                        rule.profile for rule in SCHEDULE_RULES
                        if rule.capability in effective_capabilities
                    ]
                await self._audit(
                    session,
                    device_id=device_id,
                    session_id=gateway_session.id,
                    action="gateway.session_connected",
                    details={"source_address": canonical_source},
                    occurred_at=now,
                )
                await session.commit()
                return GatewayPresence(
                    session_id=gateway_session.id,
                    device_instance_id=instance.id,
                    replaced_session_ids=frozenset(active.id for active in active_sessions),
                )
            except Exception:
                await session.rollback()
                raise

    async def record_heartbeat(
        self,
        *,
        device_id: UUID,
        session_id: UUID,
        heartbeat: AgentHeartbeatV1,
        observed_at: datetime | None = None,
        work_available: ColumnElement[bool] | None = None,
    ) -> bool:
        if heartbeat.device_id != device_id:
            raise PresenceRejected("heartbeat device does not match session")
        now = _utc(observed_at)
        async with self._session_provider() as session:
            try:
                command_work = work_available if work_available is not None else literal(False)
                row = (await session.execute(
                    select(DeviceSession, command_work)
                    .where(
                        DeviceSession.id == session_id,
                        DeviceSession.device_id == device_id,
                        DeviceSession.closed_at.is_(None),
                    )
                    .with_for_update()
                )).first()
                if row is None:
                    raise PresenceRejected("gateway session is not active")
                gateway_session, has_work = row
                instance = await session.scalar(
                    select(DeviceInstance)
                    .where(
                        DeviceInstance.id == gateway_session.device_instance_id,
                        DeviceInstance.device_id == device_id,
                    )
                    .with_for_update()
                )
                if instance is None:
                    raise PresenceRejected("gateway device instance is unavailable")
                gateway_session.last_seen_at = now
                gateway_session.expires_at = now + _PRESENCE_LIFETIME
                instance.last_seen_at = now
                instance.agent_version = heartbeat.agent_version
                await session.commit()
                return bool(has_work)
            except Exception:
                await session.rollback()
                raise

    async def close_session(
        self,
        *,
        device_id: UUID,
        session_id: UUID,
        reason: str,
        observed_at: datetime | None = None,
    ) -> None:
        now = _utc(observed_at)
        async with self._session_provider() as session:
            try:
                gateway_session = await session.scalar(
                    select(DeviceSession)
                    .where(
                        DeviceSession.id == session_id,
                        DeviceSession.device_id == device_id,
                    )
                    .with_for_update()
                )
                if gateway_session is None or gateway_session.closed_at is not None:
                    await session.rollback()
                    return
                gateway_session.closed_at = now
                await self._audit(
                    session,
                    device_id=device_id,
                    session_id=session_id,
                    action="gateway.session_closed",
                    details={"reason": reason[:64]},
                    occurred_at=now,
                )
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    @staticmethod
    async def _audit(
        session: AsyncSession,
        *,
        device_id: UUID,
        session_id: UUID,
        action: str,
        details: dict[str, object],
        occurred_at: datetime,
    ) -> None:
        await append_audit_event(
            session,
            actor_kind="device",
            actor_identifier=str(device_id),
            action=action,
            object_kind="device_session",
            object_identifier=str(session_id),
            request_id=f"gateway-{session_id.hex}",
            details=details,
            occurred_at=occurred_at,
        )


__all__ = [
    "GatewayPresence",
    "PresenceRejected",
    "PresenceService",
    "record_http_pull_presence",
]
