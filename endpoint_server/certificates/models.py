"""Restricted inventory storage, deliberately separate from command results."""
from datetime import datetime
from uuid import UUID

from sqlalchemy import JSON, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from endpoint_server.db.base import Base
from endpoint_server.db.ownership import OwnershipRecord


_DEVICE = "devices.id"


class CertificateGrant(Base):
    __tablename__ = "certificate_grants"
    service_client_id: Mapped[UUID] = mapped_column(ForeignKey("service_clients.id", ondelete="CASCADE"), primary_key=True)
    device_id: Mapped[UUID] = mapped_column(ForeignKey(_DEVICE, ondelete="CASCADE"), primary_key=True)


class CertificatePolicy(Base):
    __tablename__ = "certificate_policies"
    device_id: Mapped[UUID] = mapped_column(ForeignKey(_DEVICE, ondelete="CASCADE"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(default=False)
    stores: Mapped[list[str]] = mapped_column(JSON)
    interval_hours: Mapped[int] = mapped_column(default=24)


class CertificateScope(OwnershipRecord, Base):
    __tablename__ = "certificate_scopes"
    __table_args__ = (UniqueConstraint("device_id", "store", "user_ref",
                                      postgresql_nulls_not_distinct=True),)
    device_id: Mapped[UUID] = mapped_column(ForeignKey(_DEVICE, ondelete="CASCADE"))
    store: Mapped[str] = mapped_column(String(32))
    user_ref: Mapped[str | None] = mapped_column(String(64))
    revision: Mapped[int] = mapped_column(default=0)
    last_complete_id: Mapped[UUID | None]
    last_attempt_id: Mapped[UUID | None]
    next_due: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CertificateScan(OwnershipRecord, Base):
    __tablename__ = "certificate_scans"
    __table_args__ = (UniqueConstraint("scope_id", "revision"),)
    device_id: Mapped[UUID] = mapped_column(ForeignKey(_DEVICE, ondelete="CASCADE"))
    scope_id: Mapped[UUID] = mapped_column(ForeignKey("certificate_scopes.id", ondelete="CASCADE"))
    revision: Mapped[int]
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(32))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entry_count: Mapped[int | None]
    entries: Mapped[list[dict] | None] = mapped_column(JSON(none_as_null=True))
    replaced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CertificatePart(Base):
    __tablename__ = "certificate_parts"
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("certificate_scans.id", ondelete="CASCADE"), primary_key=True)
    part_index: Mapped[int] = mapped_column(primary_key=True)
    digest: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
