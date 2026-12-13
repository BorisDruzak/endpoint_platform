"""Dedicated v1 messages. Raw certificates and display names never cross this boundary."""
from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CAPABILITY = "context.certificates.collect"
MAX_BYTES = 60 * 1024
MAX_ENTRIES = 500
PART_SIZE = 24
CertificateStore = Literal["windows_machine_my", "windows_user_my", "alt_user_my"]
PublicReason = Literal["no_session", "provider_missing", "access_denied", "interaction_required",
                     "timeout", "invalid_data", "limit_exceeded"]
ScanReason = PublicReason | Literal["incomplete"]
ScanStatus = Literal["complete", "partial", "failed", "unsupported", "unavailable", "pending", "unknown"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Timestamp = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$")]


class ClosedMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True, allow_inf_nan=False)


class CertificateEntry(ClosedMessage):
    fingerprint_sha256: Digest
    serial_hex: str = Field(pattern=r"^[A-F0-9]{1,128}$")
    subject_display: None
    issuer_display: None
    not_before: Timestamp
    not_after: Timestamp
    signature_algorithm_oid: str = Field(max_length=96, pattern=r"^[012](\.(0|[1-9][0-9]*))+$")

    @model_validator(mode="after")
    def valid_fields(self) -> Self:
        root, second, *_ = self.signature_algorithm_oid.split(".")
        if root != "2" and int(second) > 39:
            raise ValueError("invalid oid")
        if not int(self.serial_hex, 16):
            raise ValueError("invalid serial")
        if datetime.fromisoformat(self.not_before) > datetime.fromisoformat(self.not_after):
            raise ValueError("invalid validity")
        return self


class ScopeKey(ClosedMessage):
    store: CertificateStore
    user_ref: Digest | None

    @model_validator(mode="after")
    def validate_store(self) -> Self:
        if self.store == "windows_machine_my" and self.user_ref is not None:
            raise ValueError("machine scope cannot have a user")
        return self


class Poll(ClosedMessage):
    schema_version: Literal["certificates_v1"]
    session_id: UUID
    scopes: list[ScopeKey] = Field(max_length=32)

    @field_validator("scopes")
    @classmethod
    def unique(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("duplicate scope")
        return value


class ScanJob(ScopeKey):
    scan_id: UUID
    scope_id: UUID
    revision: int = Field(strict=True, ge=1)


class Plan(ClosedMessage):
    schema_version: Literal["certificates_v1"]
    stores: list[CertificateStore] = Field(max_length=3)
    jobs: list[ScanJob] = Field(max_length=32)


class ScanPart(ClosedMessage):
    schema_version: Literal["certificate_part_v1"]
    scan_id: UUID
    scope_id: UUID
    revision: int = Field(strict=True, ge=1)
    part_index: int = Field(strict=True, ge=0, lt=21)
    part_count: int = Field(strict=True, ge=1, le=21)
    observed_at: Timestamp
    entry_count: int = Field(strict=True, ge=0, le=MAX_ENTRIES)
    status: Literal["complete", "partial", "failed", "unavailable", "unsupported"]
    reason: ScanReason | None
    entries: list[CertificateEntry] = Field(max_length=PART_SIZE)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        datetime.fromisoformat(self.observed_at)
        if self.status == "complete":
            if self.reason is not None:
                raise ValueError("unexpected reason")
        elif self.reason is None or self.entry_count:
            raise ValueError("incomplete observations contain no entries")
        expected = max(1, (self.entry_count + PART_SIZE - 1) // PART_SIZE)
        if self.part_count != expected or self.part_index >= expected:
            raise ValueError("invalid partition")
        if len(self.entries) != min(PART_SIZE, self.entry_count - self.part_index * PART_SIZE):
            raise ValueError("invalid count")
        return self


class Delivery(ClosedMessage):
    session_id: UUID
    part: ScanPart


class PartAck(ClosedMessage):
    schema_version: Literal["certificate_ack_v1"]
    scan_id: UUID
    part_index: int = Field(strict=True, ge=0, lt=21)
    digest: Digest
