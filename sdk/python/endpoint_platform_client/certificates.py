"""Closed certificate inventory projections bundled in the standalone wheel."""

from __future__ import annotations

import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BeforeValidator, Field, model_validator

from .models import SafeModel


def _utc_timestamp(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"(?a)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value
    ):
        raise ValueError("Expected UTC timestamp")
    return value


_Timestamp = Annotated[AwareDatetime, BeforeValidator(_utc_timestamp)]
_Cursor = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]
_Hash = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class CertificateEntry(SafeModel):
    fingerprint_sha256: _Hash
    serial_hex: str = Field(pattern=r"^[A-F0-9]{1,128}$")
    subject_display: None
    issuer_display: None
    not_before: _Timestamp
    not_after: _Timestamp
    signature_algorithm_oid: str = Field(max_length=96, pattern=r"^[012](\.(0|[1-9]\d*))+$")

    @model_validator(mode="after")
    def check_metadata(self):
        root, second, *_ = self.signature_algorithm_oid.split(".")
        if root != "2" and int(second) > 39:
            raise ValueError("Invalid algorithm OID")
        if not int(self.serial_hex, 16) or self.not_before > self.not_after:
            raise ValueError("Invalid certificate metadata")
        return self


class CertificateAttempt(SafeModel):
    observed_at: _Timestamp
    status: Literal["complete", "partial", "failed", "unsupported", "unavailable", "pending", "unknown"]
    reason: Literal[
        "no_session", "provider_missing", "access_denied", "interaction_required",
        "timeout", "invalid_data", "limit_exceeded",
    ] | None


class CertificateSnapshotReference(SafeModel):
    snapshot_id: UUID
    revision: int = Field(strict=True, ge=1)
    observed_at: _Timestamp
    entry_count: int = Field(strict=True, ge=0, le=500)


class CertificateScopeSummary(SafeModel):
    device_id: UUID
    scope_id: UUID | None
    store: Literal["windows_machine_my", "windows_user_my", "alt_user_my"] | None
    user_ref: _Hash | None
    last_attempt: CertificateAttempt | None
    last_complete: CertificateSnapshotReference | None

    @model_validator(mode="after")
    def check_scope(self):
        if self.scope_id is None:
            if any((self.store, self.user_ref, self.last_complete)) or (
                self.last_attempt and self.last_attempt.status == "complete"
            ):
                raise ValueError("Expected device summary")
        elif not self.store or (self.store.endswith("_user_my") and not self.user_ref):
            raise ValueError("Expected store scope")
        elif self.store == "windows_machine_my" and self.user_ref is not None:
            raise ValueError("Unexpected user")
        return self


class CertificateScopePage(SafeModel):
    data: list[CertificateScopeSummary] = Field(max_length=250)
    next_cursor: _Cursor | None


class CertificateEntryPage(CertificateSnapshotReference):
    device_id: UUID
    scope_id: UUID
    data: list[CertificateEntry] = Field(max_length=250)
    next_cursor: _Cursor | None
