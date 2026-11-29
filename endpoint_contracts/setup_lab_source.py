"""Private Lab witness protocol for exact legacy Windows source evidence."""
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from .base import ContractModelV1
from .installation_lifecycle import Sequence
from .updates import Sha256V1


UnixTime = Annotated[int, Field(strict=True, ge=1, le=253402300799)]


class LabSourceCard(ContractModelV1):
    generation_id: UUID
    dmi_uuid: UUID


class LabSourceConfig(ContractModelV1):
    environment_id: UUID
    public_key: Sha256V1
    target_sha256: Sha256V1
    devices: dict[UUID, LabSourceCard] = Field(min_length=1, max_length=8)


class LabSourceRequest(ContractModelV1):
    release_id: UUID
    assignment_id: UUID | None


class LabSourceChallenge(LabSourceRequest, LabSourceCard):
    phase: Literal['assignment', 'native_start']
    device_id: UUID
    environment_id: UUID
    nonce: UUID
    event_id: UUID
    sequence: Sequence
    target_sha256: Sha256V1
    issued_at: UnixTime

    @model_validator(mode='after')
    def require_job_for_native_start(self):
        if (self.phase == 'native_start') != (self.assignment_id is not None):
            raise ValueError('Native start challenge must identify the assignment')
        return self


class LabSourceEvidence(LabSourceChallenge):
    schema_version: Literal['windows_setup_lab_source_v1']
    collected_at: UnixTime
    foundation_version: Literal['3.2.205', '3.2.277']
    core_version: Literal['3.2.205', '3.2.277']
    observer_version: Literal['1.0.11', '1.0.13']
    foundation_msi_sha256: Sha256V1
    windows_edition: Annotated[str, Field(pattern=r'^[A-Za-z0-9]{1,64}$')]
    windows_build: Annotated[str, Field(pattern=r'^[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})$')]


class LabSourceSubmission(ContractModelV1):
    evidence: LabSourceEvidence
    signature: Annotated[str, Field(pattern=r'^[0-9a-f]{128}$')]
