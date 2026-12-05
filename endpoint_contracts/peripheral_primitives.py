"""Counts from the local peripheral inventory."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, model_validator

from .base import ContractModelV1


PeripheralKindV1 = Literal["audio", "camera", "display", "imaging", "usb"]
PeripheralCountV1 = Annotated[int, Field(strict=True, ge=0, le=4096)]


class PeripheralSummaryParametersV1(ContractModelV1):
    schema_version: Literal["peripheral_summary_parameters_v1"]
    kind: PeripheralKindV1


class PeripheralSummaryResultV1(ContractModelV1):
    schema_version: Literal["peripheral_summary_result_v1"]
    kind: PeripheralKindV1
    status: Literal["succeeded", "failed"]
    source: Literal["windows_pnp", "linux_sysfs"] | None = None
    detected_count: PeripheralCountV1 | None = None
    problem_count: PeripheralCountV1 | None = None
    error_code: Literal["peripheral_inventory_failed", "peripheral_inventory_unavailable"] | None = None
    collected_at: AwareDatetime

    @model_validator(mode="after")
    def validate_summary(self) -> "PeripheralSummaryResultV1":
        if self.status == "failed":
            if self.error_code is None or any(
                item is not None for item in (self.source, self.detected_count, self.problem_count)
            ):
                raise ValueError("failed inventory must contain only an error")
        else:
            if self.source is None or self.detected_count is None or self.error_code is not None:
                raise ValueError("successful inventory requires source and count")
            if self.problem_count is not None and (
                self.source != "windows_pnp" or self.problem_count > self.detected_count
            ):
                raise ValueError("invalid device problem count")
        return self
