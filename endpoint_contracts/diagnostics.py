"""Service-safe views of Endpoint presence and durable diagnostic delivery."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from .base import ContractModelV1
from .browser_status import BrowserFamilyV1
from .capabilities import ModuleCapabilityNameV1
from .commands import CollectionElapsedMsV1
from .modules import ModuleStepNameV1
from .operations import EndpointOperationStatusV1


_ReasonCode = Annotated[str, Field(strict=True, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")]


class EndpointDiagnosticPresenceV1(ContractModelV1):
    schema_version: Literal["endpoint_diagnostic_presence_v1"] = "endpoint_diagnostic_presence_v1"
    device_id: UUID
    observed_at: AwareDatetime
    last_seen_at: AwareDatetime | None
    state: Literal["current", "no_current_session", "stale", "unknown"]
    agent_version: Annotated[str, Field(strict=True, max_length=32, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")] | None
    effective_capabilities: list[
        Annotated[str, Field(strict=True, max_length=64, pattern=r"^[a-z][a-z0-9_.]*$")]
    ] = Field(max_length=64)


class InteractiveDiagnosticObservationV1(ContractModelV1):
    source: Literal["session_v1"] = "session_v1"
    context: Literal["interactive"] = "interactive"
    state: Literal["present", "absent", "unknown"]
    observed_at: AwareDatetime | None
    reason: Literal["unobserved", "unavailable", "stale"] | None = None


class BrowserDiagnosticObservationV1(ContractModelV1):
    source: Literal["browser_sensor"] = "browser_sensor"
    context: Literal["browser"] = "browser"
    browser_family: BrowserFamilyV1
    state: Literal["active", "closed", "not_installed", "unknown"]
    observed_at: AwareDatetime | None
    extension_seen_at: AwareDatetime | None
    reason: Literal["unobserved", "unavailable", "stale"] | None = None


class EndpointDiagnosticSessionV1(ContractModelV1):
    schema_version: Literal["endpoint_diagnostic_session_v1"] = "endpoint_diagnostic_session_v1"
    device_id: UUID
    observed_at: AwareDatetime
    service_presence: EndpointDiagnosticPresenceV1
    interactive: InteractiveDiagnosticObservationV1
    browsers: tuple[BrowserDiagnosticObservationV1, BrowserDiagnosticObservationV1]


class EndpointDiagnosticObservationV1(ContractModelV1):
    source: Literal["endpoint_agent", "windows_event_log", "systemd_journal", "windows_spooler", "cups_ipp"]
    collected_at: AwareDatetime
    outcome: Literal["positive", "negative", "observed", "unknown"]
    completeness: Literal["complete", "partial", "truncated", "unavailable", "unknown"]
    reason: _ReasonCode | None = None


class EndpointDiagnosticDeliveryStepV1(ContractModelV1):
    sequence: Annotated[int, Field(strict=True, ge=0, le=7)]
    step_id: ModuleStepNameV1
    capability: ModuleCapabilityNameV1
    command_id: UUID | None
    state: EndpointOperationStatusV1
    execution: Literal["pending", "active", "finished", "skipped"]
    last_transition_at: AwareDatetime | None
    gateway_elapsed_ms: Annotated[
        int, Field(strict=True, ge=0, description="Gateway command creation to accepted terminal transition.")
    ] | None
    collection_elapsed_ms: CollectionElapsedMsV1 | None = Field(
        default=None, exclude_if=lambda value: value is None,
        description="Monotonic elapsed time of the agent's diagnostic execution.",
    )
    evidence_state: Literal["available", "unavailable", "expired"]
    observation: EndpointDiagnosticObservationV1 | None
    reason: _ReasonCode | None = None


class EndpointDiagnosticDeliveryV1(ContractModelV1):
    schema_version: Literal["endpoint_diagnostic_delivery_v1"] = "endpoint_diagnostic_delivery_v1"
    operation_id: UUID
    device_id: UUID
    observed_at: AwareDatetime
    state: EndpointOperationStatusV1
    last_transition_at: AwareDatetime | None
    reason: _ReasonCode | None = None
    steps: list[EndpointDiagnosticDeliveryStepV1] = Field(min_length=1, max_length=8)
