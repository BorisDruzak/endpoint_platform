"""Closed observations from a single agent-local service path."""

from __future__ import annotations

from typing import Annotated, Literal, get_args

from pydantic import AwareDatetime, Field, model_validator

from .base import ContractModelV1
from .network_primitives import NetworkAddressV1


DestinationKeyV1 = Annotated[str, Field(strict=True, min_length=1, max_length=48, pattern=r"^[a-z][a-z0-9_-]*$")]
ServicePathStageV1 = Literal["dns", "route", "tcp", "tls", "http"]
SERVICE_PATH_STAGES = get_args(ServicePathStageV1)
ServicePathReasonV1 = Literal[
    "destination_not_configured", "network_target_denied",
    "dns_not_found", "dns_timed_out", "dns_failed",
    "route_unavailable", "route_timed_out",
    "tcp_refused", "tcp_timed_out", "tcp_unreachable",
    "tls_certificate_untrusted", "tls_hostname_mismatch", "tls_certificate_expired",
    "tls_timed_out", "tls_failed",
    "http_redirect", "http_status_unhealthy", "http_timed_out", "http_failed",
    "dependency_failed",
]

_REASONS_BY_STAGE = {
    "dns": frozenset({
        "destination_not_configured", "network_target_denied",
        "dns_not_found", "dns_timed_out", "dns_failed",
    }),
    "route": frozenset({"route_unavailable", "route_timed_out"}),
    "tcp": frozenset({"tcp_refused", "tcp_timed_out", "tcp_unreachable"}),
    "tls": frozenset({
        "tls_certificate_untrusted", "tls_hostname_mismatch", "tls_certificate_expired",
        "tls_timed_out", "tls_failed",
    }),
    "http": frozenset({"http_redirect", "http_status_unhealthy", "http_timed_out", "http_failed"}),
}
UNOBSERVED_SERVICE_PATH_REASONS = frozenset({"destination_not_configured", "network_target_denied"})


class NetworkServicePathParametersV1(ContractModelV1):
    schema_version: Literal["network_service_path_parameters_v1"]
    destination_key: DestinationKeyV1


class NetworkServicePathStepV1(ContractModelV1):
    stage: ServicePathStageV1
    status: Literal["succeeded", "failed", "skipped"]
    collected_at: AwareDatetime
    duration_ms: Annotated[int, Field(strict=True, ge=0, le=30000)]
    reason: ServicePathReasonV1 | None = None

    @model_validator(mode="after")
    def validate_stage_result(self) -> "NetworkServicePathStepV1":
        if self.status == "succeeded" and self.reason is not None:
            raise ValueError("successful stage must have no failure reason")
        if self.status == "failed" and self.reason not in _REASONS_BY_STAGE[self.stage]:
            raise ValueError("failed stage requires a reason for that stage")
        if self.status == "skipped" and (self.reason != "dependency_failed" or self.duration_ms):
            raise ValueError("skipped stage must record a dependency failure and zero duration")
        return self


class NetworkServicePathResultV1(ContractModelV1):
    schema_version: Literal["network_service_path_result_v1"]
    destination_key: DestinationKeyV1
    source: Literal["endpoint_agent"]
    status: Literal["succeeded", "failed"]
    error_code: Literal["destination_not_configured", "network_target_denied"] | None = None
    outcome: Literal["healthy", "unhealthy", "unknown"]
    collected_at: AwareDatetime
    checked_address: NetworkAddressV1 | None = None
    route_source_address: NetworkAddressV1 | None = None
    http_status: Annotated[int, Field(strict=True, ge=200, le=599)] | None = None
    steps: tuple[
        NetworkServicePathStepV1, NetworkServicePathStepV1, NetworkServicePathStepV1,
        NetworkServicePathStepV1, NetworkServicePathStepV1,
    ]

    @model_validator(mode="after")
    def validate_path_result(self) -> "NetworkServicePathResultV1":
        if tuple(step.stage for step in self.steps) != SERVICE_PATH_STAGES:
            raise ValueError("service path stages must appear in execution order")
        failed = None
        for step in self.steps:
            if (step.status == "skipped") != (failed is not None):
                raise ValueError("only stages after a failure can be skipped")
            if step.status == "failed":
                failed = step.reason
        unobserved = failed in UNOBSERVED_SERVICE_PATH_REASONS
        if (self.status, self.error_code, self.outcome) != (
            ("failed", failed, "unknown") if unobserved else
            ("succeeded", None, "unhealthy" if failed else "healthy")
        ):
            raise ValueError("service path outcome does not match the observed stages")
        if (self.checked_address is not None) != (self.steps[0].status == "succeeded"):
            raise ValueError("a checked address requires an allowed DNS answer")
        if (self.route_source_address is not None) != (self.steps[1].status == "succeeded"):
            raise ValueError("a route source address requires a successful route check")
        if self.route_source_address and self.route_source_address.family != self.checked_address.family:
            raise ValueError("the route source must match the checked address family")
        http = self.steps[-1]
        if (self.http_status is not None) != (
            http.status == "succeeded" or http.reason in {"http_redirect", "http_status_unhealthy"}
        ):
            raise ValueError("HTTP status requires a final HTTP response")
        if self.http_status is not None:
            expected = None if self.http_status < 300 else "http_redirect" if self.http_status < 400 else "http_status_unhealthy"
            if http.reason != expected:
                raise ValueError("HTTP stage reason must match its status code")
        return self
