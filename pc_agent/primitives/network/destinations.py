"""Local configuration for keyed service-path destinations."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, field_validator

from endpoint_contracts.base import ContractModelV1
from endpoint_contracts.network_primitives import DnsResolveParametersV1
from endpoint_contracts.network_service_path import DestinationKeyV1


class ServiceDestination(ContractModelV1):
    """Local configuration. Remote command parameters carry only its key."""

    hostname: Annotated[str, Field(strict=True, min_length=1, max_length=253)]
    port: Annotated[int, Field(strict=True, ge=1, le=65535)]
    families: Annotated[tuple[Literal["ipv4", "ipv6"], ...], Field(min_length=1, max_length=2)]
    method: Literal["GET", "HEAD"]
    path: Annotated[str, Field(strict=True, max_length=256, pattern=r"^/[A-Za-z0-9._~/-]*$")]

    @field_validator("hostname")
    @classmethod
    def validate_dns_name(cls, value: str) -> str:
        hostname = DnsResolveParametersV1.validate_target(value).lower().rstrip(".")
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return hostname
        raise ValueError("service destination requires a DNS name for TLS verification")

    @field_validator("families")
    @classmethod
    def validate_families(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("service destination families must be distinct")
        return value

    @field_validator("path")
    @classmethod
    def validate_origin_path(cls, value: str) -> str:
        if "//" in value or {".", ".."}.intersection(value.split("/")):
            raise ValueError("service destination requires a fixed origin path")
        return value


_CATALOG = TypeAdapter(Annotated[dict[DestinationKeyV1, ServiceDestination], Field(max_length=32)])


def parse_service_destinations(value: dict[str, object] | str | None) -> Mapping[str, ServiceDestination]:
    if isinstance(value, str):
        if len(value.encode("utf-8")) > 16_384:
            raise ValueError("service destination catalog exceeds the configuration limit")
        destinations = _CATALOG.validate_json(value)
    else:
        destinations = _CATALOG.validate_python({} if value is None else value)
    return MappingProxyType(destinations)
