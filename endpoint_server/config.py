"""Validated, fail-closed configuration for the Endpoint Platform server."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, TypeAlias
from urllib.parse import urlsplit
from uuid import UUID
from endpoint_contracts.setup_lab_source import LabSourceConfig
from endpoint_server.activity.analytics_policy import AnalyticsPolicy
from endpoint_server.auth.oidc_config import OIDCSettings


Network: TypeAlias = ipaddress.IPv4Network | ipaddress.IPv6Network

_PRODUCTION_PUBLIC_HOST = "endpoint.sosnadmin.local"
_STAGING_PUBLIC_HOST = "endpoint-staging.sosnadmin.local"
_SECRET_MODE_MASK = stat.S_IRGRP | stat.S_IROTH


def _parse_gateway_minimum_agent_versions(value: str) -> tuple[tuple[str, str], ...]:
    if not value.strip():
        return ()
    try:
        payload = json.loads(value)
        if not isinstance(payload, dict) or len(payload) > 128:
            raise ValueError
        for device_id, version in payload.items():
            if str(UUID(device_id)) != device_id or not isinstance(version, str):
                raise ValueError
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version) or len(version) > 32:
                raise ValueError
        return tuple(sorted(payload.items()))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("GATEWAY_MINIMUM_AGENT_VERSIONS must map device UUIDs to versions") from None


def _require_setting(name: str, environment: Mapping[str, str]) -> str:
    value = environment.get(name, "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    return value


def _validate_secret_metadata(path: Path, mode: int) -> None:
    if stat.S_ISLNK(mode):
        raise ValueError(f"secret file {path} must not be a symlink")
    if not stat.S_ISREG(mode):
        raise ValueError(f"secret file {path} must be a regular file")
    if os.name != "nt" and mode & _SECRET_MODE_MASK:
        raise ValueError(f"secret file {path} must not be group or world readable")


def load_secret_file(path: Path) -> bytes:
    """Read non-empty credential material from one private, regular file."""
    try:
        _validate_secret_metadata(path, path.lstat().st_mode)
    except OSError as error:
        raise ValueError(f"secret file {path} is missing or inaccessible") from error

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"secret file {path} is missing or inaccessible") from error

    with os.fdopen(descriptor, "rb") as secret_file:
        try:
            _validate_secret_metadata(path, os.fstat(secret_file.fileno()).st_mode)
        except OSError as error:
            raise ValueError(
                f"secret file {path} is missing or inaccessible"
            ) from error
        secret = secret_file.read()

    if not secret:
        raise ValueError(f"secret file {path} must not be empty")
    return secret


def _parse_public_base_url(value: str, *, expected_host: str) -> str:
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme == "https"
            and parsed.hostname == expected_host
            and parsed.port in (None, 443)
            and not parsed.username
            and not parsed.password
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        valid = False

    if not valid:
        raise ValueError(
            f"PUBLIC_BASE_URL must be the HTTPS origin for {expected_host}"
        )
    return f"https://{expected_host}"


def _public_host_for_environment(values: Mapping[str, str]) -> str:
    """Keep production pinned while permitting one explicitly marked staging host."""
    environment = values.get("ENDPOINT_DEPLOYMENT_ENVIRONMENT", "production").strip().lower()
    if environment == "production":
        return _PRODUCTION_PUBLIC_HOST
    if environment != "staging":
        raise ValueError("ENDPOINT_DEPLOYMENT_ENVIRONMENT must be production or staging")
    if values.get("CANARY_ENVIRONMENT", "").strip().lower() != "staging":
        raise ValueError("staging deployment requires CANARY_ENVIRONMENT=staging")
    if values.get("CANARY_APPROVED", "").strip().lower() != "true":
        raise ValueError("staging deployment requires CANARY_APPROVED=true")
    return _STAGING_PUBLIC_HOST


def _parse_cidrs(name: str, value: str) -> tuple[Network, ...]:
    entries = tuple(entry.strip() for entry in value.split(","))
    if not entries or any(not entry for entry in entries):
        raise ValueError(f"{name} must contain one or more CIDRs")
    try:
        return tuple(ipaddress.ip_network(entry, strict=True) for entry in entries)
    except ValueError as error:
        raise ValueError(f"{name} must contain valid CIDRs") from error


def _parse_optional_boolean(name: str, value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in ("", "false", "0", "no", "off"):
        return False
    if normalized in ("true", "1", "yes", "on"):
        return True
    raise ValueError(f"{name} must be a boolean")


def _parse_optional_network_probe_cidrs(
    name: str, value: str
) -> tuple[Network, ...]:
    return _parse_cidrs(name, value) if value.strip() else ()


def _parse_network_probe_suffixes(name: str, value: str) -> tuple[str, ...]:
    if not value.strip():
        return ()
    from endpoint_server.policy.network_targets import NetworkTargetPolicyV1

    entries = tuple(entry.strip() for entry in value.split(","))
    if any(not entry for entry in entries):
        raise ValueError(f"{name} must not contain empty suffixes")
    try:
        return NetworkTargetPolicyV1.from_values(
            allowed_cidrs=(), allowed_suffixes=entries
        ).allowed_suffixes
    except ValueError as error:
        raise ValueError(f"{name} must contain valid dotted domain suffixes") from error


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime values loaded once during server startup."""

    database_url: str
    public_base_url: str
    device_token_pepper: bytes
    service_token_pepper: bytes
    session_secret: bytes
    allowed_agent_cidrs: tuple[Network, ...]
    allowed_admin_cidrs: tuple[Network, ...]
    artifact_root: Path
    setup_lab_source_witness: LabSourceConfig | None = None
    setup_lab_isolated_provider: bool = False
    trusted_proxy_cidrs: tuple[Network, ...] = ()
    endpoint_operations_api_enabled: bool = False
    endpoint_network_primitives_enabled: bool = False
    endpoint_network_service_path_enabled: bool = False
    endpoint_read_only_primitives_enabled: bool = False
    endpoint_system_primitives_enabled: bool = False
    endpoint_process_primitives_enabled: bool = False
    endpoint_printer_primitives_enabled: bool = False
    endpoint_software_primitives_enabled: bool = False
    endpoint_filesystem_primitives_enabled: bool = False
    endpoint_eventlog_primitives_enabled: bool = False
    endpoint_diagnostic_extensions_enabled: bool = False
    endpoint_network_probe_allowed_cidrs: tuple[Network, ...] = ()
    endpoint_network_probe_allowed_suffixes: tuple[str, ...] = ()
    endpoint_module_platform_enabled: bool = False
    endpoint_module_execution_enabled: bool = False
    endpoint_policy_enabled: bool = False
    endpoint_activity_sensor_enabled: bool = False
    endpoint_browser_sensor_enabled: bool = False
    endpoint_dlp_audit_enabled: bool = False
    gateway_minimum_agent_versions: tuple[tuple[str, str], ...] = ()
    activity_analytics: AnalyticsPolicy = AnalyticsPolicy()
    oidc: OIDCSettings = OIDCSettings()
    worktime_enabled: bool = False
    worktime_helpdesk_enabled: bool = False
    support_gateway_host: str = 'endpoint.sosnadmin.local'
    support_gateway_port: int = 2222
    support_gateway_host_public_key: str = ''
    support_install_auto_enable: bool = False
    support_install_operator_public_keys: tuple[str, ...] = ()
    support_install_windows_admin_username: str = ''
    support_install_access_hours: float = 8
    support_windows_staging_gateway_enabled: bool = False

    support_linux_install_auto_enable: bool = False
    support_linux_install_operator_public_keys: tuple[str, ...] = ()
    support_linux_install_admin_username: str = ''
    support_linux_install_admin_uid: int | None = None
    support_linux_install_access_hours: float = 8
    support_linux_staging_gateway_enabled: bool = False

    def windows_support_gateway_configured(self) -> bool:
        host = 'endpoint-staging.sosnadmin.local' if self.support_windows_staging_gateway_enabled else 'endpoint.sosnadmin.local'
        return self.support_gateway_host == host and self.support_gateway_port == 2222 and self.public_base_url == 'https://' + host

    def linux_support_gateway_configured(self) -> bool:
        host = 'endpoint-staging.sosnadmin.local' if self.support_linux_staging_gateway_enabled else 'endpoint.sosnadmin.local'
        return self.support_gateway_host == host and self.support_gateway_port == 2222 and self.public_base_url == 'https://' + host

    def __post_init__(self):
        if self.setup_lab_source_witness is not None and not self.setup_lab_isolated_provider:
            raise ValueError("Setup source witness requires an explicitly isolated Lab provider")
        from endpoint_contracts.support_access import canonical_public_key, normalize_windows_support_admin

        if type(self.support_windows_staging_gateway_enabled) is not bool:
            raise ValueError('SUPPORT_WINDOWS_STAGING_GATEWAY_ENABLED must be a boolean')
        if self.support_windows_staging_gateway_enabled and not self.windows_support_gateway_configured():
            raise ValueError('Windows staging gateway requires exact staging origin and gateway port 2222')
        if type(self.support_install_auto_enable) is not bool:
            raise ValueError('SUPPORT_INSTALL_AUTO_ENABLE must be a boolean')
        keys = self.support_install_operator_public_keys
        if not isinstance(keys, tuple) or len(keys) > 16:
            raise ValueError('SUPPORT_INSTALL_OPERATOR_PUBLIC_KEYS must be a tuple of at most 16 keys')
        for key in keys:
            canonical_public_key(key)
        if len(set(keys)) != len(keys) or (keys and self.support_gateway_host_public_key in keys):
            raise ValueError('SUPPORT_INSTALL_OPERATOR_PUBLIC_KEYS contains conflicting keys')
        principal = self.support_install_windows_admin_username
        if principal:
            if not isinstance(principal, str):
                raise ValueError('SUPPORT_INSTALL_WINDOWS_ADMIN_USERNAME must be an existing principal')
            object.__setattr__(self, 'support_install_windows_admin_username', normalize_windows_support_admin(principal))
        hours = self.support_install_access_hours
        if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not math.isfinite(hours) or not 0.25 <= hours <= 8:
            raise ValueError('SUPPORT_INSTALL_ACCESS_HOURS must be finite and between 0.25 and 8')
        if self.support_install_auto_enable:
            if not keys or not principal:
                raise ValueError('SUPPORT_INSTALL requires explicit operator keys and an existing administrator')
            canonical_public_key(self.support_gateway_host_public_key)
            if not self.windows_support_gateway_configured():
                raise ValueError('SUPPORT_INSTALL requires the canonical support gateway')

        from endpoint_contracts.linux_support_access import LinuxSupportPolicyUpdate
        if type(self.support_linux_staging_gateway_enabled) is not bool:
            raise ValueError('SUPPORT_LINUX_STAGING_GATEWAY_ENABLED must be a boolean')
        if self.support_linux_staging_gateway_enabled and not self.linux_support_gateway_configured():
            raise ValueError('Linux staging gateway requires exact staging origin and gateway port 2222')
        if type(self.support_linux_install_auto_enable) is not bool:
            raise ValueError('SUPPORT_LINUX_INSTALL_AUTO_ENABLE must be a boolean')
        linux_keys=self.support_linux_install_operator_public_keys
        if not isinstance(linux_keys,tuple):
            raise ValueError('SUPPORT_LINUX_INSTALL_OPERATOR_PUBLIC_KEYS must be a tuple')
        LinuxSupportPolicyUpdate(enabled=self.support_linux_install_auto_enable,
            operator_public_keys=list(linux_keys),linux_admin_username=self.support_linux_install_admin_username or None,
            linux_admin_uid=self.support_linux_install_admin_uid,reason='Validate configured Linux defaults')
        hours=self.support_linux_install_access_hours
        if isinstance(hours,bool) or not isinstance(hours,(int,float)) or not math.isfinite(hours) or not 0.25<=hours<=8:
            raise ValueError('SUPPORT_LINUX_INSTALL_ACCESS_HOURS must be between 0.25 and 8')
        if linux_keys and self.support_gateway_host_public_key in linux_keys:
            raise ValueError('Linux operator key conflicts with gateway')
        if self.support_linux_install_auto_enable:
            if not linux_keys:
                raise ValueError('Linux installation defaults require explicit operator keys')
            canonical_public_key(self.support_gateway_host_public_key)
            if not self.linux_support_gateway_configured():
                raise ValueError('Linux installation defaults require canonical gateway')

    @classmethod
    def from_environment(cls, environment: Mapping[str, str] | None = None) -> Settings:
        values = MappingProxyType(
            dict(os.environ) if environment is None else dict(environment)
        )
        database_url = _require_setting("DATABASE_URL", values)
        public_base_url = _parse_public_base_url(
            _require_setting("PUBLIC_BASE_URL", values),
            expected_host=_public_host_for_environment(values),
        )
        device_token_pepper = load_secret_file(
            Path(_require_setting("DEVICE_TOKEN_PEPPER_FILE", values))
        )
        service_token_pepper = load_secret_file(
            Path(_require_setting("SERVICE_TOKEN_PEPPER_FILE", values))
        )
        session_secret = load_secret_file(
            Path(_require_setting("SESSION_SECRET_FILE", values))
        )
        allowed_agent_cidrs = _parse_cidrs(
            "ALLOWED_AGENT_CIDRS", _require_setting("ALLOWED_AGENT_CIDRS", values)
        )
        allowed_admin_cidrs = _parse_cidrs(
            "ALLOWED_ADMIN_CIDRS", _require_setting("ALLOWED_ADMIN_CIDRS", values)
        )
        artifact_root = Path(_require_setting("ARTIFACT_ROOT", values))
        trusted_proxy_value = values.get("TRUSTED_PROXY_CIDRS", "").strip()
        trusted_proxy_cidrs = (
            _parse_cidrs("TRUSTED_PROXY_CIDRS", trusted_proxy_value)
            if trusted_proxy_value
            else ()
        )
        endpoint_operations_api_enabled = _parse_optional_boolean(
            "ENDPOINT_OPERATIONS_API_ENABLED",
            values.get("ENDPOINT_OPERATIONS_API_ENABLED", ""),
        )
        endpoint_network_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_NETWORK_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_NETWORK_PRIMITIVES_ENABLED", ""),
        )
        endpoint_network_service_path_enabled = _parse_optional_boolean(
            "ENDPOINT_NETWORK_SERVICE_PATH_ENABLED",
            values.get("ENDPOINT_NETWORK_SERVICE_PATH_ENABLED", ""),
        )
        endpoint_read_only_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_READ_ONLY_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_READ_ONLY_PRIMITIVES_ENABLED", ""),
        )
        endpoint_system_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_SYSTEM_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_SYSTEM_PRIMITIVES_ENABLED", ""),
        )
        endpoint_process_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_PROCESS_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_PROCESS_PRIMITIVES_ENABLED", ""),
        )
        endpoint_printer_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_PRINTER_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_PRINTER_PRIMITIVES_ENABLED", ""),
        )
        endpoint_software_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_SOFTWARE_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_SOFTWARE_PRIMITIVES_ENABLED", ""),
        )
        endpoint_filesystem_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_FILESYSTEM_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_FILESYSTEM_PRIMITIVES_ENABLED", ""),
        )
        endpoint_eventlog_primitives_enabled = _parse_optional_boolean(
            "ENDPOINT_EVENTLOG_PRIMITIVES_ENABLED",
            values.get("ENDPOINT_EVENTLOG_PRIMITIVES_ENABLED", ""),
        )
        endpoint_diagnostic_extensions_enabled = _parse_optional_boolean(
            "ENDPOINT_DIAGNOSTIC_EXTENSIONS_ENABLED",
            values.get("ENDPOINT_DIAGNOSTIC_EXTENSIONS_ENABLED", ""),
        )
        endpoint_network_probe_allowed_cidrs = _parse_optional_network_probe_cidrs(
            "ENDPOINT_NETWORK_PROBE_ALLOWED_CIDRS",
            values.get("ENDPOINT_NETWORK_PROBE_ALLOWED_CIDRS", ""),
        )
        endpoint_network_probe_allowed_suffixes = _parse_network_probe_suffixes(
            "ENDPOINT_NETWORK_PROBE_ALLOWED_SUFFIXES",
            values.get("ENDPOINT_NETWORK_PROBE_ALLOWED_SUFFIXES", ""),
        )
        endpoint_module_platform_enabled = _parse_optional_boolean(
            "ENDPOINT_MODULE_PLATFORM_ENABLED",
            values.get("ENDPOINT_MODULE_PLATFORM_ENABLED", ""),
        )
        endpoint_module_execution_enabled = _parse_optional_boolean(
            "ENDPOINT_MODULE_EXECUTION_ENABLED",
            values.get("ENDPOINT_MODULE_EXECUTION_ENABLED", ""),
        )
        endpoint_policy_enabled = _parse_optional_boolean(
            "ENDPOINT_POLICY_ENABLED", values.get("ENDPOINT_POLICY_ENABLED", "true")
        )
        endpoint_activity_sensor_enabled = _parse_optional_boolean(
            "ENDPOINT_ACTIVITY_SENSOR_ENABLED",
            values.get("ENDPOINT_ACTIVITY_SENSOR_ENABLED", "true"),
        )
        endpoint_browser_sensor_enabled = _parse_optional_boolean(
            "ENDPOINT_BROWSER_SENSOR_ENABLED",
            values.get("ENDPOINT_BROWSER_SENSOR_ENABLED", "true"),
        )
        endpoint_dlp_audit_enabled = _parse_optional_boolean(
            "ENDPOINT_DLP_AUDIT_ENABLED", values.get("ENDPOINT_DLP_AUDIT_ENABLED", "true")
        )
        if (
            endpoint_module_execution_enabled
            and not endpoint_module_platform_enabled
        ):
            raise ValueError(
                "ENDPOINT_MODULE_PLATFORM_ENABLED must be true when "
                "ENDPOINT_MODULE_EXECUTION_ENABLED is true"
            )

        return cls(
            database_url=database_url,
            setup_lab_source_witness=LabSourceConfig.model_validate_json(values["ENDPOINT_SETUP_LAB_SOURCE_WITNESS"])
                if values.get("ENDPOINT_SETUP_LAB_SOURCE_WITNESS") else None,
            setup_lab_isolated_provider=values.get("ENDPOINT_SETUP_LAB_ISOLATED_PROVIDER", "").strip().lower() == "true",
            support_gateway_host=values.get('SUPPORT_GATEWAY_HOST','endpoint.sosnadmin.local'),
            support_gateway_port=int(values.get('SUPPORT_GATEWAY_PORT','2222')),
            support_gateway_host_public_key=values.get('SUPPORT_GATEWAY_HOST_PUBLIC_KEY',''),
            support_windows_staging_gateway_enabled=_parse_optional_boolean('SUPPORT_WINDOWS_STAGING_GATEWAY_ENABLED', values.get('SUPPORT_WINDOWS_STAGING_GATEWAY_ENABLED','false')),
            support_linux_staging_gateway_enabled=_parse_optional_boolean('SUPPORT_LINUX_STAGING_GATEWAY_ENABLED', values.get('SUPPORT_LINUX_STAGING_GATEWAY_ENABLED','false')),
            support_install_auto_enable=_parse_optional_boolean('SUPPORT_INSTALL_AUTO_ENABLE', values.get('SUPPORT_INSTALL_AUTO_ENABLE', 'false')),
            support_install_operator_public_keys=tuple(values.get('SUPPORT_INSTALL_OPERATOR_PUBLIC_KEYS', '').split(',')) if values.get('SUPPORT_INSTALL_OPERATOR_PUBLIC_KEYS', '') else (),
            support_install_windows_admin_username=values.get('SUPPORT_INSTALL_WINDOWS_ADMIN_USERNAME', ''),
            support_install_access_hours=float(values.get('SUPPORT_INSTALL_ACCESS_HOURS', '8')),
            support_linux_install_auto_enable=_parse_optional_boolean('SUPPORT_LINUX_INSTALL_AUTO_ENABLE', values.get('SUPPORT_LINUX_INSTALL_AUTO_ENABLE','false')),
            support_linux_install_operator_public_keys=tuple(values.get('SUPPORT_LINUX_INSTALL_OPERATOR_PUBLIC_KEYS','').split(',')) if values.get('SUPPORT_LINUX_INSTALL_OPERATOR_PUBLIC_KEYS','') else (),
            support_linux_install_admin_username=values.get('SUPPORT_LINUX_INSTALL_ADMIN_USERNAME',''),
            support_linux_install_admin_uid=int(values['SUPPORT_LINUX_INSTALL_ADMIN_UID']) if values.get('SUPPORT_LINUX_INSTALL_ADMIN_UID','') else None,
            support_linux_install_access_hours=float(values.get('SUPPORT_LINUX_INSTALL_ACCESS_HOURS','8')),
            public_base_url=public_base_url,
            device_token_pepper=device_token_pepper,
            service_token_pepper=service_token_pepper,
            session_secret=session_secret,
            allowed_agent_cidrs=allowed_agent_cidrs,
            allowed_admin_cidrs=allowed_admin_cidrs,
            artifact_root=artifact_root,
            trusted_proxy_cidrs=trusted_proxy_cidrs,
            endpoint_operations_api_enabled=endpoint_operations_api_enabled,
            endpoint_network_primitives_enabled=endpoint_network_primitives_enabled,
            endpoint_network_service_path_enabled=endpoint_network_service_path_enabled,
            endpoint_read_only_primitives_enabled=endpoint_read_only_primitives_enabled,
            endpoint_system_primitives_enabled=endpoint_system_primitives_enabled,
            endpoint_process_primitives_enabled=endpoint_process_primitives_enabled,
            endpoint_printer_primitives_enabled=endpoint_printer_primitives_enabled,
            endpoint_software_primitives_enabled=endpoint_software_primitives_enabled,
            endpoint_filesystem_primitives_enabled=endpoint_filesystem_primitives_enabled,
            endpoint_eventlog_primitives_enabled=endpoint_eventlog_primitives_enabled,
            endpoint_diagnostic_extensions_enabled=endpoint_diagnostic_extensions_enabled,
            endpoint_network_probe_allowed_cidrs=endpoint_network_probe_allowed_cidrs,
            endpoint_network_probe_allowed_suffixes=endpoint_network_probe_allowed_suffixes,
            endpoint_module_platform_enabled=endpoint_module_platform_enabled,
            endpoint_module_execution_enabled=endpoint_module_execution_enabled,
            endpoint_policy_enabled=endpoint_policy_enabled,
            endpoint_activity_sensor_enabled=endpoint_activity_sensor_enabled,
            endpoint_browser_sensor_enabled=endpoint_browser_sensor_enabled,
            endpoint_dlp_audit_enabled=endpoint_dlp_audit_enabled,
            gateway_minimum_agent_versions=_parse_gateway_minimum_agent_versions(
                values.get("GATEWAY_MINIMUM_AGENT_VERSIONS", "")
            ),
            activity_analytics=AnalyticsPolicy.from_environment(values),
            oidc=OIDCSettings.from_environment(values),
            worktime_enabled=_parse_optional_boolean('ENDPOINT_WORKTIME_ENABLED',values.get('ENDPOINT_WORKTIME_ENABLED','')),
            worktime_helpdesk_enabled=_parse_optional_boolean('ENDPOINT_WORKTIME_HELPDESK_ENABLED',values.get('ENDPOINT_WORKTIME_HELPDESK_ENABLED','')),
        )
