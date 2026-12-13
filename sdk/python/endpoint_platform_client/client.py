"""TLS-verifying client for Endpoint Platform's safe service API."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
import re
from typing import Any, Literal, TypeVar
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import TypeAdapter, ValidationError

from .errors import (
    EndpointPlatformConfigurationError,
    EndpointPlatformInvalidRequest,
    EndpointPlatformMalformedResponse,
    EndpointPlatformNotFound,
    EndpointPlatformResponseError,
    EndpointPlatformUnavailable,
)
from .models import (
    AgentNetworkIdentity,
    AgentNetworkIdentityPage,
    BaselineHistory,
    Collection,
    CollectionDetails,
    ContextComparison,
    ContextSnapshot,
    Device,
    DeviceContext,
    InventoryHistory,
    InventoryInstallationReceipt,
    InventoryInstallationWindow,
    InventoryContext,
    SessionContext,
    SafeContextProfile,
    is_safe_profile,
)
from ._contracts import DeviceContextDiffV1
from .certificates import CertificateEntry, CertificateEntryPage, CertificateScopePage, CertificateScopeSummary


_READ_ATTEMPTS = 3
_TRANSIENT_STATUS_CODES = frozenset((502, 503, 504))
_MAX_BASELINE_HISTORY_LIMIT = 100
_MAX_NETWORK_IDENTITY_PAGES = 100
_MAX_CERTIFICATE_PAGES = 10_000
_Page = TypeVar("_Page", CertificateScopePage, CertificateEntryPage)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_INVENTORY_INSTALLATION_ID = re.compile(rf"inventory-{_UUID}-{_UUID}-[0-9a-f]{{32}}")
_HARDWARE_FINGERPRINT = re.compile(r"sha256:[a-z0-9][a-z0-9._-]{1,248}")
_INSTALLATION_RECEIPT = TypeAdapter(InventoryInstallationReceipt)


class EndpointPlatformClient:
    """Scoped HTTP client that only understands safe Device Context projections."""

    def __init__(
        self,
        base_url: str,
        *,
        token_file: str | Path,
        ca_file: str | Path,
        timeout_seconds: float = 5.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or timeout_seconds <= 0
        ):
            raise EndpointPlatformConfigurationError()
        token = self._read_token(Path(token_file))
        bundle = Path(ca_file)
        if not bundle.is_file():
            raise EndpointPlatformConfigurationError()
        try:
            self._http = httpx.Client(
                base_url=base_url.rstrip("/"),
                headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
                verify=str(bundle),
                timeout=timeout_seconds,
                follow_redirects=False,
            )
        except (OSError, ValueError, httpx.HTTPError):
            raise EndpointPlatformConfigurationError() from None

    @staticmethod
    def _read_token(path: Path) -> str:
        try:
            token = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError):
            raise EndpointPlatformConfigurationError() from None
        if not token or len(token) > 4096:
            raise EndpointPlatformConfigurationError()
        return token

    def close(self) -> None:
        """Close the owned HTTP connection pool."""

        self._http.close()

    def __enter__(self) -> "EndpointPlatformClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def list_devices(self) -> list[Device]:
        data = self._get("/api/v1/devices")
        return self._validate(data, lambda value: _DeviceListResponse.model_validate(value)).data

    def _certificate_pages(
        self, path: str, limit: int, model: type[_Page],
    ) -> Iterator[_Page]:
        if type(limit) is not int or not 1 <= limit <= 250:
            raise EndpointPlatformInvalidRequest()
        seen: set[str] = set()
        params = {"limit": str(limit)}
        for _ in range(_MAX_CERTIFICATE_PAGES):
            page = self._validate(self._get(path, params=params), model.model_validate)
            cursor = page.next_cursor
            if len(page.data) > limit or cursor in seen or (cursor and not page.data):
                raise EndpointPlatformMalformedResponse()
            yield page
            if cursor is None:
                return
            seen.add(cursor)
            params = {"limit": str(limit), "cursor": cursor}
        raise EndpointPlatformMalformedResponse()

    def list_certificate_scopes(self, *, limit: int = 100) -> list[CertificateScopeSummary]:
        """Return every granted scope, including devices with no confirmed scope yet."""
        scopes = []
        seen = set()
        for page in self._certificate_pages("/api/v1/certificate-inventory/scopes", limit, CertificateScopePage):
            for scope in page.data:
                key = (scope.device_id, scope.scope_id)
                if key in seen:
                    raise EndpointPlatformMalformedResponse()
                seen.add(key)
                scopes.append(scope)
        return scopes

    def iter_certificate_entries(self, snapshot_id: UUID, *, limit: int = 100) -> Iterator[CertificateEntry]:
        """Exhaust successfully before applying the snapshot. A 410 requires fresh scopes."""
        if not isinstance(snapshot_id, UUID):
            raise EndpointPlatformInvalidRequest()
        path = f"/api/v1/certificate-inventory/snapshots/{snapshot_id}/entries"
        identity = None
        fingerprints: set[str] = set()
        for page in self._certificate_pages(path, limit, CertificateEntryPage):
            current = (page.device_id, page.scope_id, page.revision, page.observed_at, page.entry_count)
            if page.snapshot_id != snapshot_id or (identity is not None and current != identity):
                raise EndpointPlatformMalformedResponse()
            identity = current
            count = len(fingerprints) + len(page.data)
            if count > page.entry_count or (count == page.entry_count) != (page.next_cursor is None):
                raise EndpointPlatformMalformedResponse()
            fingerprints.update(entry.fingerprint_sha256 for entry in page.data)
            if len(fingerprints) != count:
                raise EndpointPlatformMalformedResponse()
            yield from page.data

    def list_agent_network_identities(self) -> list[AgentNetworkIdentity]:
        """Read every bounded safe network-identity page with cursor-loop protection."""
        cursor: UUID | None = None
        seen_cursors: set[UUID] = set()
        identities: list[AgentNetworkIdentity] = []
        for _ in range(_MAX_NETWORK_IDENTITY_PAGES):
            params = {"limit": "250"}
            if cursor is not None:
                params["cursor"] = str(cursor)
            page = self._validate(
                self._get("/api/v1/devices/network-identities", params=params),
                lambda value: AgentNetworkIdentityPage.model_validate(value),
            )
            identities.extend(page.data)
            if page.next_cursor is None:
                return identities
            if page.next_cursor in seen_cursors:
                raise EndpointPlatformMalformedResponse()
            seen_cursors.add(page.next_cursor)
            cursor = page.next_cursor
        raise EndpointPlatformMalformedResponse()

    def get_device(self, device_id: UUID) -> Device:
        """Return one service-visible identity through the devices.read boundary."""

        for device in self.list_devices():
            if device.id == device_id:
                return device
        raise EndpointPlatformNotFound()

    def get_device_context(self, device_id: UUID) -> DeviceContext:
        """Read safe snapshots and profile observation times in one response."""
        data = self._get(f"/api/v1/devices/{device_id}/context")
        return self._validate(
            data,
            lambda value: _DataResponse[DeviceContext](
                data=DeviceContext.model_validate(value["data"])
            ),
        ).data

    def get_latest_context(self, device_id: UUID, profile: SafeContextProfile) -> ContextSnapshot | None:
        """Return the latest current safe snapshot for one allowed profile."""

        self._require_safe_profile(profile)
        context = self.get_device_context(device_id)
        matching = [snapshot for snapshot in context.snapshots if snapshot.profile == profile]
        return max(matching, key=lambda snapshot: snapshot.collected_at, default=None)

    def get_latest_inventory_context(self, device_id: UUID) -> InventoryContext | None:
        """Return the current physical inventory with its specialized schema."""
        snapshot = self.get_latest_context(device_id, "inventory_v1")
        return (
            InventoryContext.model_validate(snapshot.model_dump(mode="json"))
            if snapshot is not None
            else None
        )

    def get_latest_session_context(self, device_id: UUID) -> SessionContext | None:
        """Return the current dynamic interactive-session observation."""
        snapshot = self.get_latest_context(device_id, "session_v1")
        return (
            SessionContext.model_validate(snapshot.model_dump(mode="json"))
            if snapshot is not None
            else None
        )

    def list_baseline_history(self, device_id: UUID, *, limit: int = 50) -> list[ContextSnapshot]:
        """Return at most 100 newest-first baseline snapshots for one device."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_BASELINE_HISTORY_LIMIT:
            raise EndpointPlatformInvalidRequest()
        data = self._get(
            f"/api/v1/devices/{device_id}/context/snapshots",
            params={"profile": "baseline_v1", "limit": str(limit)},
        )
        return self._validate(
            data,
            lambda value: _DataResponse[BaselineHistory](
                data=BaselineHistory.model_validate(value["data"])
            ),
        ).data.snapshots

    def list_inventory_history(self, device_id: UUID, *, limit: int = 50) -> list[ContextSnapshot]:
        """Return at most 100 newest-first physical inventory snapshots."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_BASELINE_HISTORY_LIMIT:
            raise EndpointPlatformInvalidRequest()
        data = self._get(
            f"/api/v1/devices/{device_id}/context/snapshots",
            params={"profile": "inventory_v1", "limit": str(limit)},
        )
        return self._validate(
            data,
            lambda value: _DataResponse[InventoryHistory](
                data=InventoryHistory.model_validate(value["data"])
            ),
        ).data.snapshots

    def request_collection(
        self,
        device_id: UUID,
        profile: SafeContextProfile,
        idempotency_key: str,
    ) -> Collection:
        self._require_safe_profile(profile)
        if not self._valid_idempotency_key(idempotency_key):
            raise EndpointPlatformInvalidRequest()
        data = self._request(
            "POST",
            f"/api/v1/devices/{device_id}/context/collections",
            json={"profile": profile},
            headers={"Idempotency-Key": idempotency_key},
            retry=False,
        )
        return self._validate(data, lambda value: _DataResponse[Collection](data=Collection.model_validate(value["data"]))).data

    def get_collection(self, collection_id: UUID) -> CollectionDetails:
        """Read safe lifecycle data and, if complete, its normalized snapshot."""

        data = self._get(f"/api/v1/context/collections/{collection_id}")
        return self._validate(
            data,
            lambda value: _DataResponse[CollectionDetails](
                data=CollectionDetails.model_validate(value["data"])
            ),
        ).data

    def compare_context(
        self,
        device_id: UUID,
        from_snapshot_id: UUID,
        to_snapshot_id: UUID,
    ) -> ContextComparison:
        """Compare two baseline snapshots using only the fixed safe diff contract."""

        if from_snapshot_id == to_snapshot_id:
            raise EndpointPlatformInvalidRequest()

        data = self._get(
            f"/api/v1/devices/{device_id}/context/snapshots/compare",
            params={
                "before_snapshot_id": str(from_snapshot_id),
                "after_snapshot_id": str(to_snapshot_id),
            },
        )
        comparison = self._validate(
            data,
            lambda value: _DataResponse[DeviceContextDiffV1](
                data=DeviceContextDiffV1.model_validate(value["data"])
            ),
        ).data
        return ContextComparison(comparison=comparison)

    def issue_inventory_installation(
        self,
        installation_id: str,
        hardware_fingerprint: str,
        platform: Literal["linux", "windows"],
    ) -> InventoryInstallationWindow:
        """Issue a directed installation or recover its original window."""
        self._require_installation_id(installation_id)
        if (
            platform not in ("linux", "windows")
            or not isinstance(hardware_fingerprint, str)
            or len(hardware_fingerprint) > 256
            or not _HARDWARE_FINGERPRINT.fullmatch(hardware_fingerprint.lower())
        ):
            raise EndpointPlatformInvalidRequest()
        data = self._request(
            "POST", "/api/v1/enrollment/installation-assignments", retry=False,
            json={
                "installation_id": installation_id,
                "hardware_fingerprint": hardware_fingerprint.lower(),
                "platform": platform,
            },
        )
        return self._validate(data, InventoryInstallationWindow.model_validate)

    def lookup_inventory_installation(self, installation_id: str) -> InventoryInstallationReceipt:
        """Read the server-verified enrollment and heartbeat for an assignment."""
        self._require_installation_id(installation_id)
        data = self._request(
            "POST", "/api/v1/enrollment/installation-receipts/lookup", retry=False,
            json={"installation_id": installation_id},
        )
        return self._validate(data, _INSTALLATION_RECEIPT.validate_python)

    @staticmethod
    def _require_installation_id(installation_id: str) -> None:
        if not isinstance(installation_id, str) or not _INVENTORY_INSTALLATION_ID.fullmatch(installation_id):
            raise EndpointPlatformInvalidRequest()

    def _get(self, path: str, **kwargs: object) -> object:
        return self._request("GET", path, retry=True, **kwargs)

    def _request(
        self,
        method: str,
        path: str,
        *,
        retry: bool,
        json: object | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> object:
        attempts = _READ_ATTEMPTS if retry and method == "GET" else 1
        for attempt in range(attempts):
            try:
                response = self._http.request(method, path, json=json, headers=headers, params=params)
            except httpx.RequestError:
                if attempt + 1 < attempts:
                    continue
                raise EndpointPlatformUnavailable() from None
            if response.status_code in _TRANSIENT_STATUS_CODES and attempt + 1 < attempts:
                continue
            if response.status_code < 200 or response.status_code >= 300:
                raise EndpointPlatformResponseError(
                    response.status_code,
                    retry_after=response.headers.get("Retry-After") if response.status_code == 429 else None,
                )
            try:
                return response.json()
            except ValueError:
                raise EndpointPlatformMalformedResponse() from None
        raise EndpointPlatformUnavailable()

    @staticmethod
    def _validate(value: object, parser: Callable[[object], Any]) -> Any:
        try:
            return parser(value)
        except (KeyError, TypeError, ValidationError, ValueError):
            raise EndpointPlatformMalformedResponse() from None

    @staticmethod
    def _require_safe_profile(profile: object) -> None:
        if not is_safe_profile(profile):
            raise EndpointPlatformInvalidRequest()

    @staticmethod
    def _valid_idempotency_key(value: str) -> bool:
        return (
            bool(value)
            and len(value) <= 128
            and value == value.strip()
            and value.isascii()
            and all(32 <= ord(character) <= 126 for character in value)
        )


class _DataResponse[T]:
    """Private parsed wrapper used to keep endpoint envelope handling centralized."""

    def __init__(self, *, data: T) -> None:
        self.data = data


class _DeviceListResponse:
    def __init__(self, *, data: list[Device]) -> None:
        self.data = data

    @classmethod
    def model_validate(cls, value: object) -> "_DeviceListResponse":
        if not isinstance(value, dict) or set(value) != {"data"} or not isinstance(value["data"], list):
            raise ValueError("invalid safe response envelope")
        return cls(data=[Device.model_validate(item) for item in value["data"]])
