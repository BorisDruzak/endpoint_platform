"""TLS-Gateway-native update handoff for immutable ALT agent bundles."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from pc_agent.platform.windows.durable_state import flush_directory, write_json_atomic
from pc_agent.platform.windows.update_paths import WindowsUpdatePaths
from pc_agent.platform.windows.update_transaction import UpdateInProgress, update_transaction
from pc_agent.update_adapter import EndpointRecommendation, load_endpoint_update_reports
from pc_agent.update_eligibility import (
    ALT_UNSUPPORTED_CHANNEL, _SEMVER, _is_eligible_recommendation,
)
from pc_agent.update_schedule import IMMEDIATE_CRASH_WINDOW_SEC


_OPERATION_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_STARTUP_WINDOW_END = time.monotonic() + IMMEDIATE_CRASH_WINDOW_SEC


def startup_window_remaining() -> float:
    # The module loads in each new Core child, after the launcher starts its clock.
    return max(0.0, _STARTUP_WINDOW_END - time.monotonic())


def _startup_stable() -> bool:
    return startup_window_remaining() == 0.0


@dataclass(frozen=True)
class GatewayUpdateRunResult:
    """One safe Gateway update polling outcome."""

    status: str


class GatewayUpdateRuntime:
    """Stage eligible Endpoint canary releases for the ALT launcher."""

    def __init__(
        self,
        *,
        adapter: object,
        data_root: Path,
        current_version: str,
        download: Callable[
            [EndpointRecommendation, Path], Awaitable[tuple[str, int]]
        ],
        startup_stable: Callable[[], bool] = _startup_stable,
    ) -> None:
        self._adapter = adapter
        self._data_root = Path(data_root)
        self._current_version = current_version
        self._download = download
        self._startup_stable = startup_stable

    async def run_once(self) -> GatewayUpdateRunResult:
        pending_path = self._data_root / "updates" / "pending_alt_update.json"
        if self._handoff_pending():
            return GatewayUpdateRunResult("handoff_pending")
        recommendation_result = await self._adapter.fetch_recommendation(
            platform="linux_amd64", channel="canary"
        )
        recommendation = recommendation_result.recommendation
        if recommendation is None:
            return GatewayUpdateRunResult(
                "unavailable" if recommendation_result.unavailable else "idle"
            )
        if recommendation.channel != "canary":
            return await self._report_unsupported_recommendation(recommendation)
        if not _is_eligible_recommendation(
            recommendation.version, self._current_version, recommendation.reason
        ):
            return GatewayUpdateRunResult("idle")
        if self._has_terminal_outcome(recommendation.operation_id):
            return GatewayUpdateRunResult("idle")
        if not await self._adapter.acknowledge(recommendation.operation_id, "requested"):
            return GatewayUpdateRunResult("request_ack_pending")

        downloads_dir = self._data_root / "updates" / "downloads"
        downloads_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = downloads_dir / (
            f"build-{recommendation.version}-{recommendation.operation_id}."
            f"{_archive_extension(recommendation.archive_type)}"
        )
        sha256, size = await self._download(recommendation, artifact_path)
        if sha256 != recommendation.sha256 or size != recommendation.size:
            try:
                artifact_path.unlink(missing_ok=True)
            except OSError:
                pass
            return GatewayUpdateRunResult("download_rejected")

        paths = WindowsUpdatePaths(pending_path=pending_path)
        try:
            with update_transaction(paths, timeout_ms=0):
                if self._handoff_pending():
                    return GatewayUpdateRunResult("handoff_pending")
                if self._has_terminal_outcome(recommendation.operation_id):
                    return GatewayUpdateRunResult("idle")
                flush_directory(downloads_dir)
                if not self._adapter.prepare_scheduled_handoff(
                    recommendation.operation_id,
                    assigned_version=recommendation.version,
                    rollback_version=self._current_version,
                ):
                    return GatewayUpdateRunResult("handoff_pending")
                write_json_atomic(
                    pending_path,
                    {
                        "archive_type": recommendation.archive_type,
                        "artifact_path": str(artifact_path),
                        "channel": recommendation.channel,
                        "operation_id": recommendation.operation_id,
                        "requested_by": "gateway",
                        "requested_reason": recommendation.reason,
                        "sha256": sha256,
                        "size": size,
                        "target": recommendation.platform,
                        "version": recommendation.version,
                    },
                    trusted_root=pending_path.parent,
                    max_bytes=16 * 1024,
                )
        except UpdateInProgress:
            return GatewayUpdateRunResult("handoff_pending")
        await self._adapter.retry_scheduled_acknowledgement(recommendation.operation_id)
        return GatewayUpdateRunResult("scheduled")

    async def _report_unsupported_recommendation(
        self, recommendation: EndpointRecommendation
    ) -> GatewayUpdateRunResult:
        operation_id = recommendation.operation_id
        if any(
            item["operation_id"] == operation_id and item["delivered_at"] is not None
            for item in load_endpoint_update_reports(self._data_root)
        ):
            return GatewayUpdateRunResult("idle")
        if not await self._adapter.acknowledge(operation_id, "requested"):
            return GatewayUpdateRunResult("request_ack_pending")
        # A channel rejected before download has no launcher handoff to acknowledge.
        delivered = await self._adapter.report_terminal(
            operation_id,
            status="failed",
            reported_version=recommendation.version,
            safe_code=ALT_UNSUPPORTED_CHANNEL,
        )
        return GatewayUpdateRunResult(ALT_UNSUPPORTED_CHANNEL if delivered else "report_pending")

    def _handoff_pending(self) -> bool:
        updates = self._data_root / "updates"
        for name in ("pending_alt_update.json", "rollback-request.json"):
            request = updates / name
            if request.exists() or request.is_symlink():
                return True
        return False

    def _has_terminal_outcome(self, operation_id: str) -> bool:
        history = _load_history(self._data_root / "updates" / "update_history.json")
        if any(
            item.get("operation_id") == operation_id and isinstance(item.get("success"), bool)
            for item in history
        ):
            return True
        # The report journal can outlive the launcher's bounded history.
        return any(
            item["operation_id"] == operation_id and item["status"] in {"failed", "applied", "rolled_back"}
            for item in load_endpoint_update_reports(self._data_root)
        )

    async def report_startup_outcome(self) -> bool:
        """Report one launcher-derived terminal state after a durable restart."""
        if self._handoff_pending():
            return False
        for item in load_endpoint_update_reports(self._data_root):
            operation_id, reported_version = item["operation_id"], item["reported_version"]
            if (
                item["status"] == "failed"
                and item["safe_code"] == ALT_UNSUPPORTED_CHANNEL
                and item["delivered_at"] is None
                and operation_id is not None
                and reported_version is not None
            ):
                # The recommendation may be hidden while its rollout is paused.
                return await self._adapter.report_terminal(
                    operation_id, status="failed", reported_version=reported_version,
                    safe_code=ALT_UNSUPPORTED_CHANNEL,
                )
        updates = self._data_root / "updates"
        history = _load_history(updates / "update_history.json")
        outcome = _startup_outcome(
            history=history,
            current_version=self._current_version,
            failed_marker=_load_object(updates / "last_failed_launch.json"),
        )
        if outcome is None:
            return False
        operation_id, status, reported_version, safe_code = outcome
        if status == "applied" and not self._startup_stable():
            return False
        if (
            safe_code != ALT_UNSUPPORTED_CHANNEL
            and not await self._adapter.retry_scheduled_acknowledgement(operation_id)
        ):
            return False
        return await self._adapter.report_terminal(
            operation_id,
            status=status,
            reported_version=reported_version,
            safe_code=safe_code,
        )


def _archive_extension(archive_type: str) -> str:
    return "tar.gz" if archive_type in {"tar.gz", "tgz"} else "zip"


def _load_object(path: Path) -> dict[str, object] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _load_history(path: Path) -> list[dict[str, object]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [item for item in payload if isinstance(item, dict)] if isinstance(payload, list) else []


def _startup_outcome(
    *,
    history: list[dict[str, object]],
    current_version: str,
    failed_marker: dict[str, object] | None,
) -> tuple[str, str, str, str] | None:
    for entry in reversed(history):
        operation_id = entry.get("operation_id")
        version = entry.get("version")
        if (
            not isinstance(operation_id, str)
            or _OPERATION_ID.fullmatch(operation_id) is None
            or not isinstance(version, str)
            or _SEMVER.fullmatch(version) is None
        ):
            continue
        if entry.get("success") is False:
            code = ALT_UNSUPPORTED_CHANNEL if entry.get("safe_code") == ALT_UNSUPPORTED_CHANNEL else "launcher_apply_failed"
            return operation_id, "failed", version, code
        if (
            entry.get("success") is True
            and failed_marker
            and failed_marker.get("reason") == "startup_crash_rollback"
            and failed_marker.get("crashed_version") == version
            and failed_marker.get("rollback_version") == current_version
        ):
            return operation_id, "rolled_back", current_version, "launcher_rolled_back"
        if entry.get("success") is True and version == current_version:
            return operation_id, "applied", current_version, "post_restart_handshake_confirmed"
    return None
