"""Fail-closed update control-plane domain errors."""

from enum import StrEnum


class UpdateError(Exception):
    """Base error for update control-plane operations."""


class UpdateValidationError(UpdateError):
    """Caller input does not satisfy the bounded update contract."""


class UpdateNotFound(UpdateError):
    """The requested update object is not visible to the caller."""


class UpdateConflict(UpdateError):
    """The request conflicts with immutable or concurrently owned state."""


class UpdateStateError(UpdateError):
    """The requested lifecycle transition is not currently legal."""


class RolloutBlocker(StrEnum):
    SETUP_ONLY = "core_setup_only"
    ARTIFACT_UNAVAILABLE = "core_artifact_unavailable"
    PILOT_UNAVAILABLE = "core_pilot_unavailable"
    ALT_REQUIRES_CANARY_CHANNEL = "alt_core_requires_canary_channel"
    CANARY_NOT_SUCCESSFUL = "core_canary_not_successful"
    PLATFORM_MISMATCH = "core_target_platform_mismatch"
    FOUNDATION_UNKNOWN = "core_target_foundation_unknown"
    FOUNDATION_TOO_OLD = "core_target_foundation_too_old"
    VERSION_UNKNOWN = "core_target_version_unknown"
    VERSION_ALREADY_INSTALLED = "core_target_version_already_installed"
    REQUIRES_NEWER_BUILD = "core_target_requires_newer_build"
    ROLLBACK_REQUIRES_OLDER_BUILD = "core_rollback_requires_older_build"


class UpdateRolloutBlocked(UpdateStateError):
    """A rollout precondition failed with a public-safe, fixed reason code."""

    def __init__(self, blocker: RolloutBlocker) -> None:
        super().__init__(blocker.value)
        self.blocker = blocker


__all__ = [
    "RolloutBlocker",
    "UpdateConflict",
    "UpdateError",
    "UpdateNotFound",
    "UpdateRolloutBlocked",
    "UpdateStateError",
    "UpdateValidationError",
]
