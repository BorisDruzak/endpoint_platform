"""Import all ownership models so their tables are registered with metadata."""
from endpoint_server.certificates import models as certificate_models  # noqa: F401
from endpoint_server.support_access.models import SupportAccess

from .administration import (
    AdminSession,
    AdminUser,
    AuditEvent,
    ServiceClient,
    ServiceCredential,
)
from .commands import Command, CommandDelivery, CommandResult
from .identity import ConfirmedIdentity, EmployeeSession, OIDCFlow, ScopedRoleGrant, UpstreamSession
from .worktime_sessions import WorktimeLoginFlow, HelpdeskWorktimeSession
from endpoint_server.worktime import models as _worktime_models
from endpoint_server.worktime.companion_models import CompanionDelivery
from endpoint_server.context.models import (
    ContextCollection,
    ContextCurrent,
    ContextDiff,
    DeviceEvent,
    ContextFinding,
    ContextSnapshot,
)
from .devices import Device, DeviceCredential, DeviceInstance, DeviceSession
from .device_binding import DeviceBindingChallenge, DeviceBindingThrottle
from .installer import WindowsSetupRelease
from endpoint_server.browser_sensor.models import BrowserSensorRelease
from .enrollment import (
    EnrollmentCampaign,
    EnrollmentClaim,
    EnrollmentEvent,
    EnrollmentRequest,
    EnrollmentRequestClaimEnvelope,
    EnrollmentRetryEnvelope,
    InventoryInstallationAssignment,
)
from .operations import EndpointOperation, ModuleOperationStep, OperationEvidence
from .modules import (
    ModuleDefinition,
    ModuleLiveTest,
    ModuleValidationRun,
    ModuleVersion,
)
from .updates import UpdateBuild, UpdateReport, UpdateRollout, UpdateTarget
from endpoint_server.policy.models import (
    BrowserStatusCurrent,
    PolicyApplication,
    PolicyAssignment,
    PolicyDefinition,
    PolicyDeviceState,
    PolicySensorHealthCurrent,
    PolicyVersion,
)
from endpoint_server.security.models import SecurityEvent
from endpoint_server.power.models import PowerSourceState
from endpoint_server.activity.analytics_models import ActivityCursor, ActivityDaily, ActivityInterval

from endpoint_server.setup_updates.models import SetupRelease, SetupAssignment, SetupClientPresence, SetupPreparation, SetupFleetPolicy, SetupFleetDecision, SetupFleetQualification

__all__ = [
    "SetupRelease", "SetupAssignment", "SetupClientPresence", "SetupPreparation",
    "SetupFleetPolicy", "SetupFleetDecision", "SetupFleetQualification",
    "ActivityCursor", "ActivityDaily", "ActivityInterval",
    "DeviceBindingChallenge",
    "DeviceBindingThrottle",
    "BrowserStatusCurrent",
    "AdminSession",
    "AdminUser",
    "AuditEvent",
    "Command",
    "CommandDelivery",
    "CommandResult",
    "ContextCollection",
    "ContextCurrent",
    "ContextDiff",
    "DeviceEvent",
    "ContextFinding",
    "ContextSnapshot",
    "Device",
    "DeviceCredential",
    "DeviceInstance",
    "DeviceSession",
    "EnrollmentCampaign",
    "EnrollmentClaim",
    "EnrollmentEvent",
    "EnrollmentRequest",
    "EnrollmentRequestClaimEnvelope",
    "EnrollmentRetryEnvelope",
    "InventoryInstallationAssignment",
    "EndpointOperation",
    "ModuleOperationStep",
    "OperationEvidence",
    "PolicyAssignment",
    "PolicyApplication",
    "PolicyDefinition",
    "PolicyDeviceState",
    "PolicySensorHealthCurrent",
    "PolicyVersion",
    "ModuleDefinition",
    "ModuleLiveTest",
    "ModuleValidationRun",
    "ModuleVersion",
    "ServiceClient",
    "ServiceCredential",
    "SecurityEvent",
    "PowerSourceState",
    "UpdateBuild",
    "UpdateReport",
    "UpdateRollout",
    "UpdateTarget",
    "WindowsSetupRelease",
    "BrowserSensorRelease",
]

from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState, InstallationParent

from endpoint_server.installation_lifecycle.linux_sources import LinuxNativeRelease

from endpoint_server.enrollment.linux_models import LinuxEnrollmentBinding
