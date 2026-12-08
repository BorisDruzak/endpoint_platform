"""Full Windows Setup delivery is distinct from the historical Core archive API."""
from __future__ import annotations

from typing import Annotated, Literal, get_args
from uuid import UUID

from pydantic import AwareDatetime, Field, StringConstraints, model_validator, field_validator

from .base import ContractModelV1
from .updates import ArtifactNameV1, SafeCodeV1, Sha256V1, UpdateIdentifierV1

WindowsVersion = Annotated[str, StringConstraints(pattern=r'^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')]
SourceRevision = Annotated[str, StringConstraints(pattern=r'^[0-9a-f]{40}$')]

QUALIFIED_SETUP_CLIENT_VERSION = '1.0.6'
INTERRUPTED_SOURCE_RECOVERY_OBSERVER_VERSIONS = ('1.0.17', '1.0.18')
PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS = ('1.0.14', '1.0.15', '1.0.16', *INTERRUPTED_SOURCE_RECOVERY_OBSERVER_VERSIONS)
LEGACY_BROWSER_BLOCK_CODES = ('setup_legacy_browser_active', 'setup_legacy_browser_state_unknown')
ARTIFACT_PRE_NATIVE_BLOCK_CODES = ('artifact_file_busy', 'artifact_security_blocked')
SupportServicingReason = Literal['worker_lock_missing', 'worker_lock_held', 'worker_completion_missing',
    'servicing_host_not_settled', 'servicing_boot_unverified', 'servicing_reboot_not_observed',
    'servicing_capabilities_unexpected']
SERVICING_PREREQUISITE_REASONS = frozenset(get_args(SupportServicingReason))
SupportSetupFailureCode = Literal[
    'support_not_installed', 'support_install_failed', 'support_dependency_install_failed',
    'support_dependency_reboot_required', 'support_process_identity_unavailable',
    'support_process_exit_timeout', 'support_dependency_firewall_conflict',
    'support_dependency_signature_invalid', 'support_dependency_changed',
    'support_identity_conflict', 'support_key_role_conflict', 'support_key_generation_failed',
    'support_key_read_failed', 'support_enrollment_unavailable', 'unsafe_support_acl',
    'unsafe_support_path', 'invalid_support_origin', 'support_signature_invalid',
    'support_payload_recovery_required', 'support_service_not_ready', 'support_install_busy',
    'support_bundle_invalid', 'support_bundle_signature_invalid', 'support_dependency_migration_unsupported',
    'support_dependency_recovery_required', 'support_registration_conflict',
    'support_activation_image_restored', 'support_activation_start_restored',
    'support_activation_readiness_restored',
]
SUPPORT_SETUP_FAILURE_CODES = frozenset(get_args(SupportSetupFailureCode))
SETUP_OBSERVER_TLS_HEADER = 'X-Endpoint-Setup-Observer-Tls'
SetupObserverTlsCode = Literal['default_os_tls_required', 'endpoint_tls_trust_failed', 'endpoint_tls_handshake_failed']
QUALIFIED_SETUP_CLIENT_VERSIONS = ('1.0.5', QUALIFIED_SETUP_CLIENT_VERSION, '1.0.7', '1.0.8', '1.0.11', '1.0.13', *PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS)
LEGACY_SETUP_CLIENT_VERSION = '1.0.4'
ACTIVE_SETUP_PHASES = ('assigned', 'downloading', 'verified', 'installing', 'verifying', 'recovery_required')
TERMINAL_SETUP_PHASES = ('applied', 'failed', 'rolled_back', 'blocked', 'cancelled', 'already_current')
SetupPhase = Literal['assigned', 'downloading', 'verified', 'installing', 'verifying',
                     'applied', 'failed', 'rolled_back', 'blocked', 'cancelled', 'already_current', 'recovery_required']
_NEXT = {
    'assigned': {'downloading', 'cancelled', 'failed', 'blocked'},
    'downloading': {'verified', 'cancelled', 'failed', 'blocked'},
    'verified': {'installing', 'already_current', 'cancelled', 'failed', 'blocked'},
    'installing': {'verifying', 'rolled_back', 'recovery_required'},
    'verifying': {'applied', 'rolled_back', 'recovery_required'},
    'recovery_required': {'verifying', 'rolled_back', 'failed'},
}


def validate_setup_transition(current: str, new: str) -> None:
    if current != new and new not in _NEXT.get(current, ()):
        raise ValueError('setup update transition is not permitted')


class SetupReleaseManifestV1(ContractModelV1):
    schema_version: Literal['windows_setup_release_v1']
    release_identifier: UpdateIdentifierV1
    version: WindowsVersion
    artifact_name: ArtifactNameV1
    sha256: Sha256V1
    size: Annotated[int, Field(strict=True, gt=0, le=512 * 1024 * 1024)]
    source_revision: SourceRevision
    msi_sha256: Sha256V1
    tray_sha256: Sha256V1
    sensor_sha256: Sha256V1

    @model_validator(mode='after')
    def setup_executable(self):
        if not self.artifact_name.endswith('.exe'):
            raise ValueError('full Setup artifact must be an EXE')
        return self


class SetupPrivateProofV1(ContractModelV1):
    credential: Annotated[bool, Field(strict=True)]
    identity: Annotated[bool, Field(strict=True)]
    origin: Annotated[bool, Field(strict=True)]
    ca: Annotated[bool, Field(strict=True)]

    @property
    def preserved(self):
        return all((self.credential, self.identity, self.origin, self.ca))


class SetupSoakProofV1(ContractModelV1):
    duration_seconds: Annotated[float, Field(ge=180, le=3600, allow_inf_nan=False)]
    samples: Annotated[int, Field(strict=True, ge=6, le=120)]
    sensor_count: Annotated[int, Field(strict=True, ge=0, le=1024)]
    sensor_cpu_percent_max: Annotated[float, Field(ge=0, le=100, allow_inf_nan=False)]
    services_stable: Annotated[bool, Field(strict=True)]
    companions_stable: Annotated[bool, Field(strict=True)]
    connected: Annotated[bool, Field(strict=True)]


class SetupSourceRecoveryV1(ContractModelV1):
    """Observer attestation of a protected pre-native preparation cancellation."""
    schema_version: Literal['windows_setup_source_recovery_v1']
    operation_id: UUID
    binding_sha256: Sha256V1
    inputs_sha256: Sha256V1
    owner_sha256: Sha256V1
    target_version: WindowsVersion
    target_source_revision: SourceRevision
    target_msi_sha256: Sha256V1
    target_setup_sha256: Sha256V1
    source_product_code: Annotated[str, StringConstraints(pattern=r'^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$')]


class SetupInterruptedSourceV1(ContractModelV1):
    """Attestation of a separately restored source after interrupted MSI."""
    schema_version: Literal['windows_setup_interrupted_source_v1']
    operation_id: UUID
    native_attempt_id: UUID
    scope_sha256: Sha256V1
    restore_receipt_sha256: Sha256V1
    native_outcome: Literal['unconfirmed']
    target_version: WindowsVersion
    target_source_revision: SourceRevision
    target_msi_sha256: Sha256V1
    target_setup_sha256: Sha256V1
    source_product_code: Annotated[str, StringConstraints(pattern=r'^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$')]


class SetupNativeProofV1(ContractModelV1):
    foundation_version: WindowsVersion
    core_version: WindowsVersion
    source_revision: SourceRevision
    msi_sha256: Sha256V1
    native_phase: Literal['accepted', 'rolled-back', 'unchanged']
    exit_code: Annotated[int, Field(strict=True, ge=0, le=65535)] | None = None
    native_verified: Annotated[bool, Field(strict=True)]
    core_verified: Annotated[bool, Field(strict=True)]
    provenance_verified: Annotated[bool, Field(strict=True)]
    pending: Annotated[bool, Field(strict=True)]
    services_verified: Annotated[bool, Field(strict=True)]
    companions_restored: Annotated[bool, Field(strict=True)]
    private: SetupPrivateProofV1
    soak: SetupSoakProofV1 | None = None
    source_recovery: SetupSourceRecoveryV1 | SetupInterruptedSourceV1 | None = None

    @property
    def healthy(self):
        return (self.native_verified and self.core_verified and self.provenance_verified
                and not self.pending and self.services_verified and self.companions_restored
                and self.private.preserved)


class SetupProgressV1(ContractModelV1):
    attempt_id: UUID
    phase: Literal['downloading', 'verified', 'installing', 'verifying', 'already_current',
                   'applied', 'failed', 'rolled_back', 'blocked', 'recovery_required']
    safe_code: SafeCodeV1 | None = None
    proof: SetupNativeProofV1 | None = None

    @field_validator('safe_code', mode='before')
    @classmethod
    def empty_optional_diagnostic(cls, value):
        # Windows PowerShell's optional [string] parameter serializes its null
        # default as "". Both wire forms mean no diagnostic; nonempty codes
        # still pass the unchanged closed safe-code validation.
        return None if value == '' else value

    @model_validator(mode='after')
    def require_real_completion(self):
        if self.safe_code in LEGACY_BROWSER_BLOCK_CODES and (self.phase != 'blocked' or self.proof is not None):
            raise ValueError('legacy browser reason requires a pre-native block without proof')
        if self.safe_code in ARTIFACT_PRE_NATIVE_BLOCK_CODES and (self.phase != 'blocked' or self.proof is not None):
            raise ValueError('artifact reason requires a pre-native block without proof')
        source_restored = self.safe_code == 'native_failed_source_restored'
        interrupted_source = self.safe_code == 'native_interrupted_source_restored'
        if source_restored or interrupted_source:
            descriptor_type = SetupInterruptedSourceV1 if interrupted_source else SetupSourceRecoveryV1
            if (self.phase != 'failed' or self.proof is None or not isinstance(self.proof.source_recovery, descriptor_type)
                    or self.proof.soak is None or self.proof.soak.sensor_count < 1):
                raise ValueError('source recovery descriptor and real active sensor required')
        elif self.proof is not None and self.proof.source_recovery is not None:
            raise ValueError('source recovery descriptor requires its failure diagnostic')
        target_recovered = self.safe_code == 'native_failed_target_recovered'
        if target_recovered:
            if (self.phase != 'failed' or self.proof is None or not self.proof.healthy
                    or self.proof.native_phase != 'accepted' or self.proof.exit_code != 21
                    or self.proof.soak is None or self.proof.soak.sensor_count < 1
                    or not self.proof.soak.services_stable or not self.proof.soak.companions_stable
                    or not self.proof.soak.connected):
                raise ValueError('healthy recovered target after native exit 21 required')
        elif self.proof is not None and (self.proof.native_phase, self.proof.exit_code) == ('accepted', 21):
            raise ValueError('accepted native exit 21 requires the recovered-target failure diagnostic')
        if self.phase == 'failed' and self.proof is not None and not target_recovered:
            source_exit = None if interrupted_source else 21
            if (not self.proof.healthy or self.proof.native_phase != 'unchanged'
                    or self.proof.exit_code != source_exit or self.proof.soak is None
                    or not self.proof.soak.services_stable
                    or not self.proof.soak.companions_stable or not self.proof.soak.connected):
                raise ValueError('verified unchanged source and matching exit evidence required')
        if self.phase in ('applied', 'rolled_back', 'already_current'):
            if self.proof is None or not self.proof.healthy:
                raise ValueError('healthy native proof is required')
            expected = {'applied': ('accepted', 0), 'rolled_back': ('rolled-back', 67),
                        'already_current': ('unchanged', None)}[self.phase]
            if (self.proof.native_phase, self.proof.exit_code) != expected:
                raise ValueError('native outcome differs from reported phase')
            if self.phase == 'applied' and (self.proof.soak is None or not self.proof.soak.services_stable or not self.proof.soak.companions_stable or not self.proof.soak.connected):
                raise ValueError('post-install stable observation is required')
        return self


class SetupClientHelloV1(ContractModelV1):
    client_version: Annotated[str, StringConstraints(pattern=r'^1\.0\.[0-9]+$')]
    foundation_version: WindowsVersion | None = None
    foundation_msi_sha256: Sha256V1 | None = None
    core_version: WindowsVersion | None = None
    ready: Annotated[bool, Field(strict=True)]
    safe_code: SafeCodeV1 | None = None
    windows_edition: Annotated[str, StringConstraints(pattern=r'^[A-Za-z0-9]{1,64}$')] | None = None
    windows_build: Annotated[str, StringConstraints(pattern=r'^[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})$')] | None = None

    @model_validator(mode='after')
    def complete_windows_profile(self):
        if self.foundation_msi_sha256 is not None and (
            self.foundation_version is None or self.client_version not in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS
        ):
            raise ValueError('Foundation MSI digest requires a version and a capable Setup observer')
        if (self.windows_edition is None) != (self.windows_build is None):
            raise ValueError('Windows edition and full build must be supplied together')
        if self.windows_edition is not None and self.client_version not in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS:
            raise ValueError('Windows profile requires a profile-capable Setup observer')
        return self


class SetupSupportInstallResultV1(ContractModelV1):
    installed: Annotated[bool, Field(strict=True)]
    error_code: SupportSetupFailureCode | None = None
    reason: SupportServicingReason | None = None
    observed_at: AwareDatetime

    @model_validator(mode='after')
    def require_consistent_failure(self):
        if self.installed and (self.error_code is not None or self.reason is not None):
            raise ValueError('an installed result has no Support failure')
        if self.reason is not None and self.error_code not in (None, 'support_dependency_recovery_required'):
            raise ValueError('a servicing reason requires a dependency recovery failure')
        return self


class SetupObserverTlsDiagnosticV1(ContractModelV1):
    client_version: Annotated[WindowsVersion, Field(max_length=17)]
    safe_code: SetupObserverTlsCode
    observed_at: AwareDatetime


class SetupAssignmentRequestV1(ContractModelV1):
    release_id: UUID
    device_id: UUID
    reason: Annotated[str, StringConstraints(min_length=1, max_length=256)]


class SetupRecommendationV1(ContractModelV1):
    schema_version: Literal['windows_setup_recommendation_v1'] = 'windows_setup_recommendation_v1'
    assignment_id: UUID
    device_id: UUID
    release: SetupReleaseManifestV1
