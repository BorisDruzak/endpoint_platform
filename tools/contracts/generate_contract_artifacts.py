from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from endpoint_contracts import (  # noqa: E402
    AgentSecurityEventBatchV1,
    ActivityObservationV1,
    AgentHelloV1,
    AgentBuildRecommendationV1,
    AgentCommandAckV1,
    AgentCommandV1,
    AgentEnrollmentDeliveryV1,
    AgentEnrollmentRequestV1,
    AgentHeartbeatV1,
    AgentResultV1,
    AgentSessionV1,
    DeviceIdentityV1,
    DeviceCredentialRotationV1,
    DeviceContextBaselineV1,
    DeviceContextActivityV1,
    DeviceContextDiagnosticV1,
    DeviceContextDiffV1,
    DeviceContextHealthV1,
    DeviceContextNetworkV1,
    EnrollmentDeliveryProofV1,
    EnrollmentRequestV1,
    EnrollmentResponseV1,
    GatewayHelloV1,
    GatewayWsEnvelopeV1,
    EndpointPolicyAckV1,
    EndpointPolicyDeliveryV1,
    EndpointPolicyV1,
    AgentUpdateAcknowledgementV1,
    AgentUpdateRecommendationV1,
    AgentUpdateReportV1,
    AdapterListParametersV1,
    AdapterListResultV1,
    UpdateBuildManifestV1,
    UpdateRolloutCreateV1,
    EndpointDiagnosticResultV1,
    EndpointDeviceCapabilitiesV1,
    EndpointDeviceSummaryV1,
    EndpointOperationCreateV1,
    EndpointOperationV1,
    ModuleLabOperationCreateV1,
    ModuleLiveTestRecordV1,
    ModuleLiveTestRecordedV1,
    ModuleCapabilityCatalogV1,
    ModuleOperationCreateV1,
    ModuleOperationDetailV1,
    ModuleOperationV1,
    ModuleSummaryV1,
    ModuleVersionViewV1,
    RouteGetParametersV1,
    RouteGetResultV1,
    ServiceStatusParametersV1,
    ServiceStatusResultV1,
    SecurityEventAckV1,
)
from endpoint_contracts.telemetry_results import TelemetryResultV1
from endpoint_contracts.installation_lifecycle import InstallationEventV1, InstallationEventAckV1
from endpoint_contracts.linux_installation_lifecycle import LinuxInstallationEventV1
from endpoint_contracts.linux_enrollment import LinuxEnrollmentPolicyV1, LinuxPreEnrollmentRequestCreateV1
from endpoint_contracts.linux_support_access import (LinuxSupportRegistration,LinuxSupportRegistrationResult,LinuxSupportPolicy,LinuxSupportPolicyUpdate,LinuxSupportStatusReport)
from endpoint_contracts.support_console import SupportPlatform, LinuxSupportConfiguredPolicy, LinuxSupportAdminStatus
from endpoint_contracts.power_events import PowerEventV1, PowerSourceStatusV1, PowerEventBatchV1, PowerEventAckV1
from endpoint_server.power.routes import router as power_console_router
from endpoint_server.auth.admin_sessions import ADMIN_SESSION_COOKIE
from endpoint_contracts.base import ContractModelV1  # noqa: E402
from endpoint_contracts.device_modules import EndpointDeviceModulesPageV1  # noqa: E402
from endpoint_server.modules.device_catalog_routes import router as device_modules_router  # noqa: E402
from endpoint_contracts.capabilities import module_capability_catalog  # noqa: E402
from endpoint_server.modules.catalog_routes import (  # noqa: E402
    router as module_capability_catalog_router,
)
from endpoint_server.modules.routes import router as modules_router  # noqa: E402
from endpoint_server.modules.execution_routes import router as module_execution_router  # noqa: E402
from endpoint_server.operations.routes import router as operations_router  # noqa: E402
from endpoint_server.operations.cups_routes import router as cups_operations_router  # noqa: E402
from endpoint_server.context.routes import router as context_router  # noqa: E402
from endpoint_server.device_binding.routes import router as device_binding_router  # noqa: E402
from endpoint_contracts.device_binding import (  # noqa: E402
    DeviceBindingCreateV1, DeviceBindingRedeemV1, DeviceBindingChallengeV1, DeviceBindingVerifiedV1, DeviceBindingErrorV1,
)
from endpoint_server.browser_sensor.public_routes import (  # noqa: E402
    router as browser_sensor_public_router,
)
from endpoint_server.updates.admin_routes import router as updates_admin_router  # noqa: E402


_SERVICE_OPERATION_PATHS = (
    "/api/v1/devices/{device_id}/cups/queue-configurations",
    "/api/v1/devices/{device_id}/cups/test-pages",
    "/api/v1/cups-operations/{operation_id}",
    "/api/v1/devices/{device_id}/modules",
    "/api/v1/devices/{device_id}",
    "/api/v1/devices/{device_id}/capabilities",
    "/api/v1/devices/{device_id}/diagnostic-presence",
    "/api/v1/devices/{device_id}/diagnostic-session",
    "/api/v1/devices/{device_id}/operations",
    "/api/v1/operations/{operation_id}",
    "/api/v1/operations/{operation_id}/cancel",
    "/api/v1/devices/{device_id}/module-operations",
    "/api/v1/module-operations/{operation_id}",
    "/api/v1/module-operations/{operation_id}/delivery",
    "/api/v1/module-capabilities",
    "/api/v1/modules",
    "/api/v1/modules/{module_key}",
    "/api/v1/modules/versions",
    "/api/v1/modules/{module_key}/versions/{version}",
    "/api/v1/modules/{module_key}/versions/{version}/validate",
    "/api/v1/modules/{module_key}/versions/{version}/lab-operations/{device_id}",
    "/api/v1/modules/{module_key}/versions/{version}/live-tests/{operation_id}",
    "/api/v1/modules/{module_key}/versions/{version}/accept-labs",
    "/api/v1/modules/{module_key}/versions/{version}/publish",
    "/api/v1/modules/{module_key}/versions/{version}/deprecate",
)

_SERVICE_CONTEXT_PATHS = (
    "/api/v1/certificate-inventory/scopes",
    "/api/v1/certificate-inventory/snapshots/{snapshot_id}/entries",
    "/api/v1/devices",
    "/api/v1/devices/context-summary",
    "/api/v1/devices/network-identities",
    "/api/v1/devices/{device_id}/context",
    "/api/v1/devices/{device_id}/context/snapshots",
    "/api/v1/devices/{device_id}/context/collections",
    "/api/v1/context/collections/{collection_id}",
    "/api/v1/devices/{device_id}/context/snapshots/compare",
)

_PUBLIC_BROWSER_RELEASE_PATHS = (
    "/api/v1/browser-sensor/update.xml",
    "/api/v1/browser-sensor/releases/{version}/sensor.crx",
    "/api/v1/browser-sensor/releases/{version}/release.json",
)


LINUX_SUPPORT_MODELS = {
    "linux-support-registration.json":LinuxSupportRegistration,
    "linux-support-registration-result.json":LinuxSupportRegistrationResult,
    "linux-support-policy.json":LinuxSupportPolicy,
    "linux-support-policy-update.json":LinuxSupportPolicyUpdate,
    "linux-support-status-report.json":LinuxSupportStatusReport,
    "support-platform.json":SupportPlatform,
    "linux-support-admin-status.json":LinuxSupportAdminStatus,
    "linux-support-configured-policy.json":LinuxSupportConfiguredPolicy,
}

PUBLIC_MODELS: dict[str, type[ContractModelV1]] = {
    "linux-enrollment-policy-v1.json": LinuxEnrollmentPolicyV1,
    "linux-pre-enrollment-request-create-v1.json": LinuxPreEnrollmentRequestCreateV1,
    "endpoint-linux-installation-event-v1.json": LinuxInstallationEventV1,
    "endpoint-installation-event-v1.json": InstallationEventV1,
    "endpoint-installation-event-ack-v1.json": InstallationEventAckV1,
    'power-event-v1.json': PowerEventV1,
    'power-source-status-v1.json': PowerSourceStatusV1,
    'power-event-batch-v1.json': PowerEventBatchV1,
    'power-event-ack-v1.json': PowerEventAckV1,
    "endpoint-device-modules-v1.json": EndpointDeviceModulesPageV1,
    "device-binding-error-v1.json": DeviceBindingErrorV1,
    "device-binding-create-v1.json": DeviceBindingCreateV1,
    "device-binding-redeem-v1.json": DeviceBindingRedeemV1,
    "device-binding-challenge-v1.json": DeviceBindingChallengeV1,
    "device-binding-verified-v1.json": DeviceBindingVerifiedV1,
    "activity-observation-v1.json": ActivityObservationV1,
    "device_context_activity_v1.json": DeviceContextActivityV1,
    "device-identity-v1.json": DeviceIdentityV1,
    "agent-session-v1.json": AgentSessionV1,
    "enrollment-request-v1.json": EnrollmentRequestV1,
    "enrollment-response-v1.json": EnrollmentResponseV1,
    "agent-enrollment-request-v1.json": AgentEnrollmentRequestV1,
    "agent-enrollment-delivery-v1.json": AgentEnrollmentDeliveryV1,
    "enrollment-delivery-proof-v1.json": EnrollmentDeliveryProofV1,
    "device-credential-rotation-v1.json": DeviceCredentialRotationV1,
    "agent-command-v1.json": AgentCommandV1,
    "route-get-parameters-v1.json": RouteGetParametersV1,
    "route-get-result-v1.json": RouteGetResultV1,
    "adapter-list-parameters-v1.json": AdapterListParametersV1,
    "adapter-list-result-v1.json": AdapterListResultV1,
    "service-status-parameters-v1.json": ServiceStatusParametersV1,
    "service-status-result-v1.json": ServiceStatusResultV1,
    "agent-command-ack-v1.json": AgentCommandAckV1,
    "agent-result-v1.json": AgentResultV1,
    "agent-heartbeat-v1.json": AgentHeartbeatV1,
    "agent-build-recommendation-v1.json": AgentBuildRecommendationV1,
    "update-build-manifest-v1.json": UpdateBuildManifestV1,
    "update-rollout-v1.json": UpdateRolloutCreateV1,
    "agent-update-recommendation-v1.json": AgentUpdateRecommendationV1,
    "agent-update-ack-v1.json": AgentUpdateAcknowledgementV1,
    "agent-update-report-v1.json": AgentUpdateReportV1,
    "device_context_baseline_v1.json": DeviceContextBaselineV1,
    "device_context_health_v1.json": DeviceContextHealthV1,
    "device_context_network_v1.json": DeviceContextNetworkV1,
    "device_context_diagnostic_v1.json": DeviceContextDiagnosticV1,
    "device_context_diff_v1.json": DeviceContextDiffV1,
    "endpoint-operation-create-v1.json": EndpointOperationCreateV1,
    "endpoint-device-summary-v1.json": EndpointDeviceSummaryV1,
    "endpoint-device-capabilities-v1.json": EndpointDeviceCapabilitiesV1,
    "endpoint-operation-v1.json": EndpointOperationV1,
    "endpoint-operation-diagnostic-result-v1.json": EndpointDiagnosticResultV1,
    "endpoint-module-lab-operation-create-v1.json": ModuleLabOperationCreateV1,
    "endpoint-module-live-test-record-v1.json": ModuleLiveTestRecordV1,
    "endpoint-module-live-test-recorded-v1.json": ModuleLiveTestRecordedV1,
    "endpoint-module-operation-create-v1.json": ModuleOperationCreateV1,
    "endpoint-module-operation-v1.json": ModuleOperationV1,
    "endpoint-module-operation-detail-v1.json": ModuleOperationDetailV1,
    "endpoint-module-summary-v1.json": ModuleSummaryV1,
    "endpoint-module-version-view-v1.json": ModuleVersionViewV1,
    "module-capability-catalog-v1.json": ModuleCapabilityCatalogV1,
}

GATEWAY_WS_MODELS: dict[str, type[BaseModel]] = {
    "agent_hello_v1.json": AgentHelloV1,
    "gateway_hello_v1.json": GatewayHelloV1,
    "gateway_ws_envelope_v1.json": GatewayWsEnvelopeV1,
    "endpoint_policy_v1.json": EndpointPolicyV1,
    "endpoint_policy_delivery_v1.json": EndpointPolicyDeliveryV1,
    "endpoint_policy_ack_v1.json": EndpointPolicyAckV1,
    "agent_security_event_batch_v1.json": AgentSecurityEventBatchV1,
    "security_event_ack_v1.json": SecurityEventAckV1,
    "telemetry_result_v1.json": TelemetryResultV1,
}

FIXTURES: dict[str, dict[str, Any]] = {
    "endpoint-linux-installation-event-v1.json": {
        "schema_version":"endpoint_linux_installation_event_v1",
        "device_id":"11111111-1111-4111-8111-111111111111",
        "event_id":"22222222-2222-4222-8222-222222222222",
        "generation_id":"33333333-3333-4333-8333-333333333333",
        "sequence":1,"previous_event_id":None,"action":"installed","occurred_at":"2026-11-07T12:00:00Z",
        "native":{"version":"3.2.178","source_revision":"a"*40,
            "core_nevra":"endpoint-agent-core-fixture-3.2.178-alt1.x86_64","core_rpm_sha256":"b"*64,
            "user_sensor_nevra":None,"user_sensor_rpm_sha256":None,"exit_code":0},
        "cleanup":{"support":"complete","browser":"complete"},
    },
    "endpoint-installation-event-v1.json": {
        "schema_version": "endpoint_installation_event_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "event_id": "22222222-2222-4222-8222-222222222222",
        "generation_id": "33333333-3333-4333-8333-333333333333",
        "sequence": 1, "previous_event_id": None, "action": "installed",
        "occurred_at": "2026-11-07T12:00:00Z",
        "native": {"version": "3.2.177", "product_code": "{44444444-4444-4444-8444-444444444444}",
            "source_revision": "a" * 40, "msi_sha256": "b" * 64, "exit_code": 0},
        "cleanup": {"support": "not_applicable", "browser": "not_applicable"},
    },
    "endpoint-installation-event-ack-v1.json": {
        "schema_version": "endpoint_installation_event_ack_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "event_id": "22222222-2222-4222-8222-222222222222",
        "generation_id": "33333333-3333-4333-8333-333333333333",
        "sequence": 1, "state": "installed", "received_at": "2026-11-07T12:00:01Z",
    },
    "module-capability-catalog-v1.json": module_capability_catalog().model_dump(
        mode="json"
    ),
    "device-identity-v1.json": {
        "schema_version": "device_identity_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "platform": "linux",
        "hardware_fingerprint": "sha256:fixture-hardware-fingerprint-01",
    },
    "agent-session-v1.json": {
        "schema_version": "agent_session_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "session_id": "22222222-2222-4222-8222-222222222222",
        "issued_at": "2026-07-28T12:00:00Z",
        "expires_at": "2026-07-28T12:05:00Z",
    },
    "enrollment-request-v1.json": {
        "schema_version": "enrollment_request_v1",
        "platform": "linux",
        "hardware_fingerprint": "sha256:fixture-hardware-fingerprint-01",
        "installation_id": "fixture-installation-01",
        "requested_at": "2026-07-28T12:00:00Z",
    },
    "enrollment-response-v1.json": {
        "schema_version": "enrollment_response_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "policy_id": "fixture-policy-01",
        "enrollment_receipt": "fixture-receipt-01",
        "issued_at": "2026-07-28T12:00:00Z",
    },
    "agent-command-v1.json": {
        "schema_version": "agent_command_v1",
        "command_id": "33333333-3333-4333-8333-333333333333",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "capability": "agent.status.read",
        "parameters": {"include": ["version", "uptime"]},
        "requested_by_service": "fixture-service",
        "idempotency_key": "fixture-command-01",
        "created_at": "2026-07-28T12:00:00Z",
        "deadline_at": "2026-07-28T12:05:00Z",
        "correlation": {
            "schema_version": "command_correlation_v1",
            "request_id": "44444444-4444-4444-8444-444444444444",
        },
    },
    "route-get-parameters-v1.json": {
        "schema_version": "route_get_parameters_v1",
        "target": "router.example.test",
        "port": 443,
        "family": "ipv4",
        "timeout_ms": 1000,
    },
    "route-get-result-v1.json": {
        "schema_version": "route_get_result_v1",
        "target": "router.example.test",
        "resolved_ip": "10.20.0.15",
        "family": "ipv4",
        "port": 443,
        "source_ip": "10.20.0.20",
        "interface_name": "eth0",
        "strategy": "udp_socket_inference",
        "status": "succeeded",
        "error_code": None,
        "collected_at": "2026-08-28T00:00:00Z",
    },
    "adapter-list-parameters-v1.json": {
        "schema_version": "adapter_list_parameters_v1",
    },
    "adapter-list-result-v1.json": {
        "schema_version": "adapter_list_result_v1",
        "adapters": [
            {
                "name": "eth0",
                "state": "up",
                "kind": "ethernet",
                "primary": True,
                "ipv4_addresses": ["10.20.0.20"],
                "ipv6_addresses": ["2001:db8::20"],
                "mtu": 1500,
                "speed_mbps": 1000,
            }
        ],
        "adapter_count": 1,
        "up_count": 1,
        "status": "succeeded",
        "error_code": None,
        "collected_at": "2026-08-28T00:00:00Z",
    },
    "service-status-parameters-v1.json": {
        "schema_version": "service_status_parameters_v1",
        "service_key": "endpoint_agent",
    },
    "service-status-result-v1.json": {
        "schema_version": "service_status_result_v1",
        "service_key": "endpoint_agent",
        "installed": True,
        "state": "running",
        "start_mode": "automatic",
        "status": "succeeded",
        "error_code": None,
        "collected_at": "2026-08-28T00:00:00Z",
    },
    "agent-command-ack-v1.json": {
        "schema_version": "agent_command_ack_v1",
        "command_id": "33333333-3333-4333-8333-333333333333",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "status": "acknowledged",
        "acknowledged_at": "2026-07-28T12:00:00Z",
        "message": "Fixture command acknowledged.",
    },
    "agent-result-v1.json": {
        "schema_version": "agent_result_v1",
        "command_id": "33333333-3333-4333-8333-333333333333",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "status": "succeeded",
        "result_items": [{"summary": "Fixture status result."}],
        "message": "Fixture command completed.",
        "completed_at": "2026-07-28T12:00:00Z",
    },
    "agent-heartbeat-v1.json": {
        "schema_version": "agent_heartbeat_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "platform": "linux",
        "agent_version": "1.2.3-fixture",
        "reported_at": "2026-07-28T12:00:00Z",
    },
    "agent-build-recommendation-v1.json": {
        "schema_version": "agent_build_recommendation_v1",
        "version": "1.2.3-fixture",
        "platform": "linux",
        "artifact_path": "agent/linux/endpoint-agent-1.2.3-fixture.tar.gz",
        "artifact_size_bytes": 1024,
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "minimum_launcher_version": "1.0.0",
        "channel": "stable",
        "archive_type": "tar.gz",
        "issued_at": "2026-07-28T12:00:00Z",
    },
    "update-build-manifest-v1.json": {
        "schema_version": "update_build_manifest_v1",
        "build_identifier": "endpoint-agent-linux-1.2.3",
        "version": "1.2.3",
        "platform": "linux_amd64",
        "channel": "stable",
        "artifact_url": "https://releases.example.test/endpoint-agent-1.2.3.tar.gz",
        "artifact_name": "endpoint-agent-1.2.3.tar.gz",
        "archive_type": "tar.gz",
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "size": 1024,
        "release_notes": "Fixture release notes.",
    },
    "update-rollout-v1.json": {
        "schema_version": "update_rollout_v1",
        "build_identifier": "endpoint-agent-linux-1.2.3",
        "mode": "canary",
        "device_ids": ["11111111-1111-4111-8111-111111111111"],
        "reason": "Fixture canary rollout.",
    },
    "agent-update-recommendation-v1.json": {
        "schema_version": "agent_update_recommendation_v1",
        "operation_id": "44444444-4444-4444-8444-444444444444",
        "build_identifier": "endpoint-agent-linux-1.2.3",
        "version": "1.2.3",
        "platform": "linux_amd64",
        "channel": "stable",
        "artifact_url": "https://releases.example.test/endpoint-agent-1.2.3.tar.gz",
        "artifact_name": "endpoint-agent-1.2.3.tar.gz",
        "archive_type": "tar.gz",
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "size": 1024,
        "reason": "Fixture canary rollout.",
    },
    "agent-update-ack-v1.json": {
        "schema_version": "agent_update_ack_v1",
        "status": "scheduled",
    },
    "agent-update-report-v1.json": {
        "schema_version": "agent_update_report_v1",
        "report_key": "report-fixture-01",
        "status": "applied",
        "reported_version": "1.2.3",
        "safe_code": "post_restart_handshake",
    },
    "endpoint-module-operation-create-v1.json": {
        "schema_version": "endpoint_module_operation_create_v1",
        "module_key": "network.basic.check",
        "version": "1.0.0",
        "inputs": {"target": "probe.example.test"},
    },
    "endpoint-module-lab-operation-create-v1.json": {
        "schema_version": "endpoint_module_lab_operation_create_v1",
        "inputs": {"target": "probe.example.test"},
    },
    "endpoint-module-live-test-record-v1.json": {
        "schema_version": "module_live_test_record_v1",
    },
    "endpoint-module-live-test-recorded-v1.json": {
        "schema_version": "module_live_test_recorded_v1",
        "module_key": "network.basic.check",
        "version": "1.0.0",
        "platform": "linux_amd64",
        "status": "passed",
        "tested_at": "2026-08-26T12:00:00Z",
    },
    "endpoint-module-operation-v1.json": {
        "schema_version": "endpoint_module_operation_v1",
        "operation_id": "22222222-2222-4222-8222-222222222222",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "module_key": "network.basic.check",
        "version": "1.0.0",
        "status": "succeeded",
        "created_at": "2026-08-09T11:59:00Z",
        "deadline_at": "2026-08-09T12:30:00Z",
        "completed_at": "2026-08-09T12:00:00Z",
    },
    "endpoint-module-operation-detail-v1.json": {
        "schema_version": "endpoint_module_operation_v1",
        "operation_id": "22222222-2222-4222-8222-222222222222",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "module_key": "network.basic.check",
        "version": "1.0.0",
        "status": "succeeded",
        "created_at": "2026-08-09T11:59:00Z",
        "deadline_at": "2026-08-09T12:30:00Z",
        "completed_at": "2026-08-09T12:00:00Z",
        "expected_step_count": 1,
        "steps": [
            {
                "sequence": 0,
                "capability": "dns.resolve",
                "status": "succeeded",
                "error_code": None,
                "safe_result": {
                    "schema_version": "dns_resolve_result_v1",
                    "target": "probe.example.test",
                    "canonical_name": None,
                    "addresses": [],
                    "address_count": 0,
                    "status": "succeeded",
                    "error_code": None,
                    "collected_at": "2026-08-09T12:00:00Z",
                },
            }
        ],
    },
    "endpoint-module-summary-v1.json": {
        "module_key": "network.basic.check",
        "display_name": "Fixture network check",
    },
    "endpoint-module-version-view-v1.json": {
        "module_key": "network.basic.check",
        "display_name": "Fixture network check",
        "version": "1.0.0",
        "state": "published",
        "recipe": {
            "schema_version": "endpoint_recipe_module_v1",
            "module_key": "network.basic.check",
            "supported_platforms": ["linux_amd64"],
            "inputs": [{"name": "target", "value_type": "string"}],
            "steps": [
                {
                    "step_id": "dns",
                    "capability": "dns.resolve",
                    "parameters": {
                        "target": {"kind": "input", "name": "target"},
                        "family": {"kind": "literal", "value": "any"},
                    },
                }
            ],
        },
    },
}

GATEWAY_WS_FIXTURES: dict[str, dict[str, Any]] = {
    "agent_hello_v1.json": {
        "schema_version": "agent_hello_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "agent_instance_id": "22222222-2222-4222-8222-222222222222",
        "agent_version": "4.0.0",
        "launcher_version": "2.1.0",
        "platform": "linux_amd64",
        "boot_id": "fixture-boot-01",
        "capabilities": [
            "context.baseline.collect",
            "context.health.collect",
        ],
        "last_result_sequence": 7,
        "last_policy_revision": 11,
    },
    "gateway_hello_v1.json": {
        "schema_version": "gateway_hello_v1",
        "session_id": "33333333-3333-4333-8333-333333333333",
        "heartbeat_interval_seconds": 30,
        "maximum_message_bytes": 65536,
        "policy_revision": 12,
        "effective_capabilities": ["context.baseline.collect"],
        "server_time": "2026-08-01T07:30:00Z",
    },
    "gateway_ws_envelope_v1.json": {
        "schema_version": "gateway_ws_envelope_v1",
        "kind": "command",
        "sequence": 1,
        "payload": {
            "schema_version": "agent_command_v1",
            "command_id": "44444444-4444-4444-8444-444444444444",
            "device_id": "11111111-1111-4111-8111-111111111111",
            "capability": "context.baseline.collect",
            "parameters": {},
            "requested_by_service": "endpoint-gateway",
            "idempotency_key": "gateway-command-01",
            "created_at": "2026-08-01T07:30:00Z",
            "deadline_at": "2026-08-01T07:35:00Z",
        },
    },
}

ENDPOINT_OPERATION_FIXTURES: dict[Path, dict[str, Any]] = {
    Path("endpoint-device-summary-v1.json"): {
        "schema_version": "endpoint_device_summary_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "display_name": "Fixture endpoint",
        "retired": False,
        "last_seen_at": "2026-08-09T12:00:00Z",
    },
    Path("endpoint-device-capabilities-v1.json"): {
        "schema_version": "endpoint_device_capabilities_v1",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "capabilities": [
            {
                "capability": "context.diagnostic.collect",
                "available": True,
                "transport": "gateway_wss",
                "risk": "read_only",
                "consent_required": False,
                "parameter_schema_version": "diagnostic_collection_parameters_v1",
            }
        ],
    },
    Path("endpoint-operation-create-v1.json"): {
        "schema_version": "endpoint_operation_create_v1",
        "capability": "context.diagnostic.collect",
        "parameters": {"reason": "Fixture diagnostic request."},
    },
    Path("endpoint-operation-v1.json"): {
        "schema_version": "endpoint_operation_v1",
        "operation_id": "22222222-2222-4222-8222-222222222222",
        "device_id": "11111111-1111-4111-8111-111111111111",
        "capability": "context.diagnostic.collect",
        "status": "succeeded",
        "created_at": "2026-08-09T11:59:00Z",
        "deadline_at": "2026-08-09T12:30:00Z",
        "completed_at": "2026-08-09T12:00:00Z",
        "result_available": True,
        "warnings": ["redaction_applied"],
    },
    Path("endpoint-operation-diagnostic-result-v1.json"): {
        "schema_version": "endpoint_diagnostic_result_v1",
        "profile": "diagnostic_v1",
        "collected_at": "2026-08-09T12:00:00Z",
        "reason": "Fixture diagnostic request.",
        "warnings": ["redaction_applied"],
        "processes": [{"name": "fixture-process", "state": "running"}],
        "log_excerpt": "Fixture redacted diagnostic excerpt.",
    },
    Path("invalid/endpoint-operation-create-url-reason-v1.json"): {
        "schema_version": "endpoint_operation_create_v1",
        "capability": "context.diagnostic.collect",
        "parameters": {"reason": "https://untrusted.example.test/run"},
    },
}

GENERATED_ARTIFACT_DIRECTORIES = (
    Path("contracts/jsonschema"),
    Path("contracts/openapi"),
    Path("tests/fixtures/contracts"),
    Path("tests/fixtures/gateway_ws"),
    Path("tests/fixtures/endpoint_operations"),
)

_PLAIN_YAML_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
UTC_NORMALIZATION_COMMENT = (
    "model-only UTC normalization: timezone-aware values are normalized to UTC."
)


def _json_document(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _yaml_scalar(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise TypeError(f"unsupported YAML scalar type: {type(value)!r}")


def _yaml_key(value: object) -> str:
    if isinstance(value, str) and _PLAIN_YAML_KEY.fullmatch(value):
        return value
    return _yaml_scalar(value)


def _yaml_document(value: object, *, indent: int = 0) -> str:
    prefix = " " * indent
    if isinstance(value, Mapping):
        if not value:
            return f"{prefix}{{}}\n"
        lines: list[str] = []
        for key, child in value.items():
            rendered_key = _yaml_key(key)
            if isinstance(child, Mapping) or isinstance(child, list):
                if not child:
                    lines.append(
                        f"{prefix}{rendered_key}: {{}}"
                        if isinstance(child, Mapping)
                        else f"{prefix}{rendered_key}: []"
                    )
                else:
                    lines.append(f"{prefix}{rendered_key}:")
                    lines.extend(
                        _yaml_document(child, indent=indent + 2)
                        .rstrip("\n")
                        .splitlines()
                    )
            else:
                lines.append(f"{prefix}{rendered_key}: {_yaml_scalar(child)}")
        return "\n".join(lines) + "\n"
    if isinstance(value, list):
        if not value:
            return f"{prefix}[]\n"
        lines = []
        for child in value:
            if isinstance(child, Mapping) or isinstance(child, list):
                if not child:
                    lines.append(
                        f"{prefix}- {{}}"
                        if isinstance(child, Mapping)
                        else f"{prefix}- []"
                    )
                else:
                    lines.append(f"{prefix}-")
                    lines.extend(
                        _yaml_document(child, indent=indent + 2)
                        .rstrip("\n")
                        .splitlines()
                    )
            else:
                lines.append(f"{prefix}- {_yaml_scalar(child)}")
        return "\n".join(lines) + "\n"
    return f"{prefix}{_yaml_scalar(value)}\n"


def _rewrite_local_definition_references(
    value: object, reference_map: Mapping[str, str]
) -> object:
    if isinstance(value, dict):
        return {
            key: reference_map.get(child, child)
            if key == "$ref" and isinstance(child, str)
            else _rewrite_local_definition_references(child, reference_map)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            _rewrite_local_definition_references(child, reference_map)
            for child in value
        ]
    return value


def _annotate_model_only_timestamp_normalization(value: object) -> object:
    if isinstance(value, dict):
        annotated = {
            key: _annotate_model_only_timestamp_normalization(child)
            for key, child in value.items()
        }
        if annotated.get("format") == "date-time":
            annotated["$comment"] = UTC_NORMALIZATION_COMMENT
        return annotated
    if isinstance(value, list):
        return [_annotate_model_only_timestamp_normalization(child) for child in value]
    return value


def _openapi_component_schemas(
    schemas: Mapping[str, dict[str, Any]],
) -> dict[str, object]:
    components: dict[str, object] = {}
    for filename, model in PUBLIC_MODELS.items():
        component_name = model.__name__
        schema = json.loads(json.dumps(schemas[filename]))
        definitions = schema.pop("$defs", {})
        reference_map = {
            f"#/$defs/{definition_name}": (
                f"#/components/schemas/{component_name}__{definition_name}"
            )
            for definition_name in definitions
        }
        components[component_name] = _rewrite_local_definition_references(
            schema, reference_map
        )
        for definition_name, definition in definitions.items():
            components[f"{component_name}__{definition_name}"] = (
                _rewrite_local_definition_references(definition, reference_map)
            )
    return components


def _json_content(component_name: str) -> dict[str, object]:
    return {
        "application/json": {
            "schema": {"$ref": f"#/components/schemas/{component_name}"}
        }
    }


def _service_operation_openapi() -> dict[str, object]:
    """Generate published service paths/components from the runtime routers."""
    application = FastAPI()
    from endpoint_server.support_access.routes import agent_router as support_agent_router
    application.include_router(support_agent_router)
    from endpoint_server.setup_updates.routes import agent_router as setup_agent_router
    application.include_router(setup_agent_router)
    from endpoint_server.support_access.linux_routes import agent_router as linux_support_agent,admin_router as linux_support_admin
    from endpoint_server.installation_lifecycle.linux_routes import router as linux_installation
    application.include_router(linux_support_agent)
    application.include_router(linux_support_admin)
    from endpoint_server.support_access.discovery import router as support_platform_router
    application.include_router(support_platform_router)
    application.include_router(linux_installation)
    from endpoint_server.enrollment.linux_request_routes import router as linux_enrollment
    application.include_router(linux_enrollment)
    from endpoint_server.enrollment.ubuntu_requests import router as ubuntu_enrollment
    application.include_router(ubuntu_enrollment)
    from endpoint_server.enrollment.inventory_receipt_routes import router as inventory_receipts
    application.include_router(inventory_receipts)
    from endpoint_server.installation_lifecycle.routes import router as installation_router
    application.include_router(installation_router)
    application.include_router(operations_router)
    application.include_router(cups_operations_router)
    application.include_router(modules_router)
    application.include_router(device_modules_router)
    application.include_router(module_capability_catalog_router)
    application.include_router(module_execution_router)
    application.include_router(context_router)
    from endpoint_server.certificates.reader import router as certificate_router
    application.include_router(certificate_router)
    application.include_router(device_binding_router)
    application.include_router(browser_sensor_public_router)
    generated = application.openapi()
    # Admin sessions are authenticated from Request by the shared dependency,
    # so explicitly publish the same cookie/CSRF boundary as other Console APIs.
    generated['components'].setdefault('securitySchemes',{})['LinuxSupportAdminCookie']={
        'type':'apiKey','in':'cookie','name':ADMIN_SESSION_COOKIE,
        'description':'Authenticated administrator session. Mutations require updates:write and X-CSRF-Token.'}
    for path,operations in generated['paths'].items():
        if path.startswith('/api/admin/support-access/linux/') or path == '/api/admin/support-access/devices/{device_id}/platform':
            for method,operation in operations.items():
                operation['security']=[{'LinuxSupportAdminCookie':[]}]
                if method!='get':
                    operation.setdefault('parameters',[]).append({'name':'X-CSRF-Token','in':'header',
                        'required':True,'schema':{'type':'string'}})
    return {
        "paths": {
            path: generated["paths"][path]
            for path in (*_SERVICE_OPERATION_PATHS, *_SERVICE_CONTEXT_PATHS, *_PUBLIC_BROWSER_RELEASE_PATHS,
                         '/api/v1/enrollment/installation-assignments',
                         '/api/v1/enrollment/installation-receipts/lookup',
                         '/api/v1/enrollment/linux/requests',
                         '/api/v1/enrollment/linux/requests/{request_id}/status',
                         '/api/v1/enrollment/linux/requests/{request_id}/claim',
                         '/api/v1/enrollment/ubuntu/requests',
                         '/api/v1/enrollment/debian/requests',
                         '/agent/v1/installation/linux/events',
                         '/agent/v1/support-access/linux/register','/agent/v1/support-access/linux/policy',
                         '/agent/v1/support-access/linux/status','/agent/v1/support-access/linux/unregister',
                         '/api/admin/support-access/linux/devices/{device_id}',
                         '/api/admin/support-access/devices/{device_id}/platform',
                         '/api/admin/support-access/linux/devices/{device_id}/policy',
                         '/api/admin/support-access/linux/devices/{device_id}/revoke',
                         '/api/admin/support-access/linux/devices/{device_id}/reset-registration',
                         '/api/admin/support-access/linux/devices/{device_id}/verify-access',
                         "/api/v1/device-binding/challenges", "/api/v1/device-binding/challenges/redeem",
                         '/agent/v1/installation-events','/agent/v1/support-access/register',
                         '/agent/v1/support-access/register-accepted-upgrade','/agent/v1/support-access/policy',
                         '/agent/v1/setup-updates/support-install-result',
                         '/agent/v1/support-access/setup-observer-tls',
                         '/agent/v1/support-access/status','/agent/v1/support-access/unregister')
        },
        "components": generated["components"],
    }


def _admin_cancellation_openapi(*, power: bool = False) -> dict[str, object]:
    """Publish separate update and console artifacts with reachable schema closure."""
    application = FastAPI()
    application.include_router(power_console_router if power else updates_admin_router)
    generated = application.openapi()
    selected_paths=('/api/admin/console/devices/{device_id}/power',) if power else (
        "/api/admin/updates/rollouts/{rollout_id}/cancellation-context",
        "/api/admin/updates/rollouts/{rollout_id}/cancel",
        "/api/admin/updates/rollouts/{rollout_id}/unrequested-cancellation-context",
        "/api/admin/updates/rollouts/{rollout_id}/cancel-unrequested",
    )
    paths = {path: generated['paths'][path] for path in selected_paths}

    def references(value):
        if isinstance(value, dict):
            if "$ref" in value:
                yield value["$ref"].rsplit("/", 1)[1]
            for child in value.values():
                yield from references(child)
        elif isinstance(value, list):
            for child in value:
                yield from references(child)

    required = set(references(paths))
    schemas = {}
    while required:
        name = min(required)
        required.remove(name)
        schemas[name] = generated["components"]["schemas"][name]
        required.update(set(references(schemas[name])) - schemas.keys())
    if power:
        for methods in paths.values():
            for operation in methods.values():
                operation['security']=[{'ConsoleAdminCookie':[]}]
        return {'openapi':generated['openapi'],'info':{'title':'Endpoint Platform Console Power','version':'v1'},
            'paths':paths,'components':{'schemas':schemas,'securitySchemes':{
                'ConsoleAdminCookie':{'type':'apiKey','in':'cookie','name':ADMIN_SESSION_COOKIE}}}}
    return {"openapi": generated["openapi"],
        "info": {"title": "Endpoint Platform Console Power" if power else "Endpoint Platform Update Administration", "version": "v1"},
        "paths": paths, "components": {"schemas": schemas, "securitySchemes": {
            "UpdateAdminCookie": generated["components"]["securitySchemes"]["UpdateAdminCookie"]}}}


def _agent_http_paths() -> dict[str, object]:
    bearer_security = [{"AgentBearer": []}]
    return {
        "/agent/v1/enroll": {
            "post": {
                "security": bearer_security,
                "requestBody": {
                    "required": True,
                    "content": _json_content("AgentEnrollmentRequestV1"),
                },
                "responses": {
                    "200": {
                        "description": "Recovered committed enrollment delivery",
                        "content": _json_content("AgentEnrollmentDeliveryV1"),
                    },
                    "201": {
                        "description": "Created enrollment delivery",
                        "content": _json_content("AgentEnrollmentDeliveryV1"),
                    },
                },
            }
        },
        "/agent/v1/enroll/retry": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": _json_content("EnrollmentDeliveryProofV1"),
                },
                "responses": {
                    "200": {
                        "description": "Recovered unacknowledged delivery",
                        "content": _json_content("AgentEnrollmentDeliveryV1"),
                    }
                },
            }
        },
        "/agent/v1/enroll/ack": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": _json_content("EnrollmentDeliveryProofV1"),
                },
                "responses": {
                    "204": {"description": "Enrollment delivery acknowledged"}
                },
            }
        },
        "/agent/v1/credentials/rotate": {
            "post": {
                "security": bearer_security,
                "responses": {
                    "201": {
                        "description": "Created pending device credential",
                        "content": _json_content("DeviceCredentialRotationV1"),
                    }
                },
            }
        },
        "/agent/v1/credentials/activate": {
            "post": {
                "security": bearer_security,
                "responses": {"204": {"description": "Pending credential activated"}},
            }
        },
        "/agent/v1/updates/recommendation": {
            "get": {
                "security": bearer_security,
                "parameters": [
                    {
                        "name": "platform",
                        "in": "query",
                        "required": True,
                        "schema": {
                            "type": "string",
                            "enum": ["linux_amd64", "windows_amd64"],
                        },
                    },
                    {
                        "name": "channel",
                        "in": "query",
                        "required": True,
                        "schema": {
                            "type": "string",
                            "enum": ["stable", "canary"],
                        },
                    },
                ],
                "responses": {
                    "200": {
                        "description": "Active update recommendation",
                        "content": _json_content("AgentUpdateRecommendationV1"),
                    },
                    "204": {"description": "No active update assignment"},
                },
            }
        },
        "/agent/v1/updates/{operation_id}/ack": {
            "post": {
                "security": bearer_security,
                "parameters": [
                    {
                        "name": "operation_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "format": "uuid"},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": _json_content("AgentUpdateAcknowledgementV1"),
                },
                "responses": {
                    "204": {"description": "Update acknowledgement recorded"}
                },
            }
        },
        "/agent/v1/updates/{operation_id}/reports": {
            "post": {
                "security": bearer_security,
                "parameters": [
                    {
                        "name": "operation_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "format": "uuid"},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": _json_content("AgentUpdateReportV1"),
                },
                "responses": {"200": {"description": "Update report recorded"}},
            }
        },
    }


def render_artifacts(output_root: Path) -> dict[Path, str]:
    """Return every generated artifact without writing to *output_root*."""
    _ = output_root
    rendered: dict[Path, str] = {}
    schemas = {
        filename: _annotate_model_only_timestamp_normalization(
            model.model_json_schema()
        )
        for filename, model in PUBLIC_MODELS.items()
    }
    for filename, schema in schemas.items():
        rendered[Path("contracts/jsonschema") / filename] = _json_document(schema)

    for filename, model in LINUX_SUPPORT_MODELS.items():
        rendered[Path("contracts/jsonschema") / filename] = _json_document(model.model_json_schema())

    gateway_ws_schemas = {
        filename: _annotate_model_only_timestamp_normalization(
            model.model_json_schema()
        )
        for filename, model in GATEWAY_WS_MODELS.items()
    }
    for filename, schema in gateway_ws_schemas.items():
        rendered[Path("contracts/jsonschema") / filename] = _json_document(schema)

    service_operation_openapi = _service_operation_openapi()
    component_schemas = _openapi_component_schemas(schemas)
    for component_name, component_schema in service_operation_openapi["components"][
        "schemas"
    ].items():
        component_schemas.setdefault(component_name, component_schema)
    openapi = {
        "openapi": "3.1.0",
        "info": {"title": "Endpoint Platform API", "version": "v1"},
        "paths": {
            **_agent_http_paths(),
            **service_operation_openapi["paths"],
        },
        "components": {
            "schemas": component_schemas,
            "securitySchemes": {
                "AgentBearer": {
                    "type": "http",
                    "scheme": "bearer",
                },
                'SupportBearer': {'type':'http','scheme':'bearer','description':'Independent device-bound support policy bearer'},
                **service_operation_openapi["components"]["securitySchemes"],
            },
        },
    }
    rendered[Path("contracts/openapi/endpoint-platform-v1.yaml")] = _yaml_document(
        openapi
    )
    rendered[Path("contracts/openapi/endpoint-platform-admin-v1.yaml")] = _yaml_document(
        _admin_cancellation_openapi()
    )
    rendered[Path('contracts/openapi/endpoint-platform-console-power-v1.yaml')] = _yaml_document(
        _admin_cancellation_openapi(power=True)
    )
    from tools.contracts.worktime_contract import worktime_openapi
    rendered[Path('contracts/openapi/endpoint-platform-worktime-v1.yaml')] = _yaml_document(worktime_openapi())

    for filename, fixture in FIXTURES.items():
        rendered[Path("tests/fixtures/contracts") / filename] = _json_document(fixture)
    for filename, fixture in GATEWAY_WS_FIXTURES.items():
        rendered[Path("tests/fixtures/gateway_ws") / filename] = _json_document(fixture)
    for relative_path, fixture in ENDPOINT_OPERATION_FIXTURES.items():
        rendered[Path("tests/fixtures/endpoint_operations") / relative_path] = (
            _json_document(fixture)
        )
    return rendered


def _write_artifacts(output_root: Path, artifacts: Mapping[Path, str]) -> None:
    for relative_path, content in artifacts.items():
        destination = output_root / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("w", encoding="utf-8", newline="\n") as output:
            output.write(content)


def _check_artifacts(output_root: Path, artifacts: Mapping[Path, str]) -> bool:
    matches = True
    for relative_path, expected in artifacts.items():
        destination = output_root / relative_path
        actual = (
            destination.read_text(encoding="utf-8") if destination.exists() else None
        )
        if actual != expected:
            print(
                f"outdated generated artifact: {relative_path.as_posix()}",
                file=sys.stderr,
            )
            matches = False
    expected_paths = set(artifacts)
    for artifact_directory in GENERATED_ARTIFACT_DIRECTORIES:
        directory = output_root / artifact_directory
        if not directory.exists():
            continue
        for destination in directory.rglob("*"):
            if not destination.is_file():
                continue
            relative_path = destination.relative_to(output_root)
            if relative_path in expected_paths:
                continue
            print(
                f"unexpected generated artifact: {relative_path.as_posix()}",
                file=sys.stderr,
            )
            matches = False
    return matches


def main() -> int:
    parser = argparse.ArgumentParser(description="Render gateway contract artifacts.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--write", action="store_true", help="write generated artifacts"
    )
    action.add_argument(
        "--check", action="store_true", help="check generated artifacts"
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=REPOSITORY_ROOT,
        help="repository root containing generated artifacts",
    )
    arguments = parser.parse_args()
    artifacts = render_artifacts(arguments.output_root)
    if arguments.write:
        _write_artifacts(arguments.output_root, artifacts)
        return 0
    return 0 if _check_artifacts(arguments.output_root, artifacts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
