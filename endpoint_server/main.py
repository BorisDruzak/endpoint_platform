"""FastAPI application factory for the Endpoint Platform server."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint

from endpoint_server.auth.admin_sessions import router as admin_auth_router
from endpoint_server.auth.oidc import OIDCProvider, router as oidc_router
from endpoint_server.auth.employee_sessions import router as employee_auth_router
from endpoint_server.auth.identity_admin import router as identity_admin_router
from endpoint_server.console.employee import router as employee_shell_router
from endpoint_server.worktime.router import router as worktime_router
from endpoint_server.auth.worktime_handoff import router as worktime_handoff_router
from endpoint_server.auth.worktime_sessions import router as worktime_session_router
from endpoint_server.auth.worktime_protocol import fixed_helpdesk_endpoints
from endpoint_server.identity.worktime_client import WorktimeIdentityClient
from endpoint_server.worktime.companion import router as worktime_companion_router
from endpoint_server.identity.helpdesk_client import HelpdeskIdentityClient
from endpoint_server.browser_sensor.public_routes import router as browser_sensor_public_router
from endpoint_server.browser_sensor.admin_routes import router as browser_sensor_admin_router
from endpoint_server.auth.validation import redacting_validation_exception_handler
from endpoint_server.config import Settings
from endpoint_server.device_binding.routes import router as device_binding_router
from endpoint_server.support_access.routes import agent_router as support_agent_router, admin_router as support_admin_router
from endpoint_server.console.routes import (
    install_console_assets,
    router as console_router,
)
from endpoint_server.certificates import agent as certificate_agent, reader as certificate_reader
from endpoint_server.context.routes import router as context_router
from endpoint_server.db.session import SessionProvider, create_session_provider
from endpoint_server.enrollment.agent_routes import router as enrollment_agent_router
from endpoint_server.enrollment.admin_routes import router as enrollment_admin_router
from endpoint_server.enrollment.admin_request_routes import (
    router as enrollment_admin_request_router,
)
from endpoint_server.console.installer import router as console_installer_router
from endpoint_server.console.operations import router as console_operations_router
from endpoint_server.console.modules import router as console_modules_router
from endpoint_server.console.audit import router as console_audit_router
from endpoint_server.console.activity import router as console_activity_router
from endpoint_server.power.routes import router as console_power_router
from endpoint_server.console.activity_analytics import router as activity_analytics_router
from endpoint_server.policy.admin_routes import router as policy_admin_router
from endpoint_server.security.admin_routes import router as security_admin_router
from endpoint_server.security.dlp_routes import router as dlp_router
from endpoint_server.enrollment.provisioning_routes import (
    router as provisioning_router,
)
from endpoint_server.enrollment.request_routes import router as enrollment_request_router
from endpoint_server.enrollment.verification_routes import router as enrollment_verification_router
from endpoint_server.enrollment.inventory_receipt_routes import router as inventory_receipt_router
from endpoint_server.provisioning.admin_routes import (
    router as provisioning_admin_router,
)
from endpoint_server.health.routes import router as health_router
from endpoint_server.http.correlation import (
    is_correlation_api_request,
    is_safe_correlation_id,
)
from endpoint_server.operations.routes import router as operations_router
from endpoint_server.modules.routes import router as modules_router
from endpoint_server.modules.device_catalog_routes import router as device_modules_router
from endpoint_server.modules.catalog_routes import router as module_capability_catalog_router
from endpoint_server.modules.execution_routes import router as module_execution_router
from endpoint_server.operations.cups_routes import router as cups_operations_router
from endpoint_server.gateway.routes import router as gateway_router
from endpoint_server.gateway.connection_registry import (
    ConnectionRegistry,
    GatewayWorkerLease,
)
from endpoint_server.gateway.scheduled_dispatch import run_scheduled_dispatch
from endpoint_server.gateway.ws_routes import (
    assert_single_gateway_worker,
    router as gateway_ws_router,
)
from endpoint_server.updates.admin_routes import router as updates_admin_router
from endpoint_server.updates.agent_routes import router as updates_agent_router
from endpoint_server.setup_updates.routes import admin_router as setup_updates_admin_router, agent_router as setup_updates_agent_router
from endpoint_server.setup_updates.fleet_routes import router as setup_fleet_router
from endpoint_server.updates.admin_transaction import UpdateAdminTransactionProvider


logger = logging.getLogger(__name__)


async def _supervise_gateway_dispatch(registry: ConnectionRegistry, provider: SessionProvider) -> None:
    while True:
        try:
            await run_scheduled_dispatch(registry, provider)
        except Exception as error:
            logger.error("Gateway dispatch stopped safe_error=%s", type(error).__name__)
        else:
            logger.error("Gateway dispatch stopped safe_error=unexpected_return")

        # A worker stopped between commit and send may still own the saved
        # delivery. A new socket session can replay it under the normal checks.
        await registry.shutdown_all()
        await asyncio.sleep(1.0)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.gateway_worker_lease.acquire()
    dispatch = asyncio.create_task(_supervise_gateway_dispatch(
        app.state.gateway_connection_registry, app.state.session_provider,
    ))
    try:
        yield
    finally:
        try:
            dispatch.cancel()
            await asyncio.gather(dispatch, return_exceptions=True)
            await app.state.gateway_connection_registry.shutdown_all()
            if app.state.update_admin_provider is not None:
                await app.state.update_admin_provider.close()
            close = getattr(app.state.session_provider, "close", None)
            if close is not None:
                await close()
        finally:
            app.state.gateway_worker_lease.release()


def create_app(
    settings: Settings, session_provider: SessionProvider | None = None,
    *, update_admin_provider: UpdateAdminTransactionProvider | None = None,
) -> FastAPI:
    """Create the server application with an injectable session provider."""
    assert_single_gateway_worker()
    app = FastAPI(title="Endpoint Platform", version="0.0.0", lifespan=_lifespan)
    app.state.settings = settings
    app.state.oidc_provider = OIDCProvider(settings.oidc)
    app.state.helpdesk_identity_client = (
        HelpdeskIdentityClient(settings.oidc.helpdesk_base_url,settings.oidc.helpdesk_credential,ca_file=settings.oidc.ca_file)
        if settings.oidc.enabled else None
    )
    app.include_router(oidc_router)
    app.include_router(employee_auth_router)
    app.include_router(identity_admin_router)
    app.include_router(employee_shell_router)
    app.include_router(worktime_router)
    app.include_router(worktime_handoff_router)
    app.include_router(worktime_session_router)
    app.state.worktime_identity_client=None
    if settings.worktime_helpdesk_enabled:
        if not settings.worktime_enabled or not settings.oidc.enabled:raise ValueError('WorkTime Helpdesk login requires configured WorkTime and identity service')
        fixed_helpdesk_endpoints(settings.public_base_url,settings.oidc.helpdesk_base_url)
        app.state.worktime_identity_client=WorktimeIdentityClient(settings.oidc.helpdesk_base_url,settings.oidc.helpdesk_credential,ca_file=settings.oidc.ca_file)
    if settings.worktime_enabled:
        app.include_router(worktime_companion_router)
    app.state.session_provider = session_provider or create_session_provider(
        settings.database_url
    )
    app.state.update_admin_provider = update_admin_provider
    if session_provider is None and update_admin_provider is None:
        app.state.update_admin_provider = UpdateAdminTransactionProvider(settings.database_url)
    app.state.gateway_connection_registry = ConnectionRegistry()
    app.state.gateway_worker_lease = GatewayWorkerLease(settings.artifact_root)
    app.add_exception_handler(
        RequestValidationError,
        redacting_validation_exception_handler,
    )

    @app.exception_handler(StarletteHTTPException)
    async def console_authentication_error(
        request: Request, error: StarletteHTTPException
    ) -> Response:
        """Send expired browser sessions to login while preserving API errors."""
        path = request.url.path
        if (
            error.status_code == status.HTTP_401_UNAUTHORIZED
            and request.method in {"GET", "HEAD"}
            and (path == "/admin" or path.startswith("/admin/"))
            and path != "/admin/login"
            and not path.startswith("/admin/assets/")
        ):
            return RedirectResponse(
                "/admin/login",
                status_code=status.HTTP_303_SEE_OTHER,
                headers={"Cache-Control": "no-store"},
            )
        return await http_exception_handler(request, error)

    @app.middleware("http")
    async def echo_operation_correlation(
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        """Keep the service tracing header out of JSON success and error bodies."""
        correlation_id = request.headers.get("X-Correlation-ID")
        if (
            is_correlation_api_request(request.method, request.url.path)
            and correlation_id is not None
            and not is_safe_correlation_id(correlation_id)
        ):
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                content={"detail": {"code": "endpoint_operation_invalid_correlation_id"}},
            )

        response = await call_next(request)
        if request.url.path.startswith(('/auth/','/api/employee/','/api/dlp/','/api/admin/identities/')):
            response.headers['Cache-Control'] = 'no-store'
            response.headers['Referrer-Policy'] = 'no-referrer'
            response.headers['X-Content-Type-Options'] = 'nosniff'
        if request.url.path.startswith("/admin/assets/") and response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            response.headers["X-Content-Type-Options"] = "nosniff"
        if (
            is_correlation_api_request(request.method, request.url.path)
            and correlation_id is not None
            and is_safe_correlation_id(correlation_id)
        ):
            response.headers["X-Correlation-ID"] = correlation_id
        return response

    app.include_router(health_router)
    app.include_router(device_binding_router)
    from endpoint_server.installation_lifecycle.routes import router as installation_router
    app.include_router(installation_router)
    app.include_router(support_agent_router)
    from endpoint_server.support_access.linux_routes import agent_router as linux_support_agent,admin_router as linux_support_admin
    from endpoint_server.installation_lifecycle.linux_routes import router as linux_installation_router
    app.include_router(linux_support_agent)
    app.include_router(linux_support_admin)
    from endpoint_server.support_access.discovery import router as support_platform_router
    app.include_router(support_platform_router)
    app.include_router(linux_installation_router)
    app.include_router(support_admin_router)
    app.include_router(browser_sensor_public_router)
    app.include_router(admin_auth_router)
    app.include_router(enrollment_admin_router)
    app.include_router(enrollment_admin_request_router)
    app.include_router(enrollment_agent_router)
    from endpoint_server.enrollment.linux_request_routes import router as linux_enrollment_request_router
    app.include_router(linux_enrollment_request_router)
    from endpoint_server.enrollment.ubuntu_requests import router as ubuntu_enrollment_request_router
    app.include_router(ubuntu_enrollment_request_router)
    app.include_router(enrollment_request_router)
    app.include_router(enrollment_verification_router)
    app.include_router(inventory_receipt_router)
    app.include_router(gateway_router)
    app.include_router(gateway_ws_router)
    app.include_router(provisioning_router)
    app.include_router(provisioning_admin_router)
    app.include_router(updates_admin_router)
    app.include_router(updates_agent_router)
    app.include_router(setup_updates_admin_router)
    app.include_router(setup_fleet_router)
    app.include_router(setup_updates_agent_router)
    app.include_router(certificate_agent.router)
    app.include_router(certificate_reader.router)
    app.include_router(context_router)
    if settings.endpoint_operations_api_enabled:
        app.include_router(operations_router)
        app.include_router(cups_operations_router)
    if settings.endpoint_module_platform_enabled:
        app.include_router(modules_router)
        app.include_router(device_modules_router)
        app.include_router(module_capability_catalog_router)
    if settings.endpoint_module_execution_enabled:
        app.include_router(module_execution_router)
    install_console_assets(app)
    app.include_router(console_installer_router)
    app.include_router(browser_sensor_admin_router)
    app.include_router(console_operations_router)
    app.include_router(console_modules_router)
    app.include_router(console_audit_router)
    app.include_router(activity_analytics_router)
    app.include_router(console_power_router)
    if settings.endpoint_policy_enabled:
        app.include_router(policy_admin_router)
        app.include_router(security_admin_router)
        app.include_router(dlp_router)
        app.include_router(console_activity_router)
    app.include_router(console_router)
    return app
