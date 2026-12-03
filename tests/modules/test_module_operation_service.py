from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from endpoint_contracts.modules import EndpointRecipeModuleSpecV1
from endpoint_contracts.modules import ModuleLabOperationCreateV1, ModuleOperationCreateV1
from endpoint_server.db.models import (
    AuditEvent,
    Device,
    EndpointOperation,
    ServiceClient,
)
from endpoint_server.db.models.modules import ModuleDefinition, ModuleVersion
from endpoint_server.db.models.operations import ModuleOperationStep
from endpoint_server.modules.operation_service import (
    ModuleOperationConflict,
    ModuleOperationNotFound,
    create_module_parent_operation,
)
from endpoint_server.operations.service import expire_operations
from endpoint_server.policy.network_targets import NetworkTargetPolicyV1


def _recipe() -> EndpointRecipeModuleSpecV1:
    return EndpointRecipeModuleSpecV1.model_validate(
        {
            "schema_version": "endpoint_recipe_module_v1",
            "module_key": "network.basic.check",
            "supported_platforms": ["linux_amd64"],
            "inputs": [
                {"name": "target", "value_type": "string"},
                {"name": "port", "value_type": "integer"},
            ],
            "steps": [
                {
                    "step_id": "dns",
                    "capability": "dns.resolve",
                    "parameters": {
                        "target": {"kind": "input", "name": "target"},
                        "family": {"kind": "literal", "value": "any"},
                    },
                },
                {
                    "step_id": "tcp",
                    "capability": "tcp.connect",
                    "parameters": {
                        "target": {"kind": "input", "name": "target"},
                        "port": {"kind": "input", "name": "port"},
                        "timeout_ms": {"kind": "literal", "value": 1000},
                    },
                },
            ],
        }
    )


def _three_step_recipe() -> EndpointRecipeModuleSpecV1:
    payload = _recipe().model_dump(mode="json")
    payload["steps"].append(
        {
            "step_id": "ping",
            "capability": "network.ping",
            "parameters": {
                "target": {"kind": "input", "name": "target"},
                "count": {"kind": "literal", "value": 1},
                "timeout_ms": {"kind": "literal", "value": 1000},
            },
        }
    )
    return EndpointRecipeModuleSpecV1.model_validate(payload)


@pytest.mark.asyncio
async def test_read_only_step_after_network_step_can_be_queued() -> None:
    recipe = EndpointRecipeModuleSpecV1.model_validate({
        "schema_version": "endpoint_recipe_module_v1", "module_key": "system.adapters",
        "supported_platforms": ["linux_amd64"],
        "inputs": [{"name": "target", "value_type": "string"}],
        "steps": [
            {"step_id": "dns", "capability": "dns.resolve", "parameters": {
                "target": {"kind": "input", "name": "target"},
                "family": {"kind": "literal", "value": "any"},
            }},
            {"step_id": "adapters", "capability": "adapter.list", "parameters": {}},
        ],
    })
    ModuleOperationCreateV1.model_validate({
        "schema_version": "endpoint_module_operation_create_v1",
        "module_key": recipe.module_key, "version": "1.0.0", "inputs": {"target": "api.example.test"},
    })
    ModuleLabOperationCreateV1.model_validate({
        "schema_version": "endpoint_module_lab_operation_create_v1", "inputs": {"target": "api.example.test"},
    })
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        ServiceClient.__table__, Device.metadata.tables["installation_states"], Device.__table__, AuditEvent.__table__,
        ModuleDefinition.__table__, ModuleVersion.__table__,
        EndpointOperation.__table__, ModuleOperationStep.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(lambda sync: Device.metadata.create_all(sync, tables=tables))
    provider = async_sessionmaker(engine, expire_on_commit=False)
    client = ServiceClient(id=uuid4(), client_identifier="console", display_name="Console")
    device = Device(id=uuid4(), device_identifier="read-only-device")
    definition = ModuleDefinition(id=uuid4(), module_key=recipe.module_key, display_name="Adapters")
    version = ModuleVersion(id=uuid4(), module_definition_id=definition.id, version="1.0.0", recipe=recipe.model_dump(mode="json"), state="published")
    async with provider() as session:
        session.add_all([client, device, definition, version]); await session.flush()
        operation, created = await create_module_parent_operation(
            session, service_client_id=client.id, device_id=device.id,
            module_key=recipe.module_key, version="1.0.0", inputs={"target": "api.example.test"},
            idempotency_key="read-only-operation-0001",
            network_policy=NetworkTargetPolicyV1.from_values(allowed_cidrs=[], allowed_suffixes=[".example.test"]),
        )
    await engine.dispose()
    assert created is True
    assert operation.expected_step_count == 2


@pytest.mark.asyncio
async def test_module_parent_operation_is_idempotent_and_materializes_queued_steps() -> (
    None
):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        ServiceClient.__table__,
        Device.metadata.tables["installation_states"], Device.__table__,
        AuditEvent.__table__,
        ModuleDefinition.__table__,
        ModuleVersion.__table__,
        EndpointOperation.__table__,
        ModuleOperationStep.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: Device.metadata.create_all(sync, tables=tables)
        )
    provider = async_sessionmaker(engine, expire_on_commit=False)
    client = ServiceClient(
        id=uuid4(),
        client_identifier="helpdesk",
        display_name="Helpdesk",
        disabled_at=None,
    )
    device = Device(
        id=uuid4(),
        device_identifier="module-device",
        display_name="Module device",
        retired_at=None,
    )
    definition = ModuleDefinition(
        id=uuid4(), module_key="network.basic.check", display_name="Network"
    )
    version = ModuleVersion(
        id=uuid4(),
        module_definition_id=definition.id,
        version="1.0.0",
        recipe=_recipe().model_dump(mode="json"),
        state="published",
    )
    policy = NetworkTargetPolicyV1.from_values(
        allowed_cidrs=[], allowed_suffixes=[".example.test"]
    )
    now = datetime(2026, 8, 26, tzinfo=UTC)
    async with provider() as session:
        session.add_all((client, device, definition, version))
        await session.flush()
        operation, created = await create_module_parent_operation(
            session,
            service_client_id=client.id,
            device_id=device.id,
            module_key=definition.module_key,
            version="1.0.0",
            inputs={"target": "api.example.test", "port": 443},
            idempotency_key="module-operation-key-0001",
            network_policy=policy,
            now=now,
        )
        replay, replay_created = await create_module_parent_operation(
            session,
            service_client_id=client.id,
            device_id=device.id,
            module_key=definition.module_key,
            version="1.0.0",
            inputs={"target": "api.example.test", "port": 443},
            idempotency_key="module-operation-key-0001",
            network_policy=policy,
            now=now,
        )
        with pytest.raises(ModuleOperationConflict):
            await create_module_parent_operation(
                session,
                service_client_id=client.id,
                device_id=device.id,
                module_key=definition.module_key,
                version="1.0.0",
                inputs={"target": "api.example.test", "port": 8443},
                idempotency_key="module-operation-key-0001",
                network_policy=policy,
                now=now,
            )
        steps = list(
            (
                await session.scalars(
                    select(ModuleOperationStep).order_by(ModuleOperationStep.sequence)
                )
            ).all()
        )
        audit = await session.scalar(select(AuditEvent))

    assert created is True
    assert replay_created is False
    assert replay.id == operation.id
    assert operation.capability == "endpoint.module.recipe"
    assert operation.module_version_id == version.id
    assert operation.module_inputs == {"target": "api.example.test", "port": 443}
    assert operation.expected_step_count == 2
    assert replay.expected_step_count == 2
    assert [
        (step.sequence, step.recipe_step_key, step.capability, step.status)
        for step in steps
    ] == [
        (0, "dns", "dns.resolve", "queued"),
        (1, "tcp", "tcp.connect", "queued"),
    ]
    assert audit is not None
    assert (audit.action, audit.actor_kind, audit.actor_identifier) == (
        "endpoint.module_operation_created",
        "service",
        "helpdesk",
    )
    assert "api.example.test" not in json.dumps(audit.details)
    await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("missing_sequence", "position"),
    [(0, "prefix"), (1, "internal"), (2, "tail")],
)
async def test_module_operation_replay_rejects_a_missing_authoritative_child(
    missing_sequence: int,
    position: str,
) -> None:
    """The replay boundary cannot bless a truncated persisted recipe expansion."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        ServiceClient.__table__,
        Device.metadata.tables["installation_states"], Device.__table__,
        AuditEvent.__table__,
        ModuleDefinition.__table__,
        ModuleVersion.__table__,
        EndpointOperation.__table__,
        ModuleOperationStep.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: Device.metadata.create_all(sync, tables=tables)
        )
    provider = async_sessionmaker(engine, expire_on_commit=False)
    client = ServiceClient(
        id=uuid4(), client_identifier=f"replay-{position}", display_name="Replay"
    )
    device = Device(
        id=uuid4(), device_identifier=f"replay-{position}", display_name="Replay"
    )
    definition = ModuleDefinition(
        id=uuid4(), module_key=f"network.replay.{position}", display_name="Replay"
    )
    version = ModuleVersion(
        id=uuid4(),
        module_definition_id=definition.id,
        version="1.0.0",
        recipe=_three_step_recipe().model_copy(
            update={"module_key": definition.module_key}
        ).model_dump(mode="json"),
        state="published",
    )
    policy = NetworkTargetPolicyV1.from_values(
        allowed_cidrs=[], allowed_suffixes=[".example.test"]
    )
    try:
        async with provider() as session:
            session.add_all((client, device, definition, version))
            await session.flush()
            operation, created = await create_module_parent_operation(
                session,
                service_client_id=client.id,
                device_id=device.id,
                module_key=definition.module_key,
                version=version.version,
                inputs={"target": "api.example.test", "port": 443},
                idempotency_key=f"replay-missing-{position}-0001",
                network_policy=policy,
            )
            assert created is True
            await session.execute(
                delete(ModuleOperationStep).where(
                    ModuleOperationStep.operation_id == operation.id,
                    ModuleOperationStep.sequence == missing_sequence,
                )
            )
            with pytest.raises(ModuleOperationConflict) as rejected:
                await create_module_parent_operation(
                    session,
                    service_client_id=client.id,
                    device_id=device.id,
                    module_key=definition.module_key,
                    version=version.version,
                    inputs={"target": "api.example.test", "port": 443},
                    idempotency_key=f"replay-missing-{position}-0001",
                    network_policy=policy,
                )
            assert rejected.value.code == "endpoint_module_operation_idempotency_conflict"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_validated_module_allows_only_an_explicit_lab_parent_operation() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        ServiceClient.__table__,
        Device.metadata.tables["installation_states"], Device.__table__,
        AuditEvent.__table__,
        ModuleDefinition.__table__,
        ModuleVersion.__table__,
        EndpointOperation.__table__,
        ModuleOperationStep.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: Device.metadata.create_all(sync, tables=tables)
        )
    provider = async_sessionmaker(engine, expire_on_commit=False)
    client = ServiceClient(
        id=uuid4(), client_identifier="module-lab", display_name="Module lab"
    )
    device = Device(
        id=uuid4(),
        device_identifier="module-lab-device",
        display_name="Module lab device",
    )
    definition = ModuleDefinition(
        id=uuid4(), module_key="network.basic.check", display_name="Network"
    )
    version = ModuleVersion(
        id=uuid4(),
        module_definition_id=definition.id,
        version="1.0.0",
        recipe=_recipe().model_dump(mode="json"),
        state="validated",
    )
    policy = NetworkTargetPolicyV1.from_values(
        allowed_cidrs=[], allowed_suffixes=[".example.test"]
    )
    async with provider() as session:
        session.add_all((client, device, definition, version))
        await session.flush()
        with pytest.raises(ModuleOperationNotFound):
            await create_module_parent_operation(
                session,
                service_client_id=client.id,
                device_id=device.id,
                module_key=definition.module_key,
                version=version.version,
                inputs={"target": "api.example.test", "port": 443},
                idempotency_key="module-normal-validated-0001",
                network_policy=policy,
            )
        operation, created = await create_module_parent_operation(
            session,
            service_client_id=client.id,
            device_id=device.id,
            module_key=definition.module_key,
            version=version.version,
            inputs={"target": "api.example.test", "port": 443},
            idempotency_key="module-lab-validated-0001",
            network_policy=policy,
            execution_mode="lab",
        )
        assert operation.parameters == {"execution_mode": "lab"}

        # Gateway persists the platform at the first successful Lab dispatch.
        operation.parameters = {"execution_mode": "lab", "execution_platform": "linux_amd64"}
        await session.commit()
        replay, replay_created = await create_module_parent_operation(
            session,
            service_client_id=client.id,
            device_id=device.id,
            module_key=definition.module_key,
            version=version.version,
            inputs={"target": "api.example.test", "port": 443},
            idempotency_key="module-lab-validated-0001",
            network_policy=policy,
            execution_mode="lab",
        )

    assert created is True
    assert replay_created is False
    assert replay.id == operation.id
    assert replay.parameters == {"execution_mode": "lab", "execution_platform": "linux_amd64"}
    await engine.dispose()


@pytest.mark.asyncio
async def test_module_operation_deadline_expires_each_remaining_child_step() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    tables = (
        ServiceClient.__table__,
        Device.metadata.tables["installation_states"], Device.__table__,
        AuditEvent.__table__,
        ModuleDefinition.__table__,
        ModuleVersion.__table__,
        EndpointOperation.__table__,
        ModuleOperationStep.__table__,
    )
    async with engine.begin() as connection:
        await connection.run_sync(
            lambda sync: Device.metadata.create_all(sync, tables=tables)
        )
    provider = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 8, 26, tzinfo=UTC)
    client = ServiceClient(
        id=uuid4(), client_identifier="expiry-helpdesk", display_name="Helpdesk"
    )
    device = Device(
        id=uuid4(), device_identifier="expiry-device", display_name="Module device"
    )
    definition = ModuleDefinition(
        id=uuid4(), module_key="network.basic.check", display_name="Network"
    )
    version = ModuleVersion(
        id=uuid4(),
        module_definition_id=definition.id,
        version="1.0.0",
        recipe=_recipe().model_dump(mode="json"),
        state="published",
    )
    async with provider() as session:
        session.add_all((client, device, definition, version))
        await session.flush()
        operation, _ = await create_module_parent_operation(
            session,
            service_client_id=client.id,
            device_id=device.id,
            module_key=definition.module_key,
            version="1.0.0",
            inputs={"target": "api.example.test", "port": 443},
            idempotency_key="module-operation-expiry-0001",
            network_policy=NetworkTargetPolicyV1.from_values(
                allowed_cidrs=[], allowed_suffixes=[".example.test"]
            ),
            now=now,
        )
        assert (
            await expire_operations(
                session, now=operation.deadline_at + timedelta(seconds=1), limit=10
            )
            == 1
        )
        steps = list(
            await session.scalars(
                select(ModuleOperationStep)
                .where(ModuleOperationStep.operation_id == operation.id)
                .order_by(ModuleOperationStep.sequence)
            )
        )
        audit = await session.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "endpoint.module_operation_expired"
            )
        )
        from endpoint_server.operations.evidence import cleanup_module_step_results_with_backlog

        steps[0].safe_result_json = {"fixture": True}
        await session.flush()
        due = operation.completed_at + timedelta(hours=24, seconds=60)
        batch = await cleanup_module_step_results_with_backlog(session, now=due)
        assert (batch.scrubbed, batch.oldest_due_age_seconds) == (1, 60)
        assert steps[0].safe_result_json is None
        empty = await cleanup_module_step_results_with_backlog(session, now=due)
        assert (empty.scrubbed, empty.oldest_due_age_seconds) == (0, 0)
    assert operation.status == "expired"
    assert operation.completed_at == operation.deadline_at + timedelta(seconds=1)
    assert [step.status for step in steps] == ["expired", "expired"]
    assert [step.error_code for step in steps] == [
        "operation_expired",
        "operation_expired",
    ]
    assert audit is not None
    await engine.dispose()
