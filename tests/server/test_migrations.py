"""Integration tests for the initial Endpoint Platform PostgreSQL schema."""

from __future__ import annotations

import asyncio
import io
import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import asyncpg
import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.schema import CreateIndex
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from endpoint_contracts.capabilities import MODULE_CAPABILITY_REGISTRY
from endpoint_server.context.models import ContextCollection
from endpoint_server.db.models import DeviceSession, EndpointOperation
from endpoint_server.modules.execution_routes import _project_module_operation
from tests.server.test_update_postgresql import update_migration_database_urls


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_SCHEMA_HEAD = "0066_certificate_inventory"


pytestmark = pytest.mark.usefixtures("preserve_migration_loggers")

APPLICATION_TABLES = {
    "admin_sessions",
    "admin_users",
    "audit_events",
    "command_deliveries",
    "command_results",
    "commands",
    "context_collections",
    "context_current",
    "context_diffs",
    "context_findings",
    "context_snapshots",
    "device_credentials",
    "device_instances",
    "device_sessions",
    "devices",
    "enrollment_campaigns",
    "enrollment_claims",
    "enrollment_events",
    "enrollment_requests",
    "enrollment_request_claim_envelopes",
    "enrollment_retry_envelopes",
    "endpoint_operations",
    "endpoint_operation_steps",
    "module_definitions",
    "module_live_tests",
    "module_validation_runs",
    "module_versions",
    "service_clients",
    "service_credentials",
    "update_builds",
    "update_reports",
    "update_rollouts",
    "update_targets",
}
POLICY_TABLES = {
    "policy_assignments",
    "policy_definitions",
    "policy_device_states",
    "policy_versions",
}
CREDENTIAL_TABLE_COLUMNS = {
    "admin_users": {"password_digest"},
    "device_credentials": {"token_digest"},
    "enrollment_campaigns": {"token_digest"},
    "enrollment_claims": {"claim_digest"},
    "service_credentials": {"secret_digest"},
}
FORBIDDEN_RAW_CREDENTIAL_COLUMNS = {
    "credential",
    "password",
    "private_key",
    "secret",
    "token",
}


def _admin_database_url() -> str:
    url = os.environ.get("ENDPOINT_TEST_POSTGRES_URL")
    if not url:
        pytest.skip(
            "set ENDPOINT_TEST_POSTGRES_URL to a disposable local PostgreSQL server"
        )
    parsed = make_url(url)
    if parsed.host not in {"127.0.0.1", "localhost", "::1"}:
        pytest.fail("migration tests may only use a loopback PostgreSQL server")
    return url


async def _execute(database_url: str, statement: str) -> None:
    connection = await asyncpg.connect(database_url)
    try:
        await connection.execute(statement)
    finally:
        await connection.close()


async def _fetch(database_url: str, statement: str) -> list[asyncpg.Record]:
    connection = await asyncpg.connect(database_url)
    try:
        return await connection.fetch(statement)
    finally:
        await connection.close()


@pytest.fixture
def empty_database_url() -> Iterator[str]:
    admin_url = _admin_database_url()
    database_name = f"endpoint_migrations_{uuid4().hex}"
    asyncio.run(_execute(admin_url, f'CREATE DATABASE "{database_name}"'))
    database_url = (
        make_url(admin_url)
        .set(drivername="postgresql+asyncpg", database=database_name)
        .render_as_string(hide_password=False)
    )
    try:
        yield database_url
    finally:
        asyncio.run(
            _execute(
                admin_url,
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE datname = '{database_name}' AND pid <> pg_backend_pid()",
            )
        )
        asyncio.run(_execute(admin_url, f'DROP DATABASE "{database_name}"'))


def _alembic_config(database_url: str) -> Config:
    config = Config(REPOSITORY_ROOT / "alembic.ini")
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return config


def test_migration_history_has_exactly_one_head() -> None:
    script = ScriptDirectory.from_config(
        _alembic_config("postgresql+asyncpg://unused@127.0.0.1/unused")
    )

    assert script.get_heads() == [EXPECTED_SCHEMA_HEAD]
    assert script.get_revision(EXPECTED_SCHEMA_HEAD).down_revision == "0065_core_auto_policy"
    assert script.get_revision("0065_core_auto_policy").down_revision == "0064_core_update_waiting_reason"
    assert script.get_revision("0064_core_update_waiting_reason").down_revision == "0063_collection_elapsed"
    assert script.get_revision("0063_collection_elapsed").down_revision == "0062_delivery_timestamps"
    assert script.get_revision("0062_delivery_timestamps").down_revision == "0061_workstation_diagnostics"
    assert script.get_revision("0061_workstation_diagnostics").down_revision == "0060_peripheral_summary_steps"
    assert script.get_revision("0060_peripheral_summary_steps").down_revision == "0059_https_head_steps"
    assert script.get_revision("0059_https_head_steps").down_revision == "0058_setup_windows_profile"
    assert script.get_revision("0058_setup_windows_profile").down_revision == "0057_stability_cups_merge"
    merged = script.get_revision("0057_stability_cups_merge")
    assert merged.is_merge_point
    assert merged.down_revision == ("0056_context_collection_history", "0040_cups_operations")
    assert script.get_revision("0040_cups_operations").down_revision == "0039_power_source_state"
    assert script.get_revision("0056_context_collection_history").down_revision == "0055_command_delivery_lookup"
    assert script.get_revision("0055_command_delivery_lookup").down_revision == "0054_periodic_context_profiles"
    assert script.get_revision("0054_periodic_context_profiles").down_revision == "0053_activity_dirty_since"
    assert script.get_revision("0053_activity_dirty_since").down_revision == "0052_inventory_installation"
    assert script.get_revision("0052_inventory_installation").down_revision == "0051_staging_linux_worktime"
    merge = script.get_revision("0051_staging_linux_worktime")
    assert merge.is_merge_point
    assert merge.down_revision == ("0050_linux_enrollment_binding", "0044_worktime_helpdesk")


@pytest.mark.parametrize("starting_revision", ["0056_context_collection_history", "0040_cups_operations"])
def test_stability_cups_merge_preserves_existing_rows(empty_database_url: str, starting_revision: str) -> None:
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    command.upgrade(config, starting_revision)
    device_id = uuid4()
    asyncio.run(_execute(plain_url, f"INSERT INTO devices (id, device_identifier) VALUES ('{device_id}', 'merge-device')"))
    if starting_revision == "0040_cups_operations":
        client_id = uuid4()
        asyncio.run(_execute(plain_url, f"""
            INSERT INTO service_clients (id, client_identifier, display_name)
            VALUES ('{client_id}', 'merge-client', 'Merge fixture');
            INSERT INTO endpoint_operations
                (id, requested_by_service_client_id, device_id, idempotency_key, capability,
                 parameters, status, deadline_at, completed_at, action_result)
            VALUES ('{uuid4()}', '{client_id}', '{device_id}', 'merge-operation',
                    'printer.cups.testpage.submit', '{{}}', 'succeeded', now() + interval '1 minute',
                    now(), '{{"job_id": 11}}');
        """))

    command.upgrade(config, "0057_stability_cups_merge")
    revisions = "SELECT version_num FROM alembic_version"
    assert [row["version_num"] for row in asyncio.run(_fetch(plain_url, revisions))] == ["0057_stability_cups_merge"]
    assert asyncio.run(_fetch(plain_url, "SELECT id FROM devices"))[0]["id"] == device_id
    index_query = "SELECT to_regclass('ix_context_collections_device_profile_requested') AS history_index"
    assert asyncio.run(_fetch(plain_url, index_query))[0]["history_index"] is not None
    results = asyncio.run(_fetch(plain_url, "SELECT action_result->>'job_id' AS job_id FROM endpoint_operations"))
    assert [row["job_id"] for row in results] == (["11"] if starting_revision == "0040_cups_operations" else [])

    command.downgrade(config, "0056_context_collection_history")
    assert {row["version_num"] for row in asyncio.run(_fetch(plain_url, revisions))} == {
        "0056_context_collection_history", "0040_cups_operations",
    }
    command.upgrade(config, "head")
    assert [row["version_num"] for row in asyncio.run(_fetch(plain_url, revisions))] == [EXPECTED_SCHEMA_HEAD]
    assert asyncio.run(_fetch(plain_url, "SELECT action_result->>'job_id' AS job_id FROM endpoint_operations")) == results


def test_https_head_step_migration_offline_sql():
    output = io.StringIO()
    config = _alembic_config("postgresql+asyncpg://unused@127.0.0.1/unused")
    config.output_buffer = output
    command.upgrade(config, "0058_setup_windows_profile:0059_https_head_steps", sql=True)
    sql = output.getvalue()
    assert "DROP CONSTRAINT ck_endpoint_operation_steps_capability" in sql
    assert "'tcp.connect'" in sql and "'https.head'" in sql


def test_workstation_diagnostics_preserves_production_probe_steps(empty_database_url: str) -> None:
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    client_id, device_id, definition_id, version_id, operation_id = (uuid4() for _ in range(5))
    command.upgrade(config, "0060_peripheral_summary_steps")
    asyncio.run(_execute(plain_url, f"""
        INSERT INTO service_clients (id, client_identifier, display_name)
        VALUES ('{client_id}', 'diagnostic-migration', 'Diagnostic migration');
        INSERT INTO devices (id, device_identifier) VALUES ('{device_id}', 'diagnostic-migration');
        INSERT INTO module_definitions (id, module_key, display_name)
        VALUES ('{definition_id}', 'diagnostic.migration', 'Diagnostic migration');
        INSERT INTO module_versions (id, module_definition_id, version, recipe, state)
        VALUES ('{version_id}', '{definition_id}', '1.0.0', '{{}}', 'published');
        INSERT INTO endpoint_operations
            (id, requested_by_service_client_id, device_id, idempotency_key, capability,
             parameters, status, deadline_at, module_version_id, module_inputs, expected_step_count)
        VALUES ('{operation_id}', '{client_id}', '{device_id}', 'diagnostic-migration',
                'endpoint.module.recipe', '{{}}', 'queued', now() + interval '1 minute',
                '{version_id}', '{{}}', 6);
    """))
    existing_capabilities = ("https.head", "peripheral.summary")
    diagnostic_capabilities = ("network.service_path", "eventlog.metadata", "printer.queue.inspect", "system.resource_series")

    async def insert_steps(capabilities: tuple[str, ...], start: int) -> None:
        connection = await asyncpg.connect(plain_url)
        try:
            await connection.executemany(
                "INSERT INTO endpoint_operation_steps "
                "(id, operation_id, sequence, recipe_step_key, capability, status) "
                "VALUES ($1, $2, $3, $4, $5, 'queued')",
                [(uuid4(), operation_id, sequence, f"probe_{sequence}", capability)
                 for sequence, capability in enumerate(capabilities, start)],
            )
        finally:
            await connection.close()

    row_query = "SELECT id, capability, status FROM endpoint_operation_steps ORDER BY sequence"
    asyncio.run(insert_steps(existing_capabilities, 0))
    existing_rows = asyncio.run(_fetch(plain_url, row_query))

    command.upgrade(config, "head")
    assert asyncio.run(_fetch(plain_url, row_query)) == existing_rows
    asyncio.run(insert_steps(diagnostic_capabilities, len(existing_capabilities)))
    with pytest.raises(asyncpg.CheckViolationError):
        asyncio.run(insert_steps(("unknown.capability",), len(existing_capabilities + diagnostic_capabilities)))
    rows = asyncio.run(_fetch(plain_url, row_query))
    assert tuple(row["capability"] for row in rows) == existing_capabilities + diagnostic_capabilities


def test_periodic_context_profile_migration_preserves_unknown_and_empty(empty_database_url: str):
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    command.upgrade(config, "0053_activity_dirty_since")
    insert_device = "INSERT INTO devices (id, device_identifier) VALUES ('%s', '%s')"
    legacy_id, known_id = uuid4(), uuid4()
    asyncio.run(_execute(plain_url, insert_device % (legacy_id, "legacy-context")))
    command.upgrade(config, "0054_periodic_context_profiles")
    asyncio.run(_execute(plain_url, insert_device % (known_id, "known-context")))
    asyncio.run(_execute(plain_url,
        "UPDATE devices SET scheduled_context_profiles = '[]' "
        f"WHERE id = '{known_id}'"))
    rows = asyncio.run(_fetch(plain_url,
        "SELECT device_identifier, scheduled_context_profiles::text AS profiles "
        "FROM devices ORDER BY device_identifier"))
    assert [(row["device_identifier"], row["profiles"]) for row in rows] == [
        ("known-context", "[]"), ("legacy-context", None),
    ]
    command.downgrade(config, "0053_activity_dirty_since")
    rows = asyncio.run(_fetch(plain_url, "SELECT id FROM devices"))
    assert {row["id"] for row in rows} == {legacy_id, known_id}
    command.upgrade(config, "0054_periodic_context_profiles")
    rows = asyncio.run(_fetch(plain_url, "SELECT scheduled_context_profiles FROM devices"))
    assert len(rows) == 2 and all(row["scheduled_context_profiles"] is None for row in rows)


def test_command_delivery_index_round_trip_preserves_rows(empty_database_url: str) -> None:
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    command.upgrade(config, "0054_periodic_context_profiles")
    device_id, command_id = uuid4(), uuid4()
    first_delivery, second_delivery = uuid4(), uuid4()
    asyncio.run(_execute(plain_url, f"""
        INSERT INTO devices (id, device_identifier) VALUES ('{device_id}', 'legacy-command-device');
        INSERT INTO commands (id, command_identifier, device_id, command_kind, status)
            VALUES ('{command_id}', 'legacy-command', '{device_id}', 'context.health.collect', 'delivered');
        INSERT INTO command_deliveries (id, command_id, delivery_identifier, status) VALUES
            ('{first_delivery}', '{command_id}', 'first-delivery', 'delivered'),
            ('{second_delivery}', '{command_id}', 'second-delivery', 'acknowledged');
        """))
    row_query = "SELECT id, command_id, status FROM command_deliveries ORDER BY delivery_identifier"
    index_query = """
        SELECT indisvalid, indisunique, indnkeyatts, pg_get_indexdef(indexrelid, 1, true) AS indexed_column
        FROM pg_index
        WHERE indrelid = 'command_deliveries'::regclass
          AND indexrelid = to_regclass('ix_command_deliveries_command_id')
    """
    expected_rows = [
        (first_delivery, command_id, "delivered"),
        (second_delivery, command_id, "acknowledged"),
    ]

    command.upgrade(config, "0055_command_delivery_lookup")
    indexes = asyncio.run(_fetch(plain_url, index_query))
    assert [tuple(row) for row in indexes] == [(True, False, 1, "command_id")]
    assert [tuple(row) for row in asyncio.run(_fetch(plain_url, row_query))] == expected_rows

    command.downgrade(config, "0054_periodic_context_profiles")
    assert not asyncio.run(_fetch(plain_url, index_query))
    assert [tuple(row) for row in asyncio.run(_fetch(plain_url, row_query))] == expected_rows


def test_context_collection_history_index_order_matches_model() -> None:
    index, = (
        index for index in ContextCollection.__table__.indexes
        if index.name == "ix_context_collections_device_profile_requested"
    )
    ddl = str(CreateIndex(index).compile(dialect=postgresql.dialect()))
    assert ddl == (
        "CREATE INDEX ix_context_collections_device_profile_requested ON context_collections "
        "(device_id, profile, requested_at DESC, id DESC)"
    )


def test_context_collection_history_index_round_trip_preserves_rows(empty_database_url: str) -> None:
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    command.upgrade(config, "0055_command_delivery_lookup")
    device_id = uuid4()
    asyncio.run(_execute(plain_url, f"""
        INSERT INTO devices (id, device_identifier) VALUES ('{device_id}', 'context-history-device');
        INSERT INTO context_collections (id, device_id, profile, requested_by, idempotency_key, status, requested_at)
        VALUES
            ('{uuid4()}', '{device_id}', 'health_v1', 'scheduler', 'completed', 'completed', '2026-01-01 00:00:00+00'),
            ('{uuid4()}', '{device_id}', 'health_v1', 'scheduler', 'requested', 'requested', '2026-01-01 00:00:00+00');
    """))
    rows_query = "SELECT to_jsonb(collection)::text FROM context_collections AS collection ORDER BY id"
    original = asyncio.run(_fetch(plain_url, rows_query))
    assert len(original) == 2
    index_query = """
        SELECT indisvalid, indisunique, indnkeyatts, pg_get_indexdef(indexrelid) AS definition
        FROM pg_index
        WHERE indrelid = 'context_collections'::regclass
          AND indexrelid = to_regclass('ix_context_collections_device_profile_requested')
    """
    assert not asyncio.run(_fetch(plain_url, index_query))

    command.upgrade(config, "0056_context_collection_history")
    index, = asyncio.run(_fetch(plain_url, index_query))
    assert (index["indisvalid"], index["indisunique"], index["indnkeyatts"]) == (True, False, 4)
    assert index["definition"].endswith("(device_id, profile, requested_at DESC, id DESC)")
    assert asyncio.run(_fetch(plain_url, rows_query)) == original

    command.downgrade(config, "0055_command_delivery_lookup")
    assert not asyncio.run(_fetch(plain_url, index_query))
    assert asyncio.run(_fetch(plain_url, rows_query)) == original


def test_candidate_visibility_migration_preserves_legacy_default_and_roundtrip(update_migration_database_urls):
    database_url, plain_url = update_migration_database_urls
    config = _alembic_config(database_url)
    command.upgrade(config, '0047_support_install_access')
    insert = """INSERT INTO windows_setup_releases
        (id, version, agent_version, artifact_identifier, filename, setup_sha256, msi_sha256,
         source_commit, msi_source_commit, authenticode_status, msi_authenticode_status)
        VALUES ('%s', '%s', '%s', '%s.exe', '%s.exe', '%s', '%s', '%s', '%s', 'valid', 'valid')"""
    def add(version):
        asyncio.run(_execute(plain_url, insert % (uuid4(), version, version, version, version,
            'a' * 64, 'b' * 64, 'c' * 40, 'd' * 40)))
    add('3.2.176')
    command.upgrade(config, '0048_installation_lifecycle')
    add('3.2.178')
    rows = asyncio.run(_fetch(plain_url, 'SELECT download_published, product_code FROM windows_setup_releases'))
    assert len(rows) == 2 and all(row['download_published'] is True and row['product_code'] is None for row in rows)
    command.downgrade(config, '0047_support_install_access')
    rows = asyncio.run(_fetch(plain_url, 'SELECT version FROM windows_setup_releases ORDER BY version'))
    assert [row['version'] for row in rows] == ['3.2.176', '3.2.178']
    command.upgrade(config, '0048_installation_lifecycle')
    assert all(row['download_published'] is True for row in asyncio.run(_fetch(plain_url,
        'SELECT download_published FROM windows_setup_releases')))


def test_launcher_foundation_migration_only_adds_nullable_columns():
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0036_device_binding:0037_launcher_foundation", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "ALTER TABLE device_instances ADD COLUMN launcher_version VARCHAR(128);" in rendered
    assert "ALTER TABLE update_builds ADD COLUMN minimum_launcher_version VARCHAR(64);" in rendered
    assert "UPDATE device_instances" not in rendered
    assert "UPDATE update_builds" not in rendered
    output.truncate(0)
    output.seek(0)
    command.downgrade(config, "0037_launcher_foundation:0036_device_binding", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "ALTER TABLE update_builds DROP COLUMN minimum_launcher_version;" in rendered
    assert "ALTER TABLE device_instances DROP COLUMN launcher_version;" in rendered


def test_launcher_foundation_migration_preserves_existing_rows(empty_database_url: str):
    config = _alembic_config(empty_database_url)
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    command.upgrade(config, "0036_device_binding")
    device_id, instance_id, build_id = uuid4(), uuid4(), uuid4()
    asyncio.run(_execute(plain_url,
        "INSERT INTO devices (id, device_identifier) "
        f"VALUES ('{device_id}', 'foundation-migration'); "
        "INSERT INTO device_instances (id, device_id, instance_identifier, agent_version) "
        f"VALUES ('{instance_id}', '{device_id}', 'legacy-foundation', '3.2.83'); "
        "INSERT INTO update_builds (id, build_identifier, version, platform, channel, "
        "artifact_identifier, artifact_url, artifact_name, archive_type, sha256_digest, size) "
        f"VALUES ('{build_id}', 'foundation-build', '3.2.83', 'windows_amd64', 'stable', "
        "'core.zip', 'https://releases.example.test/core.zip', 'core.zip', 'zip', "
        f"'{('1' * 64)}', 1)"))
    command.upgrade(config, "0037_launcher_foundation")
    instance = asyncio.run(_fetch(plain_url,
        f"SELECT agent_version, launcher_version FROM device_instances WHERE id = '{instance_id}'"))[0]
    assert instance["agent_version"] == "3.2.83"
    assert instance["launcher_version"] is None
    build = asyncio.run(_fetch(plain_url,
        f"SELECT minimum_launcher_version FROM update_builds WHERE id = '{build_id}'"))[0]
    assert build["minimum_launcher_version"] is None
    asyncio.run(_execute(plain_url,
        f"UPDATE device_instances SET launcher_version = '3.2.82' WHERE id = '{instance_id}'; "
        f"UPDATE update_builds SET minimum_launcher_version = '3.2.82' WHERE id = '{build_id}'"))
    command.downgrade(config, "0036_device_binding")
    assert asyncio.run(_fetch(plain_url,
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' "
        "AND ((table_name = 'device_instances' AND column_name = 'launcher_version') "
        "OR (table_name = 'update_builds' AND column_name = 'minimum_launcher_version'))")) == []
    assert asyncio.run(_fetch(plain_url,
        f"SELECT agent_version FROM device_instances WHERE id = '{instance_id}'"))[0]["agent_version"] == "3.2.83"
    assert asyncio.run(_fetch(plain_url,
        f"SELECT version FROM update_builds WHERE id = '{build_id}'"))[0]["version"] == "3.2.83"
    command.upgrade(config, "0037_launcher_foundation")
    assert asyncio.run(_fetch(plain_url,
        f"SELECT launcher_version FROM device_instances WHERE id = '{instance_id}'"))[0]["launcher_version"] is None


def test_sensor_health_migration_has_one_bounded_current_row_per_device() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0034_browser_install_proof:0035_policy_sensor_health", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE policy_sensor_health_current" in rendered
    assert "uq_policy_sensor_health_device" in rendered
    assert "ck_policy_sensor_health_source_states" in rendered


def test_device_binding_migration_has_digest_only_and_active_unique_constraints() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0035_policy_sensor_health:0036_device_binding", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE device_binding_challenges" in rendered
    assert "CREATE TABLE device_binding_throttles" in rendered
    assert "CREATE UNIQUE INDEX uq_binding_active_digest" in rendered
    assert "CREATE UNIQUE INDEX uq_binding_active_device" in rendered
    assert "WHERE status = 'active'" in rendered
    assert "code_digest VARCHAR(64) NOT NULL" in rendered
    assert "code VARCHAR" not in rendered


def test_device_binding_concurrent_redemption_has_exactly_one_winner(empty_database_url: str) -> None:
    from endpoint_server.db.models import Device
    from endpoint_server.device_binding.service import create_challenge, redeem_challenge, ChallengeUnavailable
    command.upgrade(_alembic_config(empty_database_url), "head")

    async def scenario():
        engine = create_async_engine(empty_database_url)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with sessions() as session:
                device = Device(id=uuid4(), device_identifier=uuid4().hex)
                session.add(device)
                await session.commit()
                proof = await create_challenge(session, device.id, b"fixture-pepper")
                await session.commit()
            ready = asyncio.Event()
            async def attempt():
                async with sessions() as session:
                    await ready.wait()
                    try:
                        verified = await redeem_challenge(session, proof.code, b"fixture-pepper")
                        await session.commit()
                        return verified
                    except ChallengeUnavailable:
                        await session.commit()
                        return None
            tasks = [asyncio.create_task(attempt()) for _ in range(2)]
            ready.set()
            outcomes = await asyncio.gather(*tasks)
            assert outcomes.count(device.id) == 1
            assert outcomes.count(None) == 1
        finally:
            await engine.dispose()
    asyncio.run(scenario())


def test_device_binding_concurrent_creation_keeps_one_active_proof(empty_database_url: str) -> None:
    from sqlalchemy import select
    from endpoint_server.db.models import Device, DeviceBindingChallenge
    from endpoint_server.device_binding.service import create_challenge
    command.upgrade(_alembic_config(empty_database_url), "head")

    async def scenario():
        engine = create_async_engine(empty_database_url)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with sessions() as session:
                device = Device(id=uuid4(), device_identifier=uuid4().hex)
                session.add(device)
                await session.commit()
            ready = asyncio.Event()
            async def issue():
                async with sessions() as session:
                    await ready.wait()
                    proof = await create_challenge(session, device.id, b"fixture-pepper")
                    await session.commit()
                    return proof
            tasks = [asyncio.create_task(issue()) for _ in range(2)]
            ready.set()
            proofs = await asyncio.gather(*tasks)
            assert proofs[0].challenge_id != proofs[1].challenge_id
            async with sessions() as session:
                rows = (await session.scalars(select(DeviceBindingChallenge))).all()
                assert sorted(r.status for r in rows) == ["active", "revoked"]
        finally:
            await engine.dispose()
    asyncio.run(scenario())


def test_browser_status_migration_has_two_family_current_projection() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0032_security_events:0033_browser_status", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE browser_status_current" in rendered
    assert "uq_browser_status_device_family" in rendered
    assert "extension_last_seen_at" in rendered


def test_browser_install_proof_migration_defaults_existing_rows_to_unknown() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0033_browser_status:0034_browser_install_proof", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "ALTER TABLE browser_status_current ADD COLUMN extension_install_type" in rendered
    assert "DEFAULT 'UNKNOWN' NOT NULL" in rendered
    assert "ck_browser_status_install_type" in rendered


def test_activity_migration_adds_latest_safe_projection() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0029_endpoint_policy_dlp_v1:0030_activity_current_projection", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "ALTER TABLE context_current ADD COLUMN last_projection JSONB" in rendered


def test_browser_release_migration_keeps_metadata_immutable() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0030_activity_current_projection:0031_browser_sensor_release", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE browser_sensor_releases" in rendered
    assert "uq_browser_sensor_releases_version" in rendered
    assert "browser_sensor_releases_immutable" in rendered
    assert "browser_sensor_releases retirement is final" in rendered


def test_policy_migration_adds_immutable_versions_and_unique_assignments() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0028_capability_platform_v2:0029_endpoint_policy_dlp_v1", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert all(f"CREATE TABLE {table}" in rendered for table in POLICY_TABLES)
    assert "uq_policy_versions_definition_version" in rendered
    assert "uq_policy_assignments_default" in rendered
    assert "policy_versions_append_only" in rendered


def test_console_enrollment_queue_index_matches_status_and_page_order() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0024_console_module_owner:0025_console_enrollment_queue", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE INDEX ix_enrollment_requests_status_created" in rendered
    assert "ON enrollment_requests (status, created_at, id)" in rendered


def test_context_evidence_migration_is_additive_and_indexed() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0025_console_enrollment_queue:0026_context_evidence_v2", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "ALTER TABLE context_current ADD COLUMN last_observed_at" in rendered
    assert "ALTER TABLE context_snapshots ALTER COLUMN raw_payload DROP NOT NULL" in rendered
    assert "CREATE TABLE device_events" in rendered
    assert "CREATE TABLE operation_evidence" in rendered
    assert "ix_context_collections_status_requested" in rendered
    assert "ix_operation_evidence_expiry" in rendered


def test_context_observation_backfill_uses_completed_collections() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0026_context_evidence_v2:0027_context_observed_backfill", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "MAX(COALESCE(result_received_at, completed_at))" in rendered
    assert "WHERE status = 'completed'" in rendered
    assert "UPDATE context_current AS current" in rendered
    assert "GREATEST(current.updated_at, latest.observed_at)" in rendered


def test_context_observation_backfill_restores_deduplicated_freshness_on_postgresql(
    empty_database_url: str,
) -> None:
    config = _alembic_config(empty_database_url)
    command.upgrade(config, "0026_context_evidence_v2")
    plain_url = make_url(empty_database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    device_id, initial_collection_id, later_collection_id, snapshot_id, current_id = (uuid4() for _ in range(5))
    asyncio.run(_execute(plain_url, f"""
        INSERT INTO devices (id, device_identifier) VALUES ('{device_id}', 'observation-backfill-{device_id}');
        INSERT INTO context_collections
            (id, device_id, profile, requested_by, idempotency_key, status,
             requested_at, result_received_at, completed_at)
        VALUES
            ('{initial_collection_id}', '{device_id}', 'inventory_v1', 'test', 'first', 'completed',
             '2026-09-20T09:00:00Z', '2026-09-20T09:00:00Z', '2026-09-20T09:00:00Z'),
            ('{later_collection_id}', '{device_id}', 'inventory_v1', 'test', 'deduplicated', 'completed',
             '2026-09-24T09:00:00Z', '2026-09-24T09:00:00Z', '2026-09-24T09:00:00Z');
        INSERT INTO context_snapshots
            (id, collection_id, device_id, profile, collected_at, raw_payload, normalized_projection)
        VALUES ('{snapshot_id}', '{initial_collection_id}', '{device_id}', 'inventory_v1',
                '2026-09-20T09:00:00Z', '{{}}', '{{}}');
        INSERT INTO context_current
            (id, device_id, profile, snapshot_id, updated_at, last_observed_at)
        VALUES ('{current_id}', '{device_id}', 'inventory_v1', '{snapshot_id}',
                '2026-09-20T09:00:00Z', '2026-09-20T09:00:00Z');
    """))
    command.upgrade(config, "head")
    rows = asyncio.run(_fetch(plain_url,
        f"SELECT snapshot_id, updated_at, last_observed_at FROM context_current WHERE id = '{current_id}'"))
    assert len(rows) == 1
    assert rows[0]["snapshot_id"] == snapshot_id
    assert rows[0]["updated_at"] == datetime(2026, 9, 20, 9, tzinfo=UTC)
    assert rows[0]["last_observed_at"] == datetime(2026, 9, 24, 9, tzinfo=UTC)


def test_console_module_owner_has_no_service_credential() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0023_windows_setup_releases:0024_console_module_owner", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "INSERT INTO service_clients" in rendered
    assert "endpoint-console-internal" in rendered
    assert "service_credentials" not in rendered


def test_windows_setup_release_migration_is_metadata_only() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0022_module_step_capabilities:0023_windows_setup_releases", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE windows_setup_releases" in rendered
    assert "setup_sha256 VARCHAR(64) NOT NULL" in rendered
    assert "artifact_identifier VARCHAR(256) NOT NULL" in rendered
    assert "BYTEA" not in rendered


def test_migration_revisions_fit_alembic_version_storage() -> None:
    """Alembic's default version table stores identifiers in VARCHAR(32)."""
    script = ScriptDirectory.from_config(
        _alembic_config("postgresql+asyncpg://unused@127.0.0.1/unused")
    )

    assert all(len(revision.revision) <= 32 for revision in script.walk_revisions())


def test_module_operation_step_migration_preserves_context_boundary() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0016_module_validation_evidence:0017_module_operation_steps",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert "ADD COLUMN module_version_id UUID" in rendered
    assert "ADD COLUMN module_inputs JSONB" in rendered
    assert "CREATE TABLE endpoint_operation_steps" in rendered
    assert "CONSTRAINT uq_endpoint_operation_steps_sequence UNIQUE (operation_id, sequence)" in rendered
    assert "CONSTRAINT uq_endpoint_operation_steps_recipe_key UNIQUE (operation_id, recipe_step_key)" in rendered
    assert "CONSTRAINT ck_endpoint_operation_steps_capability CHECK (capability IN ('dns.resolve', 'network.ping', 'tcp.connect'))" in rendered
    assert "endpoint.module.recipe" in rendered


def test_module_step_capability_repair_is_forward_only_and_complete() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )
    command.upgrade(
        config,
        "0021_request_claim_envelopes:0022_module_step_capabilities",
        sql=True,
    )
    rendered = " ".join(output.getvalue().split())
    assert "DROP CONSTRAINT ck_endpoint_operation_steps_capability" in rendered
    assert (
        "CONSTRAINT ck_endpoint_operation_steps_capability CHECK "
        "(capability IN ('dns.resolve', 'network.ping', 'tcp.connect', "
        "'route.get', 'adapter.list', 'system.service_status'))"
    ) in rendered
    new_check = rendered.split(
        "ADD CONSTRAINT ck_endpoint_operation_steps_capability CHECK ", 1
    )[1].split(";", 1)[0]
    assert set(re.findall(r"'([^']+)'", new_check)) == {
        "dns.resolve", "network.ping", "tcp.connect", "route.get",
        "adapter.list", "system.service_status",
    }


def test_capability_platform_v2_migration_matches_its_original_catalog() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option("sqlalchemy.url", "postgresql+asyncpg://unused@127.0.0.1/unused")
    command.upgrade(config, "0027_context_observed_backfill:0028_capability_platform_v2", sql=True)
    rendered = " ".join(output.getvalue().split())
    assert "DROP CONSTRAINT ck_endpoint_operation_steps_capability" in rendered
    new_check = rendered.split("ADD CONSTRAINT ck_endpoint_operation_steps_capability CHECK ", 1)[1].split(";", 1)[0]
    historical_revision = ScriptDirectory.from_config(config).get_revision("0028_capability_platform_v2")
    assert set(re.findall(r"'([^']+)'", new_check)) == set(historical_revision.module.CAPABILITY_NAMES)


def test_module_operation_expected_step_count_migration_is_bounded() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0017_module_operation_steps:0018_module_step_count",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert "ADD COLUMN expected_step_count BIGINT" in rendered
    assert (
        "CONSTRAINT ck_endpoint_operations_expected_step_count CHECK "
        "(expected_step_count IS NULL OR expected_step_count BETWEEN 1 AND 8)"
    ) in rendered
    assert "UPDATE endpoint_operations AS operation" not in rendered


def test_module_operation_step_count_backfill_uses_a_new_revision() -> None:
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0018_module_step_count:0019_module_step_count_backfill",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert "UPDATE endpoint_operations AS operation SET expected_step_count" in rendered
    assert "jsonb_array_length(version.recipe -> 'steps')" in rendered


def test_module_step_count_backfill_upgrades_a_populated_original_0018_operation(
    empty_database_url: str,
) -> None:
    """Historical immutable recipes, not remaining child rows, determine the count."""
    config = _alembic_config(empty_database_url)
    plain_url = (
        make_url(empty_database_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    client_id = uuid4()
    device_id = uuid4()
    definition_id = uuid4()
    version_id = uuid4()
    operation_id = uuid4()
    first_step_id = uuid4()
    second_step_id = uuid4()
    command.upgrade(config, "0018_module_step_count")
    asyncio.run(
        _execute(
            plain_url,
            "INSERT INTO service_clients (id, client_identifier, display_name) "
            f"VALUES ('{client_id}', 'migration-client', 'Migration client'); "
            "INSERT INTO devices (id, device_identifier) "
            f"VALUES ('{device_id}', 'migration-device'); "
            "INSERT INTO module_definitions (id, module_key, display_name) "
            f"VALUES ('{definition_id}', 'network.migration.check', 'Migration'); "
            "INSERT INTO module_versions "
            "(id, module_definition_id, version, recipe, state) VALUES "
            f"('{version_id}', '{definition_id}', '1.0.0', "
            "'{\"schema_version\":\"endpoint_recipe_module_v1\",\"steps\":[{},{}]}'::jsonb, "
            "'published'); "
            "INSERT INTO endpoint_operations "
            "(id, requested_by_service_client_id, device_id, idempotency_key, capability, "
            "parameters, correlation, status, deadline_at, completed_at, context_collection_id, "
            "command_id, module_version_id, module_inputs) VALUES "
            f"('{operation_id}', '{client_id}', '{device_id}', 'migration-operation', "
            "'endpoint.module.recipe', '{\"execution_mode\":\"published\"}'::jsonb, "
            "NULL, 'queued', CURRENT_TIMESTAMP + INTERVAL '5 minutes', NULL, NULL, NULL, "
            f"'{version_id}', '{{\"target\":\"probe.example.test\"}}'::jsonb); "
            "INSERT INTO endpoint_operation_steps "
            "(id, operation_id, sequence, recipe_step_key, capability, status, command_id, "
            "safe_result_json, error_code, started_at, completed_at) VALUES "
            f"('{first_step_id}', '{operation_id}', 0, 'resolve', 'dns.resolve', 'queued', "
            "NULL, NULL, NULL, NULL, NULL), "
            f"('{second_step_id}', '{operation_id}', 1, 'ping', 'network.ping', 'queued', "
            "NULL, NULL, NULL, NULL, NULL)",
        )
    )
    command.upgrade(config, "0019_module_step_count_backfill")
    assert asyncio.run(_fetch(plain_url,
        f"SELECT expected_step_count FROM endpoint_operations WHERE id = '{operation_id}'"))[0]["expected_step_count"] == 2
    # The current ORM projection requires columns from later revisions too.
    # Verify the historical backfill before advancing to that runtime schema.
    command.upgrade(config, "head")
    constraint = asyncio.run(_fetch(plain_url, """
        SELECT pg_get_constraintdef(oid) AS expression
        FROM pg_constraint
        WHERE conrelid = 'endpoint_operation_steps'::regclass
            AND conname = 'ck_endpoint_operation_steps_capability'
    """))[0]["expression"]
    assert set(re.findall(r"'([^']+)'", constraint)) == set(MODULE_CAPABILITY_REGISTRY)
    recent_transitions = asyncio.run(_fetch(plain_url, f"""
        SELECT parent.delivery_transition_at AS parent_transition, step.delivery_transition_at AS step_transition,
               step.collection_elapsed_ms
        FROM endpoint_operations AS parent
        JOIN endpoint_operation_steps AS step ON step.operation_id = parent.id
        WHERE parent.id = '{operation_id}'
    """))
    assert len(recent_transitions) == 2
    assert all(row["parent_transition"] is None and row["step_transition"] is None for row in recent_transitions)
    assert all(row["collection_elapsed_ms"] is None for row in recent_transitions)

    async def project() -> tuple[int, list[int]]:
        engine = create_async_engine(empty_database_url)
        provider = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with provider() as session:
                operation = await session.get(EndpointOperation, operation_id)
                assert operation is not None
                detail = await _project_module_operation(session, operation)
                return detail.expected_step_count, [step.sequence for step in detail.steps]
        finally:
            await engine.dispose()

    assert asyncio.run(project()) == (2, [0, 1])


def test_endpoint_operation_migration_enforces_scoped_one_to_one_ownership() -> None:
    """Nullable private links still need database-enforced unambiguous ownership."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0013_runtime_session_heartbeat:0014_endpoint_operations",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert "CREATE TABLE endpoint_operations" in rendered
    assert (
        "CONSTRAINT uq_endpoint_operations_client_key UNIQUE "
        "(requested_by_service_client_id, idempotency_key)"
    ) in rendered
    assert (
        "CONSTRAINT uq_endpoint_operations_collection UNIQUE "
        "(context_collection_id)"
    ) in rendered
    assert "CONSTRAINT uq_endpoint_operations_command UNIQUE (command_id)" in rendered
    assert (
        "CONSTRAINT uq_context_collections_operation UNIQUE (operation_id)"
    ) in rendered
    assert (
        "CONSTRAINT uq_context_collections_operation_identity UNIQUE "
        "(operation_id, id)"
    ) in rendered
    assert (
        "CONSTRAINT fk_endpoint_operations_collection_identity FOREIGN KEY"
        "(id, context_collection_id) REFERENCES context_collections "
        "(operation_id, id) DEFERRABLE INITIALLY DEFERRED"
    ) in rendered
    assert (
        "CONSTRAINT fk_context_collections_operation_identity FOREIGN KEY"
        "(operation_id, id) REFERENCES endpoint_operations "
        "(id, context_collection_id) DEFERRABLE INITIALLY DEFERRED"
    ) in rendered


def test_device_session_last_seen_index_migration_is_additive_and_ordered() -> None:
    """The list API needs one deterministic latest-session lookup per device set."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0009_context_snapshot_pins:0010_session_last_seen_index",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert (
        "CREATE INDEX ix_device_sessions_device_created_id_desc ON device_sessions "
        "(device_id, created_at DESC, id DESC);"
    ) in rendered


def test_device_session_model_declares_last_seen_index() -> None:
    """ORM metadata must match the additive index consumed by the list query."""
    indexes = {index.name: index for index in DeviceSession.__table__.indexes}

    rendered = " ".join(
        str(
            CreateIndex(indexes["ix_device_sessions_device_created_id_desc"]).compile(
                dialect=postgresql.dialect()
            )
        ).split()
    )

    assert rendered == (
        "CREATE INDEX ix_device_sessions_device_created_id_desc ON device_sessions "
        "(device_id, created_at DESC, id DESC)"
    )


def test_gateway_downgrade_guards_long_agent_versions_before_metadata_drop() -> None:
    """Valid V1 versions must not make a downgrade fail after partial teardown."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.downgrade(
        config,
        "0011_gateway_wss:0010_session_last_seen_index",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    guard = "IF EXISTS (SELECT 1 FROM device_instances WHERE length(agent_version) > 64)"
    metadata_drop = "ALTER TABLE command_results DROP COLUMN result_sequence;"
    narrowing = "ALTER TABLE device_instances ALTER COLUMN agent_version TYPE VARCHAR(64);"
    assert guard in rendered
    assert metadata_drop in rendered
    assert narrowing in rendered
    assert rendered.index(guard) < rendered.index(metadata_drop)
    assert rendered.index(guard) < rendered.index(narrowing)


def test_gateway_downgrade_rejects_valid_long_version_on_postgresql(
    empty_database_url: str,
) -> None:
    """The live migration must preserve metadata when narrowing is unsafe."""
    config = _alembic_config(empty_database_url)
    plain_url = (
        make_url(empty_database_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    device_id = uuid4()
    instance_id = uuid4()
    command.upgrade(config, "0011_gateway_wss")
    asyncio.run(
        _execute(
            plain_url,
            "INSERT INTO devices (id, device_identifier) "
            f"VALUES ('{device_id}', 'gateway-downgrade-device'); "
            "INSERT INTO device_instances "
            "(id, device_id, instance_identifier, agent_version) "
            f"VALUES ('{instance_id}', '{device_id}', "
            f"'gateway-downgrade-instance', '{'v' * 65}')",
        )
    )

    with pytest.raises(DBAPIError, match="agent_version.*64"):
        command.downgrade(config, "0010_session_last_seen_index")

    revision_rows = asyncio.run(
        _fetch(plain_url, "SELECT version_num FROM alembic_version")
    )
    assert [row["version_num"] for row in revision_rows] == ["0011_gateway_wss"]
    columns = asyncio.run(
        _fetch(
            plain_url,
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'command_results' "
            "AND column_name = 'result_sequence'",
        )
    )
    assert len(columns) == 1

    asyncio.run(
        _execute(
            plain_url,
            f"DELETE FROM device_instances WHERE id = '{instance_id}'; "
            f"DELETE FROM devices WHERE id = '{device_id}'",
        )
    )
    command.downgrade(config, "base")


def test_device_context_migration_binds_current_pointer_to_snapshot_identity() -> None:
    """A snapshot-id-only FK would allow a cross-device/profile current row."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0007_admin_update_scopes:0008_device_context_foundation",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert (
        "CONSTRAINT uq_context_snapshots_identity UNIQUE (id, device_id, profile)"
    ) in rendered
    assert (
        "CONSTRAINT fk_context_current_snapshot_identity FOREIGN KEY"
        "(snapshot_id, device_id, profile) REFERENCES context_snapshots "
        "(id, device_id, profile) ON DELETE CASCADE"
    ) in rendered
    assert (
        "CONSTRAINT uq_context_collections_request UNIQUE "
        "(device_id, profile, requested_by, idempotency_key)"
    ) in rendered


def test_device_context_pin_migration_adds_only_the_explicit_pin_column() -> None:
    """The final Device Context revision must retain its narrow schema delta."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0008_device_context_foundation:0009_context_snapshot_pins",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert (
        "ALTER TABLE context_snapshots ADD COLUMN pinned_at TIMESTAMP WITH TIME ZONE;"
        in rendered
    )


def test_update_downgrade_sql_neutralizes_actionable_assignments() -> None:
    """Dropping rollout state must cancel assignments before their state is lost."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.downgrade(
        config,
        "0006_update_control_plane:0005_enrollment_campaigns",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    rollout_update = (
        "UPDATE update_rollouts SET status = 'cancelled', completed_at = "
        "COALESCE(completed_at, cancelled_at, paused_at, started_at, "
        "CURRENT_TIMESTAMP) WHERE status IN ('draft', 'active', 'paused');"
    )
    target_update = (
        "UPDATE update_targets SET status = 'cancelled', updated_at = "
        "COALESCE(terminal_at, scheduled_at, requested_at, assigned_at, "
        "updated_at, CURRENT_TIMESTAMP) WHERE status IN "
        "('assigned', 'requested', 'scheduled');"
    )
    assert rollout_update in rendered
    assert target_update in rendered
    assert rendered.index(rollout_update) < rendered.index("DROP COLUMN cancelled_at")
    assert rendered.index(target_update) < rendered.index("DROP COLUMN operation_id")


def test_admin_scope_migration_backfills_explicit_update_grant() -> None:
    """Existing interactive admins need a persisted grant, never a header fallback."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.upgrade(
        config,
        "0006_update_control_plane:0007_admin_update_scopes",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    add_column = "ALTER TABLE admin_users ADD COLUMN scopes VARCHAR(128)[];"
    backfill = "UPDATE admin_users SET scopes = ARRAY['updates:write']::varchar[];"
    not_null = "ALTER TABLE admin_users ALTER COLUMN scopes SET NOT NULL;"
    assert add_column in rendered
    assert backfill in rendered
    assert not_null in rendered
    assert rendered.index(add_column) < rendered.index(backfill)
    assert rendered.index(backfill) < rendered.index(not_null)


def test_enrollment_downgrade_sql_neutralizes_bounded_credentials() -> None:
    """Dropping Task 2 state must not revive revoked campaigns or active claims."""
    output = io.StringIO()
    config = Config(REPOSITORY_ROOT / "alembic.ini", output_buffer=output)
    config.set_main_option(
        "sqlalchemy.url",
        "postgresql+asyncpg://unused@127.0.0.1/unused",
    )

    command.downgrade(
        config,
        "0005_enrollment_campaigns:0004_device_credentials",
        sql=True,
    )

    rendered = " ".join(output.getvalue().split())
    assert (
        "UPDATE enrollment_campaigns SET disabled_at = "
        "COALESCE(disabled_at, CURRENT_TIMESTAMP) "
        "WHERE revoked_at IS NOT NULL OR use_count >= max_uses;"
    ) in rendered
    assert (
        "UPDATE enrollment_claims SET claimed_at = "
        "COALESCE(claimed_at, CURRENT_TIMESTAMP);"
    ) in rendered


def test_initial_revision_upgrades_and_downgrades_empty_postgresql(
    empty_database_url: str,
) -> None:
    config = _alembic_config(empty_database_url)
    plain_url = (
        make_url(empty_database_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    client_id = uuid4()
    credential_id = uuid4()
    audit_id = uuid4()
    admin_user_id = uuid4()
    device_id = uuid4()
    device_credential_id = uuid4()
    campaign_id = uuid4()
    claim_id = uuid4()
    exhausted_campaign_id = uuid4()
    exhausted_claim_id = uuid4()

    command.upgrade(config, "0001_initial")
    asyncio.run(
        _execute(
            plain_url,
            "INSERT INTO admin_users "
            "(id, username, password_digest) "
            f"VALUES ('{admin_user_id}', 'legacy-admin', 'legacy-digest'); "
            "INSERT INTO service_clients "
            "(id, client_identifier, display_name) "
            f"VALUES ('{client_id}', 'legacy-client', 'Legacy client'); "
            "INSERT INTO service_credentials "
            "(id, service_client_id, credential_identifier, secret_digest) "
            f"VALUES ('{credential_id}', '{client_id}', "
            "'legacy-credential', 'legacy-digest'); "
            "INSERT INTO audit_events "
            "(id, actor_kind, action, object_kind) "
            f"VALUES ('{audit_id}', 'system', 'legacy.created', 'legacy')",
        )
    )

    command.upgrade(config, "0002_service_credentials")
    credential_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT token_prefix, scopes FROM service_credentials "
            f"WHERE id = '{credential_id}'",
        )
    )
    assert len(credential_rows) == 1
    assert credential_rows[0]["token_prefix"] == (f"svc_migrated_{credential_id.hex}")
    assert credential_rows[0]["scopes"] == []

    command.upgrade(config, "0003_immutable_audit")
    asyncio.run(
        _execute(
            plain_url,
            "INSERT INTO devices "
            "(id, device_identifier, display_name) "
            f"VALUES ('{device_id}', 'legacy-device', 'Legacy device'); "
            "INSERT INTO device_credentials "
            "(id, device_id, credential_identifier, token_digest, expires_at) "
            f"VALUES ('{device_credential_id}', '{device_id}', "
            "'legacy-device-credential', 'legacy-device-token-digest', "
            "'2026-07-30T10:00:00+00:00')",
        )
    )

    command.upgrade(config, "0004_device_credentials")
    asyncio.run(
        _execute(
            plain_url,
            "INSERT INTO enrollment_campaigns "
            "(id, campaign_identifier, token_digest, expires_at) "
            f"VALUES ('{campaign_id}', 'legacy-campaign', "
            "'legacy-campaign-digest', '2026-07-30T10:00:00+00:00'), "
            f"('{exhausted_campaign_id}', 'legacy-exhausted-campaign', "
            "'legacy-exhausted-campaign-digest', "
            "'2026-07-30T10:00:00+00:00'); "
            "INSERT INTO enrollment_claims "
            "(id, campaign_id, claim_identifier) "
            f"VALUES ('{claim_id}', '{campaign_id}', 'legacy-claim'), "
            f"('{exhausted_claim_id}', '{exhausted_campaign_id}', "
            "'legacy-exhausted-claim')",
        )
    )

    command.upgrade(config, "0021_request_claim_envelopes")
    admin_scope_rows = asyncio.run(
        _fetch(
            plain_url,
            f"SELECT scopes FROM admin_users WHERE id = '{admin_user_id}'",
        )
    )
    assert len(admin_scope_rows) == 1
    assert admin_scope_rows[0]["scopes"] == ["updates:write"]
    audit_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT request_id, details::text AS details FROM audit_events "
            f"WHERE id = '{audit_id}'",
        )
    )
    assert len(audit_rows) == 1
    assert audit_rows[0]["request_id"] == f"legacy-{audit_id.hex}"
    assert audit_rows[0]["details"] == "{}"

    device_credential_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT device_id, credential_identifier, token_digest, "
            "extract(epoch FROM expires_at)::bigint AS expires_epoch, "
            "pending_token_digest, rotation_overlap_expires_at "
            "FROM device_credentials "
            f"WHERE id = '{device_credential_id}'",
        )
    )
    assert len(device_credential_rows) == 1
    assert device_credential_rows[0]["device_id"] == device_id
    assert (
        device_credential_rows[0]["credential_identifier"] == "legacy-device-credential"
    )
    assert device_credential_rows[0]["token_digest"] == "legacy-device-token-digest"
    assert device_credential_rows[0]["expires_epoch"] == 1785405600
    assert device_credential_rows[0]["pending_token_digest"] is None
    assert device_credential_rows[0]["rotation_overlap_expires_at"] is None

    campaign_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT max_uses, use_count, allowed_cidrs, target_platform, "
            "policy::text AS policy FROM enrollment_campaigns "
            f"WHERE id = '{campaign_id}'",
        )
    )
    assert len(campaign_rows) == 1
    assert campaign_rows[0]["max_uses"] == 1
    assert campaign_rows[0]["use_count"] == 0
    assert campaign_rows[0]["allowed_cidrs"] == ["0.0.0.0/0", "::/0"]
    assert campaign_rows[0]["target_platform"] == "legacy"
    assert campaign_rows[0]["policy"] == "{}"

    claim_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT claim_digest, installation_session_digest, "
            "fingerprint_digest, expires_at = created_at AS expired_on_migration "
            "FROM enrollment_claims "
            f"WHERE id = '{claim_id}'",
        )
    )
    assert len(claim_rows) == 1
    assert claim_rows[0]["claim_digest"] == f"migrated-claim-{claim_id.hex}"
    assert claim_rows[0]["installation_session_digest"] == (
        f"migrated-session-{claim_id.hex}"
    )
    assert claim_rows[0]["fingerprint_digest"] == (
        f"migrated-fingerprint-{claim_id.hex}"
    )
    assert claim_rows[0]["expired_on_migration"]

    rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT tablename FROM pg_catalog.pg_tables "
            "WHERE schemaname = 'public' ORDER BY tablename",
        )
    )
    assert {row["tablename"] for row in rows} == APPLICATION_TABLES | {
        "alembic_version"
    }

    revision_rows = asyncio.run(
        _fetch(plain_url, "SELECT version_num FROM alembic_version")
    )
    assert [row["version_num"] for row in revision_rows] == [
        "0021_request_claim_envelopes"
    ]

    column_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT table_name, column_name, data_type, character_maximum_length "
            "FROM information_schema.columns "
            "WHERE table_schema = 'public' "
            "ORDER BY table_name, ordinal_position",
        )
    )
    columns_by_table: dict[str, dict[str, asyncpg.Record]] = {
        table: {} for table in APPLICATION_TABLES
    }
    for row in column_rows:
        if row["table_name"] in columns_by_table:
            columns_by_table[row["table_name"]][row["column_name"]] = row

    for table_name, columns in columns_by_table.items():
        assert columns["id"]["data_type"] == "uuid", table_name
        assert columns["created_at"]["data_type"] == "timestamp with time zone", (
            table_name
        )
        for column in columns.values():
            if column["data_type"] == "character varying":
                assert 0 < column["character_maximum_length"] <= 256
        assert not FORBIDDEN_RAW_CREDENTIAL_COLUMNS.intersection(columns), table_name

    for table_name, digest_columns in CREDENTIAL_TABLE_COLUMNS.items():
        assert digest_columns <= columns_by_table[table_name].keys()

    assert {"token_prefix", "scopes"} <= columns_by_table["service_credentials"].keys()
    assert columns_by_table["service_credentials"]["scopes"]["data_type"] == "ARRAY"
    assert {"scopes"} <= columns_by_table["admin_users"].keys()
    assert columns_by_table["admin_users"]["scopes"]["data_type"] == "ARRAY"
    assert {"request_id", "details"} <= columns_by_table["audit_events"].keys()
    assert columns_by_table["audit_events"]["details"]["data_type"] == "jsonb"
    assert {
        "pending_token_digest",
        "rotation_overlap_expires_at",
    } <= columns_by_table["device_credentials"].keys()
    assert {
        "device_credential_id",
        "receipt_digest",
        "fingerprint_digest",
        "encrypted_token",
        "encryption_nonce",
        "expires_at",
    } <= columns_by_table["enrollment_retry_envelopes"].keys()
    assert "pinned_at" in columns_by_table["context_snapshots"]
    assert (
        columns_by_table["context_snapshots"]["pinned_at"]["data_type"]
        == "timestamp with time zone"
    )
    assert {
        "max_uses",
        "use_count",
        "allowed_cidrs",
        "target_platform",
        "policy",
        "label",
        "site",
        "revoked_at",
    } <= columns_by_table["enrollment_campaigns"].keys()
    assert (
        columns_by_table["enrollment_campaigns"]["allowed_cidrs"]["data_type"]
        == "ARRAY"
    )
    assert columns_by_table["enrollment_campaigns"]["policy"]["data_type"] == "jsonb"
    assert {
        "claim_digest",
        "installation_session_digest",
        "fingerprint_digest",
        "expires_at",
    } <= columns_by_table["enrollment_claims"].keys()
    assert {
        "enrollment_request_id",
        "claim_id",
        "receipt_digest",
        "fingerprint_digest",
        "encrypted_token",
        "encryption_nonce",
        "expires_at",
    } <= columns_by_table["enrollment_request_claim_envelopes"].keys()

    for statement in (
        f"UPDATE audit_events SET action = 'changed' WHERE id = '{audit_id}'",
        f"DELETE FROM audit_events WHERE id = '{audit_id}'",
    ):
        with pytest.raises(asyncpg.PostgresError, match="append-only") as rejected:
            asyncio.run(_execute(plain_url, statement))
        assert rejected.value.sqlstate == "55000"

    asyncio.run(
        _execute(
            plain_url,
            "UPDATE enrollment_campaigns SET revoked_at = CURRENT_TIMESTAMP "
            f"WHERE id = '{campaign_id}'; "
            "UPDATE enrollment_campaigns SET use_count = max_uses "
            f"WHERE id = '{exhausted_campaign_id}'",
        )
    )
    command.downgrade(config, "0004_device_credentials")
    downgraded_campaign_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT id, disabled_at IS NOT NULL AS disabled "
            "FROM enrollment_campaigns "
            f"WHERE id IN ('{campaign_id}', '{exhausted_campaign_id}') "
            "ORDER BY id",
        )
    )
    assert len(downgraded_campaign_rows) == 2
    assert all(row["disabled"] for row in downgraded_campaign_rows)
    downgraded_claim_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT id, claimed_at IS NOT NULL AS neutralized "
            "FROM enrollment_claims "
            f"WHERE id IN ('{claim_id}', '{exhausted_claim_id}') "
            "ORDER BY id",
        )
    )
    assert len(downgraded_claim_rows) == 2
    assert all(row["neutralized"] for row in downgraded_claim_rows)
    removed_enrollment_columns = asyncio.run(
        _fetch(
            plain_url,
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' "
            "AND table_name IN ('enrollment_campaigns', 'enrollment_claims') "
            "AND column_name IN "
            "('revoked_at', 'max_uses', 'use_count', 'claim_digest', "
            "'installation_session_digest', 'fingerprint_digest')",
        )
    )
    assert removed_enrollment_columns == []

    command.upgrade(config, "0021_request_claim_envelopes")
    round_trip_campaign_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT id, disabled_at IS NOT NULL AS disabled "
            "FROM enrollment_campaigns "
            f"WHERE id IN ('{campaign_id}', '{exhausted_campaign_id}') "
            "ORDER BY id",
        )
    )
    assert len(round_trip_campaign_rows) == 2
    assert all(row["disabled"] for row in round_trip_campaign_rows)
    round_trip_claim_rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT id, claimed_at IS NOT NULL AS neutralized "
            "FROM enrollment_claims "
            f"WHERE id IN ('{claim_id}', '{exhausted_claim_id}') "
            "ORDER BY id",
        )
    )
    assert len(round_trip_claim_rows) == 2
    assert all(row["neutralized"] for row in round_trip_claim_rows)

    command.downgrade(config, "base")

    rows = asyncio.run(
        _fetch(
            plain_url,
            "SELECT tablename FROM pg_catalog.pg_tables "
            "WHERE schemaname = 'public' ORDER BY tablename",
        )
    )
    assert APPLICATION_TABLES.isdisjoint(row["tablename"] for row in rows)


def test_console_enrollment_queue_index_upgrades_on_postgresql(
    empty_database_url: str,
) -> None:
    """The final Console index is present and reversible in a disposable database."""
    config = _alembic_config(empty_database_url)
    plain_url = (
        make_url(empty_database_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    command.upgrade(config, "0025_console_enrollment_queue")
    rows = asyncio.run(_fetch(
        plain_url,
        "SELECT indexdef FROM pg_indexes WHERE tablename = 'enrollment_requests' "
        "AND indexname = 'ix_enrollment_requests_status_created'",
    ))
    assert len(rows) == 1
    assert "(status, created_at, id)" in rows[0]["indexdef"]
    command.downgrade(config, "0024_console_module_owner")
    rows = asyncio.run(_fetch(
        plain_url,
        "SELECT indexname FROM pg_indexes WHERE tablename = 'enrollment_requests' "
        "AND indexname = 'ix_enrollment_requests_status_created'",
    ))
    assert rows == []
