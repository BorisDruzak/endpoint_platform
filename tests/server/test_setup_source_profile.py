from datetime import timedelta

import pytest

from endpoint_server.setup_updates.models import SetupClientPresence
from endpoint_server.setup_updates.source_profile import describe_source_profile
from sqlalchemy import select
from tests.server.test_setup_fleet_policy import db, fleet, state, NOW, SOURCE_MSI_SHA256
from endpoint_server.setup_updates.policy import load_device_facts


@pytest.mark.parametrize(('scenario', 'reason', 'msi'), [
    ('current', 'current_exact_setup_hello', SOURCE_MSI_SHA256),
    ('legacy', 'observer_does_not_report_exact_profile', None),
    ('stale', 'setup_hello_stale', None),
    ('discordant', 'setup_hello_wss_mismatch', None),
    ('missing_msi', 'source_msi_digest_missing', None),
    ('offline', 'windows_wss_not_current', None),
])
async def test_source_profile_requires_current_matching_authenticated_observations(db, fleet, scenario, reason, msi):
    device, release, _, _ = fleet
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    if scenario == 'legacy':
        presence.client_version = '1.0.13'
    elif scenario == 'stale':
        presence.last_seen_at = NOW - timedelta(minutes=5)
    elif scenario == 'discordant':
        presence.core_version = '3.2.157'
    elif scenario == 'missing_msi':
        presence.foundation_msi_sha256 = None
    await db.flush()
    facts = await load_device_facts(db, device.id, release.id, now=NOW)
    if scenario == 'offline':
        facts['connection'] = None
    result = describe_source_profile(facts, native=None, now=NOW)
    assert result['code'] == reason
    assert result['setup_hello']['observer_version'] == presence.client_version
    assert result['source_msi_sha256'] == msi
    assert result['windows_edition'] == ('EnterpriseEval' if scenario in ('current', 'missing_msi') else None)
    assert result['windows_build'] == ('19045.6456' if scenario in ('current', 'missing_msi') else None)
    assert result['native_installation'] is None


async def test_fleet_preview_binds_exact_target_and_paginates_all_active_cards(db, fleet, monkeypatch):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    from uuid import UUID, uuid4
    from endpoint_server.context.models import ContextCurrent, ContextSnapshot
    from endpoint_server.db.models import Device
    from endpoint_server.setup_updates import fleet_routes

    device, release, _, _ = fleet
    device.display_name = 'Shared display name'
    last_device = Device(id=UUID(int=(1 << 128) - 1), device_identifier='second-source-card',
                         display_name=device.display_name)
    db.add(last_device)
    for card, hostname in ((device, 'source-one'), (last_device, 'source-two')):
        snapshot = ContextSnapshot(id=uuid4(), device_id=card.id, collection_id=uuid4(),
                                   profile='inventory_v1', collected_at=NOW,
                                   normalized_projection={'sections': {'system': {'hostname': hostname}}})
        db.add(snapshot)
        db.add(ContextCurrent(device_id=card.id, snapshot_id=snapshot.id, profile='inventory_v1',
                              updated_at=NOW, last_observed_at=NOW))
    await db.flush()

    @asynccontextmanager
    async def provider():
        yield db

    monkeypatch.setattr(fleet_routes, 'now_utc', lambda: NOW)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_provider=provider)))
    result = await fleet_routes.preview(
        fleet_routes.FleetPreviewRequest(release_id=release.id, page_size=1), request, None,
    )
    assert result['read_only']
    assert result['evaluated_at'] == NOW
    assert result['target'] == {'release_id': release.id, 'version': release.version, 'exe_sha256': release.sha256}
    assert result['next_after_device_id'] == device.id
    assert result['data'][0]['hostname'] == 'source-one'
    assert result['data'][0]['source_profile']['code'] == 'current_exact_setup_hello'
    assert result['data'][0]['source_profile']['native_installation'] is None

    monkeypatch.setattr(fleet_routes, 'now_utc', lambda: NOW + timedelta(seconds=30))
    second = await fleet_routes.preview(
        fleet_routes.FleetPreviewRequest(release_id=release.id, page_size=1,
                                         after_device_id=result['next_after_device_id']), request, None,
    )
    assert second['evaluated_at'] == NOW + timedelta(seconds=30)
    assert second['target'] == result['target']
    assert second['next_after_device_id'] is None
    row, = second['data']
    assert row['display_name'] == result['data'][0]['display_name']
    assert row['device_id'] == last_device.id
    assert row['hostname'] == 'source-two'
    assert row['source_profile']['code'] == 'windows_wss_not_current'

@pytest.mark.parametrize('invalid_ack', [None, 'foreign', 'null_time', 'float_time', 'float_sequence'])
async def test_native_history_is_visible_but_does_not_fill_the_live_profile(db, fleet, invalid_ack):
    from uuid import uuid4
    from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState
    from endpoint_server.setup_updates.source_profile import native_installation_observations

    device, release, _, _ = fleet
    presence = await db.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == device.id))
    presence.client_version = '1.0.13'
    event_id, generation_id = uuid4(), uuid4()
    receipt_at = NOW - timedelta(days=365)
    identity = dict(device_id=str(device.id), generation_id=str(generation_id), event_id=str(event_id), sequence=1)
    event = dict(schema_version='endpoint_installation_event_v1', **identity,
                 action='installed', occurred_at=receipt_at.isoformat(), previous_event_id=None,
                 native=dict(version='3.2.156', product_code='{16571AA2-8CEE-4DEA-B5F6-E137E862B17E}',
                             source_revision='a' * 40, msi_sha256=SOURCE_MSI_SHA256, exit_code=0),
                 cleanup=dict(support='not_applicable', browser='not_applicable'))
    ack = dict(schema_version='endpoint_installation_event_ack_v1', **identity,
               state='installed', received_at=receipt_at.isoformat())
    if invalid_ack == 'foreign':
        ack['device_id'] = str(uuid4())
    elif invalid_ack == 'null_time':
        ack['received_at'] = None
    elif invalid_ack == 'float_time':
        ack['received_at'] = receipt_at.timestamp()
    elif invalid_ack == 'float_sequence':
        ack['sequence'] = 1.0
    db.add(InstallationEvent(id=event_id, device_id=device.id, generation_id=generation_id,
                             sequence=1, source_credential_id=uuid4(), action='installed',
                             occurred_at=receipt_at, received_at=receipt_at, payload=event, acknowledgement=ack))
    db.add(InstallationState(device_id=device.id, generation_id=generation_id, event_id=event_id,
                             sequence=1, state='installed', received_at=receipt_at))
    await db.flush()

    facts = await load_device_facts(db, device.id, release.id, now=NOW)
    history = await native_installation_observations(db, [device.id], NOW)
    result = describe_source_profile(facts, history.get(device.id), now=NOW)
    assert result['code'] == 'observer_does_not_report_exact_profile'
    assert result['source_msi_sha256'] is None
    assert result['windows_build'] is None
    if invalid_ack:
        assert result['native_installation'] is None
    else:
        assert result['native_installation']['msi_sha256'] == SOURCE_MSI_SHA256
        assert result['native_installation']['event_id'] == event_id
        assert result['native_installation']['received_at'] == receipt_at
