"""Read-only Windows source observations for the operator's fleet preview."""
from datetime import timedelta

from sqlalchemy import select

from endpoint_contracts.installation_lifecycle import InstallationEventAckV1, InstallationEventV1
from endpoint_contracts.setup_updates import PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS
from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState

from .service import fresh_setup_wss, utc


async def native_installation_observations(session, device_ids, now):
    if not device_ids:
        return {}
    rows = await session.execute(select(InstallationState, InstallationEvent)
        .join(InstallationEvent, InstallationState.event_id == InstallationEvent.id)
        .where(InstallationState.device_id.in_(device_ids)))
    result = {}
    for state, row in rows:
        # The lifecycle publisher stores aware ISO timestamps in these JSON fields.
        if (not isinstance(row.payload, dict) or not isinstance(row.payload.get('occurred_at'), str)
                or not isinstance(row.acknowledgement, dict)
                or not isinstance(row.acknowledgement.get('received_at'), str)):
            continue
        try:
            event = InstallationEventV1.model_validate(row.payload)
            ack = InstallationEventAckV1.model_validate(row.acknowledgement)
        except (ValueError, TypeError):
            continue
        identity = (state.device_id, state.generation_id, state.event_id, state.sequence)
        if ((row.device_id, row.generation_id, row.id, row.sequence) != identity
                or (event.device_id, event.generation_id, event.event_id, event.sequence) != identity
                or (ack.device_id, ack.generation_id, ack.event_id, ack.sequence) != identity
                or not state.state == row.action == event.action == ack.state
                or row.occurred_at is None or utc(row.occurred_at) != event.occurred_at
                or state.received_at is None or row.received_at is None
                or not utc(state.received_at) == utc(row.received_at) == ack.received_at <= now):
            continue
        result[state.device_id] = {
            'state': state.state, 'received_at': ack.received_at,
            'event_id': ack.event_id, 'generation_id': ack.generation_id,
            'sequence': ack.sequence, 'version': event.native.version,
            'msi_sha256': event.native.msi_sha256,
        }
    return result


def describe_source_profile(facts, native, *, now):
    """Project the same authenticated inputs as admission, without granting it."""
    instance, connection, hello = facts['instance'], facts['connection'], facts['client']
    wss_current = bool(instance and instance.platform == 'windows_amd64'
                       and fresh_setup_wss(instance, connection, now))
    hello_current = bool(hello and
        -timedelta(seconds=30) <= now - utc(hello.last_seen_at) <= timedelta(seconds=150))
    matching = bool(wss_current and hello_current and hello.foundation_version
                    and hello.core_version
                    and (hello.foundation_version, hello.core_version)
                    == (instance.launcher_version, instance.agent_version))
    profile_capable = bool(hello and hello.client_version in PROFILE_CAPABLE_SETUP_CLIENT_VERSIONS)
    usable_hello = hello if matching and profile_capable else None
    msi = usable_hello.foundation_msi_sha256 if usable_hello else None
    edition = usable_hello.windows_edition if usable_hello else None
    build = usable_hello.windows_build if usable_hello else None

    if facts['installation_removed']:
        code = 'installation_removed'
    elif instance and instance.platform not in ('windows_amd64', None):
        code = 'platform_unsupported'
    elif not wss_current:
        code = 'windows_wss_not_current'
    elif not hello:
        code = 'setup_hello_missing'
    elif not hello_current:
        code = 'setup_hello_stale'
    elif not matching:
        code = 'setup_hello_wss_mismatch'
    elif not profile_capable:
        code = 'observer_does_not_report_exact_profile'
    elif not edition or not build:
        code = 'exact_windows_edition_or_build_missing'
    elif not msi:
        code = 'source_msi_digest_missing'
    else:
        code = 'current_exact_setup_hello'
    return {
        'code': code,
        'windows_edition': edition, 'windows_build': build, 'source_msi_sha256': msi,
        'wss': {
            'current': wss_current, 'platform': instance.platform,
            'foundation_version': instance.launcher_version, 'core_version': instance.agent_version,
            'last_seen_at': connection.last_seen_at if connection else None,
        } if instance else None,
        'setup_hello': {
            'current': hello_current, 'ready': hello.ready, 'last_seen_at': hello.last_seen_at,
            'observer_version': hello.client_version,
            'foundation_version': hello.foundation_version, 'core_version': hello.core_version,
        } if hello else None,
        'native_installation': native,
    }
