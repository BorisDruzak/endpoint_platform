"""Isolated Lab source attestation for stock observers without profile fields."""
import json
from datetime import timedelta
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from endpoint_contracts.installation_lifecycle import InstallationEventAckV1, InstallationEventV1
from endpoint_contracts.setup_lab_source import LabSourceChallenge, LabSourceEvidence
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import DeviceCredential
from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState
from .models import SetupAssignment, SetupClientPresence, SetupLabSourceWitness, SetupRelease
from .service import SetupConflict, fresh_setup_wss, latest_setup_wss, lock_device, now_utc, utc


LAB_EVIDENCE_CODE = 'lab_native0_sensor_source_verified'
TARGET_VERSION = '3.2.287'
TARGET_OBSERVER = '1.0.16'
# Exact signed Lab candidate in docs/verification/2026-11-29-windows-3.2.287-lab.md.
TARGET_SHA256 = 'bf83e5b2ce23c599c7791bc4b71081bc1fc5269f2dfb9ee3d0f8e240803969e2'
TARGET_SIZE = 187278536
TARGET_MSI_SHA256 = 'f4c3184c53a3f09637e2b9cc056b95787e1029e01f5343783879c8c204a76a24'
TARGET_SOURCE_REVISION = '2dfb0be749b4e3fdc18b7749e1d1b3895963bc12'
TARGET_PRODUCT_CODE = '{F5C295CF-2C9D-4CD5-8C52-73DD84946FC2}'
VM548_DEVICE = UUID('ac5431f8-aaf5-4d4f-8f0a-2574914f312b')
VM548_GENERATION = UUID('4b5536e6-1a09-53f2-b3b0-8c3e71e7c889')
VM548_DMI = UUID('894f9f83-f5d5-48ce-a93c-fe7ed30dab71')
VM549_ENVIRONMENT = UUID('4c7850af-a160-4d0f-8b9c-6f2223d722b1')
VM549_TARGET290_RELEASE = UUID('3e159644-6852-4816-bdc1-d1ff525e9f05')
TARGET290_SHA256 = '2c88f4c86f432c3b24c9993c449ade88c748fa76573b288206cd73d8a2951e22'
TARGET290_PRODUCT_CODE = '{4649A858-0D2E-4542-BA07-CA88E3D44FF6}'
TARGET290_MANIFEST = (
    '3.2.290', TARGET290_SHA256, 194800712,
    'cc572d641f64b67b2aa320aa5eafca2bd2554c8b48a669809cf445ee72002400',
    'c212bcb703b4656848299fd62cecf7d4deb16269',
)
VM548_STOCK277 = (
    '3.2.277', '1a611f6b6435d5cc644490af59ba6fcc8e70342bb1a0000651da75c5ee7c3f82',
    'ca68540ebf91a41cdb510e0727eaeef7e3b1e02b', '{16571AA2-8CEE-4DEA-B5F6-E137E862B17E}',
)
VM548_WINDOWS_PROFILE = ('Professional', '19045.6456')
SOURCE_OBSERVERS = {'3.2.205': '1.0.11', '3.2.277': '1.0.13'}
FRESHNESS = timedelta(seconds=120)


def lab_target(config, device_id, release):
    if not (config and release and device_id in config.devices and config.target_sha256 == release.sha256):
        return False
    exact = (release.version, release.sha256, release.size, release.msi_sha256, release.source_revision)
    if exact == (TARGET_VERSION, TARGET_SHA256, TARGET_SIZE, TARGET_MSI_SHA256, TARGET_SOURCE_REVISION):
        return True
    card = config.devices[device_id]
    return (exact == TARGET290_MANIFEST
            and (config.environment_id, device_id, card.generation_id, card.dmi_uuid, release.id) ==
                (VM549_ENVIRONMENT, VM548_DEVICE, VM548_GENERATION, VM548_DMI, VM549_TARGET290_RELEASE)
            and (release.release_identifier, release.artifact_name, release.tray_sha256, release.sensor_sha256) == (
                'endpoint-windows-setup-3.2.290-lab-late-ack', 'EndpointAgentSetup-3.2.290-x64.exe',
                '40d4311e84c2861b450cde21c44fadf1d545eea5cf8caa465ae5a2436594a84d',
                '68d1c25fd077ca8a68f5568d3e0b960605b5d3081bc5e273f645dbea22ee5d84'))


def require_stock_source(release, native):
    if (native.version not in SOURCE_OBSERVERS
            or (release.sha256 == TARGET290_SHA256
                and (native.version, native.msi_sha256, native.source_revision, native.product_code) != VM548_STOCK277)):
        raise SetupConflict('Exact stock Lab source required')


async def current_installation(session, device_id, generation_id, now):
    state = await session.scalar(select(InstallationState).where(InstallationState.device_id == device_id)
        .execution_options(populate_existing=True))
    if state is None or state.state != 'installed' or state.generation_id != generation_id:
        raise SetupConflict('Matching acknowledged Lab installation required')
    event = await session.get(InstallationEvent, state.event_id)
    try:
        native = InstallationEventV1.model_validate(event.payload)
        ack = InstallationEventAckV1.model_validate(event.acknowledgement)
    except (ValueError, AttributeError):
        raise SetupConflict('Matching acknowledged Lab installation required') from None
    identity = (device_id, generation_id, state.event_id, state.sequence)
    cred = await session.get(DeviceCredential, event.source_credential_id, populate_existing=True)
    if ((native.device_id, native.generation_id, native.event_id, native.sequence) != identity
            or (ack.device_id, ack.generation_id, ack.event_id, ack.sequence) != identity
            or (event.device_id, event.generation_id, event.id, event.sequence) != identity
            or native.action != 'installed' or ack.state != 'installed' or event.action != 'installed'
            or native.previous_event_id != event.previous_event_id
            or utc(event.received_at) != ack.received_at
            or utc(state.received_at) != ack.received_at or ack.received_at > now
            or cred is None or cred.device_id != device_id or cred.revoked_at is not None
            or (cred.expires_at and utc(cred.expires_at) <= now)):
        raise SetupConflict('Matching acknowledged Lab installation required')
    return event, native.native


async def issue_challenge(session, config, device_id, body, *, now=None):
    release = await session.get(SetupRelease, body.release_id)
    if not lab_target(config, device_id, release):
        raise SetupConflict('Lab source witness unavailable')
    await lock_device(session, device_id)
    now = now_utc(now)
    card = config.devices[device_id]
    event, native = await current_installation(session, device_id, card.generation_id, now)
    require_stock_source(release, native)
    if body.assignment_id:
        job = await session.get(SetupAssignment, body.assignment_id, populate_existing=True)
        if (job is None or (job.device_id, job.release_id) != (device_id, release.id)
                or not job.lab_source_witness or job.started_at is not None
                or job.status not in ('assigned', 'downloading', 'verified')):
            raise SetupConflict('Pending Lab Setup assignment required')
    challenge = LabSourceChallenge(nonce=uuid4(), phase='native_start' if body.assignment_id else 'assignment',
        issued_at=int(now.timestamp()), environment_id=config.environment_id, device_id=device_id,
        generation_id=card.generation_id, event_id=event.id, sequence=event.sequence, dmi_uuid=card.dmi_uuid,
        release_id=release.id, target_sha256=release.sha256, assignment_id=body.assignment_id)
    data = challenge.model_dump(mode='json')
    session.add(SetupLabSourceWitness(id=challenge.nonce, created_at=now, device_id=device_id, release_id=release.id,
        assignment_id=body.assignment_id, phase=challenge.phase, issued_at=now, challenge=data))
    await session.flush()
    return data


def verify_signature(config, evidence, signature):
    data = json.dumps(evidence, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(config.public_key)).verify(bytes.fromhex(signature), data)
    except (InvalidSignature, ValueError):
        raise SetupConflict('Invalid Lab source witness signature') from None


def evidence_fresh(row, evidence, now):
    return (timedelta(0) <= now - utc(row.issued_at) <= FRESHNESS
            and evidence.issued_at <= evidence.collected_at <= int(now.timestamp()))


def configured_evidence(config, release, evidence):
    if not lab_target(config, evidence.device_id, release):
        raise SetupConflict('Lab source witness unavailable')
    card = config.devices[evidence.device_id]
    if (evidence.environment_id != config.environment_id or evidence.generation_id != card.generation_id
            or evidence.dmi_uuid != card.dmi_uuid or evidence.target_sha256 != release.sha256):
        raise SetupConflict('Lab witness pin differs')
    if release.sha256 == TARGET290_SHA256 and (
        evidence.windows_edition, evidence.windows_build
    ) != VM548_WINDOWS_PROFILE:
        raise SetupConflict('Lab witness differs from the reviewed VM548 Windows profile')


async def validate_live_source(session, config, release, row, evidence, now):
    configured_evidence(config, release, evidence)
    if not evidence_fresh(row, evidence, now):
        raise SetupConflict('Lab source evidence has expired')
    event, native = await current_installation(session, evidence.device_id, evidence.generation_id, now)
    require_stock_source(release, native)
    observer = SOURCE_OBSERVERS.get(native.version)
    if ((event.id, event.sequence) != (evidence.event_id, evidence.sequence)
            or (native.version, native.version, observer, native.msi_sha256) !=
               (evidence.foundation_version, evidence.core_version, evidence.observer_version, evidence.foundation_msi_sha256)):
        raise SetupConflict('Lab evidence differs from acknowledged stock source')
    presence = await session.scalar(select(SetupClientPresence).where(
        SetupClientPresence.device_id == evidence.device_id).execution_options(populate_existing=True))
    if (presence is None or not presence.ready or presence.safe_code is not None
            or not -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(seconds=90)
            or (presence.foundation_version, presence.core_version, presence.client_version) !=
               (evidence.foundation_version, evidence.core_version, observer)):
        raise SetupConflict('Fresh matching stock Setup observer required')
    instance, connection = await latest_setup_wss(session, evidence.device_id)
    if (not fresh_setup_wss(instance, connection, now) or instance.platform != 'windows_amd64'
            or (instance.launcher_version, instance.agent_version) != (evidence.foundation_version, evidence.core_version)):
        raise SetupConflict('Fresh matching stock Windows WSS required')


async def submit_witness(session, config, device_id, body, *, actor, request_id, now=None):
    evidence = body.evidence
    release = await session.get(SetupRelease, evidence.release_id)
    if evidence.device_id != device_id:
        raise SetupConflict('Lab witness device differs')
    configured_evidence(config, release, evidence)
    payload = evidence.model_dump(mode='json')
    verify_signature(config, payload, body.signature)
    await lock_device(session, device_id)
    now = now_utc(now)
    row = await session.get(SetupLabSourceWitness, evidence.nonce, populate_existing=True)
    if (row is None or row.device_id != device_id
            or row.challenge != {key: payload[key] for key in LabSourceChallenge.model_fields}):
        raise SetupConflict('Lab witness challenge differs')
    if row.signature:
        if (row.evidence, row.signature) != (payload, body.signature):
            raise SetupConflict('Lab witness challenge already answered')
        return row.challenge
    if evidence.assignment_id:
        job = await session.get(SetupAssignment, evidence.assignment_id, populate_existing=True)
        if (job is None or job.started_at is not None or job.status not in ('assigned', 'downloading', 'verified')
                or not job.lab_source_witness or (job.device_id, job.release_id) != (device_id, release.id)):
            raise SetupConflict('Pending Lab Setup assignment required')
        require_matching_job(job, evidence)
    await validate_live_source(session, config, release, row, evidence, now)
    row.evidence, row.signature = payload, body.signature
    await append_audit_event(session, actor_kind='operator', actor_identifier=str(actor),
        action='setup_updates.lab_source_witness_verified', object_kind='setup_lab_source_witness',
        object_identifier=str(row.id), request_id=request_id, occurred_at=now, details=payload)
    await session.flush()
    return row.challenge


def source_profile(evidence):
    return (evidence.foundation_version, evidence.core_version, evidence.observer_version,
            evidence.foundation_msi_sha256, evidence.windows_edition, evidence.windows_build)


def require_matching_job(job, evidence):
    if source_profile(evidence) != (job.source_foundation_version, job.source_core_version,
            job.source_client_version, job.source_msi_sha256, job.windows_edition, job.windows_build):
        raise SetupConflict('Lab source profile differs from assigned profile')


async def latest_witness(session, device_id, release_id, assignment_id, phase, *, used=False):
    return await session.scalar(select(SetupLabSourceWitness).where(
        SetupLabSourceWitness.device_id == device_id, SetupLabSourceWitness.release_id == release_id,
        SetupLabSourceWitness.assignment_id == assignment_id, SetupLabSourceWitness.phase == phase,
        SetupLabSourceWitness.signature.is_not(None),
        SetupLabSourceWitness.used_at.is_not(None) if used else SetupLabSourceWitness.used_at.is_(None),
    ).order_by(SetupLabSourceWitness.issued_at.desc(), SetupLabSourceWitness.id.desc()).limit(1)
      .execution_options(populate_existing=True))


async def live_witness(session, config, release, device_id, assignment_id, phase, now):
    if not lab_target(config, device_id, release):
        raise SetupConflict('Lab source witness unavailable')
    row = await latest_witness(session, device_id, release.id, assignment_id, phase)
    if row is None:
        raise SetupConflict('Independent Lab source witness required')
    evidence = LabSourceEvidence.model_validate(row.evidence)
    configured_evidence(config, release, evidence)
    verify_signature(config, row.evidence, row.signature)
    await validate_live_source(session, config, release, row, evidence, now)
    return row, evidence


async def require_native_start(session, config, job, now, *, credential_id=None):
    release = await session.get(SetupRelease, job.release_id)
    row, evidence = await live_witness(session, config, release, job.device_id, job.id, 'native_start', now)
    start_source = await latest_witness(session, job.device_id, job.release_id, job.id, 'assignment', used=True)
    if (start_source is None or utc(row.issued_at) < utc(job.assigned_at)
            or any(start_source.challenge[field] != row.challenge[field]
                   for field in ('generation_id', 'event_id', 'sequence'))):
        raise SetupConflict('Lab source installation changed after assignment')
    require_matching_job(job, evidence)
    if credential_id is not None:
        event = await session.get(InstallationEvent, evidence.event_id)
        if event.source_credential_id != credential_id:
            raise SetupConflict('Lab Setup executor credential differs from source ACK')
    return row


async def require_lab_qualification(session, config, job, release, now):
    if not lab_target(config, job.device_id, release) or job.started_at is None:
        raise SetupConflict('Lab witness qualification unavailable')
    assign = await latest_witness(session, job.device_id, job.release_id, job.id, 'assignment', used=True)
    start = await latest_witness(session, job.device_id, job.release_id, job.id, 'native_start', used=True)
    if (assign is None or start is None or utc(assign.used_at) != utc(job.assigned_at)
            or utc(start.used_at) != utc(job.started_at) or start.id == assign.id):
        raise SetupConflict('Consumed Lab source evidence required')
    for row in (assign, start):
        evidence = LabSourceEvidence.model_validate(row.evidence)
        configured_evidence(config, release, evidence)
        verify_signature(config, row.evidence, row.signature)
        require_matching_job(job, evidence)
        if not evidence_fresh(row, evidence, utc(row.used_at)):
            raise SetupConflict('Consumed Lab source evidence was stale')
    if any(assign.challenge[field] != start.challenge[field] for field in ('generation_id', 'event_id', 'sequence')):
        raise SetupConflict('Lab source installation changed after assignment')
    event, native = await current_installation(session, job.device_id, evidence.generation_id, now)
    source = await session.get(InstallationEvent, evidence.event_id)
    product_code = TARGET290_PRODUCT_CODE if release.sha256 == TARGET290_SHA256 else TARGET_PRODUCT_CODE
    if (source is None or event.source_credential_id != source.source_credential_id
            or event.sequence != evidence.sequence + 1 or event.previous_event_id != evidence.event_id
            or utc(event.received_at) <= utc(job.started_at)
            or (native.version, native.source_revision, native.msi_sha256, native.product_code) !=
               (release.version, release.source_revision, release.msi_sha256, product_code)):
        raise SetupConflict('Fresh exact target native event and ACK required')
