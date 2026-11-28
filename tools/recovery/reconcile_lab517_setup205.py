"""Operator-only reconciliation of the single witnessed Lab516 attempt on Lab517."""
import argparse
import asyncio
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Literal
from uuid import UUID, uuid5

from pydantic import AwareDatetime, ValidationError
from sqlalchemy import select, text

from endpoint_contracts.base import ContractModelV1
from endpoint_contracts.installation_lifecycle import InstallationEventAckV1, InstallationEventV1
from endpoint_contracts.setup_updates import SetupProgressV1, validate_setup_transition
from endpoint_server.audit.service import append_audit_event
from endpoint_server.db.models import AuditEvent, DeviceCredential, UpdateTarget
from endpoint_server.db.session import create_session_provider
from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState
from endpoint_server.setup_updates.models import SetupAssignment, SetupClientPresence, SetupPreparation, SetupRelease
from endpoint_server.setup_updates.preparation import ACTIVE_PREPARATIONS
from endpoint_server.setup_updates.service import (
    SetupConflict, locked_assignment, now_utc, require_fresh_active_user, require_new_wss, utc,
)

ASSIGNMENT = UUID('f6fbdc8e-0aaa-496b-96db-a2433bae174e')
ATTEMPT = UUID('7fb5ccc4-29b5-4900-b8d5-d98eee7b65c1')
DEVICE = UUID('d002b2e1-50fa-427f-bcfd-f687cfe7b3f8')
OPERATION = UUID('234f6123-683b-416a-a937-b116ad8c646e')
RELEASE = UUID('2511e4e0-a65d-4004-a454-26bf44b37920')
PROVIDER_DMI = UUID('61cf6da9-37fb-4966-9f09-84592c255111')
GENERATION = UUID('03ea662f-483c-5610-bd24-0eb01f3c80e5')
SOURCE_EVENT = UUID('d6788b7a-aacd-5328-9107-f7986186f98b')
TARGET_EVENT = UUID('a14037b3-45bd-5482-8c28-f44ccba3d53d')
ORIGINAL_HOLD_AUDIT = UUID('2d7e45f9-ed7c-44a5-8501-b4a05e28178c')
EVENT_NAMESPACE = UUID('847e53a8-25cd-47b4-832c-34b203231aed')
WITNESS_SHA256 = '005a1052aeefc29172e017c257579cd8275c620ff370311ba8f0020ac8078bfc'
CAPTURE_SHA256 = 'bdbde9d953cad6064a4f5834f9017b71cf09e39fd87834516eb6a32fcbf7c29c'
CAPTURE_HELPER_SHA256 = '4821c1ad1cb00e42dd64051c58e775f80d87512b4b7b41b9a52b8d43a819e00f'
HELPER_SHA256 = '9d78976588748a040199e08971e7cd3cfe3e04e21516acee1c04135ffaa1f294'
SETUP_SHA = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
SOURCE_MSI = '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff'
TARGET = ('3.2.205', 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649',
          '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f',
          '{BB088838-672A-4C0C-860F-F0A683F3215C}')
SOURCE = ('3.2.192', '050b541ff0783678ef34df804455ba7f602660a6', SOURCE_MSI,
          '{ED424664-ADA7-496F-8E49-D43E053091AB}')
UNKNOWN = {'attempt_id': str(ATTEMPT), 'phase': 'recovery_required',
           'safe_code': 'setup_outcome_unknown', 'proof': None}
TERMINAL = 'native_failed_target_recovered'
AUDIT_ACTION = 'setup_updates.lab517_attested_outer_exit'
ACTOR = 'pve1-vm517-root-platform-operator'
DATABASE_URL = ('postgresql+asyncpg://endpoint-platform@/endpoint_lab498'
                '?host=%2Fvar%2Flib%2Fendpoint-lab498%2Fsocket&port=5498')
LIMIT = 65536


class ProofProjection(ContractModelV1):
    status: Literal['verified']
    code: Literal['LAB_RECOVERY_PROOF_COLLECTED']
    assignment_id: UUID
    device_id: UUID
    operation_id: UUID
    event_id: UUID
    observed_at: AwareDatetime
    report: SetupProgressV1


def pinned(raw, expected):
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= LIMIT
            or not re.fullmatch(r'[0-9a-f]{64}', expected)
            or hashlib.sha256(raw).hexdigest() != expected):
        raise SetupConflict('Lab custody digest mismatch')


def timestamp(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('missing timestamp offset')
    return utc(result)


def parse_witness(raw):
    pinned(raw, WITNESS_SHA256)
    try:
        recorded = json.loads(raw)['records']['lab516actualAudit']
        facts = json.loads(recorded['out-data'])
        opened, closed = sorted(facts['matches'], key=lambda row: row['record'])
        reboot = facts['switch_receipt']
        birth, ended = timestamp(opened['utc']), timestamp(closed['utc'])
        if (recorded['exitcode'] != 0 or (opened['id'], closed['id'], closed['status']) != (4688, 4689, '0x15')
                or (opened['record'], closed['record'], facts['native_pid']) != (18885, 19903, 2480)
                or not all(row[k] is True for row in (opened, closed)
                           for k in ('exact_path_matches', 'system', 'system_logon'))
                or opened['parent_stock_powershell'] is not True
                or abs(birth - timestamp(facts['native_created'])) > timedelta(seconds=1)
                or not timestamp(reboot['boot']) < birth < timestamp(reboot['at']) < ended < timestamp(facts['last_boot'])
                or (UUID(reboot['assignment']), UUID(reboot['attempt']), UUID(reboot['operation']))
                != (ASSIGNMENT, ATTEMPT, OPERATION)
                or (reboot['durable_native_exit'], reboot['event_sequence'], UUID(reboot['event_id']))
                != (0, 2, TARGET_EVENT) or reboot['startup_task_verified'] is not True):
            raise ValueError('witness differs')
        return birth, ended
    except (KeyError, TypeError, ValueError) as error:
        raise SetupConflict('original Lab516 exit witness differs') from error


def parse_proof(raw, proof_sha, now):
    pinned(raw, proof_sha)
    try:
        result = ProofProjection.model_validate_json(raw)
    except ValidationError as error:
        raise SetupConflict('witnessed observer projection invalid') from error
    if ((result.assignment_id, result.device_id, result.operation_id, result.event_id)
            != (ASSIGNMENT, DEVICE, OPERATION, TARGET_EVENT)
            or not -timedelta(seconds=30) <= now - result.observed_at <= timedelta(seconds=120)
            or result.report.attempt_id != ATTEMPT or result.report.phase != 'failed'
            or result.report.safe_code != TERMINAL):
        raise SetupConflict('proof is fresh only for the exact Lab516 attempt and artifact')
    return result


def verify_protected_exit(raw, process_ended):
    pinned(raw, CAPTURE_SHA256)
    try:
        capture = json.loads(raw)
        result = capture['guest_result']
        signature, started, projection, ended = result['out-data'].splitlines()
        proof = json.loads(projection)
        if ((capture['vmid'], capture['mode'], capture['artifact_sha256'], result['exitcode'])
                != (516, 'CaptureExit', CAPTURE_HELPER_SHA256, 0)
                or signature != f'verified_signed_sha256={CAPTURE_HELPER_SHA256}'
                or (proof['status'], proof['code'], proof['native_exit'], timestamp(proof['native_ended']))
                != ('verified', 'LAB_PROCESS_EXIT_RECORDED', 21, process_ended)
                or not process_ended < timestamp(started.removeprefix('run_started_utc='))
                <= timestamp(ended.removeprefix('run_ended_utc='))):
            raise ValueError('protected CaptureExit result differs')
    except (KeyError, TypeError, ValueError) as error:
        raise SetupConflict('protected capture differs from independent witness') from error


async def require_ack(session, started, process_ended, now):
    if uuid5(EVENT_NAMESPACE, f'{OPERATION}:installed') != TARGET_EVENT:
        raise SetupConflict('Lab native operation/event binding differs')
    rows = [await session.get(InstallationEvent, event_id) for event_id in (SOURCE_EVENT, TARGET_EVENT)]
    for sequence, row, expected, previous in zip((1, 2), rows, (SOURCE, TARGET), (None, SOURCE_EVENT)):
        if row is None:
            raise SetupConflict('canonical installation event missing')
        try:
            body = InstallationEventV1.model_validate(row.payload)
            ack = InstallationEventAckV1.model_validate(row.acknowledgement)
        except ValidationError as error:
            raise SetupConflict('canonical installation event or ACK invalid') from error
        if ((row.id, row.device_id, row.generation_id, row.sequence, row.previous_event_id, row.action)
                != (body.event_id, DEVICE, GENERATION, sequence, previous, 'installed')
                or (body.device_id, body.generation_id, body.sequence, body.previous_event_id, body.action)
                != (DEVICE, GENERATION, sequence, previous, 'installed')
                or (body.native.version, body.native.source_revision, body.native.msi_sha256, body.native.product_code) != expected
                or (ack.event_id, ack.device_id, ack.generation_id, ack.sequence, ack.state)
                != (row.id, DEVICE, GENERATION, sequence, 'installed')
                or ack.received_at != utc(row.received_at) or body.occurred_at != utc(row.occurred_at)):
            raise SetupConflict('canonical installation/ACK lineage differs')
    source, target = rows
    active_credential = await session.scalar(select(DeviceCredential.id).where(
        DeviceCredential.id == target.source_credential_id, DeviceCredential.device_id == DEVICE,
        DeviceCredential.revoked_at.is_(None),
        DeviceCredential.expires_at.is_(None) | (DeviceCredential.expires_at > now)).with_for_update())
    state = await session.scalar(select(InstallationState).where(InstallationState.device_id == DEVICE).with_for_update())
    if (not utc(source.received_at) < started <= utc(target.occurred_at) <= process_ended
            or not utc(target.occurred_at) <= utc(target.received_at) <= now
            or source.source_credential_id != target.source_credential_id or active_credential is None or state is None
            or (state.generation_id, state.sequence, state.event_id, state.state, utc(state.received_at))
            != (GENERATION, 2, TARGET_EVENT, 'installed', utc(target.received_at))):
        raise SetupConflict('current installation state is not the witnessed ACK2')


async def require_live_target(session, job, release, proof, now):
    presence = await session.scalar(select(SetupClientPresence).where(SetupClientPresence.device_id == DEVICE))
    if ((proof.foundation_version, proof.core_version, proof.source_revision, proof.msi_sha256)
            != (release.version, release.version, release.source_revision, release.msi_sha256)
            or presence is None or presence.client_version != '1.0.11' or not presence.ready
            or (presence.foundation_version, presence.core_version) != (release.version, release.version)
            or not -timedelta(seconds=30) <= now - utc(presence.last_seen_at) <= timedelta(seconds=90)
            or utc(presence.last_seen_at) <= utc(job.started_at)):
        raise SetupConflict('fresh official Lab target observer required')
    competing_core = await session.scalar(select(UpdateTarget.id).where(
        UpdateTarget.device_id == DEVICE, UpdateTarget.status.in_(('assigned', 'requested', 'scheduled'))))
    competing_setup = await session.scalar(select(SetupAssignment.id).where(
        SetupAssignment.device_id == DEVICE, SetupAssignment.id != ASSIGNMENT, SetupAssignment.finished_at.is_(None)))
    preparations = (await session.scalars(select(SetupPreparation).where(
        SetupPreparation.device_id == DEVICE, (SetupPreparation.assignment_id == ASSIGNMENT)
        | SetupPreparation.status.in_(ACTIVE_PREPARATIONS)))).all()
    if competing_core or competing_setup or any(row.status != 'completed' for row in preparations):
        raise SetupConflict('competing Lab update or incomplete preparation')
    instance, connection = await require_new_wss(session, job, release, now)
    if (instance.platform != 'windows_amd64' or utc(connection.expires_at) <= now
            or any(utc(value) > now + timedelta(seconds=30)
                   for value in (connection.created_at, connection.last_seen_at, instance.last_seen_at))):
        raise SetupConflict('current Windows target WSS required')
    await require_fresh_active_user(session, job, now)


async def reconcile(session, witness, capture, proof, proof_sha, helper_sha, *, apply=False, now=None):
    now = now_utc(now)
    if helper_sha != HELPER_SHA256:
        raise SetupConflict('exact reviewed signed helper required')
    born, ended = parse_witness(witness)
    verify_protected_exit(capture, ended)
    job = await locked_assignment(session, ASSIGNMENT, DEVICE)
    release = await session.get(SetupRelease, RELEASE)
    if (job.attempt_id != ATTEMPT or job.release_id != RELEASE or job.last_report != UNKNOWN
            or job.started_at is None or not utc(job.started_at) <= born < ended <= now
            or (job.source_foundation_version, job.source_core_version, job.source_client_version, job.source_msi_sha256)
            != ('3.2.192', '3.2.192', '1.0.8', None)
            or release is None or (release.version, release.source_revision, release.msi_sha256, release.sha256)
            != (*TARGET[:3], SETUP_SHA)):
        raise SetupConflict('original authenticated Lab assignment differs')
    hold_audit = await session.get(AuditEvent, ORIGINAL_HOLD_AUDIT)
    if (hold_audit is None or (hold_audit.actor_kind, hold_audit.actor_identifier, hold_audit.action,
                               hold_audit.object_kind, hold_audit.object_identifier, hold_audit.request_id)
            != ('agent', str(DEVICE), 'setup_updates.recovery_required',
                'setup_update_assignment', str(ASSIGNMENT), str(ATTEMPT))
            or hold_audit.details.get('safe_code') != UNKNOWN['safe_code']
            or hold_audit.details.get('status') != UNKNOWN['phase']
            or not ended <= utc(hold_audit.created_at) <= now):
        raise SetupConflict('device-authenticated original unknown audit differs')
    pinned(proof, proof_sha)
    details = {'assignment_id': str(ASSIGNMENT), 'attempt_id': str(ATTEMPT), 'device_id': str(DEVICE),
               'operation_id': str(OPERATION), 'event_id': str(TARGET_EVENT), 'generation_id': str(GENERATION),
               'sequence': 2, 'native_msi_exit': 0, 'outer_exit': 21, 'previous_safe_code': UNKNOWN['safe_code'],
               'terminal_safe_code': TERMINAL, 'witness_sha256': WITNESS_SHA256, 'capture_sha256': CAPTURE_SHA256,
               'proof_sha256': proof_sha,
               'helper_sha256': helper_sha}
    audit = (await session.scalars(select(AuditEvent).where(
        AuditEvent.action == AUDIT_ACTION, AuditEvent.object_identifier == str(ASSIGNMENT)))).all()
    if audit:
        if (len(audit) == 1 and audit[0].details == details and audit[0].actor_identifier == ACTOR
                and audit[0].actor_kind == 'system'
                and job.status == 'failed' and job.safe_code == TERMINAL and job.finished_at is not None):
            return job
        raise SetupConflict('different or inconsistent Lab reconciliation already exists')
    if job.status != 'recovery_required' or job.safe_code != UNKNOWN['safe_code'] or job.finished_at is not None:
        raise SetupConflict('the original unknown hold is unavailable')
    observed = parse_proof(proof, proof_sha, now)
    if observed.observed_at < ended + timedelta(seconds=observed.report.proof.soak.duration_seconds):
        raise SetupConflict('observer soak predates the original outer exit')
    await require_ack(session, utc(job.started_at), ended, now)
    await require_live_target(session, job, release, observed.report.proof, now)
    validate_setup_transition(job.status, 'failed')
    if not apply:
        return job
    job.status, job.safe_code = 'failed', TERMINAL
    job.updated_at = job.finished_at = now
    await append_audit_event(session, actor_kind='system', actor_identifier=ACTOR,
        action=AUDIT_ACTION, object_kind='setup_update_assignment', object_identifier=str(ASSIGNMENT),
        request_id=f'lab517-reconcile-{ATTEMPT}', details=details, occurred_at=now)
    await session.flush()
    return job


def read_custody(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise SetupConflict('root-only regular Lab custody file required')
        return stream.read(LIMIT + 1)


async def run(args, witness, capture, proof):
    provider = create_session_provider(DATABASE_URL)
    try:
        async with provider() as session, session.begin():
            destination = (await session.execute(text('SELECT current_database(), inet_server_addr() IS NULL'))).one()
            if tuple(destination) != ('endpoint_lab498', True):
                raise SetupConflict('local Lab517 database required')
            job = await reconcile(session, witness, capture, proof, args.proof_sha256,
                                  args.helper_sha256, apply=args.apply)
            return {'assignment_id': str(job.id), 'attempt_id': str(job.attempt_id),
                    'status': job.status, 'safe_code': job.safe_code, 'apply': args.apply, 'validated': True}
    finally:
        await provider.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--witness', type=Path, required=True)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--proof', type=Path, required=True)
    parser.add_argument('--proof-sha256', required=True)
    parser.add_argument('--helper-sha256', required=True)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if os.name != 'posix' or os.geteuid() != 0:
        parser.exit(2, 'Exact Lab517 root operator context required\n')
    import pwd

    try:
        if UUID(Path('/sys/class/dmi/id/product_uuid').read_text().strip()) != PROVIDER_DMI:
            raise SetupConflict('provider DMI differs')
        witness, capture, proof = (read_custody(path) for path in (args.witness, args.capture, args.proof))
        role = pwd.getpwnam('endpoint-platform')
        os.setgroups([])
        os.setgid(role.pw_gid)
        os.setuid(role.pw_uid)
        result = asyncio.run(run(args, witness, capture, proof))
    except (OSError, ValueError, SetupConflict):
        parser.exit(2, 'Lab517 reconciliation refused\n')
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
