"""Exercise the Lab receipt query against a single assignment and installation stream."""
import json
from pathlib import Path
import sqlite3
from uuid import UUID, uuid5

import pytest


QUERY = Path(__file__).resolve().parents[2] / 'tools/recovery/verify_lab497_provider.sql'
DEVICE = 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8'
JOB = 'c2153a16-af63-41c2-905b-62f751452f31'
ATTEMPT = '4919d033-95fc-434f-8e43-ed0623e9aaba'
RELEASE = '2511e4e0-a65d-4004-a454-26bf44b37920'
EVENT = str(uuid5(UUID('847e53a8-25cd-47b4-832c-34b203231aed'),
                  '626f49da-7be0-42fc-b983-8777fe7fe08f:installed'))
SOURCE_MSI = '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff'
TARGET_MSI = '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f'
EXE = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
REVISION = 'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649'
CODE = 'native_failed_target_recovered'


def provider():
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.executescript("""
        create table setup_update_assignments (id, device_id, attempt_id, release_id, source_foundation_version,
            source_core_version, status, safe_code, started_at, finished_at, last_report);
        create table setup_update_releases (id, version, sha256, msi_sha256, source_revision);
        create table setup_update_preparations (device_id, status);
        create table installation_events (id, device_id, generation_id, sequence, previous_event_id, action,
            payload, acknowledgement);
        create table audit_events (action, object_kind, object_identifier, actor_identifier, request_id);
    """)
    proof = dict(exit_code=21, native_phase='accepted', core_version='3.2.205', foundation_version='3.2.205',
                 msi_sha256=TARGET_MSI, source_revision=REVISION,
                 soak=dict(duration_seconds=181, samples=6, sensor_count=1, connected=True))
    report = dict(phase='failed', attempt_id=ATTEMPT, safe_code=CODE, proof=proof)
    db.execute('insert into setup_update_assignments values (?,?,?,?,?,?,?,?,?,?,?)', (
        JOB, DEVICE, ATTEMPT, RELEASE, '3.2.192', '3.2.192', 'failed', CODE, 'start', 'end', json.dumps(report)))
    db.execute('insert into setup_update_releases values (?,?,?,?,?)', (RELEASE,'3.2.205',EXE,TARGET_MSI,REVISION))
    for sequence, event, previous, version, msi in (
        (1, 'source-event', None, '3.2.192', SOURCE_MSI), (2, EVENT, 'source-event', '3.2.205', TARGET_MSI)
    ):
        native = dict(version=version, msi_sha256=msi, exit_code=0, source_revision=REVISION)
        ack = dict(state='installed', device_id=DEVICE, event_id=event, generation_id='gen', sequence=sequence)
        db.execute('insert into installation_events values (?,?,?,?,?,?,?,?)', (
            event, DEVICE, 'gen', sequence, previous, 'installed', json.dumps(dict(native=native)), json.dumps(ack)))
    db.executemany('insert into audit_events values (?,?,?,?,?)', [
        ('setup_updates.failed','setup_update_assignment',JOB,DEVICE,ATTEMPT),
        ('installation.installed','installation_event',EVENT,DEVICE,'delivery')])
    return db


@pytest.mark.parametrize('change,passed', [
    ('', True),
    ("update setup_update_assignments set status='recovery_required', safe_code='setup_outcome_unknown', finished_at=null", False),
    ("update setup_update_assignments set attempt_id='another-attempt'", False),
    ("update setup_update_assignments set last_report=json_set(last_report,'$.proof.exit_code',0)", False),
    ("insert into setup_update_preparations values ('" + DEVICE + "','recovering_source')", False),
    ("update installation_events set previous_event_id=null where sequence=2", False),
    ("update installation_events set acknowledgement='{}' where sequence=2", False),
    ("insert into installation_events select 'another-event',device_id,generation_id,3,id,action,payload,acknowledgement from installation_events where sequence=2", False),
    ("delete from audit_events where action='installation.installed'", False),
    ("delete from setup_update_assignments", False),
])
def test_single_attempt_provider_verdict(change, passed):
    db = provider()
    try:
        if change:
            db.execute(change)
        result = db.execute(QUERY.read_text(encoding='utf-8')).fetchone()
        assert bool(result['provider_pass']) is passed
    finally:
        db.close()


def test_query_uses_the_three_ids_sealed_in_the_guest_artifact(tmp_path):
    from tools.recovery.lab205_provider_query import render

    assignment = 'adb74cb5-41e6-4ce3-83dc-0606e112545b'
    attempt = '13e39532-1bae-4b34-ae78-3a7c0c4b58a6'
    operation = '55ceb7ea-e736-4baf-901d-870d09a878eb'
    artifact = tmp_path / 'lab.ps1'
    artifact.write_text(
        f"$script:Lab205Assignment='{assignment}'\n$script:Lab205Attempt='{attempt}'\n"
        f"$script:Lab205Operation='{operation}'\n", encoding='utf-8-sig')
    sql = render(artifact)
    expected = uuid5(UUID('847e53a8-25cd-47b4-832c-34b203231aed'), f'{operation}:installed')
    assert all(item in sql for item in (assignment, attempt, str(expected)))
    assert not any(item in sql for item in (JOB, ATTEMPT, EVENT))
    artifact.write_text(artifact.read_text(encoding='utf-8-sig') + f"$script:Lab205Attempt='{ATTEMPT}'\n")
    with pytest.raises(ValueError, match='Attempt'):
        render(artifact)
