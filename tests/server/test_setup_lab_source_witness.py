"""Lab-only signed source evidence never stands in for native acceptance."""
import json
from datetime import timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from endpoint_server.db.models import DeviceInstance, DeviceSession, DeviceCredential, PolicySensorHealthCurrent
from endpoint_server.installation_lifecycle.models import InstallationEvent, InstallationState
from endpoint_server.setup_updates.service import SetupConflict, record_presence, record_progress, utc
from endpoint_server.support_access.models import SupportAccess
from tests.server.test_setup_update_service import NOW, db, progress, proof, state


@pytest.fixture(params=[('3.2.205', '3.2.287'), ('3.2.277', '3.2.287'), ('3.2.277', '3.2.290')])
async def lab(db, state, request):
    from endpoint_contracts.setup_lab_source import LabSourceConfig
    from endpoint_server.setup_updates import lab_source as binding
    from endpoint_server.setup_updates.models import SetupLabSourceWitness

    device, release, *_ = state
    source_version, target_version = request.param
    observer = {'3.2.205': '1.0.11', '3.2.277': '1.0.13'}[source_version]
    release.version = '3.2.287'
    release.sha256 = 'bf83e5b2ce23c599c7791bc4b71081bc1fc5269f2dfb9ee3d0f8e240803969e2'
    release.size = 187278536
    release.msi_sha256 = 'f4c3184c53a3f09637e2b9cc056b95787e1029e01f5343783879c8c204a76a24'
    release.source_revision = '2dfb0be749b4e3fdc18b7749e1d1b3895963bc12'
    async with db.bind.begin() as conn:
        await conn.run_sync(lambda c: InstallationEvent.metadata.create_all(c, tables=[
            InstallationEvent.__table__, SetupLabSourceWitness.__table__, PolicySensorHealthCurrent.__table__]))
    key = Ed25519PrivateKey.generate()
    generation_id, event_id, dmi_uuid = uuid4(), uuid4(), uuid4()
    environment_id = uuid4()
    native_source = dict(version=source_version, product_code='{87654321-1234-1234-1234-1234567890AB}',
                         msi_sha256='1'*64, source_revision='b'*40, exit_code=0)
    if target_version == '3.2.290':
        device.id = binding.VM548_DEVICE
        generation_id, dmi_uuid, environment_id = binding.VM548_GENERATION, binding.VM548_DMI, binding.VM549_ENVIRONMENT
        release.id = binding.VM549_TARGET290_RELEASE
        release.version, release.sha256, release.size, release.msi_sha256, release.source_revision = binding.TARGET290_MANIFEST
        release.release_identifier = 'endpoint-windows-setup-3.2.290-lab-late-ack'
        release.artifact_name = 'EndpointAgentSetup-3.2.290-x64.exe'
        release.tray_sha256 = '40d4311e84c2861b450cde21c44fadf1d545eea5cf8caa465ae5a2436594a84d'
        release.sensor_sha256 = '68d1c25fd077ca8a68f5568d3e0b960605b5d3081bc5e273f645dbea22ee5d84'
        native_source.update(msi_sha256='1a611f6b6435d5cc644490af59ba6fcc8e70342bb1a0000651da75c5ee7c3f82',
            source_revision='ca68540ebf91a41cdb510e0727eaeef7e3b1e02b', product_code='{16571AA2-8CEE-4DEA-B5F6-E137E862B17E}')
    credential = DeviceCredential(id=uuid4(), device_id=device.id, credential_identifier='lab-stock',
        token_digest='a' * 64)
    db.add(credential)
    await db.flush()
    ack = dict(schema_version='endpoint_installation_event_ack_v1', device_id=str(device.id),
        event_id=str(event_id), generation_id=str(generation_id), sequence=1, state='installed',
        received_at=NOW.isoformat())
    source_event = InstallationEvent(id=event_id, device_id=device.id, generation_id=generation_id,
        source_credential_id=credential.id, sequence=1, action='installed', occurred_at=NOW, received_at=NOW,
        payload=dict(schema_version='endpoint_installation_event_v1', device_id=str(device.id),
            event_id=str(event_id), generation_id=str(generation_id), sequence=1, previous_event_id=None,
            action='installed', occurred_at=NOW.isoformat(), native=native_source,
            cleanup=dict(support='complete', browser='complete')), acknowledgement=ack)
    db.add(source_event)
    db.add(InstallationState(id=uuid4(), device_id=device.id, generation_id=generation_id,
        event_id=event_id, sequence=1, state='installed', received_at=NOW))
    instance = DeviceInstance(id=uuid4(), device_id=device.id, instance_identifier='lab-stock',
        platform='windows_amd64', agent_version=source_version, launcher_version=source_version, last_seen_at=NOW)
    db.add(instance)
    await db.flush()
    db.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
        session_identifier='gateway-lab', expires_at=NOW + timedelta(minutes=5), last_seen_at=NOW))
    await record_presence(db, device.id, dict(client_version=observer, ready=True,
        foundation_version=source_version, core_version=source_version), now=NOW)
    config = LabSourceConfig(environment_id=environment_id, target_sha256=release.sha256,
        public_key=key.public_key().public_bytes_raw().hex(),
        devices={device.id: dict(generation_id=generation_id, dmi_uuid=dmi_uuid)})
    return device, release, config, key, source_event, source_version, observer


async def post_install(db, device, release, source_event, job, attempt, fault):
    finished = NOW + timedelta(minutes=4)
    target_event_id = uuid4()
    if fault != 'missing_ack':
        product_code = ('{4649A858-0D2E-4542-BA07-CA88E3D44FF6}' if release.version == '3.2.290'
                        else '{F5C295CF-2C9D-4CD5-8C52-73DD84946FC2}')
        if fault == 'target_product':
            product_code = source_event.payload['native']['product_code']
        target_native = dict(source_event.payload['native'], version=release.version,
            source_revision=release.source_revision, msi_sha256=release.msi_sha256,
            product_code=product_code)
        event_fields = dict(event_id=str(target_event_id), sequence=2, previous_event_id=str(source_event.id),
            occurred_at=finished.isoformat(), native=target_native)
        ack_fields = dict(event_id=str(target_event_id), sequence=2, received_at=finished.isoformat())
        db.add(InstallationEvent(id=target_event_id, device_id=device.id, generation_id=source_event.generation_id,
            sequence=2, previous_event_id=source_event.id, source_credential_id=source_event.source_credential_id,
            action='installed', occurred_at=finished, received_at=finished,
            payload=dict(source_event.payload, **event_fields), acknowledgement=dict(source_event.acknowledgement, **ack_fields)))
        projection = await db.scalar(select(InstallationState).where(InstallationState.device_id == device.id))
        projection.event_id, projection.sequence, projection.received_at = target_event_id, 2, finished
    conn = await db.scalar(select(DeviceSession).where(DeviceSession.device_id == device.id))
    conn.closed_at = finished
    instance = await db.get(DeviceInstance, conn.device_instance_id)
    instance.agent_version = instance.launcher_version = release.version
    instance.last_seen_at = finished
    db.add(DeviceSession(id=uuid4(), device_id=device.id, device_instance_id=instance.id,
        session_identifier='gateway-lab-target', created_at=finished, expires_at=finished + timedelta(minutes=5),
        last_seen_at=finished))
    await record_presence(db, device.id, dict(client_version='1.0.15' if fault == 'observer' else '1.0.16',
        ready=True, foundation_version=release.version, core_version=release.version,
        foundation_msi_sha256=release.msi_sha256, windows_edition=job.windows_edition,
        windows_build='19045.1111' if fault == 'profile' else '19045.6456'), now=finished)
    db.add(PolicySensorHealthCurrent(id=uuid4(), device_id=device.id, observation_id=uuid4(),
        policy_id=uuid4(), policy_version=1, observed_at=finished, received_at=finished,
        activity_listener_state='READY', user_sensor_last_seen_at=NOW if fault == 'sensor' else finished,
        security_spool_state='READY', usb_source_state='READY', print_source_state='READY'))
    native_proof = dict(proof(), foundation_version=release.version, core_version=release.version,
                        source_revision=release.source_revision, msi_sha256=release.msi_sha256)
    await record_progress(db, device.id, job.id, progress('verifying', attempt), now=finished)
    await record_progress(db, device.id, job.id, progress('applied', attempt, native_proof), now=finished)
    return finished


@pytest.mark.parametrize('fault', [
    None, 'unsigned', 'dmi', 'stale', 'replay', 'no_config', 'no_second', 'wrong_msi',
    'other_credential', 'missing_ack', 'observer', 'profile', 'sensor', 'target_product',
])
async def test_lab_source_witness_is_bound_to_the_pending_assignment(db, lab, fault):
    from endpoint_contracts.setup_lab_source import LabSourceRequest, LabSourceSubmission
    from endpoint_server.setup_updates.lab_source import issue_challenge, submit_witness
    from endpoint_server.setup_updates.preparation import request_setup
    from endpoint_server.setup_updates.policy import qualifications, qualify_release

    device, release, config, key, source_event, source_version, observer = lab
    edition = 'Professional' if release.version == '3.2.290' else 'EnterpriseS'
    msi = source_event.payload['native']['msi_sha256']
    async def issue(assignment_id=None, now=NOW):
        return await issue_challenge(db, config, device.id,
            LabSourceRequest(release_id=release.id, assignment_id=assignment_id), now=now)

    def submission(challenge, now=NOW, **changes):
        evidence = dict(**challenge, schema_version='windows_setup_lab_source_v1',
            collected_at=int(now.timestamp()), foundation_version=source_version, core_version=source_version,
            observer_version=observer, foundation_msi_sha256=msi,
            windows_edition=edition, windows_build='19045.6456')
        evidence.update(changes)
        signature = key.sign(json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode('ascii')).hex()
        return LabSourceSubmission(evidence=evidence, signature='0'*128 if fault == 'unsigned' else signature)

    challenge = await issue()
    changes = {'dmi_uuid': str(uuid4())} if fault == 'dmi' else {}
    if fault == 'wrong_msi':
        changes['foundation_msi_sha256'] = '2'*64
    evidence = submission(challenge, **changes)
    async def submit(item, now=NOW):
        return await submit_witness(db, None if fault == 'no_config' else config, device.id, item,
            actor='test-admin', request_id='lab', now=now)

    if fault in ('unsigned', 'dmi', 'stale', 'no_config', 'wrong_msi'):
        with pytest.raises(SetupConflict):
            await submit(evidence, NOW + timedelta(minutes=5) if fault == 'stale' else NOW)
        return
    assert await submit(evidence) == await submit(evidence)
    if fault == 'replay':
        with pytest.raises(SetupConflict):
            await submit(submission(challenge, windows_build='19045.1234'))
        return

    job = await request_setup(db, device.id, release.id, 'Lab native witness',
        actor='test-admin', request_id='assign', now=NOW, explicit_observer=True, lab_config=config)
    assert job.source_client_version == observer
    assert (job.source_msi_sha256, job.windows_edition, job.windows_build) == (msi, edition, '19045.6456')
    attempt = uuid4()
    start = NOW + timedelta(seconds=5)
    if fault != 'no_second':
        second = await issue(job.id, now=start)
        await submit(submission(second, now=start), now=start)
    for phase in ('downloading', 'verified'):
        await record_progress(db, device.id, job.id, progress(phase, attempt), now=start, lab_config=config)
    if fault in ('no_second', 'other_credential'):
        with pytest.raises(SetupConflict):
            await record_progress(db, device.id, job.id, progress('installing', attempt), now=start, lab_config=config,
                                  credential_id=uuid4())
        assert job.status == 'verified' and job.started_at is None
        return
    report = progress('installing', attempt)
    await record_progress(db, device.id, job.id, report, now=start, lab_config=config,
                          credential_id=source_event.source_credential_id)
    assert job.status == 'installing' and job.started_at == start
    assert await record_progress(db, device.id, job.id, report, now=start + timedelta(minutes=3)) is job
    assert utc(job.started_at) == start
    finished = await post_install(db, device, release, source_event, job, attempt, fault)
    qualify_args = dict(actor='test-admin', request_id='qualify', now=finished, lab_config=config)
    if fault is not None:
        with pytest.raises(SetupConflict):
            await qualify_release(db, release.id, job.id, **qualify_args)
        return
    if release.version == '3.2.290':
        with pytest.raises(SetupConflict, match='Fresh independent Windows Support Access required'):
            await qualify_release(db, release.id, job.id, **qualify_args)
        db.add(SupportAccess(id=uuid4(), device_id=device.id, source_credential_id=source_event.source_credential_id,
            tunnel_public_key='lab-tunnel-key', host_public_key='lab-host-key', remote_port=32000,
            component_version='1.1.14', installed=True, reported_at=finished))
        await db.flush()
    qualified = await qualify_release(db, release.id, job.id, **qualify_args)
    assert qualified.evidence_code == 'lab_native0_sensor_source_verified'
    assert qualified.lab_only
    assert qualified.evidence_assignment_id == job.id
    assert await qualifications(db, release.id, now=finished) == []


async def test_290_provider_refuses_substituted_card_manifest_and_source(lab):
    from types import SimpleNamespace

    from endpoint_contracts.installation_lifecycle import InstallationEventV1
    from endpoint_server.setup_updates.lab_source import lab_target, require_stock_source

    device, release, config, _, source_event, *_ = lab
    if release.version != '3.2.290':
        return
    assert lab_target(config, device.id, release)
    assert not lab_target(None, device.id, release)
    assert not lab_target(config, uuid4(), release)
    assert not lab_target(config.model_copy(update={'environment_id': uuid4()}), device.id, release)
    card = config.devices[device.id]
    for field in ('generation_id', 'dmi_uuid'):
        wrong_card = card.model_copy(update={field: uuid4()})
        assert not lab_target(config.model_copy(update={'devices': {device.id: wrong_card}}), device.id, release)
    receipt = {field: getattr(release, field) for field in (
        'id', 'version', 'sha256', 'size', 'msi_sha256', 'source_revision',
        'release_identifier', 'artifact_name', 'tray_sha256', 'sensor_sha256')}
    for field, substitute in (
        ('id', uuid4()), ('version', '3.2.289'), ('sha256', '0' * 64), ('size', release.size + 1),
        ('msi_sha256', '0' * 64), ('source_revision', '0' * 40), ('release_identifier', 'different-target'),
        ('artifact_name', 'other.exe'), ('tray_sha256', '0' * 64), ('sensor_sha256', '0' * 64),
    ):
        assert not lab_target(config, device.id, SimpleNamespace(**{**receipt, field: substitute}))
    native = InstallationEventV1.model_validate(source_event.payload).native
    require_stock_source(release, native)
    for field, substitute in (('version', '3.2.205'), ('msi_sha256', '0' * 64),
                              ('source_revision', '0' * 40), ('product_code', '{87654321-1234-1234-1234-1234567890AB}')):
        with pytest.raises(SetupConflict, match='Exact stock Lab source'):
            require_stock_source(release, native.model_copy(update={field: substitute}))
