"""Policy, per-scope scheduling and transactional reassembly under the Device lock."""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

from sqlalchemy import delete, or_, select

from endpoint_contracts.certificates import PartAck, Plan, ScanJob, ScanPart
from endpoint_server.db.models import DeviceInstance, DeviceSession, InstallationState
from .models import CertificatePart, CertificatePolicy, CertificateScan, CertificateScope

WINDOWS = ("windows_machine_my", "windows_user_my")
ALT = ("alt_user_my",)
TTL = timedelta(hours=24)


def utc(value):
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def support_statuses(session, device_ids):
    query = select(DeviceSession.device_id, DeviceSession.certificate_capable).where(
        DeviceSession.device_id.in_(device_ids), DeviceSession.closed_at.is_(None),
        DeviceSession.expires_at > datetime.now(UTC),
    ).order_by(DeviceSession.last_seen_at.desc(), DeviceSession.created_at.desc())
    result = dict.fromkeys(device_ids, "unknown")
    seen = set()
    for device, capable in await session.execute(query):
        if device not in seen and capable is not None:
            result[device] = "pending" if capable else "unsupported"
        seen.add(device)
    return result


async def authorized_policy(session, device_id, session_id, now):
    platform = await session.scalar(select(DeviceInstance.platform).join(
        DeviceSession, DeviceSession.device_instance_id == DeviceInstance.id
    ).where(
        DeviceSession.id == session_id, DeviceSession.device_id == device_id,
        DeviceInstance.device_id == device_id, DeviceSession.certificate_capable.is_(True),
        DeviceSession.closed_at.is_(None), DeviceSession.expires_at > now,
        DeviceSession.session_identifier.startswith("gateway-"),
    ))
    if platform not in ("windows_amd64", "linux_amd64"):
        return (), 24
    policy = await session.get(CertificatePolicy, device_id, with_for_update=True)
    if not policy or not policy.enabled or not 1 <= policy.interval_hours <= 168:
        return (), 24
    if await session.scalar(select(InstallationState.id).where(
        InstallationState.device_id == device_id, InstallationState.state == "removed"
    )):
        return (), 24
    supported = WINDOWS if platform == "windows_amd64" else ALT
    return tuple(store for store in supported if store in policy.stores), policy.interval_hours


async def _retire_markers(session, known, poll, stores):
    reported = {(key.store, key.user_ref) for key in poll.scopes}
    for store in stores:
        marker = known.get((store, None))
        if (store != WINDOWS[0] and marker and not marker.last_complete_id
                and (store, None) not in reported and any(s == store for s, _ in reported)):
            await session.delete(known.pop((store, None)))


async def _scope(session, device_id, key, stores, known, previous_stores, now):
    if key.store not in stores:
        return None
    scope = known.get((key.store, key.user_ref))
    if scope is None:
        if len(known) >= 128:
            return None
        login = key.user_ref and key.store in previous_stores
        delay = 0 if login else device_id.int % 1800
        scope = CertificateScope(id=uuid4(), device_id=device_id, revision=0,
                                 next_due=now + timedelta(seconds=delay), **key.model_dump())
        known[key.store, key.user_ref] = scope
        session.add(scope)
        await session.flush()
    return scope


async def schedule(session, device_id, poll, now):
    stores, hours = await authorized_policy(session, device_id, poll.session_id, now)
    jobs = []
    if stores and poll.scopes:
        rows = (await session.scalars(select(CertificateScope).where(
            CertificateScope.device_id == device_id
        ).with_for_update())).all()
        known = {(row.store, row.user_ref): row for row in rows}
        # A sessionless marker never owns a complete user snapshot. Retire
        # only this marker when every reported session now has a principal.
        previous_stores = {row.store for row in rows}
        await _retire_markers(session, known, poll, stores)
        for key in poll.scopes:
            scope = await _scope(session, device_id, key, stores, known, previous_stores, now)
            if scope is None:
                continue
            job = await _due_job(session, scope, now, hours)
            if job:
                jobs.append(job)
    return Plan(schema_version="certificates_v1", stores=list(stores), jobs=jobs)


async def _due_job(session, scope, now, hours):
    scan = await session.get(CertificateScan, scope.last_attempt_id) if scope.last_attempt_id else None
    if scan and scan.status == "pending" and utc(scan.created_at) + TTL <= now:
        await _invalidate(session, scan, "incomplete")
    if not scan or scan.status != "pending":
        if utc(scope.next_due) > now:
            return None
        scope.revision += 1
        scan = CertificateScan(id=uuid4(), scope_id=scope.id, device_id=scope.device_id,
                               revision=scope.revision, status="pending", created_at=now)
        session.add(scan)
        scope.last_attempt_id = scan.id
        scope.next_due = now + timedelta(hours=hours)
    return ScanJob(store=scope.store, user_ref=scope.user_ref, scan_id=scan.id,
                   scope_id=scope.id, revision=scan.revision)


async def _invalidate(session, scan, reason):
    scan.status, scan.reason = "failed", reason
    await session.execute(delete(CertificatePart).where(CertificatePart.scan_id == scan.id))


async def accept(session, device_id, delivery, now):
    """Return None on conflict. Caller commits even a rejected conflicting replay."""
    stores, _ = await authorized_policy(session, device_id, delivery.session_id, now)
    part = delivery.part
    scope = await session.scalar(select(CertificateScope).where(
        CertificateScope.id == part.scope_id, CertificateScope.device_id == device_id,
        CertificateScope.last_attempt_id == part.scan_id, CertificateScope.revision == part.revision,
        CertificateScope.store.in_(stores),
    ).with_for_update())
    if not scope:
        return None
    scan = await session.get(CertificateScan, part.scan_id, with_for_update=True)
    if not scan or scan.scope_id != scope.id or scan.device_id != device_id or scan.revision != part.revision:
        return None
    digest = sha256(part.model_dump_json().encode()).hexdigest()
    ack = PartAck(schema_version="certificate_ack_v1", scan_id=scan.id, part_index=part.part_index, digest=digest)
    previous = await session.get(CertificatePart, (scan.id, part.part_index))
    if previous and previous.digest == digest:
        return ack
    if scan.status != "pending":
        return None
    observed = datetime.fromisoformat(part.observed_at)
    if utc(scan.created_at) + TTL <= now:
        await _invalidate(session, scan, "incomplete")
        return None
    if (previous or observed < utc(scan.created_at) - timedelta(minutes=5)
            or observed > now + timedelta(minutes=5)
            or (scope.store != WINDOWS[0] and not scope.user_ref and part.status == "complete")):
        await _invalidate(session, scan, "invalid_data")
        return None
    session.add(CertificatePart(scan_id=scan.id, part_index=part.part_index, digest=digest,
                                payload=part.model_dump(mode="json")))
    await session.flush()
    rows = (await session.scalars(select(CertificatePart).where(
        CertificatePart.scan_id == scan.id
    ).order_by(CertificatePart.part_index))).all()
    if not await _assemble(session, scope, scan, rows, part, now):
        await _invalidate(session, scan, "invalid_data")
        return None
    return ack


async def _assemble(session, scope, scan, rows, part, now):
    exclude = {"entries", "part_index"}
    expected = part.model_dump(exclude=exclude)
    parts = [ScanPart.model_validate(row.payload) for row in rows]
    if any(item.model_dump(exclude=exclude) != expected for item in parts):
        return False
    if len(parts) < part.part_count:
        return True
    entries = [entry.model_dump(mode="json") for item in parts for entry in item.entries]
    if len(entries) != part.entry_count or len({e["fingerprint_sha256"] for e in entries}) != len(entries):
        return False
    scan.status, scan.reason = part.status, part.reason
    scan.observed_at, scan.entry_count = datetime.fromisoformat(part.observed_at), part.entry_count
    for row in rows:
        row.payload = None
    if part.status == "complete":
        if scope.last_complete_id:
            previous = await session.get(CertificateScan, scope.last_complete_id)
            previous.replaced_at = now
        scan.entries = entries
        scope.last_complete_id = scan.id
    elif part.reason in ("timeout", "access_denied", "interaction_required"):
        scope.next_due = min(utc(scope.next_due), now + timedelta(minutes=15))
    return True


async def retain_scans(session, *, now=None):
    now = now or datetime.now(UTC)
    stale = select(CertificateScan).where(or_(
        (CertificateScan.status == "pending") & (CertificateScan.created_at <= now - TTL),
        (CertificateScan.status == "complete") & (CertificateScan.replaced_at <= now - 2 * TTL),
        (CertificateScan.status.not_in(("pending", "complete"))) &
        (CertificateScan.created_at < now - 30 * TTL) &
        ~select(CertificateScope.id).where(CertificateScope.last_attempt_id == CertificateScan.id).exists(),
    )).limit(200).with_for_update(skip_locked=True)
    scans = (await session.scalars(stale)).all()
    for scan in scans:
        if scan.status == "pending":
            await _invalidate(session, scan, "incomplete")
        elif scan.status == "complete":
            scan.status, scan.entries = "expired", None
            await session.execute(delete(CertificatePart).where(CertificatePart.scan_id == scan.id))
        else:
            await session.delete(scan)
    return len(scans)
