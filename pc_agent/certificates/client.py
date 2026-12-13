"""WSS-negotiated, HTTPS device-authenticated certificate collection."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
from datetime import UTC, datetime
from pathlib import Path
import ssl
import time
from uuid import UUID

import aiohttp
from pydantic import TypeAdapter

from endpoint_contracts.certificates import (
    MAX_BYTES, MAX_ENTRIES, PART_SIZE, Delivery, PartAck, Plan,
    Poll, ScanJob, ScanPart, ScopeKey,
)

_PARTS = TypeAdapter(list[ScanPart])


def _write(path: Path, content: bytes):
    temp = path.with_suffix(".tmp")
    temp.unlink(missing_ok=True)
    try:
        with os.fdopen(os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "wb") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class Outbox:
    """Only minimized facts survive a lost acknowledgement. Never store user identities."""
    def __init__(self, path: Path):
        self.path = path
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or path.is_junction():
            raise ValueError("invalid inventory directory")
        key = path / "pseudonym.key"
        if not key.exists():
            _write(key, os.urandom(32))
        self.key = key.read_bytes()
        if len(self.key) != 32:
            raise ValueError("invalid inventory key")

    def scope_key(self, scope):
        ref = None
        if scope.principal is not None:
            ref = hmac.new(self.key, scope.principal.encode(), hashlib.sha256).hexdigest()
        return ScopeKey(store=scope.store, user_ref=ref)

    def prune(self, *, disabled=False):
        # A logout can hide a still-pending job until the user signs back in.
        # Keep the exact bytes for replay, bounded by the server's 128 scopes.
        cutoff = time.time() - 86400
        files = sorted(self.path.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for index, path in enumerate(files):
            if disabled or index >= 128 or path.stat().st_mtime < cutoff:
                path.unlink(missing_ok=True)
        for path in self.path.glob("*.tmp"):
            if path.stat().st_mtime < cutoff:
                path.unlink(missing_ok=True)

    def file(self, job):
        return self.path / f"{job.scan_id}.json"

    def load(self, job):
        path = self.file(job)
        if not path.exists():
            return None
        if path.stat().st_size > 512 * 1024:
            raise ValueError("oversized inventory")
        parts = _PARTS.validate_json(path.read_bytes())
        if not 1 <= len(parts) <= 21 or any(
            (part.scan_id, part.scope_id, part.revision, part.part_index, part.part_count)
            != (job.scan_id, job.scope_id, job.revision, i, len(parts))
            for i, part in enumerate(parts)
        ):
            raise ValueError("invalid inventory")
        return parts

    def save(self, job, parts):
        _write(self.file(job), _PARTS.dump_json(parts))


def partition(job: ScanJob, result, observed_at):
    status, reason, entries = result
    if len(entries) > MAX_ENTRIES:
        status, reason, entries = "failed", "limit_exceeded", []
    count = max(1, (len(entries) + PART_SIZE - 1) // PART_SIZE)
    return [
        ScanPart(
            schema_version="certificate_part_v1", scan_id=job.scan_id, scope_id=job.scope_id,
            revision=job.revision, part_index=index, part_count=count,
            observed_at=observed_at.isoformat().replace("+00:00", "Z"),
            status=status, reason=reason, entry_count=len(entries),
            entries=entries[index * PART_SIZE:(index + 1) * PART_SIZE],
        )
        for index in range(count)
    ]


async def _observe(job, scope):
    try:
        result = await asyncio.wait_for(asyncio.to_thread(scope.collect), 35)
        return partition(job, result, datetime.now(UTC))
    except TimeoutError:
        reason = "timeout"
    except Exception:
        reason = "invalid_data"
    return partition(job, ("failed", reason, []), datetime.now(UTC))


async def transfer(job, scope, outbox, session_id, post):
    parts = await asyncio.to_thread(outbox.load, job)
    if not parts:
        parts = await _observe(job, scope)
        await asyncio.to_thread(outbox.save, job, parts)
    for part in parts:
        message = Delivery(session_id=session_id, part=part)
        ack = await post("parts", message, PartAck)
        expected = hashlib.sha256(part.model_dump_json().encode()).hexdigest()
        if (ack.scan_id, ack.part_index, ack.digest) != (job.scan_id, part.part_index, expected):
            raise ValueError("unconfirmed inventory")
    await asyncio.to_thread(outbox.file(job).unlink, missing_ok=True)


async def poll(settings, session_id, post):
    from .providers import discover

    request = Poll(schema_version="certificates_v1", session_id=session_id, scopes=[])
    policy = await post("plan", request, Plan)
    path = settings.data_root / "certificate-outbox"
    if not policy.stores:
        if path.is_dir():
            outbox = await asyncio.to_thread(Outbox, path)
            await asyncio.to_thread(outbox.prune, disabled=True)
        return False
    outbox = await asyncio.to_thread(Outbox, path)
    scopes = {outbox.scope_key(scope): scope for scope in await asyncio.to_thread(discover)
              if scope.store in policy.stores}
    plan = await post("plan", request.model_copy(update={"scopes": list(scopes)[:32]}), Plan)
    await asyncio.to_thread(outbox.prune, disabled=not plan.stores)
    gate = asyncio.Semaphore(4)

    async def dispatch(job):
        scope = scopes.get(ScopeKey(store=job.store, user_ref=job.user_ref))
        if scope is not None and job.store in plan.stores:
            async with gate:
                await transfer(job, scope, outbox, session_id, post)

    outcomes = await asyncio.gather(*(dispatch(job) for job in plan.jobs), return_exceptions=True)
    if any(isinstance(result, Exception) for result in outcomes):
        raise ValueError("inventory transfer deferred")
    return True


async def _round(settings, credential, session_id):
    context = ssl.create_default_context(cafile=str(settings.ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15),
                                     connector=aiohttp.TCPConnector(ssl=context)) as client:
        async def post(action, message, model):
            body = message.model_dump_json().encode()
            if len(body) > MAX_BYTES or not settings.endpoint_origin.startswith("https://"):
                raise ValueError("invalid inventory request")
            url = settings.endpoint_origin.rstrip("/") + "/agent/v1/certificates/" + action
            async with client.post(url, data=body, allow_redirects=False, headers={
                "Authorization": "Bearer " + credential, "Content-Type": "application/json",
            }) as response:
                if response.status != 200:
                    raise ValueError("inventory unavailable")
                data = bytearray()
                async for chunk in response.content.iter_chunked(8192):
                    data.extend(chunk)
                    if len(data) > MAX_BYTES:
                        raise ValueError("invalid inventory response")
                return model.model_validate_json(data)
        return await poll(settings, session_id, post)


async def serve(settings, credential, session_id: UUID):
    delay = 15
    while True:
        try:
            active = await _round(settings, credential, session_id)
        except Exception:
            # Never include provider text, client errors or validation bodies in logs.
            await asyncio.sleep(delay)
            delay = min(delay * 2, 300)
        else:
            delay = 15
            await asyncio.sleep(60 if active else 300)
