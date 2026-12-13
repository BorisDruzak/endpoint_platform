"""Fixed MY request on the already peer-authenticated local sensor channel.

Each frame is bound to an OS principal and session by the listener. Only a
currently waiting Core request may issue one lease; never accept an identity
or an operation from an interactive process.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from threading import Event, Lock, Thread
from time import monotonic, sleep
from typing import Literal
from uuid import UUID, uuid4

from pydantic import Field

from endpoint_contracts.certificates import ClosedMessage, MAX_ENTRIES, PART_SIZE
from pc_agent.local_sensor_protocol import _unique_object

from .providers_worker import TIMEOUT, Result, run_worker

_POLL = b"certificates_v1.poll"
_PART = b"certificates_v1.part\n"
_MAX_FRAME = 16 * 1024


class Reply(ClosedMessage):
    schema_version: Literal["certificate_sensor_reply_v1"] = "certificate_sensor_reply_v1"
    lease: UUID | None = None
    budget_ms: int = Field(default=0, strict=True, ge=0, le=30000)
    accepted: bool = False


class _Part(Result):
    lease: UUID
    offset: int = Field(strict=True, ge=0, lt=MAX_ENTRIES)
    total: int = Field(strict=True, ge=0, le=MAX_ENTRIES)


@dataclass
class _Pending:
    deadline: float
    ready: Event = field(default_factory=Event)
    lease: UUID = field(default_factory=uuid4)
    session: str | None = None
    total: int | None = None
    rows: dict = field(default_factory=dict, repr=False)
    result: tuple = field(default_factory=lambda: ("failed", "timeout", []), repr=False)

    def poll(self, session: str) -> Reply:
        budget = int((self.deadline - monotonic()) * 1000) - 500
        if self.session is not None or budget <= 0:
            return Reply()
        self.session = session
        return Reply(lease=self.lease, budget_ms=budget)

    def append(self, session: str, part: _Part) -> Reply:
        if self.session != session or self.lease != part.lease:
            return Reply()
        if self.total is None:
            self.total = part.total
        if (
            part.total != self.total or part.offset != len(self.rows)
            or len(part.entries) != min(PART_SIZE, part.total - part.offset)
            or (part.reason and part.total)
        ):
            raise ValueError("invalid enumeration chunk")
        for entry in part.entries:
            if entry.fingerprint_sha256 in self.rows:
                raise ValueError("duplicate enumeration entry")
            self.rows[entry.fingerprint_sha256] = entry.model_dump(mode="json")
        if len(self.rows) == part.total:
            self.result = part.status, part.reason, list(self.rows.values())
            self.ready.set()
        return Reply(accepted=True)


_lock = Lock()
_pending: dict[str, _Pending] = {}
_recent: dict[str, tuple[str, float]] = {}


def active_principals(sessions: dict[str, str | None]) -> dict[str, str]:
    with _lock:
        now = monotonic()
        for key, (principal, seen) in tuple(_recent.items()):
            if now - seen > 45 or key not in sessions or sessions[key] not in {None, principal}:
                del _recent[key]
        return {key: principal for key, (principal, _) in _recent.items()}


def request_user(principal: str) -> tuple:
    pending = _Pending(deadline=monotonic() + TIMEOUT)
    with _lock:
        if principal in _pending:
            return "failed", "incomplete", []
        _pending[principal] = pending
    try:
        pending.ready.wait(TIMEOUT)
        return pending.result
    finally:
        with _lock:
            del _pending[principal]


def is_certificate_frame(payload: bytes) -> bool:
    return payload == _POLL or payload.startswith(_PART)


def sensor_frame(principal: str, session: str, payload: bytes) -> Reply:
    if not is_certificate_frame(payload):
        raise ValueError("unrecognized certificate frame")
    with _lock:
        task = _pending.get(principal)
        if payload == _POLL:
            if len(_recent) >= 128 and session not in _recent:
                del _recent[min(_recent, key=lambda key: _recent[key][1])]
            _recent[session] = principal, monotonic()
            return task.poll(session) if task else Reply()
        if not task or task.ready.is_set() or task.deadline <= monotonic() or task.session != session:
            return Reply()
        try:
            if len(payload) > _MAX_FRAME:
                raise ValueError("oversized local frame")
            part = _Part.model_validate(json.loads(payload[len(_PART):], object_pairs_hook=_unique_object))
            return task.append(session, part)
        except (ValueError, TypeError, RecursionError):
            task.result = "failed", "invalid_data", []
            task.ready.set()
            return Reply()


def _exchange(exchange, payload: bytes) -> Reply:
    if len(payload) > _MAX_FRAME:
        raise ValueError("oversized local frame")
    busy_deadline = monotonic() + 3
    while True:
        try:
            data = exchange(payload)
            return Reply.model_validate(json.loads(data, object_pairs_hook=_unique_object))
        except Exception as error:
            # One Windows pipe instance, re-created between frames.
            if getattr(error, "winerror", None) != 231 or monotonic() >= busy_deadline:
                raise
            sleep(0.05)


def _poll_once(exchange) -> None:
    request = _exchange(exchange, _POLL)
    if not request.lease or not request.budget_ms:
        return
    result = run_worker(machine=False, timeout=request.budget_ms / 1000)
    count = len(result.entries)
    for offset in range(0, max(1, count), PART_SIZE):
        part = _Part(
            lease=request.lease, offset=offset, total=count, status=result.status,
            reason=result.reason, entries=result.entries[offset:offset + PART_SIZE],
        )
        if not _exchange(exchange, _PART + part.model_dump_json().encode()).accepted:
            break


_sensor_busy = Lock()
_next_poll = 0.0


def sensor_tick(exchange) -> None:
    """Never stall foreground observation or stack up workers after IPC loss."""
    global _next_poll

    def poll():
        try:
            _poll_once(exchange)
        except Exception:
            pass  # Older Core, transient IPC loss or logoff.
        finally:
            _sensor_busy.release()

    if monotonic() >= _next_poll and _sensor_busy.acquire(blocking=False):
        _next_poll = monotonic() + 10
        try:
            Thread(target=poll, name="EndpointCertificatePoll", daemon=True).start()
        except RuntimeError:
            _sensor_busy.release()
