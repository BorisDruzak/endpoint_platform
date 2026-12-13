"""A bounded child per store. The only possible operation is listing MY."""
from __future__ import annotations

from collections.abc import Callable
import json
import os
import subprocess
import sys
from typing import Literal

from pydantic import Field, model_validator

from endpoint_contracts.certificates import CertificateEntry, ClosedMessage, MAX_ENTRIES, ScanReason
from pc_agent.local_sensor_protocol import _unique_object

from .providers_native import read_store

_REQUEST = b"certificate-store-v1"
_MAX_REPLY = 384 * 1024
TIMEOUT = 30.0


class Result(ClosedMessage):
    status: Literal["complete", "failed", "unavailable", "unsupported"]
    reason: ScanReason | None
    entries: list[CertificateEntry] = Field(max_length=MAX_ENTRIES)

    @model_validator(mode="after")
    def check_result(self):
        if (self.status == "complete") != (self.reason is None):
            raise ValueError("invalid result status")
        if self.reason and self.entries:
            raise ValueError("failed enumeration cannot assert results")
        return self

    def unpack(self) -> tuple:
        return self.status, self.reason, [row.model_dump(mode="json") for row in self.entries]


def _pipe(stream, *, writing: bool):
    if stream is not None:
        return stream.buffer
    # The windowless PyInstaller sensor can have inherited pipe handles but
    # no Python standard streams. Never substitute a console or a file.
    import msvcrt
    import win32api
    import win32file

    handle = win32api.GetStdHandle(-11 if writing else -10)
    if win32file.GetFileType(handle) != 3:  # FILE_TYPE_PIPE
        raise OSError("pipe missing")
    fd = msvcrt.open_osfhandle(int(handle), os.O_BINARY | (os.O_WRONLY if writing else os.O_RDONLY))
    return os.fdopen(fd, "wb" if writing else "rb")


def windows_interactive_user() -> bool:
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        session = win32security.GetTokenInformation(token, win32security.TokenSessionId)
        groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
        return session > 0 and any(
            flags & win32security.SE_GROUP_ENABLED and win32security.ConvertSidToStringSid(sid) == "S-1-5-4"
            for sid, flags in groups
        )
    finally:
        token.Close()


def worker_main(*, machine: bool, user_session: Callable[[], object] | None = None) -> int:
    try:
        source = _pipe(sys.stdin, writing=False)
        target = _pipe(sys.stdout, writing=True)
        if source.read(len(_REQUEST) + 1) != _REQUEST:
            return 1
        if not machine and (user_session is None or not user_session()):
            return 1
        status, reason, entries = read_store(machine=machine)
        reply = Result(status=status, reason=reason, entries=entries).model_dump_json().encode()
        if len(reply) > _MAX_REPLY:
            return 1
        target.write(reply)
        target.flush()
        return 0
    except Exception:
        return 1  # Do not expose native or validation diagnostics.


def run_worker(*, machine: bool, timeout: float = TIMEOUT) -> Result:
    args = [sys.executable]
    if not getattr(sys, "frozen", False):
        module = "pc_agent.platform.windows.user_sensor_entry" if os.name == "nt" and not machine else "pc_agent.runtime.main"
        args.extend(["-m", module])
    args.append("--certificate-store-worker")
    try:
        child = subprocess.run(
            args, input=_REQUEST, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=min(TIMEOUT, timeout), check=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if len(child.stdout) > _MAX_REPLY:
            return Result(status="failed", reason="limit_exceeded", entries=[])
        return Result.model_validate(json.loads(child.stdout, object_pairs_hook=_unique_object))
    except subprocess.TimeoutExpired:
        return Result(status="failed", reason="timeout", entries=[])
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return Result(status="failed", reason="invalid_data", entries=[])
