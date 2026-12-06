"""Bounded progress records for local installer interfaces."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
import json
import re
from typing import TextIO


STAGES = frozenset({
    "SETUP", "PREFLIGHT", "PREPARATION", "PACKAGE", "ENROLLMENT",
    "PROVISIONING", "SUPPORT", "SERVICE", "VERIFICATION", "OBSERVER",
})
_PREFIX = "ENDPOINT_SETUP "
_MAX_LINE = 512
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


@dataclass(frozen=True, slots=True)
class Progress:
    stage: str
    status: str
    code: int | None = None
    detail: str | None = None
    terminal: bool = False

    def __post_init__(self):
        if (
            not isinstance(self.stage, str) or self.stage not in STAGES
            or not isinstance(self.status, str) or not _CODE.fullmatch(self.status)
            or (self.code is not None and (type(self.code) is not int or not -(2**31) <= self.code < 2**32))
            or (self.detail is not None and (not isinstance(self.detail, str) or not _CODE.fullmatch(self.detail)))
            or type(self.terminal) is not bool
        ):
            raise ValueError("Invalid installer progress record")


_observer: ContextVar[Callable[[Progress], None] | None] = ContextVar("installer_progress", default=None)


@contextmanager
def observe_progress(observer: Callable[[Progress], None]) -> Iterator[None]:
    token = _observer.set(observer)
    try:
        yield
    finally:
        _observer.reset(token)


def report_progress(stage, status, code=None, detail=None, *, terminal=False):
    observer = _observer.get()
    if observer is not None:
        try:
            observer(Progress(stage, status, code, detail, terminal))
        except (OSError, ValueError):
            # Diagnostics must not interrupt a native transaction.
            pass


def write_progress(stream: TextIO, progress: Progress) -> None:
    stream.write(_PREFIX + json.dumps(asdict(progress), separators=(",", ":")) + "\n")
    stream.flush()


def read_progress(stream: TextIO) -> Iterator[Progress]:
    while line := stream.readline(_MAX_LINE + 1):
        if len(line) > _MAX_LINE:
            while line and not line.endswith("\n"):
                line = stream.readline(_MAX_LINE + 1)
            continue
        if line.startswith(_PREFIX) and line.endswith("\n"):
            try:
                yield Progress(**json.loads(line[len(_PREFIX):]))
            except (TypeError, ValueError, RecursionError):
                continue
