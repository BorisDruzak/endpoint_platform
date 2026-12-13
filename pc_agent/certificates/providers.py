"""Discover only active, OS-authenticated sensor principals and machine MY."""
from __future__ import annotations

from dataclasses import dataclass, field
import sys

from .providers_ipc import active_principals, request_user
from .providers_native import CSP_LIBRARY
from .providers_worker import run_worker


@dataclass(frozen=True, slots=True)
class Scope:
    store: str
    principal: str | None = field(repr=False)
    reason: str | None = None

    def collect(self) -> tuple[str, str | None, list[dict]]:
        if self.reason == "provider_missing":
            return "unsupported", self.reason, []
        if self.reason:
            return "unavailable", self.reason, []
        if self.store == "windows_machine_my":
            return run_worker(machine=True).unpack()
        if self.principal is None:
            return "unavailable", "no_session", []
        return request_user(self.principal)


def _sessions() -> dict[str, str | None]:
    if sys.platform == "win32":
        import win32ts
        return {
            str(row["SessionId"]): None
            for row in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE)
            if row["SessionId"] > 0 and row["State"] == win32ts.WTSActive
        }
    from pc_agent.platform.linux.sessions import list_sessions
    return {
        session.session_id: str(session.uid)
        for session in list_sessions() if session.state in {"active", "online"}
    }


def discover() -> list[Scope]:
    windows = sys.platform == "win32"
    scopes = [Scope("windows_machine_my", None)] if windows else []
    store = "windows_user_my" if windows else "alt_user_my"
    try:
        sessions = _sessions()
        authenticated = active_principals(sessions)
        missing = not windows and not CSP_LIBRARY.is_file()
    except Exception:
        return scopes + [Scope(store, None, "access_denied")]
    for principal in sorted(set(authenticated.values())):
        scopes.append(Scope(store, principal, "provider_missing" if missing else None))
    if not sessions:
        scopes.append(Scope(store, None, "no_session"))
    elif len(authenticated) < len(sessions):
        scopes.append(Scope(store, None, "provider_missing" if missing else "access_denied"))
    return scopes
