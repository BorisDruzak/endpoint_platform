"""Unprivileged desktop observations; no titles, paths, contents or credentials."""
from __future__ import annotations

from collections.abc import Callable
import json
import os
import re
import subprocess

from endpoint_contracts.activity import ForegroundApplicationV1
from pc_agent.context_profiles.probe import _execute_bounded_command
from pc_agent.local_sensor_protocol import DesktopState, UserSessionSampleV1, _unique_object
from .sessions import LinuxSession

_BROWSERS = {'chromium', 'chromium-browser', 'chrome', 'google-chrome', 'yandex_browser', 'browser', 'firefox', 'msedge'}
_OFFICE = {'soffice', 'soffice.bin', 'libreoffice', 'onlyoffice-desktopeditors', 'desktopeditors', 'okular'}
_REMOTE = {'remmina', 'xfreerdp', 'krdc', 'anydesk', 'teamviewer'}
_SYSTEM = {'plasmashell', 'dolphin', 'konsole', 'systemsettings', 'ksysguard'}


def foreground_process(pid: int) -> str | None:
    import psutil

    try:
        process = psutil.Process(pid)
        if process.uids().real != os.getuid() or process.uids().effective != os.getuid():
            return None
        return process.name()
    except (psutil.Error, OSError):
        return None


def _foreground(name: str | None):
    if not isinstance(name, str) or '/' in name or '\\' in name:
        return None
    name = name.casefold()
    category = ('browser' if name in _BROWSERS else 'office' if name in _OFFICE
                else 'remote_access' if name in _REMOTE else 'system' if name in _SYSTEM else 'other')
    try:
        return ForegroundApplicationV1(process_name=name, application_category=category)
    except ValueError:
        return None


def _session_state(session: LinuxSession | None) -> DesktopState | None:
    if session is None:
        return 'UNKNOWN'
    if not session.active:
        return 'DISCONNECTED'
    if session.locked:
        return 'LOCKED'
    return None


def _sample(state: DesktopState, *, idle_ms: int | None = None,
            foreground: ForegroundApplicationV1 | None = None) -> UserSessionSampleV1:
    return UserSessionSampleV1(schema_version='user_session_sample_v1', desktop_state=state,
                               idle_seconds=min(idle_ms // 1000, 86400) if idle_ms is not None else None,
                               foreground=foreground)


def sample_record(record: bytes, *, session: LinuxSession | None,
                  process_name: Callable[[int], str | None] = foreground_process) -> UserSessionSampleV1:
    state = _session_state(session)
    if state is not None:
        return _sample(state)
    try:
        if not isinstance(record, bytes) or not 1 <= len(record) <= 1024:
            raise ValueError('invalid probe length')
        data = json.loads(record, object_pairs_hook=_unique_object)
        if not isinstance(data, dict) or set(data) != {'probe_v', 'idle_ms', 'locked', 'pid', 'backend'}:
            raise ValueError('invalid probe fields')
        if type(data['probe_v']) is not int or data['probe_v'] != 1 or data['backend'] not in {'xcb', 'wayland'}:
            raise ValueError('invalid probe version/backend')
        if data['locked'] is True:
            return _sample('LOCKED')
        if data['locked'] is not False or type(data['idle_ms']) is not int or not 0 <= data['idle_ms'] <= 2**63 - 1:
            raise ValueError('idle/lock unavailable')
        pid = data['pid']
        name = process_name(pid) if type(pid) is int and 0 < pid < 2**31 else None
        return _sample('UNLOCKED', idle_ms=data['idle_ms'], foreground=_foreground(name))
    except (ValueError, OSError, TypeError):
        return _sample('UNKNOWN')


def _desktop_bus(service: str, path: str, method: str) -> bytes:
    return _execute_bounded_command(
        ('/usr/bin/busctl', '--user', '--auto-start=no', '--no-pager', '--timeout=2s',
         'call', service, path, service, method),
        3.0, 128, check_exit=True,
    ).strip()


def sample_gnome(session: LinuxSession | None) -> UserSessionSampleV1:
    state = _session_state(session)
    if state is not None:
        return _sample(state)
    try:
        idle = _desktop_bus('org.gnome.Mutter.IdleMonitor', '/org/gnome/Mutter/IdleMonitor/Core', 'GetIdletime')
        match = re.fullmatch(rb't ([0-9]{1,20})', idle)
        if match is None or (idle_ms := int(match[1])) > 2**64 - 1:
            return _sample('UNKNOWN')
        # GNOME can activate its screen shield before it locks. Trust logind
        # for LOCKED and wait for an unambiguous reading while the shield is up.
        if _desktop_bus('org.gnome.ScreenSaver', '/org/gnome/ScreenSaver', 'GetActive') == b'b false':
            return _sample('UNLOCKED', idle_ms=idle_ms)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return _sample('UNKNOWN')
