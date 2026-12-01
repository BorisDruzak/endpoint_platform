"""Linux desktop samples never become an invented ACTIVE observation."""
import asyncio
import json

import pytest

from pc_agent.platform.linux.sessions import LinuxSession


def _session(active=True, locked=False):
    return LinuxSession('6', 2000, 'worker', 'wayland', active, locked, 'active')


def test_kde_record_uses_milliseconds_and_only_same_uid_process_name():
    from pc_agent.platform.linux.user_sensor import sample_record

    record = b'{"probe_v":1,"idle_ms":61000,"locked":false,"pid":123,"backend":"wayland"}'
    seen = []
    def process_name(pid):
        seen.append(pid)
        return 'chromium'
    sample = sample_record(record, session=_session(), process_name=process_name)
    assert sample.desktop_state == 'UNLOCKED' and sample.idle_seconds == 61
    assert sample.foreground.process_name == 'chromium' and sample.foreground.application_category == 'browser'
    assert seen == [123]


@pytest.mark.parametrize('record', [
    b'{"probe_v":1,"idle_ms":null,"locked":false,"pid":null,"backend":"wayland"}',
    b'{"probe_v":1,"idle_ms":false,"locked":false,"pid":null,"backend":"xcb"}',
    b'{"probe_v":1,"idle_ms":10,"locked":null,"pid":null,"backend":"xcb"}',
    b'{"probe_v":1,"idle_ms":0,"locked":false,"pid":null,"backend":"offscreen"}',
    b'{"probe_v":1,"idle_ms":0,"locked":false,"pid":null,"backend":"wayland","title":"forbidden"}',
    b'{"probe_v":1,"idle_ms":0,"idle_ms":100,"locked":false,"pid":null,"backend":"xcb"}',
])
def test_missing_idle_backend_or_unknown_fields_stay_unknown(record):
    from pc_agent.platform.linux.user_sensor import sample_record

    sample = sample_record(record, session=_session(), process_name=lambda pid: 'chromium')
    assert sample.desktop_state == 'UNKNOWN' and sample.idle_seconds is None and sample.foreground is None


@pytest.mark.parametrize('active,locked,state', [(False, False, 'DISCONNECTED'), (True, True, 'LOCKED')])
def test_logind_restrictions_win_even_when_probe_is_missing(active, locked, state):
    from pc_agent.platform.linux.user_sensor import sample_record

    assert sample_record(b'', session=_session(active, locked)).desktop_state == state


def test_wayland_startup_null_idle_remains_unknown_until_backend_observes_input():
    from pc_agent.platform.linux.user_sensor import sample_record

    record = dict(probe_v=1, idle_ms=None, locked=False, pid=123, backend='wayland')
    assert sample_record(json.dumps(record).encode(), session=_session()).desktop_state == 'UNKNOWN'
    record['idle_ms'] = 0
    assert sample_record(json.dumps(record).encode(), session=_session()).desktop_state == 'UNLOCKED'


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'session, idle, shield, state, seconds',
    [
        (_session(), b't 61000\n', b'b false\n', 'UNLOCKED', 61),
        (_session(), b't 0\n', b'b true\n', 'UNKNOWN', None),
        (_session(), b't -1\n', b'b false\n', 'UNKNOWN', None),
        (_session(), b'u 0\n', b'b false\n', 'UNKNOWN', None),
        (_session(), b't 0\n', OSError('bus unavailable'), 'UNKNOWN', None),
        (_session(locked=True), None, None, 'LOCKED', None),
        (_session(active=False), None, None, 'DISCONNECTED', None),
        (None, None, None, 'UNKNOWN', None),
    ],
)
async def test_gnome_runtime_reports_mutter_idle_and_logind_state(
    monkeypatch, session, idle, shield, state, seconds,
):
    from pc_agent.platform.linux import user_sensor, user_sensor_runtime
    from pc_agent.platform.worktime_user import UserCompanion

    calls = []

    def desktop_bus(command, *_args, **_kwargs):
        assert '--user' in command and '--auto-start=no' in command
        method = command[-1]
        calls.append(method)
        if method == 'GetIdletime':
            assert command[-4:-1] == ('org.gnome.Mutter.IdleMonitor', '/org/gnome/Mutter/IdleMonitor/Core',
                                      'org.gnome.Mutter.IdleMonitor')
            return idle
        assert method == 'GetActive'
        if isinstance(shield, OSError):
            raise shield
        return shield

    async def kde_probe_unavailable(*_args, **_kwargs):
        raise OSError('KWin helper unavailable on GNOME')

    sent = []
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def publish(sample):
        sent.append(sample)
        loop.call_soon_threadsafe(stop.set)

    monkeypatch.setenv('XDG_CURRENT_DESKTOP', 'GNOME-Classic:GNOME')
    monkeypatch.setattr(user_sensor, '_execute_bounded_command', desktop_bus)
    monkeypatch.setattr(user_sensor_runtime, 'own_session', lambda: session)
    monkeypatch.setattr(user_sensor_runtime.asyncio, 'create_subprocess_exec', kde_probe_unavailable)
    monkeypatch.setattr(user_sensor_runtime, 'send_user_sample', publish)
    monkeypatch.setattr(UserCompanion, 'tick', lambda self: None)

    await asyncio.wait_for(user_sensor_runtime.run_user_sensor(stop=stop), 2)

    sample, = sent
    assert (sample.desktop_state, sample.idle_seconds, sample.foreground) == (state, seconds, None)
    if idle is None:
        assert calls == []
    else:
        assert 'GetIdletime' in calls
