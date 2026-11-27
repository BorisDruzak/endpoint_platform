"""Sanitized Windows Core Event Log evidence for worker exceptions."""

import re
import sqlite3
import sys
from types import SimpleNamespace
from uuid import uuid4

import aiosqlite
import pytest

from pc_agent.platform.windows.runtime_failure import report_unexpected_failure
from pc_agent.runtime.local_state import CommandJournal


@pytest.fixture
def events(monkeypatch):
    entries = []
    monkeypatch.setitem(sys.modules, 'win32evtlog', SimpleNamespace(
        RegisterEventSource=lambda *_: 42,
        EVENTLOG_ERROR_TYPE=1,
        ReportEvent=lambda *args: entries.extend(args[5]),
        DeregisterEventSource=lambda _: None,
    ))
    return entries


@pytest.mark.asyncio
async def test_sqlite_operational_error_reports_worker_and_agent_call_site(tmp_path, events):
    path = tmp_path / 'private-device.dbs'
    # A new SQLite file has no pending-results table, so this real query fails
    # in the aiosqlite worker with a message containing a schema name.
    with pytest.raises(sqlite3.OperationalError) as failure:
        await CommandJournal(path).pending(uuid4())

    report_unexpected_failure('gateway_session', ExceptionGroup('secret-token', [failure.value]))

    [message] = events
    assert re.search(r'location=aiosqlite\.core\._connection_worker_thread:[0-9]+', message)
    assert re.search(r'agent_location=pc_agent\.runtime\.local_state\.pending:[0-9]+', message)
    assert 'sqlite_primary=1' in message.split()
    assert 'sqlite_extended=' not in message
    for private in (str(tmp_path), path.name, 'endpoint_pending_results', 'SELECT', 'secret-token'):
        assert private not in message


@pytest.mark.asyncio
async def test_sqlite_extended_code_and_primary_code_are_reported_together(events):
    async with aiosqlite.connect(':memory:') as db:
        await db.execute('CREATE TABLE private_schema (value TEXT UNIQUE)')
        await db.execute('INSERT INTO private_schema VALUES (?)', ('secret-token',))
        with pytest.raises(sqlite3.IntegrityError) as failure:
            await db.execute('INSERT INTO private_schema VALUES (?)', ('secret-token',))

    report_unexpected_failure('gateway_session', failure.value)

    [message] = events
    assert 'sqlite_primary=19 sqlite_extended=2067' in message
    assert 'private_schema' not in message
    assert 'secret-token' not in message


@pytest.mark.parametrize('error_type,code,name', [
    (RuntimeError, 14, 'SQLITE_CANTOPEN'),
    (sqlite3.OperationalError, (255 << 8) | 14, 'fake_private_path'),
    (sqlite3.OperationalError, 255, 'SQLITE_UNRECOGNIZED'),
])
def test_sqlite_diagnostics_refuse_non_database_and_unsupported_codes(events, error_type, code, name):
    error = error_type('secret-token')
    error.sqlite_errorcode = code
    error.sqlite_errorname = name
    report_unexpected_failure('gateway_session', error)

    [message] = events
    if error_type is sqlite3.OperationalError and code & 0xff == 14:
        assert 'sqlite_primary=14' in message
    else:
        assert 'sqlite_primary=' not in message
    assert 'sqlite_extended=' not in message
    assert name not in message
    assert 'secret-token' not in message
