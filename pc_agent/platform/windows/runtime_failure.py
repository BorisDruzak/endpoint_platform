"""Write the bounded diagnostic for a failed Windows Core runtime."""

import re
import sqlite3


# Generic single-insertion error in the pywin32 service message table.
_SERVICE_GENERIC_ERROR = 0xC00000FF
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_REPOSITORY_MODULES = ("pc_agent.", "endpoint_contracts.")
_SQLITE_PRIMARY = {
    getattr(sqlite3, name): name
    for name in (
        "SQLITE_ERROR", "SQLITE_PERM", "SQLITE_ABORT", "SQLITE_BUSY",
        "SQLITE_LOCKED", "SQLITE_NOMEM", "SQLITE_READONLY", "SQLITE_INTERRUPT",
        "SQLITE_IOERR", "SQLITE_CORRUPT", "SQLITE_NOTFOUND", "SQLITE_FULL",
        "SQLITE_CANTOPEN", "SQLITE_PROTOCOL", "SQLITE_EMPTY", "SQLITE_SCHEMA",
        "SQLITE_TOOBIG", "SQLITE_CONSTRAINT", "SQLITE_MISMATCH", "SQLITE_MISUSE",
        "SQLITE_NOLFS", "SQLITE_AUTH", "SQLITE_FORMAT", "SQLITE_RANGE", "SQLITE_NOTADB",
    )
}


def _symbol(value: object) -> str:
    return value if isinstance(value, str) and _SYMBOL.fullmatch(value) else "unknown"


def _sqlite_result_fields(error: Exception) -> str:
    if not isinstance(error, sqlite3.Error):
        return ""
    code = getattr(error, "sqlite_errorcode", None)
    if type(code) is not int or not 0 < code <= 0xFFFF:
        return ""
    primary = code & 0xFF
    primary_name = _SQLITE_PRIMARY.get(primary)
    if primary_name is None:
        return ""
    fields = f" sqlite_primary={primary}"
    # Known extended codes must match an exported constant in this family.
    # In particular never include sqlite_errorname or the exception message.
    name = getattr(error, "sqlite_errorname", None)
    if (code != primary and type(name) is str and name.startswith(primary_name + "_")
            and vars(sqlite3).get(name) == code):
        fields += f" sqlite_extended={code}"
    return fields


def report_unexpected_failure(stage: str, error: Exception) -> None:
    import win32evtlog

    # Connected coroutines can fail as an ExceptionGroup. Report the first
    # contained exception, without formatting the group, message or traceback.
    while isinstance(error, BaseExceptionGroup):
        error = error.exceptions[0]
    trace = error.__traceback__
    location = "unknown"
    agent_location = None
    while trace is not None:
        frame = trace.tb_frame
        module = _symbol(frame.f_globals.get("__name__"))
        function = _symbol(frame.f_code.co_name)
        location = f"{module}.{function}:{trace.tb_lineno}"
        if module.startswith(_REPOSITORY_MODULES):
            agent_location = location
        trace = trace.tb_next
    message = (
        f"EndpointAgent Core runtime failure: stage={_symbol(stage)} "
        f"exception={_symbol(type(error).__name__)} location={location}"
    )
    if agent_location is not None and agent_location != location:
        message += f" agent_location={agent_location}"
    message += _sqlite_result_fields(error)
    source = win32evtlog.RegisterEventSource(None, "EndpointAgent")
    try:
        win32evtlog.ReportEvent(
            source, win32evtlog.EVENTLOG_ERROR_TYPE, 0, _SERVICE_GENERIC_ERROR,
            None, [message], None,
        )
    finally:
        win32evtlog.DeregisterEventSource(source)
