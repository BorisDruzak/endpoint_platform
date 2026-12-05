"""Metadata-only reads from one exact local Windows spooler queue."""

from datetime import UTC, datetime


_MAX_JOBS = 128


def inspect_queue(printer_name: str) -> dict[str, object] | None:
    import pywintypes
    import win32print

    try:
        return _read_local_queue(win32print, printer_name)
    except pywintypes.error as error:
        if error.winerror == 5:
            raise PermissionError("local Windows print queue access denied") from error
        raise OSError("local Windows print queue query failed") from error


def _read_local_queue(api, printer_name: str) -> dict[str, object] | None:
    printers = api.EnumPrinters(api.PRINTER_ENUM_LOCAL, None, 4)
    queue = next((
        entry["pPrinterName"] for entry in printers
        if not entry.get("pServerName") and not entry["Attributes"] & api.PRINTER_ATTRIBUTE_NETWORK
        and not entry["pPrinterName"].startswith("\\") and entry["pPrinterName"].casefold() == printer_name.casefold()
    ), None)
    if queue is None:
        return None
    handle = api.OpenPrinter(queue, {"DesiredAccess": api.PRINTER_ACCESS_USE})
    try:
        details = api.GetPrinter(handle, 2)
        jobs = api.EnumJobs(handle, 0, _MAX_JOBS + 1, 1)
    finally:
        api.ClosePrinter(handle)
    flags = details["Status"]
    state = next((name for bit, name in (
        (api.PRINTER_STATUS_PAUSED, "paused"),
        (api.PRINTER_STATUS_OFFLINE, "offline"),
        (api.PRINTER_STATUS_ERROR, "error"),
    ) if flags & bit), "ready")
    truncated = len(jobs) > _MAX_JOBS
    queued = held = 0
    ages: list[int] = []
    age_complete = True
    now = datetime.now(UTC)
    finished = api.JOB_STATUS_PRINTED | api.JOB_STATUS_COMPLETE | api.JOB_STATUS_DELETING | api.JOB_STATUS_DELETED
    for job in jobs[:_MAX_JOBS]:
        status = job["Status"]
        if status & finished:
            continue
        if status & api.JOB_STATUS_PAUSED:
            held += 1
        elif not status & api.JOB_STATUS_PRINTING:
            queued += 1
        submitted = job.get("Submitted")
        if isinstance(submitted, datetime):
            submitted = submitted.replace(tzinfo=UTC) if submitted.tzinfo is None else submitted.astimezone(UTC)
            if submitted <= now:
                ages.append(min(31536000, int((now - submitted).total_seconds())))
                continue
        age_complete = False
    return {
        "state": state, "queued_count": queued, "held_count": held,
        "oldest_job_age_seconds": max(ages) if ages and age_complete and not truncated else None,
        "truncated": truncated,
    }
