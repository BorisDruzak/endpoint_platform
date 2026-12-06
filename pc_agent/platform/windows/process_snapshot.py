"""Read Windows process IDs and executable names without opening each process."""

from collections.abc import Iterator
import ctypes
from ctypes import wintypes


_TH32CS_SNAPPROCESS = 0x00000002
_ERROR_NO_MORE_FILES = 18
_INVALID_HANDLE = wintypes.HANDLE(-1).value


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("usage", wintypes.DWORD),
        ("pid", wintypes.DWORD),
        ("heap", ctypes.c_size_t),
        ("module", wintypes.DWORD),
        ("threads", wintypes.DWORD),
        ("parent", wintypes.DWORD),
        ("priority", wintypes.LONG),
        ("flags", wintypes.DWORD),
        ("name", wintypes.WCHAR * 260),
    ]


def iter_process_names() -> Iterator[tuple[int, str]]:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for read_entry in (kernel.Process32FirstW, kernel.Process32NextW):
        read_entry.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
        read_entry.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    snapshot = kernel.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snapshot == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = _ProcessEntry()
        entry.size = ctypes.sizeof(entry)
        read_entry = kernel.Process32FirstW
        while read_entry(snapshot, ctypes.byref(entry)):
            # Keep the existing process.find name for the Windows idle process.
            name = "System Idle Process" if entry.pid == 0 else entry.name
            yield entry.pid, name
            read_entry = kernel.Process32NextW
        error = ctypes.get_last_error()
        if error != _ERROR_NO_MORE_FILES:
            raise ctypes.WinError(error)
    finally:
        kernel.CloseHandle(snapshot)
