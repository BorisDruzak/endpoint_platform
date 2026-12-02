"""Inspect and stop exact companions without importing online runtime roles."""
from __future__ import annotations

import ctypes
import ntpath
import os
from ctypes import wintypes
from pathlib import PureWindowsPath

from endpoint_contracts.runtime_payload import version_tuple

from .update_paths import WindowsUpdatePaths

_TRAY_EXECUTABLE_NAME = "EndpointAgentTray.exe"
_USER_SENSOR_EXECUTABLE_NAME = "EndpointUserSensor.exe"
_BROWSER_BRIDGE_EXECUTABLE_NAME = "EndpointBrowserBridge.exe"
LEGACY_BROWSER_UPGRADE_MSIS = {
    "3.2.196": "fc20bc2a5492f5b2c64edd93f546d0591747d072c6a8edf92f4f85c0efe409ce",
    "3.2.205": "689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f",
}
BROWSER_PROCESS_NAMES = {"chrome": "chrome.exe", "yandex": "browser.exe"}
BROWSER_VENDOR_SUFFIX = {
    "chrome": ("google", "chrome", "application", "chrome.exe"),
    "yandex": ("yandex", "yandexbrowser", "application", "browser.exe"),
}


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
        ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
        ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
        ("name", wintypes.WCHAR * 260),
    ]


def read_process_images(names: frozenset[str]) -> list[tuple[str, str | None]]:
    """Read matching images across all sessions without opening unrelated processes."""
    import win32api
    import win32con

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateToolhelp32Snapshot
    create.argtypes = [wintypes.DWORD, wintypes.DWORD]
    create.restype = wintypes.HANDLE
    first, next_entry = kernel.Process32FirstW, kernel.Process32NextW
    for enum in (first, next_entry):
        enum.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
        enum.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = create(2, 0)  # TH32CS_SNAPPROCESS
    if snapshot == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    images = []
    try:
        entry = _ProcessEntry()
        entry.size = ctypes.sizeof(entry)
        more = first(snapshot, ctypes.byref(entry))
        while more:
            name = entry.name.casefold()
            if name in names:
                handle = None
                try:
                    handle = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, entry.pid)
                    images.append((name, _process_path(handle)))
                except (win32api.error, OSError) as error:
                    if getattr(error, "winerror", None) != 87:  # Process no longer exists.
                        images.append((name, None))
                finally:
                    if handle is not None:
                        handle.Close()
            more = next_entry(snapshot, ctypes.byref(entry))
        if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.CloseHandle(snapshot)
    return images


def legacy_browser_upgrade_block(paths, foundation, target_version):
    """Read any-session process identities for a known affected source MSI."""
    if not foundation:
        return None
    source_version = foundation.get("version")
    expected = LEGACY_BROWSER_UPGRADE_MSIS.get(source_version)
    if expected is None or foundation.get("package_sha256") != expected:
        return None
    if version_tuple(target_version) <= version_tuple(source_version):
        return None
    bridge_leaf = _BROWSER_BRIDGE_EXECUTABLE_NAME.casefold()
    bridge_path = ntpath.normcase(str(paths.install_root / _BROWSER_BRIDGE_EXECUTABLE_NAME))
    unknown = False
    try:
        for name, exe in read_process_images(frozenset((*BROWSER_PROCESS_NAMES.values(), bridge_leaf))):
            path = ntpath.normcase(ntpath.normpath(exe)) if isinstance(exe, str) and exe else None
            if path and path == bridge_path:
                return "LEGACY_BROWSER_ACTIVE"
            if path and any(tuple(PureWindowsPath(path).parts[-4:]) == suffix
                            for suffix in BROWSER_VENDOR_SUFFIX.values()):
                return "LEGACY_BROWSER_ACTIVE"
            # A candidate basename without the vendor layout can be a portable
            # copy. We lack enough evidence to classify that process as unrelated.
            if name in BROWSER_PROCESS_NAMES.values() or not path:
                unknown = True
    except (ImportError, OSError):
        unknown = True
    return "LEGACY_BROWSER_STATE_UNKNOWN" if unknown else None


def _process_path(handle) -> str:
    # QueryFullProcessImageName supports limited query rights on Server 2012 R2.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    query = kernel.QueryFullProcessImageNameW
    query.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    query.restype = wintypes.BOOL
    path = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(path))
    if not query(int(handle), 0, path, ctypes.byref(length)):
        raise ctypes.WinError(ctypes.get_last_error())
    return path.value


def stop_tray_companions(
    paths: WindowsUpdatePaths | None = None, *, include_browser_bridge: bool = False
) -> None:
    """Stop fixed installed companions, including the native host on request."""
    if os.name != "nt":
        return
    try:
        import win32api  # type: ignore[import-not-found]
        import win32con  # type: ignore[import-not-found]
        import win32event  # type: ignore[import-not-found]
        import win32process  # type: ignore[import-not-found]
    except ImportError as error:
        raise RuntimeError("pywin32 is required to stop Endpoint Agent tray") from error

    install_root = (paths or WindowsUpdatePaths.production()).install_root
    image_names = [_TRAY_EXECUTABLE_NAME, _USER_SENSOR_EXECUTABLE_NAME]
    if include_browser_bridge:
        image_names.append(_BROWSER_BRIDGE_EXECUTABLE_NAME)
    expected = {
        os.path.normcase(os.path.normpath(str(install_root / name)))
        for name in image_names
    }
    access = (
        win32con.PROCESS_QUERY_LIMITED_INFORMATION
        | win32con.PROCESS_TERMINATE
        | win32con.SYNCHRONIZE
    )
    companion_handles = []
    for process_id in win32process.EnumProcesses():
        try:
            handle = win32api.OpenProcess(access, False, process_id)
        except win32api.error:
            continue
        try:
            image = os.path.normcase(os.path.normpath(_process_path(handle)))
        except OSError:
            handle.Close()
            continue
        if image in expected:
            companion_handles.append(handle)
        else:
            handle.Close()
    try:
        for handle in companion_handles:
            win32process.TerminateProcess(handle, 0)
        for handle in companion_handles:
            if win32event.WaitForSingleObject(handle, 15_000) != win32event.WAIT_OBJECT_0:
                raise RuntimeError("Endpoint Agent user companion did not stop before update")
    finally:
        for handle in companion_handles:
            handle.Close()
