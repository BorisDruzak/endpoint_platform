"""Summarize local devices without returning identifiers or reading media."""

import json
import os
import platform
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from endpoint_contracts.peripheral_primitives import (
    PeripheralSummaryParametersV1,
    PeripheralSummaryResultV1,
)
from pc_agent.context_profiles.probe import _execute_bounded_command


_WINDOWS_CLASSES = {
    "audio": "AudioEndpoint",
    "camera": "Camera",
    "display": "Monitor",
    "imaging": "Image",
    "usb": "USB",
}
_LINUX_CLASSES = {
    "audio": ("class/sound", re.compile(r"pcmC\d+D\d+[cp]", re.ASCII)),
    "camera": ("class/video4linux", re.compile(r"video\d+", re.ASCII)),
    "display": ("class/drm", re.compile(r"card\d+-.+", re.ASCII)),
    "imaging": ("bus/usb/devices", re.compile(r"\d+-[\d.]+:\d+\.\d+", re.ASCII)),
    "usb": ("bus/usb/devices", re.compile(r"\d+-\d+(?:\.\d+)*", re.ASCII)),
}


def _powershell(script: str) -> str:
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = (str(executable), "-NoProfile", "-NonInteractive", "-Command", script)
    return _execute_bounded_command(command, 8.0, 2048, check_exit=True).decode("ascii")


def _windows_counts(kind: str, powershell) -> dict:
    device_class = _WINDOWS_CLASSES[kind]
    script = (
        f'$devices=@(Get-CimInstance -ClassName Win32_PnPEntity '
        f'-Filter "Present = TRUE AND PNPClass = \'{device_class}\'" -ErrorAction Stop);'
        '$unknown=@($devices | Where-Object { $null -eq $_.ConfigManagerErrorCode }).Count;'
        '$problems=@($devices | Where-Object { $null -ne $_.ConfigManagerErrorCode '
        '-and $_.ConfigManagerErrorCode -ne 0 }).Count;'
        'if ($unknown) { $problems=$null };'
        '@{detected_count=$devices.Count;problem_count=$problems} | ConvertTo-Json -Compress'
    )
    payload = json.loads(powershell(script))
    if not isinstance(payload, dict) or set(payload) != {"detected_count", "problem_count"}:
        raise ValueError("invalid PnP inventory projection")
    return payload


def _linux_count(kind: str, sysfs: Path) -> int:
    folder, pattern = _LINUX_CLASSES[kind]
    entries = [item for item in (sysfs / folder).iterdir() if pattern.fullmatch(item.name)]
    if kind == "display":
        states = [(item / "status").read_text(encoding="ascii").strip() for item in entries]
        if set(states) - {"connected", "disconnected"}:
            raise FileNotFoundError("display connection state is unavailable")
        return states.count("connected")
    if kind == "imaging":
        return len({
            item.name.split(":", 1)[0] for item in entries
            if (item / "bInterfaceClass").read_text(encoding="ascii").strip() == "06"
        })
    return len(entries)


def peripheral_summary(
    parameters: PeripheralSummaryParametersV1,
    *,
    system: str | None = None,
    powershell=_powershell,
    sysfs: Path = Path("/sys"),
) -> PeripheralSummaryResultV1:
    system = system or platform.system()
    common = {
        "schema_version": "peripheral_summary_result_v1", "kind": parameters.kind,
        "collected_at": datetime.now(UTC),
    }
    try:
        if system == "Windows":
            return PeripheralSummaryResultV1(
                **common, status="succeeded", source="windows_pnp",
                **_windows_counts(parameters.kind, powershell),
            )
        if system == "Linux":
            return PeripheralSummaryResultV1(
                **common, status="succeeded", source="linux_sysfs", detected_count=_linux_count(parameters.kind, sysfs),
            )
        raise FileNotFoundError("peripheral inventory platform is unavailable")
    except (FileNotFoundError, PermissionError):
        error = "peripheral_inventory_unavailable"
    except (OSError, ValueError, subprocess.SubprocessError):
        error = "peripheral_inventory_failed"
    return PeripheralSummaryResultV1(**common, status="failed", error_code=error)
