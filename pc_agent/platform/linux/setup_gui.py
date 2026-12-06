"""Run ALT Setup's existing native owner from a graphical session."""
import os
from pathlib import Path
import stat
import subprocess
import sys

from pc_agent.installer_progress import read_progress, report_progress


PKEXEC = Path("/usr/bin/pkexec")


def _root_owned(path: Path, *, directory: bool = False) -> bool:
    info = path.lstat()
    matches = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    return matches and info.st_uid == 0 and not info.st_mode & 0o022


def _kit_command(executable: Path, action: str) -> list[str]:
    path = executable.resolve(strict=True)
    kit = path.parent
    if not _root_owned(path) or not all(_root_owned(parent, directory=True) for parent in path.parents):
        raise ValueError("UNTRUSTED_INSTALLATION_DIRECTORY")
    core = list(kit.glob("endpoint-agent-[0-9]*.x86_64.rpm"))
    sensor = list(kit.glob("endpoint-agent-user-sensor-[0-9]*.x86_64.rpm"))
    public_key = kit / "endpoint-rpm-release.asc"
    if len(core) != 1 or len(sensor) != 1 or not all(_root_owned(item) for item in (*core, *sensor, public_key)):
        raise ValueError("VERIFIED_KIT_REQUIRED")
    return [
        str(PKEXEC), "--disable-internal-agent", str(path), "--gui-progress", action,
        "--core-rpm", str(core[0]), "--user-sensor-rpm", str(sensor[0]), "--public-key", str(public_key),
    ]


def _run_as_administrator(action: str) -> int:
    report_progress("PREFLIGHT", "STARTED")
    try:
        command = _kit_command(Path(sys.executable), action)
    except ValueError as error:
        report_progress("PREFLIGHT", "REFUSED", 21, str(error), terminal=True)
        return 21
    except OSError:
        report_progress("PREFLIGHT", "REFUSED", 21, "VERIFIED_KIT_REQUIRED", terminal=True)
        return 21

    try:
        report_progress("PREPARATION", "WAITING_ADMINISTRATOR")
        with subprocess.Popen(command, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace") as worker:
            for event in read_progress(worker.stdout):
                report_progress(event.stage, event.status, event.code, event.detail, terminal=event.terminal)
            return worker.wait()
    except OSError:
        report_progress("SETUP", "AUTHORIZATION_FAILED", 127, "POLKIT_UNAVAILABLE", terminal=True)
        return 127


def main() -> int:
    if os.name != "posix" or os.geteuid() == 0 or not getattr(sys, "frozen", False):
        print("Run the GUI as a desktop user from a verified ALT kit.", file=sys.stderr)
        return 21
    from pc_agent.installer_gui import GuiUnavailable, run_dialog

    try:
        return run_dialog(
            _run_as_administrator, actions=("install", "upgrade", "repair"),
            diagnostics="Системный журнал доступен администратору в /var/lib/endpoint-agent-installation",
        )
    except GuiUnavailable:
        print("Cannot open Endpoint Agent Setup in this graphical session.", file=sys.stderr)
        return 21
