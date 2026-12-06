import io

import pytest


def test_progress_passes_bounded_records_and_ignores_unstructured_output():
    from pc_agent.installer_progress import Progress, read_progress, write_progress

    sample = io.StringIO("unknown installer output with a device token\n")
    sample.seek(0, io.SEEK_END)
    progress = Progress("PACKAGE", "FINISHED", 1603, "MSI_INSTALL_FAILED")
    write_progress(sample, progress)
    sample.write('ENDPOINT_SETUP {"stage":"PACKAGE","status":"FINISHED","detail":"x.y","terminal":true,"code":9}\n')
    sample.write('ENDPOINT_SETUP {"stage":"PACKAGE","status":"FINISHED","detail":null,"terminal":true,"code":false}\n')
    sample.seek(0)

    assert list(read_progress(sample)) == [progress]


def test_broken_diagnostic_consumer_does_not_interrupt_installation():
    from pc_agent.installer_progress import observe_progress, report_progress

    def broken_pipe(_):
        raise BrokenPipeError

    with observe_progress(broken_pipe):
        report_progress("PACKAGE", "STARTED")


@pytest.mark.parametrize("native_exit", [0, 7])
def test_linux_rpm_progress_distinguishes_native_outcome(native_exit):
    from pc_agent.installer_progress import Progress, observe_progress
    from pc_agent.platform.linux.installation_coordinator import NativeCoordinator
    from pc_agent.platform.linux.installation_lifecycle import InstallationPending, LifecycleJournal
    from pc_agent.tests.test_linux_installation_coordinator import Backend, MemoryStore, source

    progress = []
    coordinator = NativeCoordinator(LifecycleJournal(MemoryStore()), Backend(code=native_exit))
    with observe_progress(progress.append):
        if native_exit:
            with pytest.raises(InstallationPending):
                coordinator.operate("install", source(), [], device_id=None)
        else:
            assert coordinator.operate("install", source(), [], device_id=None) == "enrollment_pending"

    assert progress[:3] == [
        Progress("PREPARATION", "STARTED"),
        Progress("PACKAGE", "STARTED"),
        Progress("PACKAGE", "FINISHED", native_exit),
    ]
    assert (Progress("VERIFICATION", "STARTED") in progress) is (native_exit == 0)


def test_windows_cleanup_progress_keeps_the_native_result(monkeypatch, tmp_path):
    from argparse import Namespace

    from pc_agent.installer_progress import Progress, observe_progress
    from pc_agent.platform.windows import setup_entry

    monkeypatch.setattr(setup_entry, "_prepare_diagnostics_root", lambda: tmp_path)
    events = []
    with observe_progress(events.append):
        code = setup_entry._report_uninstall_cleanup(Namespace(quiet=True), tmp_path, 69)

    assert code == 69
    assert events == [
        Progress("OBSERVER", "OBSERVER_CLEANUP_INCOMPLETE", 69, "NATIVE_UNINSTALLED_OBSERVER_CLEANUP_INCOMPLETE", True),
    ]
