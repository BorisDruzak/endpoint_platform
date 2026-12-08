from __future__ import annotations

import pytest

from pc_agent.platform.windows import setup_entry


def test_double_click_in_user_session_opens_setup_progress(monkeypatch):
    monkeypatch.setattr(setup_entry.sys, "argv", ["EndpointAgentSetup.exe"])
    monkeypatch.setattr(setup_entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(setup_entry, "_is_interactive_windows_session", lambda: True)
    monkeypatch.setattr(setup_entry, "_show_setup_window", lambda: 23, raising=False)
    monkeypatch.setattr(
        setup_entry, "_data_root",
        lambda: pytest.fail("Interactive Setup entered the background path instead of opening progress"),
    )

    assert setup_entry.main() == 23


def test_quiet_setup_keeps_progress_window_closed(monkeypatch):
    monkeypatch.setattr(setup_entry.sys, "frozen", True, raising=False)
    monkeypatch.setattr(setup_entry, "_is_interactive_windows_session", lambda: True)
    monkeypatch.setattr(
        setup_entry, "_show_setup_window",
        lambda: pytest.fail("Quiet Setup opened an interactive progress window"),
        raising=False,
    )
    monkeypatch.setattr(setup_entry, "_run_staged_recovery", lambda operation: 7 if operation == "d624eef5-4e51-46d8-a9af-08e8f81d6368" else 8)

    assert setup_entry.main(["--quiet", "--recover-staged-update", "d624eef5-4e51-46d8-a9af-08e8f81d6368"]) == 7
