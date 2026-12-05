import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from endpoint_contracts.peripheral_primitives import PeripheralSummaryParametersV1
from pc_agent.primitives.peripheral import peripheral_summary


def params(kind):
    return PeripheralSummaryParametersV1(schema_version="peripheral_summary_parameters_v1", kind=kind)


def test_peripheral_kind_is_closed():
    with pytest.raises(ValidationError):
        params("custom")


def test_windows_reports_counts_for_the_requested_class_only():
    def powershell(script):
        assert "PNPClass = 'Monitor'" in script
        assert "Present = TRUE" in script
        return json.dumps({"detected_count": 3, "problem_count": 1})

    result = peripheral_summary(params("display"), system="Windows", powershell=powershell)
    assert result.status == "succeeded"
    assert (result.kind, result.source, result.detected_count, result.problem_count) == ("display", "windows_pnp", 3, 1)


def test_malformed_windows_inventory_is_a_failed_observation():
    result = peripheral_summary(params("audio"), system="Windows",
                                powershell=lambda _: '{"detected_count":1,"problem_count":2}')
    assert result.status == "failed"
    assert result.detected_count is None and result.problem_count is None


def test_linux_counts_connected_displays_without_treating_unknown_as_connected(tmp_path):
    drm = tmp_path / "class/drm"
    for connector, status in (("card0-HDMI-A-1", "connected"), ("card0-DP-1", "disconnected")):
        path = drm / connector
        path.mkdir(parents=True)
        (path / "status").write_text(status, encoding="ascii")
    result = peripheral_summary(params("display"), system="Linux", sysfs=tmp_path)
    assert (result.status, result.detected_count, result.problem_count) == ("succeeded", 1, None)


def test_linux_counts_distinct_devices_with_imaging_interfaces(tmp_path, monkeypatch):
    usb = tmp_path / "bus/usb/devices"
    interfaces = {"4-1:1.0": "06", "4-1:1.1": "06", "4-2:1.0": "0e"}
    monkeypatch.setattr(Path, "iterdir", lambda _: iter(usb / name for name in interfaces))
    monkeypatch.setattr(Path, "read_text", lambda path, **_: interfaces[path.parent.name])
    result = peripheral_summary(params("imaging"), system="Linux", sysfs=tmp_path)
    assert (result.status, result.detected_count, result.source) == ("succeeded", 1, "linux_sysfs")


def test_linux_distinguishes_empty_inventory_from_unavailable_source(tmp_path):
    (tmp_path / "class/video4linux").mkdir(parents=True)
    empty = peripheral_summary(params("camera"), system="Linux", sysfs=tmp_path)
    missing = peripheral_summary(params("audio"), system="Linux", sysfs=tmp_path)
    assert (empty.status, empty.detected_count) == ("succeeded", 0)
    assert (missing.status, missing.detected_count, missing.error_code) == (
        "failed", None, "peripheral_inventory_unavailable",
    )
