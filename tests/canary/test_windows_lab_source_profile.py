import shutil
import subprocess
import os
from pathlib import Path

import pytest


SCRIPT = Path(__file__).parents[2] / "tools/canary/Collect-WindowsLabSourceProfile.ps1"
POWERSHELL = shutil.which("powershell")


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
def test_source_collector_rejects_arguments_without_observing_system():
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(SCRIPT), "-SourceVersion", "3.2.205"],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0
    assert not result.stdout.strip()
    assert "lab_source_arguments_forbidden" in result.stderr


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
def test_source_collector_rejects_non_product_machine():
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(SCRIPT)],
        capture_output=True, text=True, timeout=20,
    )
    if result.returncode == 0:
        pytest.skip("Running on an authentic installed source")
    assert not result.stdout.strip()
    assert "lab_source_" in result.stderr


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
@pytest.mark.parametrize(
    ("leaf_sddl", "parent_sddl", "expected"),
    [
        ("O:SYD:(A;;FA;;;SY)(A;;FR;;;BU)", "O:BAD:(A;;0x2;;;BU)(A;OICIIO;GA;;;CO)", ""),
        ("O:SYD:(A;;FA;;;SY)(A;;0x2;;;BU)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:BUD:(A;;FA;;;SY)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:SYD:(A;;FA;;;SY)", "O:BAD:(A;;0x40;;;BU)", "lab_source_untrusted_acl"),
        ("O:SYD:(A;;FA;;;SY)", "O:BAD:(A;;0x40000;;;BU)", "lab_source_untrusted_acl"),
        ("O:SYD:(D;;FR;;;BU)(A;;FA;;;SY)", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
        ("O:SYD:NO_ACCESS_CONTROL", "O:BAD:(A;;FA;;;BA)", "lab_source_untrusted_acl"),
    ],
)
def test_source_file_checks_leaf_and_ancestor_acls(tmp_path, leaf_sddl, parent_sddl, expected):
    sample = tmp_path / "evidence.json"
    sample.touch()
    command = r"""
$ErrorActionPreference = 'Stop'
$token = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TEST_LAB_COLLECTOR,[ref]$token,[ref]$errors)
if ($errors) { throw 'Collector parse failed' }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Get-Acl {
    param($LiteralPath)
    $sddl = if ($LiteralPath -eq $env:TEST_LEAF) {
        $env:TEST_LEAF_SDDL
    } elseif ($LiteralPath -eq [IO.Path]::GetDirectoryName($env:TEST_LEAF)) {
        $env:TEST_PARENT_SDDL
    } else {
        'O:BAD:(A;;FA;;;BA)'
    }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $buffer = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($buffer, 0)
    $acl = [pscustomobject]@{ Binary = $buffer }
    $acl | Add-Member ScriptMethod GetSecurityDescriptorBinaryForm { return ,$this.Binary }
    return $acl
}
try { Assert-LocalFile $env:TEST_LEAF }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=15, check=False,
        env={
            **os.environ,
            "TEST_LAB_COLLECTOR": str(SCRIPT),
            "TEST_LEAF": str(sample),
            "TEST_LEAF_SDDL": leaf_sddl,
            "TEST_PARENT_SDDL": parent_sddl,
        },
    )
    assert result.returncode == bool(expected), result.stderr
    assert result.stderr.strip() == expected
    assert not result.stdout.strip()


@pytest.mark.skipif(not POWERSHELL, reason="Windows PowerShell required")
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ("$fact.delivery = 'pending'", "lab_source_native_ack"),
        ("$ack.sequence = 1", "lab_source_native_ack"),
        ("$ack.generation_id = [guid]::NewGuid().ToString()", "lab_source_native_ack_binding"),
        ("$event.native.msi_sha256 = 'wrong'", "lab_source_native_ack"),
        ("$event.native.exit_code = 21", "lab_source_native_ack"),
    ],
)
def test_native_ack_projection_fails_closed(change, expected):
    command = r"""
$token = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TEST_LAB_COLLECTOR, [ref]$token, [ref]$errors)
if ($errors) { throw 'Collector parse failed' }
$definition = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Read-NativeAck'}, $false)
. ([scriptblock]::Create($definition.Extent.Text))
$state = [IO.Path]::GetTempPath()
$event = @{device_id=[guid]::NewGuid().ToString(); event_id=[guid]::NewGuid().ToString(); generation_id=[guid]::NewGuid().ToString(); action='installed'; sequence=2; native=@{exit_code=0;version='3.2.205';product_code='{test}';msi_sha256='frozen';source_revision='revision'}}
$ack = @{state='installed';device_id=$event.device_id;event_id=$event.event_id;generation_id=$event.generation_id;sequence=2;received_at='2026-11-29T00:00:00Z'}
$fact = @{delivery='delivered';event=$event;ack=$ack}
function Read-Fact { @{facts=@($fact)} }
$release = @{version='3.2.205';product='{test}';msi='frozen';revision='revision'}
Read-NativeAck $release | Out-Null
""" + change + r"""
try { Read-NativeAck $release | Out-Null; exit 2 }
catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=15, check=False,
        env={**os.environ, "TEST_LAB_COLLECTOR": str(SCRIPT)},
    )
    assert result.returncode == 1, result.stderr
    assert result.stderr.strip() == expected
    assert not result.stdout.strip()
