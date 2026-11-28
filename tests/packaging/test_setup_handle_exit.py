"""A blocked Observer thread must not lose an exit already signalled by Windows."""
import os
from pathlib import Path
import subprocess

import pytest


OBSERVER = Path(__file__).resolve().parents[2] / "packaging/windows/EndpointSetupUpdater.ps1"


@pytest.mark.skipif(os.name != "nt", reason="Windows process handle and Windows PowerShell")
def test_handle_exit_survives_a_blocked_observer_thread(tmp_path):
    harness = tmp_path / "check.ps1"
    harness.write_text(r'''
param($Source,$Root)
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($Source,[ref]$null,[ref]$null)
foreach($name in @('Initialize-SetupExitRecorder','Read-SetupHandleExit')){
    $decl=$ast.EndBlock.Statements | Where-Object Name -eq $name
    if (!$decl){throw "missing $name"}
    Invoke-Expression $decl.Extent.Text
}
Initialize-SetupExitRecorder
$path=Join-Path $Root 'native-exit.json'
$p=New-Object Diagnostics.Process
$p.StartInfo.FileName=$env:ComSpec
$p.StartInfo.Arguments='/d /c "ping -n 2 127.0.0.1 >nul & exit /b 21"'
$p.StartInfo.UseShellExecute=$false
$p.StartInfo.CreateNoWindow=$true
if (!$p.Start()){throw 'test process did not start'}
try {
    $created=$p.StartTime.ToUniversalTime()
    $launch=@{assignment_id='a';attempt_id='b';sha256=('f'*64);pid=$p.Id;created=$created.ToString('o')}
    [EndpointSetupExitRecorder]::Watch($p.Id,$created.Ticks,($launch|ConvertTo-Json -Compress),$path)
    # No Observer loop or HTTP completion runs while the real child exits.
    Start-Sleep -Seconds 3
    $raw=[IO.File]::ReadAllText($path)
    function Read-AdministrativeRecord($path){return [IO.File]::ReadAllText($path)|ConvertFrom-Json}
    $job=@{assignment_id='a';attempt_id='b';native_pid=$p.Id;native_created=$created.ToString('o');release=@{sha256=('f'*64)}}
    $actual=Read-SetupHandleExit $path $job
    if ($actual.code -ne 21 -or $actual.ended -cne $p.ExitTime.ToUniversalTime().ToString('o')) {throw 'lost real exit'}
    $job.attempt_id='another'
    if (Read-SetupHandleExit $path $job){throw 'foreign launch accepted'}
    if ([IO.File]::ReadAllText($path) -cne $raw){throw 'receipt changed on read'}
} finally {$p.Dispose()}
''', encoding="ascii")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                             str(harness), str(OBSERVER), str(tmp_path)],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
