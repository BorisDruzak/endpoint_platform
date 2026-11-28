"""Exercise the standalone Lab516 sync without provider or job writes."""
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell Lab helper")
@pytest.mark.parametrize("fault", ["none", "remote", "remote_attempt", "ack", "generation", "exit", "report", "write", "archive", "continuation", "oversized"])
def test_local_terminal_sync_preserves_queued_report_and_is_idempotent(tmp_path, fault):
    test = tmp_path / "test.ps1"
    test.write_text(r"""
param($Entry,$Fault)
$ErrorActionPreference='Stop'
. $Entry
$script:Lab205Assignment='f6fbdc8e-0aaa-496b-96db-a2433bae174e'
$script:Lab205Attempt='7fb5ccc4-29b5-4900-b8d5-d98eee7b65c1'
$script:Lab205Operation='234f6123-683b-416a-a937-b116ad8c646e'
$script:Decision=[pscustomobject]@{
    audit_id='actor-decision'; receipt_sha256=('c'*64); native_ended='2026-11-28T12:30:00Z';
    event_id='a14037b3-45bd-5482-8c28-f44ccba3d53d'; generation_id='03ea662f-483c-5610-bd24-0eb01f3c80e5'; sequence=2
}
$script:Origin='https://endpoint.sosnadmin.local'
$script:DeviceId='d002b2e1-50fa-427f-bcfd-f687cfe7b3f8'
$script:InstallerState='C:\unused-lab516-fixture'
$script:Writes=0
$script:Record=[pscustomobject]@{
    assignment_id=$script:Lab205Assignment;attempt_id=$script:Lab205Attempt;device_id=$script:DeviceId
    phase='recovery_required';native_exit=21;native_ended=$script:Decision.native_ended
    report=[pscustomobject]@{attempt_id=$script:Lab205Attempt;phase='recovery_required';safe_code='native_exit_requires_recovery';proof=$null}
}
if($Fault -ceq 'exit'){$script:Record.native_ended='2026-11-28T12:30:01Z'}
if($Fault -ceq 'report'){$script:Record.report.safe_code='setup_outcome_unknown'}
if($Fault -ceq 'oversized'){$script:Record | Add-Member NoteProperty metadata ('a'*65300)}
if($Fault -ceq 'archive'){
    $script:Record.phase='failed';$script:Record.report=$null
    $script:Record | Add-Member NoteProperty lab516_terminal_sync ([pscustomobject]@{audit_id='other'})
}
function Assert-Lab205Identity {}
function Assert-Lab205Network {}
function Get-Lab205StockTask {}
function Test-CoreOrNativeBusy {return $false}
function Test-Path {return ($Fault -ceq 'continuation')}
function Assert-Lab205FactShape($value,$fields){
    if (($value.PSObject.Properties.Name | Sort-Object) -join ',' -cne (($fields | Sort-Object) -join ',')){
        throw 'wrong shape'
    }
}
function Initialize-EndpointClient {}
function Get-Lab205FactTimestamp($value){return ([DateTimeOffset]::Parse($value)).UtcTicks}
function Read-Lab205JobScope {
    param([switch]$RequireExit21)
    if(!$RequireExit21){throw 'scope lacks exit guard'}
    return @{job=($script:Record | ConvertTo-Json -Depth 24 | ConvertFrom-Json);operation=$script:Lab205Operation;
      stage=@{schema_version='endpoint_windows_staged_update_v1';phase='accepted';binding=@{new_release=@{version='3.2.205'}}}}
}
function Get-Lab205BoundFact($context) {
    return @{status=$(if($Fault -ceq 'ack'){'pending'}else{'acknowledged'});
        event_id=$script:Decision.event_id;generation_id=$(if($Fault -ceq 'generation'){'other'}else{$script:Decision.generation_id});sequence=2}
}
function Invoke-EndpointJson($method,$path) {
    if($method -cne 'GET' -or $path -cne "/agent/v1/setup-updates/assignments/$script:Lab205Assignment/status"){throw 'wrong canonical call'}
    return @{assignment_id=$script:Lab205Assignment;attempt_id=$(if($Fault -ceq 'remote_attempt'){'other'}else{$script:Lab205Attempt});
        phase=$(if($Fault -ceq 'remote'){'recovery_required'}else{'failed'})}
}
function Save-Job($job) {
    $script:Writes++
    if($Fault -ceq 'write'){throw 'write refused'}
    $script:Record=$job
}
$before=$script:Record | ConvertTo-Json -Depth 24 -Compress
$errorMessage=$null
try{$result=Sync-Lab516Terminal}catch{$errorMessage=$_.Exception.Message}
if($Fault -cne 'none') {
    if(!$errorMessage -or $script:Writes -ne [int]($Fault -ceq 'write') -or
       ($script:Record | ConvertTo-Json -Depth 24 -Compress) -cne $before){throw "mutation or silent success: $Fault"}
    return
}
if($errorMessage){throw $errorMessage}
if($result.code -cne 'LAB516_LOCAL_TERMINAL_SYNCED' -or $script:Writes -ne 1 -or $script:Record.phase -cne 'failed' -or
   $null -ne $script:Record.report -or $script:Record.lab516_terminal_sync.queued_report.safe_code -cne 'native_exit_requires_recovery'){
    throw 'terminal save lost the queued evidence'
}
if((Sync-Lab516Terminal).code -cne 'LAB516_LOCAL_TERMINAL_ALREADY_SYNCED' -or $script:Writes -ne 1){
    throw 'exact retry wrote again'
}
""", encoding="ascii")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(test),
         str(ROOT / "tools/recovery/Lab516TerminalSync.ps1"), fault],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell Lab build")
@pytest.mark.parametrize("exact_r4", [False, True])
def test_builder_rejects_changed_custody_and_excludes_native_commands(tmp_path, exact_r4):
    import hashlib
    import json
    import re

    builder_path = ROOT / "tools/recovery/Build-Lab516TerminalSync.ps1"
    source = builder_path.read_text(encoding="ascii")
    fixture_builder = tmp_path / builder_path.name
    entry = ROOT / "tools/recovery/Lab516TerminalSync.ps1"
    (tmp_path / entry.name).write_bytes(entry.read_bytes())
    r4 = tmp_path / "test-r4.ps1"
    names = re.search(r"\$names = @\((.*?)\)\n", source, re.S).group(1)
    globals_block = re.search(r"VariablePath.UserPath -cin @\((.*?)\)\)", source, re.S).group(1)
    r4.write_text(
        "\n".join(
            [f"${name}='fixture'" for name in re.findall(r"'(script:[^']+)'", globals_block)]
            + [f"function {name} {{}}" for name in re.findall(r"'([^']+)'", names)]
            + ["function Invoke-Lab205Notification { throw 'never include fixture native action' }"]
        ),
        encoding="ascii",
    )
    if exact_r4:
        if not (artifact_path := os.getenv("ENDPOINT_TEST_LAB516_SIGNED_R4")):
            pytest.skip("operator copy of signed Lab516 r4 is optional")
        r4 = Path(artifact_path)
    r4_hash = hashlib.sha256(r4.read_bytes()).hexdigest()
    # Fixture-only pins, used to build text which this test never executes.
    if not exact_r4:
        source = re.sub(r"(?m)^\$r4Hash = .*$", f"$r4Hash = '{r4_hash}'", source)
    receipt = tmp_path / "fixture-terminal.json"
    audit = {
        "assignment_id": "f6fbdc8e-0aaa-496b-96db-a2433bae174e",
        "attempt_id": "7fb5ccc4-29b5-4900-b8d5-d98eee7b65c1",
        "device_id": "d002b2e1-50fa-427f-bcfd-f687cfe7b3f8",
        "operation_id": "234f6123-683b-416a-a937-b116ad8c646e",
        "event_id": "a14037b3-45bd-5482-8c28-f44ccba3d53d",
        "generation_id": "03ea662f-483c-5610-bd24-0eb01f3c80e5",
        "sequence": 2,
        "native_msi_exit": 0,
        "outer_exit": 21,
        "previous_safe_code": "setup_outcome_unknown",
        "terminal_safe_code": "native_failed_target_recovered",
        "witness_sha256": "005a1052aeefc29172e017c257579cd8275c620ff370311ba8f0020ac8078bfc",
        "capture_sha256": "bdbde9d953cad6064a4f5834f9017b71cf09e39fd87834516eb6a32fcbf7c29c",
        "helper_sha256": "9d78976588748a040199e08971e7cd3cfe3e04e21516acee1c04135ffaa1f294",
        "proof_sha256": "a" * 64,
    }
    document = {
        "schema_version": "lab516_terminal_decision_v1",
        "audit_id": "3cea0696-4dbe-41b9-b47c-381550acfe3f",
        "audit_actor": "pve1-vm517-root-platform-operator",
        "audit_action": "setup_updates.lab517_attested_outer_exit",
        "database": "endpoint_lab498",
        "provider_dmi": "61cf6da9-37fb-4966-9f09-84592c255111",
        "status": "failed",
        "safe_code": audit["terminal_safe_code"],
        "finished_at": "2026-11-28T13:44:02.000000Z",
        "original_hold_audit_id": "2d7e45f9-ed7c-44a5-8501-b4a05e28178c",
        "original_report": {
            "attempt_id": audit["attempt_id"], "phase": "recovery_required",
            "safe_code": audit["previous_safe_code"], "proof": None,
        },
        "installation_event_rows": 2,
        "witnessed_wss": {"connected": True, "connection_id": "65f88856-a7f8-4c32-a860-2f7910446586"},
        "audit_details": audit,
        "native_ended": "2026-11-28T12:49:27.4648298Z",
    }
    receipt.write_text(json.dumps(document), encoding="ascii")
    digest = hashlib.sha256(receipt.read_bytes()).hexdigest()
    fixture_builder.write_text(
        re.sub(r"(?m)^\$receiptHash = .*$", f"$receiptHash = '{digest}'", source),
        encoding="ascii",
    )
    output = tmp_path / "fixture-sync.ps1"
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(fixture_builder),
        "-R4Path", str(r4), "-TerminalReceipt", str(receipt), "-OutputPath", str(output),
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    artifact = output.read_text(encoding="utf-8-sig")
    assert digest in artifact
    assert "function Sync-Lab516Terminal" in artifact
    assert "function Invoke-Lab205Notification" not in artifact
    original = output.read_bytes()
    rerun = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert rerun.returncode != 0 and output.read_bytes() == original
    second_output = tmp_path / "fixture-sync-again.ps1"
    second = subprocess.run(command[:-1] + [str(second_output)], capture_output=True, text=True, timeout=15)
    assert second.returncode == 0, second.stdout + second.stderr
    assert second_output.read_bytes() == original
    receipt.write_text(json.dumps(document) + "\n", encoding="ascii")
    rejected = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert rejected.returncode != 0 and "LAB516_BUILD_DIGEST_MISMATCH" in rejected.stderr
