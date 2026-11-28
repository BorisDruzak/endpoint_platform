"""Lab orchestration without native MSI, a credential, or an external endpoint."""

from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import json

import pytest


ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "tools/recovery/Lab205Recovery.ps1"
BUILDER = ROOT / "tools/recovery/Build-Lab205Recovery.ps1"


@pytest.mark.parametrize("case", ["stock", "address", "route", "ip_interface", "foreign", "second", "shared_index", "other_compartment"])
def test_lab_network_allows_only_unused_windows_miniports(tmp_path, case):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    script = tmp_path / "nic.ps1"
    script.write_text(r"""
param($Source,$Case)
$ErrorActionPreference='Stop'
. $Source
$script:Lab205Adapter='BC-24-11-49-6B-49'
function Get-NetAdapter{
    param([switch]$IncludeHidden)
    @{ifIndex=8;Status='Up';MacAddress=$script:Lab205Adapter;Hidden=$false;HardwareInterface=$true;Virtual=$false}
    foreach($model in @('IP','IPv6','Network Monitor')){
        @{ifIndex=3;Status='Up';MacAddress='';Hidden=$true;HardwareInterface=$false;Virtual=$true;
          InterfaceDescription=$(if($Case -eq 'foreign'){'other'}else{"WAN Miniport ($model)"})}
    }
    if($Case -in @('second','shared_index')){@{ifIndex=$(if($Case -eq 'shared_index'){8}else{9});Status='Up';MacAddress='other';Hidden=$false;Virtual=$false;HardwareInterface=$true}}
}
function Get-NetIPAddress {param([switch]$IncludeAllCompartments)
if($Case -eq 'address' -or ($Case -eq 'other_compartment' -and $IncludeAllCompartments)){@{InterfaceIndex=3;IPAddress='fe80::1'}}}
function Get-NetRoute {param([switch]$IncludeAllCompartments)
if($Case -eq 'stock' -and !$IncludeAllCompartments){throw 'route scope'}
if($Case -eq 'route'){@{InterfaceIndex=3;DestinationPrefix='10.0.0.0/8'}}}
function Get-NetIPInterface {param([switch]$IncludeAllCompartments)
if($Case -eq 'stock' -and !$IncludeAllCompartments){throw 'interface scope'}
if($Case -eq 'ip_interface'){@{InterfaceIndex=3;Forwarding='Enabled'}}}
try{$result=Get-Lab205Adapter}catch{$failure=$_.Exception.Message}
if($Case -eq 'stock'){if($result.ifIndex -ne 8 -or $failure){throw "expected lab NIC: $failure"}}
elseif($failure -cne 'LAB_NETWORK_UNVERIFIED'){throw "unsafe or unexpected result: $failure"}
""", encoding="ascii")
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(script),
                             str(ENTRY), case], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("case", ["exit21", "other_exit", "absent", "changed", "already_known"])
def test_capture_only_persists_the_observed_process_outcome(tmp_path, case):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    script = tmp_path / "capture.ps1"
    script.write_text(r"""
param($Source,$Case)
$ErrorActionPreference='Stop'
. $Source
$script:reads=0
$script:writes=0
$script:stored=$null
$script:ended=$null
if ($Case -eq 'already_known') {$script:stored=0; $script:ended='2026-11-28T10:00:00Z'}
function Assert-Lab205Network {}
function Read-Lab205JobScope {
    $script:reads++
    if ($Case -eq 'changed' -and $script:reads -gt 1) {throw 'LAB_JOB_BINDING_UNVERIFIED'}
    return @{job=[pscustomobject]@{native_exit=$script:stored;native_ended=$script:ended;phase='recovery_required'};setup='bound.exe'}
}
function Restore-RecordedNativeExit($job,$setup) {
    if ($setup -cne 'bound.exe') {throw 'wrong image'}
    if ($Case -eq 'absent') {return $false}
    $script:writes++
    $script:stored=if ($Case -eq 'other_exit'){0}else{21}
    $script:ended='2026-11-28T10:00:00Z'
    return $true
}
function Read-Lab205VerifiedJob {throw 'wrong entry'}
try {$result=Invoke-Lab205Recovery 'CaptureExit'} catch {$failure=$_.Exception.Message}
if ($Case -eq 'absent') {
    if ($failure -cne 'LAB_PROCESS_EXIT_UNVERIFIED' -or $script:writes) {throw "bad refusal: $failure"}
} elseif ($Case -eq 'changed') {
    if ($failure -cne 'LAB_JOB_BINDING_UNVERIFIED') {throw "bad recheck: $failure"}
} else {
    $expected=if ($Case -eq 'exit21'){21}else{0}
    if ($failure -or $result.native_exit -cne $expected -or $script:reads -lt 2 -or
        $script:writes -ne [int]($Case -ne 'already_known')) {throw "wrong result: $failure"}
}
""", encoding="ascii")
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(script),
                             str(ENTRY), case], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr


def test_build_profiles_seal_the_default_case_and_exact_ack_lineage(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    command = [shell, "-NoProfile", "-NonInteractive", "-File", str(BUILDER)]

    def build(name, *args):
        output = tmp_path / f"{name}.ps1"
        result = subprocess.run(
            [*command, "-OutputPath", str(output), *args], capture_output=True, text=True, timeout=20,
        )
        return output, result

    default, result = build("default")
    assert result.returncode == 0, result.stdout + result.stderr
    assert sha256(default.read_bytes()).hexdigest() == "742df097d7a979af74d1d8d3f1f9eeba5878275cd054448f1a8ebab5476850cd"
    changed_source = tmp_path / "changed-observer.ps1"
    changed_source.write_text("# Different source\n", encoding="ascii")
    mismatched, result = build("mismatched", "-ObserverSource", str(changed_source))
    assert result.returncode != 0 and not mismatched.exists()
    assert "LAB_OBSERVER_SOURCE_DIGEST_MISMATCH" in result.stderr
    missing, result = build("missing", "-Environment", "Lab508")
    assert result.returncode != 0 and not missing.exists()
    assert "LAB_BUILD_SCOPE_REQUIRES_ALL_IDS" in result.stderr
    unknown, result = build("unknown", "-Environment", "Lab509")
    assert result.returncode != 0 and not unknown.exists()

    case = ["-Assignment", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "-Attempt", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "-Operation", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"]
    partial, result = build("partial", "-Environment", "Lab508", *case[:-2])
    assert result.returncode != 0 and not partial.exists()
    assert "LAB_BUILD_SCOPE_REQUIRES_ALL_IDS" in result.stderr
    old, result = build("old", "-Environment", "Lab497", *case)
    assert result.returncode == 0, result.stdout + result.stderr
    clone, result = build("clone", "-Environment", "Lab508", *case)
    assert result.returncode == 0, result.stdout + result.stderr
    assert clone.read_bytes() == old.read_bytes().replace(
        b"50aade33-9abe-432c-82a7-a9bd9f1abda2", b"8f7d0f6e-65e0-43ea-97a6-76fced89796b",
    ).replace(b"02-93-97-00-00-97", b"02-93-98-00-00-08")
    third, result = build("audited", "-Environment", "Lab516", *case)
    assert result.returncode == 0, result.stdout + result.stderr
    assert third.read_bytes() == old.read_bytes().replace(
        b"50aade33-9abe-432c-82a7-a9bd9f1abda2", b"aeb450b5-84cc-4898-9afe-68cd4e1f0a46",
    ).replace(b"02-93-97-00-00-97", b"BC-24-11-49-6B-49")


def test_signed_entry_preserves_missing_exit_reason_in_public_diagnostic(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    output = tmp_path / "recovery.ps1"
    subprocess.run([shell, "-NoProfile", "-File", str(BUILDER), "-OutputPath", str(output)], check=True)
    probe = tmp_path / "error_boundary.ps1"
    probe.write_text(r"""
param($Artifact, $Reason)
$tree = [Management.Automation.Language.Parser]::ParseFile($Artifact,[ref]$null,[ref]$null)
$outer = @($tree.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]})
if ($outer.Count -ne 1 -or $outer[0].CatchClauses.Count -ne 1) { exit 99 }
$handler = $outer[0].CatchClauses[0].Extent.Text
& ([scriptblock]::Create('try { throw $Reason } ' + $handler))
""", encoding="utf-8")
    for reason, expected in [
        ("LAB_OUTER_21_UNVERIFIED", "LAB_OUTER_21_UNVERIFIED"),
        ("unexpected diagnostic text", "LAB_VERIFICATION_UNAVAILABLE"),
    ]:
        run = subprocess.run([shell, "-NoProfile", "-File", str(probe), str(output), reason],
                             capture_output=True, text=True, timeout=20)
        assert run.returncode == 20
        assert json.loads(run.stdout) == {"status": "blocked", "code": expected}


def test_build_assembles_only_static_allowlisted_observer_functions(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    output = tmp_path / "Invoke-Lab497SetupRecovery.ps1"
    command = [shell, "-NoProfile", "-NonInteractive", "-File", str(BUILDER)]
    result = subprocess.run([*command, "-OutputPath", str(output)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = output.read_text(encoding="utf-8-sig")
    assert "function Test-RecoveredTargetBinding(" in payload
    assert "function Observe-InstalledRuntime(" in payload
    assert "function Get-Lab205ExistingInstallationFact" in payload
    for forbidden in ("Invoke-NativeSetup", "Install-SetupClient", "Get-SetupArtifact", "Invoke-SetupClient",
                      "Complete-RecoveredTarget", "Get-ClientHello", "Restore-Companions"):
        assert f"function {forbidden}" not in payload
    altered = tmp_path / "modified.ps1"
    altered.write_text("# altered\n", encoding="utf-8")
    result = subprocess.run(
        [*command, "-ObserverSource", str(altered), "-OutputPath", str(output)],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode != 0
    assert "LAB_OBSERVER_SOURCE_DIGEST_MISMATCH" in result.stderr
    scoped = tmp_path / "scoped.ps1"
    result = subprocess.run(
        [*command, "-OutputPath", str(scoped), "-Assignment", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
         "-Attempt", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "-Operation", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    scope = scoped.read_text(encoding="utf-8-sig")
    assert "\n$script:Lab205Assignment='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'\n" in scope
    assert "\n$script:Lab205Attempt='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'\n" in scope
    assert "\n$script:Lab205Operation='cccccccc-cccc-4ccc-8ccc-cccccccccccc'\n" in scope
    assert "c2153a16-af63-41c2-905b-62f751452f31" not in scope


def test_completion_cannot_publish_hello_as_a_different_observer(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    test = tmp_path / "test.ps1"
    test.write_text(r"""
param($Source)
$ErrorActionPreference='Stop'
. $Source
$script:StateRoot='fixture';$script:ClientVersion='1.0.15'
function Read-AdministrativeRecord($path) { return @{client_version='1.0.15'} }
function Initialize-EndpointClient { throw 'unexpected credential access' }
try{Invoke-Lab205Completion @{};throw 'expected denial'}
catch{if($_.Exception.Message -cne 'LAB_INSTALLED_OBSERVER_INCOMPATIBLE'){throw}}
""", encoding="utf-8")
    result = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(test), str(ENTRY)],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("scenario", [
    "missing-exit", "pending", "same-ack", "wrong-ack", "already-ack", "retry-after-ack", "still-pending",
])
def test_lab_recovery_uses_only_the_bound_fact(tmp_path, scenario):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    test = tmp_path / "test.ps1"
    test.write_text(r"""
param($Source,$Scenario)
$ErrorActionPreference='Stop'
. $Source
$script:operations=[Collections.Generic.List[string]]::new()
function Read-Lab205VerifiedJob {
    $script:operations.Add('job')
    if($Scenario -eq 'missing-exit'){throw 'LAB_OUTER_21_UNVERIFIED'}
    return @{job=@{phase='recovery_required'};after=@{};setup='pinned';target=@{}}
}
function Assert-Lab205Network { $script:operations.Add('network') }
function Get-Lab205BoundFact($context) {
    $script:operations.Add('fact')
    $id=if($Scenario -eq 'wrong-ack' -and $script:operations.Contains('deliver')){'wrong'}else{'event'}
    $status=if($Scenario -in @('already-ack','retry-after-ack') -or
                  ($Scenario -notin @('pending','still-pending') -and $script:operations.Contains('deliver'))){
        'acknowledged'
    }else{'pending'}
    return @{event_id=$id;generation_id='generation';sequence=2;status=$status}
}
function Invoke-Lab205Notification($setup) { $script:operations.Add('deliver') }
function Invoke-Lab205Completion($context) { $script:operations.Add('complete') }
$mode=if($Scenario -in @('missing-exit','pending','already-ack')){'Complete'}else{'Deliver'}
$result=$null
try{$result=Invoke-Lab205Recovery $mode;$code=$result.code}catch{$code=$_.Exception.Message}
switch($Scenario){
 'missing-exit' {$want='LAB_OUTER_21_UNVERIFIED';$trace='job'}
 'pending' {$want='LAB_EVENT_ACK_REQUIRED';$trace='job,network,fact'}
 'same-ack' {$want='LAB_EVENT_ACKNOWLEDGED';$trace='job,network,fact,deliver,fact'}
 'wrong-ack' {$want='LAB_EVENT_IDENTITY_CHANGED';$trace='job,network,fact,deliver,fact'}
 'already-ack' {$want='LAB_COMPLETION_SUBMITTED';$trace='job,network,fact,complete'}
 'retry-after-ack' {$want='LAB_EVENT_ACKNOWLEDGED';$trace='job,network,fact'}
 'still-pending' {$want='LAB_DELIVERY_OUTCOME_PENDING';$trace='job,network,fact,deliver,fact'}
}
if($code -cne $want -or ($script:operations -join ',') -cne $trace){throw "unexpected result: $code / $script:operations"}
""", encoding="utf-8")
    result = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(test), str(ENTRY), scenario],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_companion_comparison_hashes_a_real_cim_pid(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    script = tmp_path / "cim-pid.ps1"
    script.write_text(r"""
param($Entry,$Observer)
$ErrorActionPreference='Stop'
. $Entry
$tree=[Management.Automation.Language.Parser]::ParseFile($Observer,[ref]$null,[ref]$null)
foreach($fn in $tree.EndBlock.Statements){
    if($fn.Name -in 'Get-SetupCanonicalHash','ConvertTo-SetupCanonicalJson'){. ([scriptblock]::Create($fn.Extent.Text))}
}
$script:processId=(Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID)).ProcessId
if($script:processId -isnot [uint32]){throw 'Win32_Process CIM type differs'}
function Get-CompanionSessions { @{name='EndpointUserSensor.exe';sha256='expected'} }
function Get-CompanionEvidence { @{name='EndpointUserSensor.exe';pid=$script:processId;session=1;sid='fixture';created='fixture'} }
$job=@{native_exit=21;release=@{sensor_sha256='expected'}}
$actual=(Get-Lab205Companions $job).digest
$script:processId=[long]$script:processId
if($actual -cnotmatch '^[0-9a-f]{64}$' -or (Get-Lab205Companions $job).digest -cne $actual){throw 'PID digest differs'}
""", encoding="ascii")
    run = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(script), str(ENTRY),
                          str(ROOT / "packaging/windows/EndpointSetupUpdater.ps1")],
                         capture_output=True, text=True, timeout=25)
    assert run.returncode == 0, run.stdout + run.stderr


def test_only_the_unmodified_stock_exit_report_can_be_observed(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    script = tmp_path / "queued.ps1"
    script.write_text(r"""
param($Source)
$ErrorActionPreference='Stop'
. $Source
foreach ($case in 'read','submit','other','phase','reason','proof','extra') {
    $pending=[pscustomobject]@{attempt_id='current';phase='recovery_required';safe_code='native_exit_requires_recovery';proof=$null}
    switch ($case) {
        'other' {$pending.attempt_id='previous'}
        'phase' {$pending.phase='failed'}
        'reason' {$pending.safe_code='setup_outcome_unknown'}
        'proof' {$pending.proof=@{}}
        'extra' {$pending | Add-Member -NotePropertyName extra -NotePropertyValue 1}
    }
    $job=[pscustomobject]@{phase='recovery_required';attempt_id='current';report=$pending}
    $denied=$false
    try { Assert-Lab205HeldJob $job -CollectOnly:($case -ne 'submit') }
    catch {if($_.Exception.Message -cne 'LAB_PROVIDER_BINDING_UNVERIFIED'){throw};$denied=$true}
    if ($denied -eq ($case -ceq 'read')) {throw "wrong disposition for $case"}
}
""", encoding="ascii")
    subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(script), str(ENTRY)],
                   check=True, capture_output=True, text=True, timeout=20)


def test_missing_original_exit_stops_before_release_and_stage_access(tmp_path):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    test = tmp_path / "test.ps1"
    test.write_text(r"""
param($Source)
$ErrorActionPreference='Stop'
. $Source
$script:StateRoot='fixture'
$script:Lab205Assignment='c2153a16-af63-41c2-905b-62f751452f31'
$script:Lab205Attempt='4919d033-95fc-434f-8e43-ed0623e9aaba'
$script:Lab205Operation='626f49da-7be0-42fc-b983-8777fe7fe08f'
function Get-JobRoot($assignment){ return 'fixture' }
function Assert-AdministrativePath($path){}
function Read-AdministrativeRecord($path) {
    if($path -ne 'fixture\job.json'){throw 'unverified exit reached other protected evidence'}
    return [pscustomobject]@{
        assignment_id='c2153a16-af63-41c2-905b-62f751452f31'
        attempt_id='4919d033-95fc-434f-8e43-ed0623e9aaba'
        device_id='d002b2e1-50fa-427f-bcfd-f687cfe7b3f8'
        native_started=$true;native_exit=$null;native_ended=$null
    }
}
foreach($mode in 'Verify','Deliver','Complete'){
    try{Invoke-Lab205Recovery $mode;throw 'expected a blocked result'}
    catch{if($_.Exception.Message -cne 'LAB_OUTER_21_UNVERIFIED'){throw}}
}
""", encoding="utf-8")
    result = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(test), str(ENTRY)],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("mutate", ["none", "binding", "journal", "ack", "provider", "collect"])
def test_completion_rechecks_after_stock_tick_without_publishing_hello(tmp_path, mutate):
    shell = shutil.which("powershell.exe")
    if shell is None:
        pytest.skip("Windows PowerShell is required")
    test = tmp_path / "test.ps1"
    test.write_text(r"""
param($Source,$Mutate)
$ErrorActionPreference='Stop'
. $Source
$job=[pscustomobject]@{phase='recovery_required';report=$null;assignment_id='assignment';attempt_id='attempt';
    device_id='device';release=@{version='3.2.205'};private_before=@{}}
if($Mutate -eq 'collect'){
    $job.report=[pscustomobject]@{attempt_id='attempt';phase='recovery_required';safe_code='native_exit_requires_recovery';proof=$null}
    $script:Lab205Mutex=[Threading.Mutex]::new($true)
    $script:Lab205MutexHeld=$true
}
$verified=@{job=$job;binding='protected';after=@{}}
$ack=@{status='acknowledged';event_id='event';generation_id='generation';sequence=2}
$script:trace=[Collections.Generic.List[string]]::new()
function Get-Lab205StockTask { $script:trace.Add('stock-signed-task') }
function Get-PrivateSnapshot{}
function Compare-PrivateSnapshot { return @{credential=$true;identity=$true;origin=$true;ca=$true} }
function Get-Lab205Companions {return @{context=@{};digest='same'}}
function Observe-InstalledRuntime($job,$version,$context,[switch]$ObservationOnly) {
    if(!$ObservationOnly){throw 'writable observation requested'}
    $script:trace.Add('soak'); return @{samples=6;duration_seconds=182.456}
}
function Get-Lab205JournalDigest {
    if($Mutate -eq 'journal' -and $script:trace.Contains('verify-again')){return 'changed'}
    return 'original'
}
function Test-RecoveredTargetSoak {return $true}
function Get-SetupCanonicalHash {return 'same-job'}
function Wait-Lab205StockPresence { $script:trace.Add('stock-tick') }
function Assert-Lab205Identity { $script:trace.Add('identity') }
function Assert-Lab205Network { $script:trace.Add('network') }
function Read-Lab205VerifiedJob {
    $script:trace.Add('verify-again')
    $binding=if($Mutate -eq 'binding'){'changed'}else{'protected'}
    return @{job=$job;binding=$binding;after=@{}}
}
function Get-Lab205BoundFact {
    if($Mutate -eq 'ack'){return @{status='acknowledged';event_id='other';generation_id='generation';sequence=2}}
    return $ack
}
function New-NativeProof {return @{native_verified=$true}}
function Test-NativeProofHealthy {return $true}
function Initialize-EndpointClient {
    $script:DeviceId='device';$script:Origin='https://endpoint.sosnadmin.local'
    $script:trace.Add('open-stock-transport')
}
function Invoke-EndpointJson($method,$path) {
    if($method -cne 'GET' -or $path -cne '/agent/v1/setup-updates/assignments/assignment/status'){
        throw 'unexpected HTTP mutation or presence request'
    }
    $script:trace.Add('provider-readback')
    $phase=if($Mutate -eq 'provider'){'failed'}else{'recovery_required'}
    return @{assignment_id='assignment';attempt_id='attempt';phase=$phase}
}
function Send-Progress($sentJob,$phase,$proof,$code) {
    if ($phase -cne 'failed' -or $code -cne 'native_failed_target_recovered' -or $proof.soak.samples -ne 6){
        throw 'malformed completion'
    }
    $script:trace.Add('stock-progress')
    $sentJob.phase='failed'
}
$code=$null
try { $result=Invoke-Lab205Completion $verified $ack -CollectOnly:($Mutate -eq 'collect') } catch { $code=$_.Exception.Message }
$expect=switch($Mutate){
    'binding' { 'LAB_JOB_CHANGED_AFTER_SOAK' }
    'journal' { 'LAB_JOB_CHANGED_AFTER_SOAK' }
    'ack' { 'LAB_EVENT_IDENTITY_CHANGED' }
    'provider' { 'LAB_PROVIDER_TERMINAL_READBACK_REQUIRED' }
}
if($code -cne $expect){throw "unexpected outcome $code, expected $expect"}
if($Mutate -eq 'collect'){
    if ($result.report.proof.soak.samples -ne 6 -or $result.report.phase -cne 'failed' -or
        $result.report.attempt_id -cne 'attempt' -or $job.phase -cne 'recovery_required' -or
        $job.report.safe_code -cne 'native_exit_requires_recovery' -or !$script:Lab205MutexHeld -or
        !$script:trace.Contains('provider-readback') -or $script:trace.Contains('stock-progress')){throw 'collection mutated or omitted proof'}
}elseif($Mutate -eq 'none'){
    if(($script:trace -join ',') -cne 'stock-signed-task,soak,stock-tick,identity,network,verify-again,open-stock-transport,provider-readback,stock-progress'){
        throw "bad completion sequence $script:trace"
    }
}elseif($script:trace.Contains('stock-progress')){throw 'mismatched evidence was submitted'}
""", encoding="utf-8")
    result = subprocess.run(
        [shell, "-NoProfile", "-NonInteractive", "-File", str(test), str(ENTRY), mutate],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
